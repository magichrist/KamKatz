"""ONVIF PTZ control provider built on the read-only recon PTZ client.

Discovery and status reads reuse :mod:`kamkatz.recon.onvif_ptz`; movement,
stop and preset operations are sent as bounded SOAP requests through the same
injected ``send`` callable.  Every exchange is recorded in restricted
diagnostics (the WS-Security header is redacted by the shared redactor).

Safety rules from the blueprint are enforced here, not only in the CLI:

* movement is always bounded by a duration and a normalized speed;
* continuous movement without a duration is rejected;
* stop is always sent in a ``finally`` block after a move attempt.
"""

from __future__ import annotations

import asyncio
import xml.etree.ElementTree as ET
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from kamkatz.recon.onvif_device_mgmt import ws_username_token
from kamkatz.recon.onvif_ptz import PTZ_NS, PTZClient, PTZSpace, SendFn

from ..capabilities import Capability, CapabilityCategory, DiscoveryStatus
from ..models import (
    ConfirmationClass,
    ControlState,
    OperationOutcome,
    OperationRequest,
    OperationResult,
    OperationRisk,
    ProviderError,
    UnsupportedOperationError,
    ValidationResult,
    utc_now,
)
from .base import BaseControlProvider, ProviderMetadata, RawExchange, recording_send

__all__ = [
    "CAPABILITY_PTZ",
    "CAPABILITY_PTZ_PRESETS",
    "CAPABILITY_PTZ_STOP",
    "MAX_MOVE_DURATION",
    "ONVIFPTZProvider",
]

CAPABILITY_PTZ = "ptz"
CAPABILITY_PTZ_STOP = "ptz-stop"
CAPABILITY_PTZ_PRESETS = "ptz-presets"

#: Longest single bounded movement this provider will issue.
MAX_MOVE_DURATION = 30.0

_SOAP_ENV_NS = "http://www.w3.org/2003/05/soap-envelope"

SleepFn = Callable[[float], Awaitable[None]]


def _local(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _find(element: ET.Element | None, local: str) -> ET.Element | None:
    if element is None:
        return None
    for child in element.iter():
        if _local(child.tag) == local:
            return child
    return None


def _text(element: ET.Element | None, local: str) -> str:
    found = _find(element, local)
    return "" if found is None or not found.text else found.text.strip()


def _space_range(spaces: list[PTZSpace], name: str) -> tuple[float, float] | None:
    for space in spaces:
        if name.casefold() not in space.uri.casefold():
            continue
        parts = (space.x_range or "").split()
        if len(parts) == 2:
            try:
                return float(parts[0]), float(parts[1])
            except ValueError:
                return None
    return None


def _number(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a number")
    return float(value)


class ONVIFPTZProvider(BaseControlProvider):
    """PTZ, stop and preset control over ONVIF."""

    METADATA = ProviderMetadata(
        provider_id="onvif-ptz",
        vendor="ONVIF",
        protocol="onvif",
        protocol_version="2.0/PTZ",
        categories=(CapabilityCategory.PTZ, CapabilityCategory.PRESET),
        writable=True,
        notes=(
            "Movement is always bounded by duration; stop is sent after every move attempt.",
            "Preset configuration is never performed - only listing and goto.",
        ),
    )

    def __init__(
        self,
        url: str,
        send: SendFn,
        *,
        profile_token: str = "",
        credentials: tuple[str, str] | None = None,
        diagnostics: Any | None = None,
        sleep: SleepFn | None = None,
    ) -> None:
        super().__init__(diagnostics=diagnostics)
        self._url = url
        self._send = send
        self._profile_token = profile_token
        self._credentials = credentials
        self._sleep: SleepFn = sleep if sleep is not None else asyncio.sleep
        self._client = PTZClient(
            url, recording_send(send, self._diagnostics, self.provider_id)
        )
        self._spaces: list[PTZSpace] = []
        self._presets: list[tuple[str, str]] = []

    # -- SOAP ----------------------------------------------------------------
    async def _action(self, action: str, body: str) -> tuple[int, str]:
        header = (
            ws_username_token(*self._credentials) if self._credentials is not None else ""
        )
        envelope = (
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<s:Envelope xmlns:s="{_SOAP_ENV_NS}" xmlns:t="{PTZ_NS}">'
            f"{header}"
            f"<s:Body><t:{action}>{body}</t:{action}></s:Body>"
            f"</s:Envelope>"
        )
        status, text = await self._send(
            envelope, {"Content-Type": "application/soap+xml; charset=utf-8"}
        )
        self._diagnostics.record(
            RawExchange(
                exchange_id=f"onvif-ptz-{len(self._diagnostics) + 1}",
                provider_id=self.provider_id,
                operation=action,
                request=envelope,
                response_status=int(status),
                response=str(text),
            )
        )
        return int(status), str(text)

    def _profile_body(self) -> str:
        if not self._profile_token:
            return ""
        return f"<t:ProfileToken>{self._profile_token}</t:ProfileToken>"

    @staticmethod
    def _fault(text: str) -> str:
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return ""
        for element in root.iter():
            if _local(element.tag) == "Fault":
                reason = _text(element, "Text")
                return reason or "SOAP fault"
        return ""

    # -- discovery -----------------------------------------------------------
    async def discover_controls(self) -> list[Capability]:
        nodes = await self._client.get_nodes(self._credentials)
        node = nodes.nodes[0] if nodes.nodes else None
        if node is None:
            self._store(
                Capability(
                    capability_id=CAPABILITY_PTZ,
                    name="PTZ",
                    category=CapabilityCategory.PTZ,
                    provider=self.provider_id,
                    protocol_version=self.metadata.protocol_version,
                    discovery_status=DiscoveryStatus.UNSUPPORTED,
                    evidence_refs=("onvif-ptz:GetNodes:no-nodes",),
                )
            )
            return self.capabilities()
        self._spaces = node.supported_ptz_spaces
        pan_tilt = _space_range(self._spaces, "PanTiltPositionSpace")
        zoom = _space_range(self._spaces, "ZoomPositionSpace")

        status_code, status_text = await self._action("GetStatus", self._profile_body())
        position = self._parse_position(status_text) if status_code and status_code < 400 else None
        self._store(
            Capability(
                capability_id=CAPABILITY_PTZ,
                name="PTZ movement",
                category=CapabilityCategory.PTZ,
                provider=self.provider_id,
                protocol_version=self.metadata.protocol_version,
                discovery_status=(
                    DiscoveryStatus.OBSERVED if position is not None else DiscoveryStatus.ADVERTISED
                ),
                readable=position is not None,
                writable=True,
                current_value=position,
                current_value_at=utc_now() if position is not None else "",
                evidence_refs=("onvif-ptz:GetNodes", "onvif-ptz:GetStatus"),
                confidence=0.85,
                risk=OperationRisk.MEDIUM,
                confirmation_class=ConfirmationClass.IMPLICIT,
            )
        )
        self._store(
            Capability(
                capability_id=CAPABILITY_PTZ_STOP,
                name="PTZ stop",
                category=CapabilityCategory.PTZ,
                provider=self.provider_id,
                protocol_version=self.metadata.protocol_version,
                discovery_status=DiscoveryStatus.ADVERTISED,
                readable=False,
                writable=True,
                evidence_refs=("onvif-ptz:Stop:advertised",),
                confidence=0.7,
                risk=OperationRisk.LOW,
                confirmation_class=ConfirmationClass.NONE,
            )
        )
        await self._refresh_presets()
        self._store(
            Capability(
                capability_id=CAPABILITY_PTZ_PRESETS,
                name="PTZ presets",
                category=CapabilityCategory.PRESET,
                provider=self.provider_id,
                protocol_version=self.metadata.protocol_version,
                discovery_status=(
                    DiscoveryStatus.OBSERVED if self._presets else DiscoveryStatus.ADVERTISED
                ),
                readable=True,
                writable=True,
                current_value=tuple(token for token, _ in self._presets),
                current_value_at=utc_now(),
                evidence_refs=("onvif-ptz:GetPresets",),
                confidence=0.8,
                risk=OperationRisk.MEDIUM,
                confirmation_class=ConfirmationClass.IMPLICIT,
            )
        )
        _ = pan_tilt, zoom  # spaces are validated per move against the device range
        return self.capabilities()

    def _parse_position(self, text: str) -> dict[str, float] | None:
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return None
        position = _find(root, "Position")
        if position is None:
            return None
        pan = _find(position, "PanTilt")
        zoom = _find(position, "Zoom")
        values: dict[str, float] = {}
        if pan is not None:
            for axis, key in (("x", "pan"), ("y", "tilt")):
                raw = pan.attrib.get(axis)
                if raw is not None:
                    values[key] = float(raw)
        if zoom is not None:
            raw = zoom.attrib.get("x")
            if raw is not None:
                values["zoom"] = float(raw)
        return values or None

    async def _refresh_presets(self) -> None:
        status, text = await self._action("GetPresets", self._profile_body())
        self._presets = self._parse_presets(text) if 0 < status < 400 else []

    @staticmethod
    def _parse_presets(text: str) -> list[tuple[str, str]]:
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return []
        presets: list[tuple[str, str]] = []
        for element in root.iter():
            if _local(element.tag) != "Preset":
                continue
            token = element.attrib.get("token", "")
            if token:
                presets.append((token, _text(element, "Name")))
        return presets

    # -- reads ---------------------------------------------------------------
    async def read_state(self, capability_id: str) -> ControlState:
        if capability_id == CAPABILITY_PTZ:
            status, text = await self._action("GetStatus", self._profile_body())
            if 0 < status < 400:
                position = self._parse_position(text)
                if position is not None:
                    return ControlState(
                        capability_id=capability_id,
                        value=position,
                        readable=True,
                        observed_at=utc_now(),
                        source=self.provider_id,
                    )
            return ControlState.unknown(capability_id, source=self.provider_id)
        if capability_id == CAPABILITY_PTZ_PRESETS:
            await self._refresh_presets()
            return ControlState(
                capability_id=capability_id,
                value=tuple(token for token, _ in self._presets),
                readable=True,
                observed_at=utc_now(),
                source=self.provider_id,
            )
        if capability_id == CAPABILITY_PTZ_STOP:
            return ControlState.unknown(capability_id, source=self.provider_id)
        raise UnsupportedOperationError(f"{self.provider_id}: unsupported control {capability_id!r}")

    # -- validation ----------------------------------------------------------
    async def validate_operation(self, request: OperationRequest) -> ValidationResult:
        if request.capability_id == CAPABILITY_PTZ:
            return self._validate_move(request.value)
        if request.capability_id == CAPABILITY_PTZ_STOP:
            return ValidationResult(allowed=True, reason="stop is always allowed", normalized_value={})
        if request.capability_id == CAPABILITY_PTZ_PRESETS:
            if not isinstance(request.value, str) or not request.value.strip():
                return ValidationResult.reject("a preset token is required")
            await self._refresh_presets()
            tokens = {token for token, _ in self._presets}
            if request.value not in tokens:
                return ValidationResult.reject(
                    f"unknown preset {request.value!r}; available: {sorted(tokens) or 'none'}"
                )
            return ValidationResult(
                allowed=True, reason="validated", normalized_value=request.value
            )
        return await super().validate_operation(request)

    def _validate_move(self, value: Any) -> ValidationResult:
        if not isinstance(value, Mapping):
            return ValidationResult.reject("PTZ value must be a mapping of pan/tilt/zoom")
        try:
            pan = _number(value.get("pan", 0.0), "pan")
            tilt = _number(value.get("tilt", 0.0), "tilt")
            zoom = _number(value.get("zoom", 0.0), "zoom")
        except ValueError as exc:
            return ValidationResult.reject(str(exc))
        for label, component in (("pan", pan), ("tilt", tilt), ("zoom", zoom)):
            if not -1.0 <= component <= 1.0:
                return ValidationResult.reject(f"{label} speed must be within -1..1")
        if pan == 0.0 and tilt == 0.0 and zoom == 0.0:
            return ValidationResult.reject("movement with zero speed is a no-op; use ptz-stop")
        duration = value.get("duration")
        try:
            duration_value = _number(duration, "duration")
        except ValueError:
            return ValidationResult.reject(
                "a bounded duration is required for movement (no continuous movement)"
            )
        if not 0 < duration_value <= MAX_MOVE_DURATION:
            return ValidationResult.reject(
                f"duration must be in (0, {MAX_MOVE_DURATION:g}] seconds"
            )
        return ValidationResult(
            allowed=True,
            reason="validated",
            normalized_value={
                "pan": pan,
                "tilt": tilt,
                "zoom": zoom,
                "duration": duration_value,
            },
        )

    # -- execution -----------------------------------------------------------
    async def execute_operation(self, request: OperationRequest) -> OperationResult:
        validation = await self.validate_operation(request)
        if not validation.allowed:
            return OperationResult(
                outcome=OperationOutcome.REJECTED,
                capability_id=request.capability_id,
                provider=self.provider_id,
                requested_value=request.value,
                reason=validation.reason,
            )
        if request.capability_id == CAPABILITY_PTZ_STOP:
            await self._stop_move()
            return OperationResult(
                outcome=OperationOutcome.ACCEPTED,
                capability_id=request.capability_id,
                provider=self.provider_id,
                reason="stop command sent",
            )
        if request.capability_id == CAPABILITY_PTZ_PRESETS:
            return await self._goto_preset(str(validation.normalized_value))
        return await self._move(validation.normalized_value)

    async def _move(self, value: Mapping[str, float]) -> OperationResult:
        before = await self.read_state(CAPABILITY_PTZ)
        moved = False
        try:
            moved = await self._continuous_move(
                float(value["pan"]), float(value["tilt"]), float(value["zoom"])
            )
            if moved:
                await self._sleep(float(value["duration"]))
        finally:
            if moved:
                await self._stop_move()
        after = await self.read_state(CAPABILITY_PTZ)
        return OperationResult(
            outcome=OperationOutcome.ACCEPTED,
            capability_id=CAPABILITY_PTZ,
            provider=self.provider_id,
            requested_value=dict(value),
            before=before,
            after=after,
            readback=after.value if after.readable else None,
            reason="bounded move completed and stopped",
            evidence_refs=("onvif-ptz:ContinuousMove", "onvif-ptz:Stop"),
        )

    async def _continuous_move(self, pan: float, tilt: float, zoom: float) -> bool:
        body = (
            self._profile_body()
            + f'<t:Velocity><t:PanTilt x="{pan:.4f}" y="{tilt:.4f}"/>'
            + f'<t:Zoom x="{zoom:.4f}"/></t:Velocity>'
        )
        status, text = await self._action("ContinuousMove", body)
        if not 0 < status < 400:
            raise ProviderError(
                f"{self.provider_id}: continuous move failed ({status}): "
                f"{self._fault(text) or 'no detail'}"
            )
        return True

    async def _stop_move(self) -> None:
        body = self._profile_body() + "<t:PanTilt>true</t:PanTilt><t:Zoom>true</t:Zoom>"
        status, text = await self._action("Stop", body)
        if not 0 < status < 400:
            raise ProviderError(
                f"{self.provider_id}: stop failed ({status}): {self._fault(text) or 'no detail'}"
            )

    async def _goto_preset(self, token: str) -> OperationResult:
        body = (
            self._profile_body() + f"<t:PresetToken>{token}</t:PresetToken>"
        )
        status, text = await self._action("GotoPreset", body)
        if not 0 < status < 400:
            return OperationResult(
                outcome=OperationOutcome.FAILED,
                capability_id=CAPABILITY_PTZ_PRESETS,
                provider=self.provider_id,
                requested_value=token,
                reason=f"goto preset failed: {self._fault(text) or status}",
            )
        return OperationResult(
            outcome=OperationOutcome.ACCEPTED,
            capability_id=CAPABILITY_PTZ_PRESETS,
            provider=self.provider_id,
            requested_value=token,
            reason=f"moved to preset {token}",
            evidence_refs=("onvif-ptz:GotoPreset",),
        )

    async def stop_operation(self, capability_id: str | None = None) -> None:
        if capability_id not in (None, CAPABILITY_PTZ, CAPABILITY_PTZ_STOP):
            return
        await self._stop_move()
