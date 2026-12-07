"""Hikvision ISAPI control provider.

ISAPI is Hikvision's documented HTTP management surface.  Discovery and reads
are plain ``GET`` requests; writes are bounded ``PUT`` requests that only run
after the hardware operation layer has scoped, validated and confirmed them.

The IR illuminator, the IR-cut filter and day/night mode are three separate
capabilities.  Day/night is declared explicitly unsupported here because ISAPI
couples it to the IR-cut filter on most firmware - KAMKATZ never infers one
from the other.  Raw request/response pairs stay in restricted diagnostics.
"""

from __future__ import annotations

import asyncio
import xml.etree.ElementTree as ET
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from ..capabilities import (
    CAPABILITY_DAY_NIGHT,
    CAPABILITY_IR_CUT,
    CAPABILITY_IR_ILLUMINATOR,
    CapabilityCategory,
)
from ..models import (
    ConfirmationClass,
    OperationOutcome,
    OperationRequest,
    OperationResult,
    OperationRisk,
    ValidationResult,
)
from .base import ControlSpec, HttpVendorProvider, ProviderMetadata

__all__ = ["HikvisionProvider"]

CAPABILITY_PTZ = "ptz"
CAPABILITY_PTZ_STOP = "ptz-stop"

PTZ_STATUS_PATH = "/ISAPI/PTZCtrl/channels/1/status"
PTZ_CONTINUOUS_PATH = "/ISAPI/PTZCtrl/channels/1/continuous"
IR_CUT_PATH = "/ISAPI/Image/channels/1/irCutFilter"
SUPPLEMENT_LIGHT_PATH = "/ISAPI/Image/channels/1/SupplementLight"

MAX_MOVE_DURATION = 30.0
_SLEEP: Callable[[float], Awaitable[None]] = asyncio.sleep


def _local(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _find(element: ET.Element | None, name: str) -> ET.Element | None:
    if element is None:
        return None
    needle = name.casefold()
    for child in element.iter():
        if _local(child.tag).casefold() == needle:
            return child
    return None


def _xml_text(text: str, *names: str) -> str | None:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    for name in names:
        element = _find(root, name)
        if element is not None and element.text and element.text.strip():
            return element.text.strip()
    return None


def _parse_ircut(text: str) -> Any:
    value = _xml_text(text, "IrcutFilterType")
    if value is None:
        return None
    normalized = value.casefold()
    return normalized if normalized in ("auto", "day", "night") else None


def _parse_supplement_light(text: str) -> Any:
    value = _xml_text(text, "supplementLightMode")
    if value is None:
        return None
    normalized = value.casefold()
    return normalized if normalized in ("auto", "close", "open") else None


def _parse_ptz_status(text: str) -> dict[str, float] | None:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    values: dict[str, float] = {}
    for source, target in (
        ("azimuth", "pan"),
        ("elevation", "tilt"),
        ("absoluteZoom", "zoom"),
    ):
        element = _find(root, source)
        if element is not None and element.text:
            try:
                values[target] = float(element.text.strip())
            except ValueError:
                continue
    return values or None


def _ircut_body(value: Any) -> str:
    return f"<IrcutFilter><IrcutFilterType>{str(value).casefold()}</IrcutFilterType></IrcutFilter>"


def _supplement_light_body(value: Any) -> str:
    return (
        "<SupplementLight>"
        f"<supplementLightMode>{str(value).casefold()}</supplementLightMode>"
        "</SupplementLight>"
    )


def _ptz_move_body(value: Mapping[str, float]) -> str:
    pan = round(float(value.get("pan", 0.0)) * 100)
    tilt = round(float(value.get("tilt", 0.0)) * 100)
    zoom = round(float(value.get("zoom", 0.0)) * 100)
    return f"<PTZData><Pan>{pan}</Pan><Tilt>{tilt}</Tilt><Zoom>{zoom}</Zoom></PTZData>"


def _ptz_stop_body() -> str:
    return "<PTZData><Pan>0</Pan><Tilt>0</Tilt><Zoom>0</Zoom></PTZData>"


class HikvisionProvider(HttpVendorProvider):
    """Bounded Hikvision PTZ, IR-cut and IR-illuminator control."""

    METADATA = ProviderMetadata(
        provider_id="hikvision-isapi",
        vendor="Hikvision",
        protocol="isapi",
        protocol_version="ISAPI",
        categories=(
            CapabilityCategory.PTZ,
            CapabilityCategory.IR_CUT,
            CapabilityCategory.IR_ILLUMINATOR,
            CapabilityCategory.DAY_NIGHT,
        ),
        writable=True,
        notes=(
            "Day/night mode is explicitly unsupported: ISAPI couples it to the IR-cut filter.",
            "IR illuminator and IR-cut filter are independent capabilities.",
            "PTZ movement is bounded by duration and always followed by a stop request.",
        ),
    )

    def __init__(
        self,
        base_url: str,
        transport: Any | None = None,
        *,
        credentials: Any | None = None,
        auth: Any | None = None,
        diagnostics: Any | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
    ) -> None:
        kwargs: dict[str, Any] = {"diagnostics": diagnostics}
        if credentials is not None:
            kwargs["credentials"] = credentials
        if auth is not None:
            kwargs["auth"] = auth
        super().__init__(base_url, transport, **kwargs)
        self._sleep = sleep if sleep is not None else _SLEEP

    def control_specs(self) -> tuple[ControlSpec, ...]:
        return (
            ControlSpec(
                capability_id=CAPABILITY_PTZ,
                name="PTZ movement",
                category=CapabilityCategory.PTZ,
                read_path=PTZ_STATUS_PATH,
                write_path=PTZ_CONTINUOUS_PATH,
                value_kind="object",
                risk=OperationRisk.MEDIUM,
                confirmation=ConfirmationClass.IMPLICIT,
                parser=_parse_ptz_status,
                evidence="hikvision-isapi:PTZCtrl:status",
            ),
            ControlSpec(
                capability_id=CAPABILITY_PTZ_STOP,
                name="PTZ stop",
                category=CapabilityCategory.PTZ,
                read_path=PTZ_STATUS_PATH,
                write_path=PTZ_CONTINUOUS_PATH,
                value_kind="boolean",
                risk=OperationRisk.LOW,
                confirmation=ConfirmationClass.NONE,
                parser=_parse_ptz_status,
                writer=lambda _value: _ptz_stop_body(),
                evidence="hikvision-isapi:PTZCtrl:stop",
            ),
            ControlSpec(
                capability_id=CAPABILITY_IR_CUT,
                name="IR-cut filter",
                category=CapabilityCategory.IR_CUT,
                read_path=IR_CUT_PATH,
                write_path=IR_CUT_PATH,
                value_kind="enum",
                enum_values=("auto", "day", "night"),
                risk=OperationRisk.MEDIUM,
                confirmation=ConfirmationClass.IMPLICIT,
                parser=_parse_ircut,
                writer=_ircut_body,
                evidence="hikvision-isapi:Image:irCutFilter",
            ),
            ControlSpec(
                capability_id=CAPABILITY_IR_ILLUMINATOR,
                name="IR illuminator",
                category=CapabilityCategory.IR_ILLUMINATOR,
                read_path=SUPPLEMENT_LIGHT_PATH,
                write_path=SUPPLEMENT_LIGHT_PATH,
                value_kind="enum",
                enum_values=("auto", "close", "open"),
                risk=OperationRisk.MEDIUM,
                confirmation=ConfirmationClass.IMPLICIT,
                parser=_parse_supplement_light,
                writer=_supplement_light_body,
                evidence="hikvision-isapi:Image:SupplementLight",
            ),
            ControlSpec(
                capability_id=CAPABILITY_DAY_NIGHT,
                name="Day/night mode",
                category=CapabilityCategory.DAY_NIGHT,
                read_path="",
                write_path="",
                value_kind="enum",
                enum_values=("auto", "day", "night"),
                risk=OperationRisk.MEDIUM,
                confirmation=ConfirmationClass.IMPLICIT,
                evidence=(
                    "hikvision-isapi:day-night-mode:not independently exposed - "
                    "ISAPI couples it to the IR-cut filter"
                ),
            ),
        )

    # -- validation ----------------------------------------------------------
    async def validate_operation(self, request: OperationRequest) -> ValidationResult:
        if request.capability_id == CAPABILITY_PTZ:
            return self._validate_move(request)
        if request.capability_id == CAPABILITY_PTZ_STOP:
            return ValidationResult(allowed=True, reason="stop is always allowed", normalized_value={})
        return await super().validate_operation(request)

    def _validate_move(self, request: OperationRequest) -> ValidationResult:
        value = request.value
        if not isinstance(value, Mapping):
            return ValidationResult.reject("PTZ value must be a mapping of pan/tilt/zoom")
        try:
            pan = float(value.get("pan", 0.0))
            tilt = float(value.get("tilt", 0.0))
            zoom = float(value.get("zoom", 0.0))
            duration = float(value.get("duration", 0.0))
        except (TypeError, ValueError):
            return ValidationResult.reject("PTZ components and duration must be numbers")
        if any(not -1.0 <= part <= 1.0 for part in (pan, tilt, zoom)):
            return ValidationResult.reject("PTZ speed components must be within -1..1")
        if pan == 0.0 and tilt == 0.0 and zoom == 0.0:
            return ValidationResult.reject("zero-speed movement is a no-op; use ptz-stop")
        if not 0 < duration <= MAX_MOVE_DURATION:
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
                "duration": duration,
            },
        )

    # -- execution -----------------------------------------------------------
    async def execute_operation(self, request: OperationRequest) -> OperationResult:
        if request.capability_id == CAPABILITY_PTZ:
            return await self._execute_move(request)
        if request.capability_id == CAPABILITY_PTZ_STOP:
            return await self._execute_stop(request)
        return await super().execute_operation(request)

    async def _execute_move(self, request: OperationRequest) -> OperationResult:
        validation = await self.validate_operation(request)
        if not validation.allowed:
            return self._rejected(request, validation.reason)
        value = validation.normalized_value
        before = await self.read_state(CAPABILITY_PTZ)
        moved = False
        try:
            response = await self._request(
                "PUT", PTZ_CONTINUOUS_PATH, body=_ptz_move_body(value), operation="write:ptz"
            )
            if response is None or not response.ok:
                return OperationResult(
                    outcome=OperationOutcome.FAILED,
                    capability_id=CAPABILITY_PTZ,
                    provider=self.provider_id,
                    requested_value=request.value,
                    before=before,
                    reason=(
                        f"{self.provider_id}: PTZ move rejected"
                        + ("" if response is None else f" with HTTP {response.status_code}")
                    ),
                )
            moved = True
            await self._sleep(float(value["duration"]))
        finally:
            if moved:
                await self._request(
                    "PUT", PTZ_CONTINUOUS_PATH, body=_ptz_stop_body(), operation="stop:ptz"
                )
        after = await self.read_state(CAPABILITY_PTZ)
        return OperationResult(
            outcome=OperationOutcome.ACCEPTED,
            capability_id=CAPABILITY_PTZ,
            provider=self.provider_id,
            requested_value=request.value,
            before=before,
            after=after,
            readback=after.value if after.readable else None,
            reason="bounded move completed and stopped",
            evidence_refs=("hikvision-isapi:PTZCtrl:continuous",),
        )

    async def _execute_stop(self, request: OperationRequest) -> OperationResult:
        response = await self._request(
            "PUT", PTZ_CONTINUOUS_PATH, body=_ptz_stop_body(), operation="stop:ptz"
        )
        if response is None or not response.ok:
            return OperationResult(
                outcome=OperationOutcome.FAILED,
                capability_id=CAPABILITY_PTZ_STOP,
                provider=self.provider_id,
                requested_value=request.value,
                reason=f"{self.provider_id}: stop request failed",
            )
        return OperationResult(
            outcome=OperationOutcome.ACCEPTED,
            capability_id=CAPABILITY_PTZ_STOP,
            provider=self.provider_id,
            requested_value=request.value,
            reason="stop command sent",
            evidence_refs=("hikvision-isapi:PTZCtrl:stop",),
        )

    def _rejected(self, request: OperationRequest, reason: str) -> OperationResult:
        return OperationResult(
            outcome=OperationOutcome.REJECTED,
            capability_id=request.capability_id,
            provider=self.provider_id,
            requested_value=request.value,
            reason=reason,
        )

    async def stop_operation(self, capability_id: str | None = None) -> None:
        if capability_id not in (None, CAPABILITY_PTZ, CAPABILITY_PTZ_STOP):
            return
        await self._request(
            "PUT", PTZ_CONTINUOUS_PATH, body=_ptz_stop_body(), operation="stop:ptz"
        )
