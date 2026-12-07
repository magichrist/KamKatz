"""ONVIF imaging control provider built on the read-only recon imaging client.

The reused client discovers which imaging options the device exposes and the
provider reads current settings over SOAP.  Writes are limited to brightness,
contrast, sharpness and the IR-cut filter - exposure and white balance stay
read-only because blind changes there can black out the picture.

The IR-cut filter is its own capability.  This provider never claims an IR
illuminator or a day/night mode from it: those are separate hardware facts
that ONVIF Imaging does not prove.
"""

from __future__ import annotations

import math
import xml.etree.ElementTree as ET
from typing import Any

from kamkatz.recon.onvif_device_mgmt import ws_username_token
from kamkatz.recon.onvif_ptz import IMAGING_NS, ImagingClient, SendFn

from ..capabilities import (
    CAPABILITY_IR_CUT,
    Capability,
    CapabilityCategory,
    DiscoveryStatus,
    ValueRange,
)
from ..models import (
    ConfirmationClass,
    ControlState,
    OperationOutcome,
    OperationRequest,
    OperationResult,
    OperationRisk,
    UnsupportedOperationError,
    ValidationResult,
    utc_now,
)
from .base import BaseControlProvider, ProviderMetadata, RawExchange, recording_send

__all__ = [
    "CAPABILITY_IMAGING_BRIGHTNESS",
    "CAPABILITY_IMAGING_CONTRAST",
    "CAPABILITY_IMAGING_EXPOSURE",
    "CAPABILITY_IMAGING_SHARPNESS",
    "CAPABILITY_IMAGING_WHITE_BALANCE",
    "ONVIFImagingProvider",
]

CAPABILITY_IMAGING_BRIGHTNESS = "imaging-brightness"
CAPABILITY_IMAGING_CONTRAST = "imaging-contrast"
CAPABILITY_IMAGING_SHARPNESS = "imaging-sharpness"
CAPABILITY_IMAGING_EXPOSURE = "imaging-exposure"
CAPABILITY_IMAGING_WHITE_BALANCE = "imaging-white-balance"

_SOAP_ENV_NS = "http://www.w3.org/2003/05/soap-envelope"

#: ONVIF IrCutFilter values (the filter, never the IR lamp or day/night mode).
IR_CUT_VALUES = ("ON", "OFF", "AUTO")

#: field -> (capability id, display name, writable)
_SETTINGS_FIELDS: tuple[tuple[str, str, str, bool], ...] = (
    ("brightness", CAPABILITY_IMAGING_BRIGHTNESS, "Imaging brightness", True),
    ("contrast", CAPABILITY_IMAGING_CONTRAST, "Imaging contrast", True),
    ("sharpness", CAPABILITY_IMAGING_SHARPNESS, "Imaging sharpness", True),
    ("ircutfilter", CAPABILITY_IR_CUT, "IR-cut filter", True),
    ("exposure", CAPABILITY_IMAGING_EXPOSURE, "Imaging exposure", False),
    ("whitebalance", CAPABILITY_IMAGING_WHITE_BALANCE, "Imaging white balance", False),
)


def _local(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _find(element: ET.Element | None, local: str) -> ET.Element | None:
    if element is None:
        return None
    for child in element.iter():
        if _local(child.tag).casefold() == local.casefold():
            return child
    return None


def _flatten(element: ET.Element | None) -> dict[str, str]:
    if element is None:
        return {}
    flat: dict[str, str] = {}
    for child in element:
        name = _local(child.tag)
        if child.text and child.text.strip():
            flat[name] = child.text.strip()
        elif len(child):
            for grand in child:
                if grand.text and grand.text.strip():
                    flat[f"{name}.{_local(grand.tag)}"] = grand.text.strip()
    return flat


class ONVIFImagingProvider(BaseControlProvider):
    """Imaging settings and IR-cut filter control over ONVIF."""

    METADATA = ProviderMetadata(
        provider_id="onvif-imaging",
        vendor="ONVIF",
        protocol="onvif",
        protocol_version="2.0/Imaging",
        categories=(CapabilityCategory.IMAGING, CapabilityCategory.IR_CUT),
        writable=True,
        notes=(
            "Exposure and white balance are read-only here.",
            "The IR-cut filter is NOT evidence of an IR illuminator or day/night mode.",
        ),
    )

    def __init__(
        self,
        url: str,
        send: SendFn,
        *,
        source_token: str,
        credentials: tuple[str, str] | None = None,
        diagnostics: Any | None = None,
    ) -> None:
        super().__init__(diagnostics=diagnostics)
        self._url = url
        self._send = send
        self._source_token = source_token
        self._credentials = credentials
        self._client = ImagingClient(
            url, recording_send(send, self._diagnostics, self.provider_id)
        )
        self._settings: dict[str, Any] = {}

    # -- SOAP ----------------------------------------------------------------
    async def _action(self, action: str, body: str) -> tuple[int, str]:
        header = (
            ws_username_token(*self._credentials) if self._credentials is not None else ""
        )
        envelope = (
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<s:Envelope xmlns:s="{_SOAP_ENV_NS}" xmlns:t="{IMAGING_NS}">'
            f"{header}"
            f"<s:Body><t:{action}>{body}</t:{action}></s:Body>"
            f"</s:Envelope>"
        )
        status, text = await self._send(
            envelope, {"Content-Type": "application/soap+xml; charset=utf-8"}
        )
        self._diagnostics.record(
            RawExchange(
                exchange_id=f"onvif-imaging-{len(self._diagnostics) + 1}",
                provider_id=self.provider_id,
                operation=action,
                request=envelope,
                response_status=int(status),
                response=str(text),
            )
        )
        return int(status), str(text)

    @property
    def _source_body(self) -> str:
        return f"<t:VideoSourceToken>{self._source_token}</t:VideoSourceToken>"

    # -- discovery -----------------------------------------------------------
    async def discover_controls(self) -> list[Capability]:
        options = await self._client.get_options(self._source_token, self._credentials)
        available = {key.casefold() for key in options.options}
        self._settings = await self._read_settings()
        for field_name, capability_id, display, writable in _SETTINGS_FIELDS:
            observed = field_name in {key.casefold() for key in self._settings}
            advertised = field_name in available
            if not observed and not advertised:
                self._store(
                    Capability(
                        capability_id=capability_id,
                        name=display,
                        category=(
                            CapabilityCategory.IR_CUT
                            if capability_id == CAPABILITY_IR_CUT
                            else CapabilityCategory.IMAGING
                        ),
                        provider=self.provider_id,
                        protocol_version=self.metadata.protocol_version,
                        discovery_status=DiscoveryStatus.UNSUPPORTED,
                        evidence_refs=(f"onvif-imaging:GetOptions:no-{field_name}",),
                    )
                )
                continue
            value = self._settings.get(field_name) if observed else None
            value_range = (
                ValueRange(enum_values=IR_CUT_VALUES)
                if capability_id == CAPABILITY_IR_CUT
                else None
            )
            self._store(
                Capability(
                    capability_id=capability_id,
                    name=display,
                    category=(
                        CapabilityCategory.IR_CUT
                        if capability_id == CAPABILITY_IR_CUT
                        else CapabilityCategory.IMAGING
                    ),
                    provider=self.provider_id,
                    protocol_version=self.metadata.protocol_version,
                    discovery_status=(
                        DiscoveryStatus.OBSERVED
                        if observed
                        else DiscoveryStatus.ADVERTISED
                    ),
                    readable=observed,
                    writable=writable,
                    current_value=value,
                    current_value_at=utc_now() if observed else "",
                    value_range=value_range,
                    evidence_refs=(
                        "onvif-imaging:GetOptions",
                        "onvif-imaging:GetImagingSettings",
                    ),
                    confidence=0.85 if observed else 0.6,
                    risk=OperationRisk.MEDIUM if writable else OperationRisk.LOW,
                    confirmation_class=(
                        ConfirmationClass.IMPLICIT if writable else ConfirmationClass.NONE
                    ),
                )
            )
        return self.capabilities()

    async def _read_settings(self) -> dict[str, Any]:
        status, text = await self._action("GetImagingSettings", self._source_body)
        if status <= 0 or status >= 400:
            return {}
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return {}
        settings_element = _find(root, "ImagingSettings")
        if settings_element is None:
            return {}
        settings: dict[str, Any] = {}
        for child in settings_element:
            name = _local(child.tag)
            if name.casefold() == "ircutfilter":
                settings["ircutfilter"] = (child.text or "").strip().upper()
            elif child.text and child.text.strip():
                settings[name.casefold()] = child.text.strip()
            elif len(child):
                settings[name.casefold()] = _flatten(child)
        return settings

    # -- reads ---------------------------------------------------------------
    async def read_state(self, capability_id: str) -> ControlState:
        if capability_id not in {entry[1] for entry in _SETTINGS_FIELDS}:
            raise UnsupportedOperationError(
                f"{self.provider_id}: unsupported control {capability_id!r}"
            )
        settings = await self._read_settings()
        self._settings = settings
        for field_name, candidate, _, _ in _SETTINGS_FIELDS:
            if candidate != capability_id:
                continue
            if field_name not in settings:
                return ControlState.unknown(capability_id, source=self.provider_id)
            return ControlState(
                capability_id=capability_id,
                value=settings[field_name],
                readable=True,
                observed_at=utc_now(),
                source=self.provider_id,
            )
        return ControlState.unknown(capability_id, source=self.provider_id)

    # -- validation ----------------------------------------------------------
    async def validate_operation(self, request: OperationRequest) -> ValidationResult:
        result = await super().validate_operation(request)
        if not result.allowed:
            return result
        if request.capability_id == CAPABILITY_IR_CUT:
            return result
        try:
            number = float(result.normalized_value)
        except (TypeError, ValueError):
            return ValidationResult.reject("imaging value must be numeric")
        if not math.isfinite(number):
            return ValidationResult.reject("imaging value must be finite")
        return ValidationResult(allowed=True, reason="validated", normalized_value=number)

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
        before = await self.read_state(request.capability_id)
        element, value = self._element_for(request.capability_id, validation.normalized_value)
        body = (
            self._source_body
            + f"<t:ImagingSettings>{element}</t:ImagingSettings>"
        )
        status, _text = await self._action("SetImagingSettings", body)
        if status <= 0 or status >= 400:
            return OperationResult(
                outcome=OperationOutcome.FAILED,
                capability_id=request.capability_id,
                provider=self.provider_id,
                requested_value=request.value,
                before=before,
                reason=f"{self.provider_id}: SetImagingSettings failed ({status})",
            )
        after = await self.read_state(request.capability_id)
        if after.readable and str(after.value) == str(value):
            self._mark_verified(
                request.capability_id, "onvif-imaging:SetImagingSettings:readback"
            )
        return OperationResult(
            outcome=OperationOutcome.ACCEPTED,
            capability_id=request.capability_id,
            provider=self.provider_id,
            requested_value=request.value,
            before=before,
            after=after,
            readback=after.value if after.readable else None,
            reason=f"{self.provider_id}: imaging setting written",
            evidence_refs=("onvif-imaging:SetImagingSettings",),
        )

    @staticmethod
    def _element_for(capability_id: str, value: Any) -> tuple[str, Any]:
        if capability_id == CAPABILITY_IR_CUT:
            text = str(value).upper()
            return f"<t:IrCutFilter>{text}</t:IrCutFilter>", text
        field_name = {
            CAPABILITY_IMAGING_BRIGHTNESS: "Brightness",
            CAPABILITY_IMAGING_CONTRAST: "Contrast",
            CAPABILITY_IMAGING_SHARPNESS: "Sharpness",
        }[capability_id]
        number = float(value)
        return f"<t:{field_name}>{number:g}</t:{field_name}>", number

    async def stop_operation(self, capability_id: str | None = None) -> None:
        """Imaging changes are instantaneous; nothing is left moving."""
        return None
