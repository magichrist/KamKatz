"""ONVIF DeviceIO control provider for alarm inputs, outputs and relays.

The reused recon client enumerates digital inputs, digital outputs and relay
outputs.  Outputs are writable only through an explicitly authorized,
high-risk, explicitly confirmed operation; there is no stop path because a
relay state change is atomic, not motion.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from kamkatz.recon.onvif_device_mgmt import ws_username_token
from kamkatz.recon.onvif_ptz import DEVICEIO_NS, DeviceIOClient, SendFn

from ..capabilities import Capability, CapabilityCategory, DiscoveryStatus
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

__all__ = ["ONVIFDeviceIOProvider"]

_SOAP_ENV_NS = "http://www.w3.org/2003/05/soap-envelope"

#: LogicalState values understood by SetRelayOutputState.
RELAY_STATES = ("active", "inactive")


def _local(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _find(element: ET.Element | None, local: str) -> ET.Element | None:
    if element is None:
        return None
    for child in element.iter():
        if _local(child.tag) == local:
            return child
    return None


class ONVIFDeviceIOProvider(BaseControlProvider):
    """Read alarm inputs; write relay outputs only on explicit request."""

    METADATA = ProviderMetadata(
        provider_id="onvif-deviceio",
        vendor="ONVIF",
        protocol="onvif",
        protocol_version="2.0/DeviceIO",
        categories=(CapabilityCategory.ALARM_IO,),
        writable=True,
        notes=(
            "Relay writes are HIGH risk and require explicit confirmation.",
            "Relay logical state is not readable on most devices; readback may be unverified.",
        ),
    )

    def __init__(
        self,
        url: str,
        send: SendFn,
        *,
        credentials: tuple[str, str] | None = None,
        diagnostics: Any | None = None,
    ) -> None:
        super().__init__(diagnostics=diagnostics)
        self._url = url
        self._send = send
        self._credentials = credentials
        self._client = DeviceIOClient(
            url, recording_send(send, self._diagnostics, self.provider_id)
        )
        self._relay_tokens: list[str] = []
        self._input_properties: dict[str, dict[str, str]] = {}

    # -- SOAP ----------------------------------------------------------------
    async def _action(self, action: str, body: str) -> tuple[int, str]:
        header = (
            ws_username_token(*self._credentials) if self._credentials is not None else ""
        )
        envelope = (
            f'<?xml version="1.0" encoding="UTF-8"?>'
            f'<s:Envelope xmlns:s="{_SOAP_ENV_NS}" xmlns:t="{DEVICEIO_NS}">'
            f"{header}"
            f"<s:Body><t:{action}>{body}</t:{action}></s:Body>"
            f"</s:Envelope>"
        )
        status, text = await self._send(
            envelope, {"Content-Type": "application/soap+xml; charset=utf-8"}
        )
        self._diagnostics.record(
            RawExchange(
                exchange_id=f"onvif-deviceio-{len(self._diagnostics) + 1}",
                provider_id=self.provider_id,
                operation=action,
                request=envelope,
                response_status=int(status),
                response=str(text),
            )
        )
        return int(status), str(text)

    # -- discovery -----------------------------------------------------------
    async def discover_controls(self) -> list[Capability]:
        inputs = await self._client.get_digital_inputs(self._credentials)
        outputs = await self._client.get_digital_outputs(self._credentials)
        relays = await self._client.get_relays(self._credentials)
        self._input_properties = {
            f"input-{index}": dict(properties)
            for index, properties in enumerate(inputs.io.inputs, start=1)
        }
        self._relay_tokens = await self._discover_relay_tokens()
        for index, properties in enumerate(inputs.io.inputs, start=1):
            self._store(
                Capability(
                    capability_id=f"alarm-input-{index}",
                    name=f"Alarm input {properties.get('Id') or index}",
                    category=CapabilityCategory.ALARM_IO,
                    provider=self.provider_id,
                    protocol_version=self.metadata.protocol_version,
                    discovery_status=DiscoveryStatus.OBSERVED,
                    readable=True,
                    writable=False,
                    current_value=dict(properties),
                    current_value_at=utc_now(),
                    evidence_refs=("onvif-deviceio:GetDigitalInputs",),
                    confidence=0.8,
                    risk=OperationRisk.LOW,
                )
            )
        output_count = max(len(outputs.io.outputs), len(relays.io.relays), len(self._relay_tokens))
        for index in range(1, output_count + 1):
            token = self._relay_tokens[index - 1] if index <= len(self._relay_tokens) else ""
            self._store(
                Capability(
                    capability_id=f"relay-output-{token or index}",
                    name=f"Relay output {token or index}",
                    category=CapabilityCategory.ALARM_IO,
                    provider=self.provider_id,
                    protocol_version=self.metadata.protocol_version,
                    discovery_status=DiscoveryStatus.ADVERTISED,
                    readable=False,
                    writable=token != "",
                    value_range=None,
                    evidence_refs=("onvif-deviceio:GetRelayOutputs",),
                    confidence=0.7 if token else 0.4,
                    risk=OperationRisk.HIGH,
                    confirmation_class=ConfirmationClass.EXPLICIT,
                )
            )
        return self.capabilities()

    async def _discover_relay_tokens(self) -> list[str]:
        """Relay tokens from the raw response (the recon client keeps properties only)."""
        status, text = await self._action("GetRelayOutputs", "")
        if status <= 0 or status >= 400:
            return []
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return []
        tokens: list[str] = []
        for element in root.iter():
            if _local(element.tag) == "RelayOutput":
                token = element.attrib.get("token", "")
                if token:
                    tokens.append(token)
        return tokens

    # -- reads ---------------------------------------------------------------
    async def read_state(self, capability_id: str) -> ControlState:
        if capability_id.startswith("alarm-input-"):
            index = capability_id.removeprefix("alarm-input-")
            properties = self._input_properties.get(f"input-{index}")
            if properties is None:
                return ControlState.unknown(capability_id, source=self.provider_id)
            return ControlState(
                capability_id=capability_id,
                value=dict(properties),
                readable=True,
                observed_at=utc_now(),
                source=self.provider_id,
            )
        if capability_id.startswith("relay-output-"):
            # ONVIF exposes relay properties, not the live logical state.
            return ControlState.unknown(capability_id, source=self.provider_id)
        raise UnsupportedOperationError(f"{self.provider_id}: unsupported control {capability_id!r}")

    # -- validation ----------------------------------------------------------
    async def validate_operation(self, request: OperationRequest) -> ValidationResult:
        capability = self._capabilities.get(request.capability_id)
        if capability is None:
            return ValidationResult.reject(f"unsupported control: {request.capability_id!r}")
        if not capability.writable:
            return ValidationResult.reject("relay output is not writable without a relay token")
        token = request.capability_id.removeprefix("relay-output-")
        if token not in self._relay_tokens:
            return ValidationResult.reject(f"unknown relay token: {token!r}")
        state = str(request.value).strip().lower()
        if state not in RELAY_STATES:
            return ValidationResult.reject(
                f"relay value must be one of {', '.join(RELAY_STATES)}"
            )
        return ValidationResult(allowed=True, reason="validated", normalized_value=state)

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
        token = request.capability_id.removeprefix("relay-output-")
        body = (
            f"<t:RelayOutputToken>{token}</t:RelayOutputToken>"
            f"<t:LogicalState>{str(validation.normalized_value).capitalize()}</t:LogicalState>"
        )
        status, _text = await self._action("SetRelayOutputState", body)
        if status <= 0 or status >= 400:
            return OperationResult(
                outcome=OperationOutcome.FAILED,
                capability_id=request.capability_id,
                provider=self.provider_id,
                requested_value=request.value,
                reason=f"{self.provider_id}: SetRelayOutputState failed ({status})",
            )
        after = await self.read_state(request.capability_id)
        return OperationResult(
            outcome=OperationOutcome.ACCEPTED,
            capability_id=request.capability_id,
            provider=self.provider_id,
            requested_value=request.value,
            after=after,
            readback=after.value if after.readable else None,
            reason=f"{self.provider_id}: relay {token} set to {validation.normalized_value}",
            evidence_refs=("onvif-deviceio:SetRelayOutputState",),
        )

    async def stop_operation(self, capability_id: str | None = None) -> None:
        """Relay state changes are atomic; there is nothing to stop."""
        return None
