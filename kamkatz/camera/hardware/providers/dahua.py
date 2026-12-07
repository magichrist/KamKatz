"""Dahua CGI control provider.

Dahua's classic web API is a query-string CGI surface: configuration is read
and written through ``/cgi-bin/configManager.cgi`` and PTZ through
``/cgi-bin/ptz.cgi``.  Writes still pass through the full scope, validation,
confirmation and audit lifecycle - the HTTP verb being ``GET`` is a vendor
quirk, not a safety shortcut.

Only controls with a documented or observed path are declared.  Anything else
is rejected explicitly.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from ..capabilities import (
    CAPABILITY_DAY_NIGHT,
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

__all__ = ["DahuaProvider"]

CAPABILITY_PTZ = "ptz"
CAPABILITY_PTZ_STOP = "ptz-stop"

PTZ_STATUS_PATH = "/cgi-bin/ptz.cgi?action=getStatus&channel=1"
PTZ_START_PATH = "/cgi-bin/ptz.cgi?action=start&channel=1"
PTZ_STOP_PATH = "/cgi-bin/ptz.cgi?action=stop&channel=1"
LIGHTING_CONFIG_PATH = "/cgi-bin/configManager.cgi?action=getConfig&name=Lighting"
NIGHT_OPTIONS_PATH = "/cgi-bin/configManager.cgi?action=getConfig&name=NightOptions"
CONFIG_SET_PATH = "/cgi-bin/configManager.cgi?action=setConfig"

MAX_MOVE_DURATION = 30.0

#: Direction -> Dahua PTZ code, used for both start and stop.
DIRECTION_CODES: dict[str, str] = {
    "left": "Left",
    "right": "Right",
    "up": "Up",
    "down": "Down",
    "zoom-in": "ZoomTele",
    "zoom-out": "ZoomWide",
}

#: Normalized lighting mode -> Dahua numeric code.
LIGHTING_MODES: dict[str, int] = {"off": 0, "on": 1, "auto": 2}

#: Normalized night mode -> Dahua numeric code (firmware dependent).
NIGHT_MODES: dict[str, int] = {"auto": 0, "day": 1, "night": 2}

_LINE_RE = re.compile(r"^(?P<key>[^=\r\n]+)=(?P<value>.*)$")


def _config_values(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in (text or "").splitlines():
        match = _LINE_RE.match(line.strip())
        if match is not None:
            values[match.group("key").strip()] = match.group("value").strip()
    return values


def _first_value(values: Mapping[str, str], fragment: str) -> str:
    needle = fragment.casefold()
    for key, value in values.items():
        if needle in key.casefold():
            return value
    return ""


def _parse_lighting(text: str) -> str | None:
    raw = _first_value(_config_values(text), "Mode")
    if not raw:
        return None
    if raw.isdigit():
        return {0: "off", 1: "on", 2: "auto"}.get(int(raw))
    normalized = raw.casefold()
    return normalized if normalized in LIGHTING_MODES else None


def _parse_night_mode(text: str) -> str | None:
    raw = _first_value(_config_values(text), "Mode")
    if not raw:
        return None
    if raw.isdigit():
        return {0: "auto", 1: "day", 2: "night"}.get(int(raw))
    normalized = raw.casefold()
    return normalized if normalized in NIGHT_MODES else None


def _parse_ptz_status(text: str) -> dict[str, float] | None:
    values = _config_values(text)
    result: dict[str, float] = {}
    for key, value in values.items():
        lowered = key.casefold()
        for axis in ("pan", "tilt", "zoom"):
            if lowered.endswith(f".{axis}"):
                try:
                    result[axis] = float(value)
                except ValueError:
                    continue
    return result or None


def _lighting_path(value: Any) -> str:
    code = LIGHTING_MODES.get(str(value), 2)
    return f"{CONFIG_SET_PATH}&Lighting[0].Mode={code}"


def _night_mode_path(value: Any) -> str:
    code = NIGHT_MODES.get(str(value), 0)
    return f"{CONFIG_SET_PATH}&NightOptions[0].Mode={code}"


class DahuaProvider(HttpVendorProvider):
    """Dahua PTZ (bounded), IR illuminator and day/night control."""

    METADATA = ProviderMetadata(
        provider_id="dahua-cgi",
        vendor="Dahua",
        protocol="dahua-cgi",
        protocol_version="CGI (firmware dependent)",
        categories=(
            CapabilityCategory.PTZ,
            CapabilityCategory.IR_ILLUMINATOR,
            CapabilityCategory.DAY_NIGHT,
        ),
        writable=True,
        notes=(
            "CGI paths are firmware dependent; unsupported controls are rejected explicitly.",
            "PTZ moves are bounded by duration and stopped with the same direction code.",
            "IR illuminator and day/night are separate capabilities; neither implies the other.",
        ),
    )

    def __init__(self, base_url: str, transport: Any | None = None, **kwargs: Any) -> None:
        sleep = kwargs.pop("sleep", None)
        super().__init__(base_url, transport, **kwargs)
        self._sleep: Callable[[float], Awaitable[None]] = sleep or asyncio.sleep
        self._last_code: str = ""

    def control_specs(self) -> tuple[ControlSpec, ...]:
        return (
            ControlSpec(
                capability_id=CAPABILITY_PTZ,
                name="PTZ movement",
                category=CapabilityCategory.PTZ,
                read_path=PTZ_STATUS_PATH,
                write_path=PTZ_START_PATH,
                value_kind="object",
                risk=OperationRisk.MEDIUM,
                confirmation=ConfirmationClass.IMPLICIT,
                parser=_parse_ptz_status,
                evidence="dahua-cgi:ptz:getStatus",
            ),
            ControlSpec(
                capability_id=CAPABILITY_PTZ_STOP,
                name="PTZ stop",
                category=CapabilityCategory.PTZ,
                read_path=PTZ_STATUS_PATH,
                write_path=PTZ_STOP_PATH,
                value_kind="boolean",
                risk=OperationRisk.LOW,
                confirmation=ConfirmationClass.NONE,
                parser=_parse_ptz_status,
                evidence="dahua-cgi:ptz:stop",
            ),
            ControlSpec(
                capability_id=CAPABILITY_IR_ILLUMINATOR,
                name="IR illuminator",
                category=CapabilityCategory.IR_ILLUMINATOR,
                read_path=LIGHTING_CONFIG_PATH,
                write_path=CONFIG_SET_PATH,
                write_method="GET",
                value_kind="enum",
                enum_values=("off", "on", "auto"),
                risk=OperationRisk.MEDIUM,
                confirmation=ConfirmationClass.IMPLICIT,
                parser=_parse_lighting,
                write_path_builder=_lighting_path,
                evidence="dahua-cgi:configManager:Lighting",
            ),
            ControlSpec(
                capability_id=CAPABILITY_DAY_NIGHT,
                name="Day/night mode",
                category=CapabilityCategory.DAY_NIGHT,
                read_path=NIGHT_OPTIONS_PATH,
                write_path=CONFIG_SET_PATH,
                write_method="GET",
                value_kind="enum",
                enum_values=("auto", "day", "night"),
                risk=OperationRisk.MEDIUM,
                confirmation=ConfirmationClass.IMPLICIT,
                parser=_parse_night_mode,
                write_path_builder=_night_mode_path,
                evidence="dahua-cgi:configManager:NightOptions",
            ),
        )

    # -- validation ----------------------------------------------------------
    async def validate_operation(self, request: OperationRequest) -> ValidationResult:
        if request.capability_id == CAPABILITY_PTZ:
            return self._validate_move(request.value)
        if request.capability_id == CAPABILITY_PTZ_STOP:
            return ValidationResult(allowed=True, reason="stop is always allowed", normalized_value={})
        return await super().validate_operation(request)

    def _validate_move(self, value: Any) -> ValidationResult:
        if not isinstance(value, Mapping):
            return ValidationResult.reject("PTZ value must be a mapping of direction/speed/duration")
        direction = str(value.get("direction", "")).casefold()
        if direction not in DIRECTION_CODES:
            return ValidationResult.reject(
                f"direction must be one of {', '.join(sorted(DIRECTION_CODES))}"
            )
        try:
            speed = float(value.get("speed", 0.5))
            duration = float(value.get("duration", 0.0))
        except (TypeError, ValueError):
            return ValidationResult.reject("speed and duration must be numbers")
        if not 0.0 <= speed <= 1.0:
            return ValidationResult.reject("speed must be within 0..1")
        if not 0 < duration <= MAX_MOVE_DURATION:
            return ValidationResult.reject(
                f"duration must be in (0, {MAX_MOVE_DURATION:g}] seconds"
            )
        return ValidationResult(
            allowed=True,
            reason="validated",
            normalized_value={"direction": direction, "speed": speed, "duration": duration},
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
            return OperationResult(
                outcome=OperationOutcome.REJECTED,
                capability_id=CAPABILITY_PTZ,
                provider=self.provider_id,
                requested_value=request.value,
                reason=validation.reason,
            )
        value = validation.normalized_value
        code = DIRECTION_CODES[value["direction"]]
        speed = max(1, min(8, round(float(value["speed"]) * 8)))
        before = await self.read_state(CAPABILITY_PTZ)
        started = False
        try:
            response = await self._request(
                "GET",
                f"{PTZ_START_PATH}&code={code}&arg1=0&arg2={speed}&arg3=0",
                operation="write:ptz",
            )
            if response is None or not response.ok:
                return OperationResult(
                    outcome=OperationOutcome.FAILED,
                    capability_id=CAPABILITY_PTZ,
                    provider=self.provider_id,
                    requested_value=request.value,
                    before=before,
                    reason=f"{self.provider_id}: PTZ start rejected",
                )
            started = True
            self._last_code = code
            await self._sleep(float(value["duration"]))
        finally:
            if started:
                await self._stop_code(code)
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
            evidence_refs=("dahua-cgi:ptz:start", "dahua-cgi:ptz:stop"),
        )

    async def _execute_stop(self, request: OperationRequest) -> OperationResult:
        code = self._last_code or DIRECTION_CODES["left"]
        response = await self._stop_code(code)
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
            reason=f"stop command sent for {code}",
            evidence_refs=("dahua-cgi:ptz:stop",),
        )

    async def _stop_code(self, code: str) -> Any:
        response = await self._request(
            "GET",
            f"{PTZ_STOP_PATH}&code={code}&arg1=0&arg2=4&arg3=0",
            operation="stop:ptz",
        )
        self._last_code = ""
        return response

    async def stop_operation(self, capability_id: str | None = None) -> None:
        if capability_id not in (None, CAPABILITY_PTZ, CAPABILITY_PTZ_STOP):
            return
        codes = [self._last_code] if self._last_code else list(DIRECTION_CODES.values())
        for code in codes:
            await self._stop_code(code)
