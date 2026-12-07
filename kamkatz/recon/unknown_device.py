"""Unknown-device safe research mode.

When no known vendor/model profile matches a device, this module produces a
calibrated :class:`UnknownDeviceReport` without guessing a brand and without
auto-selecting high-impact tests merely because a service is unknown.

The researcher is pure: it opens no sockets and writes only to the local
diagnostic bundle directory supplied by the caller.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class DeviceRole(str, Enum):
    """Device *role* (class), deliberately not a brand or vendor."""

    CAMERA = "camera"
    NVR = "nvr"
    DVR = "dvr"
    ENCODER = "encoder"
    UNKNOWN = "unknown"


class ProtocolFamily(str, Enum):
    HTTP = "http"
    RTSP = "rtsp"
    ONVIF = "onvif"
    VENDOR_PROPRIETARY = "vendor-proprietary"
    UNKNOWN = "unknown"


@dataclass(slots=True)
class ProtocolHypothesis:
    """One generic protocol family hypothesis with evidence and uncertainty."""

    family: ProtocolFamily
    evidence: list[str] = field(default_factory=list)
    uncertainty: float = 1.0  # 0 = certain, 1 = pure guess
    confidence: str = "low"  # low / medium / high


@dataclass(slots=True)
class DiagnosticBundle:
    """A local, offline bundle of everything observed about an unknown device."""

    bundle_id: str
    directory: str
    files: list[dict[str, Any]] = field(default_factory=list)
    generated_at: float = field(default_factory=time.time)


@dataclass(slots=True)
class UnknownDeviceReport:
    """The result of :meth:`UnknownDeviceResearcher.research`.

    ``unknown`` is a valid outcome: :attr:`unknown_confirmed` is true when the
    device could not be classified beyond its role, and no high-impact test is
    recommended on that basis alone.
    """

    asset_id: str
    role: DeviceRole = DeviceRole.UNKNOWN
    role_reason: str = ""
    raw_observations: list[dict[str, Any]] = field(default_factory=list)
    protocol_hypotheses: list[ProtocolHypothesis] = field(default_factory=list)
    diagnostic_bundle: DiagnosticBundle | None = None
    expert_fixture_entry_point: str = ""
    confidence: str = "low"  # calibrated: low / medium / high
    unknown_confirmed: bool = True
    summary: str = ""
    recommended_next_steps: list[str] = field(default_factory=list)


#: Ports that strongly suggest a device role, independent of any vendor branding.
_ROLE_PORTS: dict[int, DeviceRole] = {
    554: DeviceRole.CAMERA,
    8554: DeviceRole.CAMERA,
    10554: DeviceRole.CAMERA,
    37777: DeviceRole.DVR,
    34567: DeviceRole.DVR,
    8899: DeviceRole.DVR,
    49152: DeviceRole.NVR,
    60001: DeviceRole.NVR,
}

#: Generic protocol detection rules keyed by observation source.
_PROTOCOL_RULES: dict[str, tuple[ProtocolFamily, float]] = {
    "http": (ProtocolFamily.HTTP, 0.9),
    "https": (ProtocolFamily.HTTP, 0.95),
    "rtsp": (ProtocolFamily.RTSP, 0.95),
    "onvif": (ProtocolFamily.ONVIF, 0.9),
    "banner": (ProtocolFamily.UNKNOWN, 0.5),
    "vendor-api": (ProtocolFamily.VENDOR_PROPRIETARY, 0.6),
}

#: Reduction in uncertainty per independent observation supporting a hypothesis.
_EVIDENCE_UNCERTAINTY_DROP = 0.25


class UnknownDeviceResearcher:
    """Safely research a device that matches no known vendor/model profile."""

    def __init__(self, bundle_dir: str | Path | None = None) -> None:
        self.bundle_dir = Path(bundle_dir or ".kamkatz-unknown")

    # ------------------------------------------------------------------ entry point
    def research(self, asset: Any, observations: list[Any]) -> UnknownDeviceReport:
        """Produce a calibrated report for an unknown device.

        ``asset`` may be anything exposing ``host``/``target`` and ``id``, or a
        dict.  ``observations`` may be :class:`Observation`-like objects or
        dicts; they are preserved verbatim in the report.
        """
        asset_id = self._asset_id(asset)
        obs = [self._as_observation(o) for o in observations]

        role, role_reason = self._classify_role(asset, obs)
        hypotheses = self._protocol_hypotheses(obs)
        bundle = self._generate_bundle(asset_id, obs)
        confidence, unknown_confirmed = self._calibrate_confidence(role, hypotheses, obs)

        next_steps = self._next_steps(role, hypotheses)
        entry_point = (
            f"kamkatz inspect {asset_id} --expert-fixture"
            if asset_id
            else "kamkatz inspect <asset-id> --expert-fixture"
        )

        summary = (
            f"{asset_id or 'asset'} classified as role {role.value} ({role_reason}). "
            f"No known vendor/model profile matched. "
            f"Protocol families suggested: "
            + ", ".join(h.family.value for h in hypotheses)
            or "none" + f". Confidence: {confidence}."
        )

        return UnknownDeviceReport(
            asset_id=asset_id,
            role=role,
            role_reason=role_reason,
            raw_observations=[o["data"] if isinstance(o, dict) else o for o in obs],
            protocol_hypotheses=hypotheses,
            diagnostic_bundle=bundle,
            expert_fixture_entry_point=entry_point,
            confidence=confidence,
            unknown_confirmed=unknown_confirmed,
            summary=summary,
            recommended_next_steps=next_steps,
        )

    def expert_fixture_workflow(self, report: UnknownDeviceReport) -> dict[str, Any]:
        """Return the expert fixture creation workflow entry point for a report.

        This does not create the fixture itself (Phase 4 / an operator does);
        it returns a structured, machine-readable entry point describing what
        fixture to create and from which evidence.
        """
        return {
            "asset_id": report.asset_id,
            "step": "create-expert-fixture",
            "command": report.expert_fixture_entry_point,
            "role": report.role.value,
            "protocol_hypotheses": [
                {"family": h.family.value, "uncertainty": h.uncertainty} for h in report.protocol_hypotheses
            ],
            "evidence_count": len(report.raw_observations),
            "bundle": (
                {
                    "bundle_id": report.diagnostic_bundle.bundle_id,
                    "directory": report.diagnostic_bundle.directory,
                }
                if report.diagnostic_bundle
                else None
            ),
            "high_impact_auto_selected": False,
        }

    # ------------------------------------------------------------------ role classification
    def _classify_role(self, asset: Any, observations: list[dict[str, Any]]) -> tuple[DeviceRole, str]:
        ports = self._asset_ports(asset)

        # Port-based hints are the most reliable brand-independent signal.
        for port in ports:
            if port in _ROLE_PORTS:
                return _ROLE_PORTS[port], f"listening on port {port}"

        # Behavioural hints from observations.
        for obs in observations:
            data = obs.get("data", {}) if isinstance(obs, dict) else getattr(obs, "data", {}) or {}
            body = str(data.get("body", "")) + str(data.get("title", "")) + str(data.get("server", ""))
            lowered = body.lower()
            if any(n in lowered for n in ("nvr", "network video recorder", "nvms")):
                return DeviceRole.NVR, "behavioural hint in HTTP body/title/server"
            if any(n in lowered for n in ("dvr", "xvr", "hvr", "digital video recorder")):
                return DeviceRole.DVR, "behavioural hint in HTTP body/title/server"
            if any(n in lowered for n in ("ip camera", "ipc", "network camera", "ipcam")):
                return DeviceRole.CAMERA, "behavioural hint in HTTP body/title/server"

        if 554 in ports or 8554 in ports:
            return DeviceRole.CAMERA, "RTSP port present"
        if ports:
            return DeviceRole.UNKNOWN, f"web service on port(s) {ports[0]}"
        return DeviceRole.UNKNOWN, "no services observed"

    # ------------------------------------------------------------------ protocol hypotheses
    def _protocol_hypotheses(self, observations: list[dict[str, Any]]) -> list[ProtocolHypothesis]:
        by_family: dict[ProtocolFamily, list[str]] = {}
        for obs in observations:
            source = obs.get("source") if isinstance(obs, dict) else getattr(obs, "source", None)
            if not source:
                continue
            family, _base_uncertainty = _PROTOCOL_RULES.get(source, (ProtocolFamily.UNKNOWN, 0.8))
            by_family.setdefault(family, []).append(str(obs.get("id", "")))

        hypotheses: list[ProtocolHypothesis] = []
        for family, evidence_ids in by_family.items():
            uncertainty = max(0.05, 1.0 - _EVIDENCE_UNCERTAINTY_DROP * len(evidence_ids))
            if family is ProtocolFamily.UNKNOWN:
                uncertainty = max(uncertainty, 0.6)
            confidence = "high" if uncertainty < 0.2 else ("medium" if uncertainty < 0.5 else "low")
            hypotheses.append(
                ProtocolHypothesis(
                    family=family,
                    evidence=evidence_ids,
                    uncertainty=round(uncertainty, 2),
                    confidence=confidence,
                )
            )
        # Bounded: never surface more than a handful of generic families.
        hypotheses.sort(key=lambda h: h.uncertainty)
        return hypotheses[:6]

    # ------------------------------------------------------------------ confidence calibration
    def _calibrate_confidence(
        self,
        role: DeviceRole,
        hypotheses: list[ProtocolHypothesis],
        observations: list[dict[str, Any]],
    ) -> tuple[str, bool]:
        strong = [h for h in hypotheses if h.confidence == "high"]
        has_observations = bool(observations)
        if role is not DeviceRole.UNKNOWN and strong and has_observations:
            return "medium", False
        if has_observations:
            return "low", True
        return "low", True

    # ------------------------------------------------------------------ next steps (never high-impact)
    def _next_steps(self, role: DeviceRole, hypotheses: list[ProtocolHypothesis]) -> list[str]:
        steps: list[str] = [
            "Record the device as an unknown asset; do not guess a brand.",
            "Run only passive/safe-read-only probes until a profile is confirmed.",
        ]
        families = {h.family for h in hypotheses}
        if ProtocolFamily.HTTP in families:
            steps.append("Grab the HTTP banner and page title passively.")
        if ProtocolFamily.RTSP in families:
            steps.append("Attempt a single RTSP OPTIONS (no credentials).")
        if ProtocolFamily.ONVIF in families:
            steps.append("Probe the ONVIF device endpoint once, read-only.")
        steps.append(
            "If a vendor/model is later identified, re-run the normal fingerprint "
            "pipeline; never escalate to intrusive tests solely because the device "
            "is currently unknown."
        )
        return steps

    # ------------------------------------------------------------------ diagnostic bundle
    def _generate_bundle(self, asset_id: str, observations: list[dict[str, Any]]) -> DiagnosticBundle:
        safe_id = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in (asset_id or "unknown"))
        digest = hashlib.sha1(json.dumps(observations, sort_keys=True, default=str).encode()).hexdigest()[:12]
        bundle_id = f"unknown-{safe_id}-{digest}"
        directory = str(self.bundle_dir / bundle_id)

        files: list[dict[str, Any]] = []
        try:
            self.bundle_dir.mkdir(parents=True, exist_ok=True)
            (self.bundle_dir / bundle_id).mkdir(parents=True, exist_ok=True)

            obs_path = Path(directory) / "observations.json"
            obs_path.write_text(
                json.dumps(observations, indent=2, sort_keys=True, default=str), encoding="utf-8"
            )
            files.append(
                {
                    "path": str(obs_path),
                    "kind": "observations",
                    "size": obs_path.stat().st_size,
                    "summary": f"{len(observations)} preserved observations",
                }
            )
            index_path = Path(directory) / "index.json"
            index_path.write_text(
                json.dumps({"bundle_id": bundle_id, "asset_id": asset_id}, indent=2), encoding="utf-8"
            )
            files.append(
                {
                    "path": str(index_path),
                    "kind": "index",
                    "size": index_path.stat().st_size,
                    "summary": "bundle index",
                }
            )
        except OSError:
            # Bundle creation is best-effort; a report is still valid without it.
            pass

        return DiagnosticBundle(bundle_id=bundle_id, directory=directory, files=files)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _as_observation(item: Any) -> dict[str, Any]:
        if isinstance(item, dict):
            oid = item.get("id") or item.get("observation_id") or ""
            source = item.get("source", "") or ""
            data = dict(item.get("data") or item.get("attributes") or {})
            status = item.get("status")
            if status is None:
                status = item.get("response_status")
            if status is not None:
                data.setdefault("status", status)
            try:
                port = int(item.get("port", 0))
            except (TypeError, ValueError):
                port = 0
            return {
                "id": str(oid),
                "source": source,
                "target": item.get("target") or item.get("destination") or "",
                "port": port,
                "protocol": item.get("protocol", "") or "",
                "data": data,
                "timestamp": item.get("timestamp", time.time()),
            }
        oid = getattr(item, "id", None) or getattr(item, "observation_id", None) or ""
        source = getattr(item, "source", "") or ""
        target = getattr(item, "target", None) or getattr(item, "destination", "") or ""
        protocol = getattr(item, "protocol", "") or ""
        try:
            port = int(getattr(item, "port", 0))
        except (TypeError, ValueError):
            port = 0
        data = getattr(item, "data", None) or getattr(item, "attributes", None) or {}
        if not isinstance(data, dict):
            data = {}
        status = getattr(item, "response_status", None)
        if status is not None:
            data.setdefault("status", status)
        return {
            "id": str(oid),
            "source": source,
            "target": target,
            "port": port,
            "protocol": protocol,
            "data": data,
            "timestamp": getattr(item, "timestamp", time.time()),
        }

    @staticmethod
    def _asset_id(asset: Any) -> str:
        if isinstance(asset, dict):
            return str(asset.get("id") or asset.get("host") or asset.get("target") or "")
        return str(
            getattr(asset, "id", None) or getattr(asset, "host", None) or getattr(asset, "target", None) or ""
        )

    @staticmethod
    def _asset_host(asset: Any) -> str:
        if isinstance(asset, dict):
            return str(asset.get("host") or asset.get("target") or "")
        return str(getattr(asset, "host", None) or getattr(asset, "target", None) or "")

    @staticmethod
    def _asset_ports(asset: Any) -> list[int]:
        ports = getattr(asset, "open_ports", None) or getattr(asset, "ports", None)
        if ports is None and isinstance(asset, dict):
            ports = asset.get("ports") or asset.get("open_ports")
        out: list[int] = []
        for port in ports or []:
            try:
                out.append(int(port))
            except (TypeError, ValueError):
                continue
        return sorted(set(out))
