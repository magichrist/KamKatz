"""Multi-source fingerprint fusion with confidence explanations.

Combines HTTP, RTSP, ONVIF, vendor API, protocol banner and static resource
evidence into one or more :class:`IdentityHypothesis` values.  Every hypothesis
carries the observation IDs that raised or lowered its confidence and a
human-readable explanation, so no numeric score is ever opaque.

Brand, OEM, model, firmware and SoC are represented as separate fields: a
device can be a Hikvision *brand* built by an OEM, running a particular
firmware on a particular SoC, without any of those claims depending on the
others.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from ..core import kb
from ..core.models import Confidence
from .planner import Observation

#: Model / firmware / serial markers embedded in ONVIF and ISAPI-style replies.
_MODEL_PATTERNS: dict[str, re.Pattern[str]] = {
    "onvif_model": re.compile(r"<(?:tds:)?Model>([^<]+)</", re.I),
    "onvif_firmware": re.compile(r"<(?:tds:)?FirmwareVersion>([^<]+)</", re.I),
    "onvif_serial": re.compile(r"<(?:tds:)?SerialNumber>([^<]+)</", re.I),
    "isapi_model": re.compile(r"<model>([^<]+)</model>", re.I),
    "isapi_firmware": re.compile(r"<firmwareVersion>([^<]+)</firmwareVersion>", re.I),
    "isapi_serial": re.compile(r"<serialNumber>([^<]+)</serialNumber>", re.I),
}

#: SoC / chipset hints sometimes visible in banners or bodies.
_SOC_PATTERNS: tuple[tuple[str, str], ...] = (
    ("hi3516", "HiSilicon Hi3516"),
    ("hi3536", "HiSilicon Hi3536"),
    ("hi3521", "HiSilicon Hi3521"),
    ("ambarella", "Ambarella"),
    ("gm8126", "Grain Media GM8126"),
    ("mstar", "MStar"),
)

#: Vendor tokens sometimes visible independent of the authenticated brand.
_VENDOR_TOKENS: tuple[tuple[str, str], ...] = (
    ("hikvision", "Hikvision"),
    ("dahua", "Dahua"),
    ("axis", "Axis"),
    ("bosch", "Bosch"),
    ("hanwha", "Hanwha"),
    ("samsung", "Samsung"),
    ("uniview", "Uniview"),
    ("dynacolor", "Dynacolor"),
    ("acti", "ACTi"),
)

_DEVICE_TYPE_HINTS: tuple[tuple[str, str], ...] = (
    ("nvr", "nvr"),
    ("network video recorder", "nvr"),
    ("nvms", "nvr"),
    ("dvr", "dvr"),
    ("digital video recorder", "dvr"),
    ("xvr", "dvr"),
    ("hvr", "dvr"),
    ("ip camera", "camera"),
    ("ipc", "camera"),
    ("ipcam", "camera"),
    ("network camera", "camera"),
    ("encoder", "encoder"),
)

_MAX_CANDIDATES = 4


@dataclass(slots=True)
class IdentityHypothesis:
    """One explainable identity hypothesis for a device."""

    vendor: str | None = None
    brand: str | None = None
    oem: str | None = None
    model: str | None = None
    firmware: str | None = None
    soc: str | None = None
    stack: str | None = None
    confidence: Confidence = Confidence.POSSIBLE
    #: Observation IDs that raised (+) or lowered (-) confidence for this hypothesis.
    evidence_refs: list[str] = field(default_factory=list)
    explanation: str = ""
    #: Additional ranked hypotheses when evidence is ambiguous.
    alternatives: list[IdentityHypothesis] = field(default_factory=list)


class _Signal:
    """One piece of identity evidence from a single observation."""

    __slots__ = ("kind", "note", "observation_id", "strength", "value")

    def __init__(self, kind: str, value: str, observation_id: str, strength: float, note: str) -> None:
        self.kind = kind  # vendor | brand | model | firmware | soc | stack | device-type
        self.value = value
        self.observation_id = observation_id
        self.strength = strength  # 0..1; negative weakens the claim
        self.note = note


class FingerprintFusion:
    """Fuse observations from many sources into explainable identity hypotheses."""

    def __init__(self) -> None:
        self.db = kb.vendor_db()

    # ------------------------------------------------------------------ entry point
    def fuse(self, observations: list[Observation | dict[str, Any]]) -> IdentityHypothesis:
        """Fuse ``observations`` into the best identity hypothesis.

        Returns the primary :class:`IdentityHypothesis`.  When evidence is
        ambiguous, :attr:`IdentityHypothesis.alternatives` holds the remaining
        ranked candidates.
        """
        obs = [self._as_observation(o) for o in observations]
        signals = self._extract_signals(obs)
        candidates = self._build_candidates(signals)
        candidates = self._rank(candidates)

        if not candidates:
            return IdentityHypothesis(
                confidence=Confidence.POSSIBLE,
                explanation="No identifying evidence was found in any observation source.",
            )

        primary = candidates[0]
        primary.alternatives = candidates[1:][: _MAX_CANDIDATES - 1]
        return primary

    # ------------------------------------------------------------------ signal extraction
    def _extract_signals(self, observations: list[dict[str, Any]]) -> list[_Signal]:
        """Return every identity signal found, tagged with the observation that produced it."""
        signals: list[_Signal] = []

        for obs in observations:
            oid = obs.get("id", "")
            source = obs.get("source", "")
            data = obs.get("data", {}) or {}
            server = str(data.get("server", "") or "")
            realm = str(data.get("realm", "") or "")
            title = str(data.get("title", "") or "")
            body = str(data.get("body", "") or "")
            cookie = str(data.get("cookie", "") or "")
            headers = data.get("headers") or {}
            header_text = (
                " ".join(f"{k}: {v}" for k, v in headers.items())
                if isinstance(headers, dict)
                else str(headers)
            )
            haystack = " ".join([server, realm, title, body, cookie, header_text]).lower()
            status = data.get("status")

            # --- stack (web server) ---
            for stack in self.db.stacks:
                if stack.value.lower() in server.lower():
                    signals.append(
                        _Signal("stack", stack.name, oid, 0.8, f"server header '{server}' in {source}")
                    )

            # --- vendor / brand tokens ---
            for token, name in _VENDOR_TOKENS:
                if token in server.lower():
                    signals.append(_Signal("vendor", name, oid, 0.8, f"server '{server}'"))
                    signals.append(_Signal("brand", name, oid, 0.7, f"server '{server}'"))
                if token in realm.lower():
                    signals.append(_Signal("vendor", name, oid, 0.9, f"auth realm '{realm}'"))
                    signals.append(_Signal("brand", name, oid, 0.8, f"auth realm '{realm}'"))
                if token in title.lower():
                    signals.append(_Signal("brand", name, oid, 0.8, f"title '{title}'"))
                if token in body.lower():
                    signals.append(_Signal("brand", name, oid, 0.5, f"body contains '{token}'"))

            # --- status codes can weaken vendor claims ---
            if status in (401, 403):
                for token, name in _VENDOR_TOKENS:
                    if token in haystack:
                        signals.append(
                            _Signal("vendor", name, oid, -0.3, f"HTTP {status} weakens vendor claim")
                        )
                        signals.append(
                            _Signal("brand", name, oid, -0.2, f"HTTP {status} weakens brand claim")
                        )

            # --- model / firmware / serial from ONVIF / ISAPI markup ---
            xml = body + "\n" + header_text
            for key, pattern in _MODEL_PATTERNS.items():
                m = pattern.search(xml)
                if m:
                    value = m.group(1).strip()[:80]
                    if key.endswith("model"):
                        signals.append(_Signal("model", value, oid, 0.8, f"{key} matched in {source}"))
                    elif key.endswith("firmware"):
                        signals.append(_Signal("firmware", value, oid, 0.8, f"{key} matched in {source}"))
                    elif key.endswith("serial"):
                        signals.append(_Signal("serial", value, oid, 0.6, f"{key} matched in {source}"))

            # --- SoC ---
            for needle, name in _SOC_PATTERNS:
                if needle in haystack:
                    signals.append(_Signal("soc", name, oid, 0.7, f"'{needle}' observed in {source}"))

            # --- device type hints (context, never identity) ---
            for needle, dtype in _DEVICE_TYPE_HINTS:
                if needle in haystack:
                    signals.append(
                        _Signal("device-type", dtype, oid, 0.5, f"'{needle}' observed in {source}")
                    )

        return signals

    # ------------------------------------------------------------------ candidate construction
    def _build_candidates(self, signals: list[_Signal]) -> list[IdentityHypothesis]:
        vendor_scores: dict[str, float] = {}
        brand_scores: dict[str, float] = {}
        evidence: dict[str, list[str]] = {}
        explanations: dict[str, list[str]] = {}

        def _note(hyp_id: str, signal: _Signal) -> None:
            evidence.setdefault(hyp_id, []).append(signal.observation_id)
            sign = "+" if signal.strength >= 0 else "-"
            explanations.setdefault(hyp_id, []).append(f"{sign} {signal.note} ({signal.observation_id})")

        for signal in signals:
            if signal.kind == "vendor":
                vendor_scores[signal.value] = vendor_scores.get(signal.value, 0.0) + signal.strength
                _note(signal.value, signal)
            elif signal.kind == "brand":
                brand_scores[signal.value] = brand_scores.get(signal.value, 0.0) + signal.strength
                _note(signal.value, signal)

        # One hypothesis per distinct name that has vendor or brand support.
        names = set(vendor_scores) | set(brand_scores)
        candidates: list[IdentityHypothesis] = []
        for name in sorted(names):
            v_score = vendor_scores.get(name, 0.0)
            b_score = brand_scores.get(name, 0.0)
            score = max(v_score, b_score)
            if score <= 0:
                continue
            confidence = (
                Confidence.CONFIRMED
                if score >= 1.4
                else Confidence.LIKELY
                if score >= 0.8
                else Confidence.POSSIBLE
            )
            parts = explanations.get(name, [])
            explanation = "; ".join(parts) if parts else "weak indirect signal"
            candidates.append(
                IdentityHypothesis(
                    vendor=name if v_score > 0 else None,
                    brand=name if b_score > 0 else None,
                    confidence=confidence,
                    evidence_refs=sorted(set(evidence.get(name, []))),
                    explanation=explanation,
                )
            )

        # Attach model / firmware / soc / stack to whichever candidate owns them.
        for candidate in candidates:
            self._attach_details(candidate, signals)
        return candidates

    def _attach_details(
        self,
        candidate: IdentityHypothesis,
        signals: list[_Signal],
    ) -> None:
        best: dict[str, tuple[str, float]] = {}  # signal kind -> (value, strength)
        for signal in signals:
            if signal.kind in ("model", "firmware", "soc", "stack"):
                current = best.get(signal.kind)
                if current is None or signal.strength > current[1]:
                    best[signal.kind] = (signal.value, signal.strength)

        if "model" in best:
            value, _ = best["model"]
            candidate.model = value
            candidate.evidence_refs.append(f"model:{value}")
            candidate.explanation += f"; model {value} extracted from markup"
        if "firmware" in best:
            value, _ = best["firmware"]
            candidate.firmware = value
            candidate.evidence_refs.append(f"firmware:{value}")
            candidate.explanation += f"; firmware {value} extracted from markup"
        if "soc" in best:
            value, _ = best["soc"]
            candidate.soc = value
            candidate.evidence_refs.append(f"soc:{value}")
            candidate.explanation += f"; SoC {value} observed"
        if "stack" in best:
            value, _ = best["stack"]
            candidate.stack = value
            candidate.evidence_refs.append(f"stack:{value}")
            candidate.explanation += f"; web stack {value} from server header"

        # OEM is deliberately left unset unless there is explicit OEM evidence, so
        # brand != oem != model != firmware != soc stays honest.

    # ------------------------------------------------------------------ ranking
    def _rank(self, candidates: list[IdentityHypothesis]) -> list[IdentityHypothesis]:
        def sort_key(h: IdentityHypothesis) -> tuple:
            return (
                h.confidence is Confidence.CONFIRMED,
                h.confidence is Confidence.LIKELY,
                len(h.evidence_refs),
                len(h.explanation),
            )

        return sorted(candidates, key=sort_key, reverse=True)

    # ------------------------------------------------------------------ normalization
    @staticmethod
    def _as_observation(item: Any) -> dict[str, Any]:
        if isinstance(item, dict):
            oid = item.get("id") or item.get("observation_id") or ""
            source = item.get("source", "") or ""
            target = item.get("target") or item.get("destination") or ""
            protocol = item.get("protocol", "") or ""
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
                "target": target,
                "port": port,
                "protocol": protocol,
                "data": data,
                "timestamp": item.get("timestamp", 0.0),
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
            "timestamp": getattr(item, "timestamp", 0.0),
        }
