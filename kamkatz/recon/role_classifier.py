"""Device-role classification for recon assets.

The classifier turns observed services, capabilities and observations into a
device role (camera, ptz, encoder, dvr, nvr, vms, intercom, gateway, unknown).

``unknown`` is a valid outcome: the classifier never forces a device into the
nearest vendor bucket.  When several roles fit the evidence, the best-scoring
role is returned and the competing hypotheses are recorded in the evidence
string so the caller can decide how to treat ambiguity.
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import Capability, CapabilityType, DeviceRole, Observation, Service


@dataclass(slots=True)
class Classification:
    """The outcome of one classification."""

    role: DeviceRole
    confidence: float
    evidence: str


class DeviceRoleClassifier:
    """Score role hypotheses from observed services/capabilities."""

    #: ports strongly associated with streaming media (camera)
    RTSP_PORTS = frozenset({554, 8554, 10554, 1554, 2554, 3554, 4554, 5554, 6554, 9554})
    #: ports strongly associated with DVR/NVR vendor control/recording
    RECORDER_PORTS = frozenset({4567, 34567, 8899, 37777, 6036, 8200})
    #: common web-management surfaces
    MGMT_PORTS = frozenset({80, 443, 8000, 8080, 8443, 8081, 8090, 8888, 9000, 10000, 49152, 60001})
    #: SIP / intercom signalling
    SIP_PORTS = frozenset({5060, 5061})

    # weight contributed by a single matching signal
    _STRONG = 1.0
    _MODERATE = 0.6
    _WEAK = 0.3

    def classify(
        self,
        services: list[Service],
        capabilities: list[Capability],
        observations: list[Observation],
    ) -> Classification:
        """Return ``(role, confidence, evidence)`` for one asset.

        ``unknown`` is returned when no signal rises above noise.  Confidence is
        capped at ``1.0`` and reflects how many independent signals agree.
        """

        scores: dict[DeviceRole, float] = {role: 0.0 for role in DeviceRole}
        reasons: list[str] = []

        for svc in services:
            self._score_service(svc, scores, reasons)

        for cap in capabilities:
            self._score_capability(cap, scores, reasons)

        # observations (e.g. SSDP/ONVIF discovery replies) add weak corroboration
        for obs in observations:
            self._score_observation(obs, scores, reasons)

        best = max(scores, key=scores.get)
        best_score = scores[best]

        if best_score <= 0.0 or best is DeviceRole.UNKNOWN:
            return Classification(
                DeviceRole.UNKNOWN,
                0.0,
                "no role signals observed" if not reasons else "; ".join(reasons) or "unrecognized surface",
            )

        confidence = min(1.0, best_score)

        # ambiguity: a runner-up within half of the best score means the role is
        # not certain; report it so callers can hedge instead of guessing.
        runner_up = max((s for role, s in scores.items() if role is not best), default=0.0)
        if runner_up > 0 and runner_up >= best_score * 0.5:
            evidence = (
                f"ambiguous: {best.value} ({best_score:.2f}) vs runner-up "
                f"({runner_up:.2f}); " + "; ".join(reasons)
            )
            return Classification(best, confidence * 0.8, evidence)

        return Classification(best, confidence, "; ".join(reasons) or f"{best.value} surface")

    # ------------------------------------------------------------------ scoring

    def _score_service(self, svc: Service, scores: dict[DeviceRole, float], reasons: list[str]) -> None:
        name = (svc.service_name or "").lower()
        banner = (svc.banner or "").lower()
        text = f"{name} {banner} {svc.product} {svc.version}".lower()

        is_rtsp = svc.port in self.RTSP_PORTS or "rtsp" in name or "rtsp" in text
        is_recorder = svc.port in self.RECORDER_PORTS or any(
            k in text for k in ("dvrip", "dahua", "nvr", "dvr")
        )
        is_mgmt = svc.port in self.MGMT_PORTS or any(k in name for k in ("http", "https"))
        is_sip = svc.port in self.SIP_PORTS or "sip" in name
        is_dns = svc.port == 53 or "dns" in name
        is_dhcp = svc.port in (67, 68) or "dhcp" in name

        open_ = svc.state is not None and svc.state.value == "open"
        weight = self._STRONG if open_ else self._WEAK

        if is_rtsp:
            scores[DeviceRole.CAMERA] += weight
            scores[DeviceRole.PTZ] += weight * 0.5
            reasons.append(f"RTSP-like service on {svc.host}:{svc.port}")
        if is_recorder:
            scores[DeviceRole.DVR] += weight
            scores[DeviceRole.NVR] += weight
            reasons.append(f"recorder control port on {svc.host}:{svc.port}")
        if is_mgmt:
            scores[DeviceRole.CAMERA] += weight * 0.4
            scores[DeviceRole.NVR] += weight * 0.4
            scores[DeviceRole.VMS] += weight * 0.4
            scores[DeviceRole.GATEWAY] += weight * 0.4
            reasons.append(f"management surface on {svc.host}:{svc.port}")
        if is_sip:
            scores[DeviceRole.INTERCOM] += weight
            scores[DeviceRole.GATEWAY] += weight * 0.5
            reasons.append(f"SIP/intercom signalling on {svc.host}:{svc.port}")
        if is_dns:
            # a host answering DNS for the network is a router/gateway far more
            # often than it is a camera.
            scores[DeviceRole.GATEWAY] += self._MODERATE if open_ else self._WEAK
            reasons.append(f"DNS service on {svc.host}:{svc.port}")
        if is_dhcp:
            scores[DeviceRole.GATEWAY] += weight
            reasons.append(f"DHCP service on {svc.host}:{svc.port}")

        if "onvif" in text:
            scores[DeviceRole.CAMERA] += self._STRONG
            scores[DeviceRole.ENCODER] += self._MODERATE
            reasons.append("ONVIF advertised")
        if "ptz" in text or "pan" in text or "tilt" in text:
            scores[DeviceRole.PTZ] += self._STRONG
            reasons.append("PTZ control advertised")

    def _score_capability(self, cap: Capability, scores: dict[DeviceRole, float], reasons: list[str]) -> None:
        weight = self._STRONG if cap.state.value == "observed" else self._WEAK
        if cap.capability_type is CapabilityType.MEDIA:
            scores[DeviceRole.CAMERA] += weight
            scores[DeviceRole.ENCODER] += weight * 0.5
        if cap.capability_type is CapabilityType.PTZ:
            scores[DeviceRole.PTZ] += self._STRONG
            scores[DeviceRole.CAMERA] += weight * 0.5
        if cap.capability_type is CapabilityType.RECORDING:
            scores[DeviceRole.DVR] += weight
            scores[DeviceRole.NVR] += weight
        if cap.capability_type is CapabilityType.STORAGE:
            scores[DeviceRole.NVR] += weight
            scores[DeviceRole.DVR] += weight * 0.5
        if cap.capability_type is CapabilityType.MANAGEMENT:
            scores[DeviceRole.VMS] += weight
            scores[DeviceRole.NVR] += weight * 0.5
        if cap.capability_type is CapabilityType.CLOUD:
            scores[DeviceRole.GATEWAY] += weight
        if cap.capability_type is CapabilityType.AUDIO:
            scores[DeviceRole.INTERCOM] += weight
            scores[DeviceRole.CAMERA] += weight * 0.4
        if cap.capability_type is CapabilityType.EVENTS:
            scores[DeviceRole.VMS] += weight * 0.5
            scores[DeviceRole.NVR] += weight * 0.5
        if cap.capability_type is CapabilityType.ANALYTICS:
            scores[DeviceRole.CAMERA] += weight
            scores[DeviceRole.VMS] += weight * 0.5

    def _score_observation(
        self, obs: Observation, scores: dict[DeviceRole, float], reasons: list[str]
    ) -> None:
        text = f"{obs.protocol} {obs.source_module} {obs.probe_id}".lower()
        if "onvif" in text or "ws-discovery" in text:
            scores[DeviceRole.CAMERA] += self._MODERATE
            scores[DeviceRole.ENCODER] += self._WEAK
            reasons.append("discovery protocol matches IP camera")
        if "ssdp" in text:
            scores[DeviceRole.CAMERA] += self._WEAK
            scores[DeviceRole.GATEWAY] += self._WEAK
            reasons.append("SSDP UPnP device advertised")
        attrs = " ".join(str(v) for v in (obs.attributes or {}).values()).lower()
        if any(
            marker in attrs
            for marker in ("internetgatewaydevice", "wanipconnection", "wanpppconnection")
        ):
            # UPnP IGD is a router/modem role, not a camera role.
            scores[DeviceRole.GATEWAY] += self._STRONG
            reasons.append("UPnP internet-gateway device advertised")
        if "rtsp" in text:
            scores[DeviceRole.CAMERA] += self._MODERATE
            reasons.append("RTSP media observed")
