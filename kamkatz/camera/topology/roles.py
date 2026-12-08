"""Asset-role classification for CCTV topology.

The v3 plan (07 section 2) needs more roles than the recon classifier's
:class:`~kamkatz.recon.models.DeviceRole` vocabulary: thermal cameras, decoders,
storage appliances and an explicit "unknown camera-class device" outcome.

This module wraps :class:`~kamkatz.recon.role_classifier.DeviceRoleClassifier`
instead of reimplementing it: the recon classifier scores the protocol surface,
then this classifier refines its answer with CCTV-specific product text.  When
no signal rises above noise the result is ``unknown-camera-class`` with zero
confidence - a valid, honest outcome.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Iterable

from kamkatz.recon.models import Capability, DeviceRole, Observation, Service
from kamkatz.recon.role_classifier import DeviceRoleClassifier

__all__ = [
    "AssetRole",
    "AssetRoleClassifier",
    "RoleClassification",
]


class AssetRole(str, Enum):
    """Roles an asset can play in a CCTV deployment."""

    IP_CAMERA = "ip-camera"
    PTZ_CAMERA = "ptz-camera"
    THERMAL_CAMERA = "thermal-camera"
    ENCODER = "encoder"
    DECODER = "decoder"
    DVR_XVR = "dvr-xvr"
    NVR = "nvr"
    VMS_SERVER = "vms-server"
    STORAGE_APPLIANCE = "storage-appliance"
    VIDEO_GATEWAY = "video-gateway"
    INTERCOM_ACCESS_CONTROL = "intercom-access-control"
    UNKNOWN_CAMERA_CLASS = "unknown-camera-class"

    @property
    def is_recorder(self) -> bool:
        return self in (AssetRole.DVR_XVR, AssetRole.NVR)

    @property
    def is_camera(self) -> bool:
        return self in (
            AssetRole.IP_CAMERA,
            AssetRole.PTZ_CAMERA,
            AssetRole.THERMAL_CAMERA,
        )

    @property
    def is_known(self) -> bool:
        return self is not AssetRole.UNKNOWN_CAMERA_CLASS


@dataclass(frozen=True, slots=True)
class RoleClassification:
    """Outcome of one asset-role classification.

    ``role`` is the best hypothesis, ``evidence`` explains it, and
    ``competing`` keeps the runner-up hypotheses visible so a caller can hedge
    instead of treating ambiguity as certainty.
    """

    role: AssetRole
    confidence: float
    evidence: str
    base_role: DeviceRole = DeviceRole.UNKNOWN
    competing: tuple[AssetRole, ...] = ()

    def __post_init__(self) -> None:
        confidence = float(self.confidence)
        if not 0.0 <= confidence <= 1.0:
            raise ValueError(f"confidence must be between 0 and 1, got {self.confidence!r}")
        object.__setattr__(self, "confidence", confidence)

    @property
    def is_unknown(self) -> bool:
        return self.role is AssetRole.UNKNOWN_CAMERA_CLASS

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role.value,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "base_role": self.base_role.value,
            "competing": [role.value for role in self.competing],
        }


class AssetRoleClassifier:
    """Refine a recon device role into a CCTV asset role.

    Text hints come from service banners/products, capability evidence and
    optional product/model strings.  Hints are matched case-insensitively.
    """

    #: (hint, role, weight).  Specific roles are listed before generic ones so
    #: "thermal camera" never degrades to "ip camera".
    _TEXT_HINTS: tuple[tuple[str, AssetRole, float], ...] = (
        ("thermal", AssetRole.THERMAL_CAMERA, 1.0),
        ("radiometric", AssetRole.THERMAL_CAMERA, 0.8),
        ("flir", AssetRole.THERMAL_CAMERA, 0.8),
        ("milestone", AssetRole.VMS_SERVER, 1.0),
        ("xprotect", AssetRole.VMS_SERVER, 1.0),
        ("genetec", AssetRole.VMS_SERVER, 1.0),
        ("security center", AssetRole.VMS_SERVER, 0.9),
        ("nx witness", AssetRole.VMS_SERVER, 1.0),
        ("exacq", AssetRole.VMS_SERVER, 1.0),
        ("blue iris", AssetRole.VMS_SERVER, 1.0),
        ("frigate", AssetRole.VMS_SERVER, 1.0),
        ("camera station", AssetRole.VMS_SERVER, 1.0),
        ("vms", AssetRole.VMS_SERVER, 0.9),
        ("storage appliance", AssetRole.STORAGE_APPLIANCE, 1.0),
        ("nas", AssetRole.STORAGE_APPLIANCE, 0.6),
        ("san", AssetRole.STORAGE_APPLIANCE, 0.5),
        ("isilon", AssetRole.STORAGE_APPLIANCE, 0.9),
        ("synology", AssetRole.STORAGE_APPLIANCE, 0.6),
        ("qnap", AssetRole.STORAGE_APPLIANCE, 0.6),
        ("decoder", AssetRole.DECODER, 1.0),
        ("encoder", AssetRole.ENCODER, 1.0),
        ("door station", AssetRole.INTERCOM_ACCESS_CONTROL, 1.0),
        ("intercom", AssetRole.INTERCOM_ACCESS_CONTROL, 1.0),
        ("access control", AssetRole.INTERCOM_ACCESS_CONTROL, 0.9),
        ("video gateway", AssetRole.VIDEO_GATEWAY, 1.0),
        ("cloud bridge", AssetRole.VIDEO_GATEWAY, 0.8),
        ("gateway", AssetRole.VIDEO_GATEWAY, 0.5),
        ("ptz", AssetRole.PTZ_CAMERA, 1.0),
        ("nvr", AssetRole.NVR, 1.0),
        ("dvr", AssetRole.DVR_XVR, 1.0),
        ("xvr", AssetRole.DVR_XVR, 0.9),
        ("onvif", AssetRole.IP_CAMERA, 0.6),
        ("rtsp", AssetRole.IP_CAMERA, 0.6),
        ("camera", AssetRole.IP_CAMERA, 0.5),
    )

    #: Recon role -> topology role priors.
    _BASE_PRIORS: dict[DeviceRole, tuple[AssetRole, float]] = {
        DeviceRole.CAMERA: (AssetRole.IP_CAMERA, 0.6),
        DeviceRole.PTZ: (AssetRole.PTZ_CAMERA, 0.7),
        DeviceRole.ENCODER: (AssetRole.ENCODER, 0.6),
        DeviceRole.DVR: (AssetRole.DVR_XVR, 0.6),
        DeviceRole.NVR: (AssetRole.NVR, 0.6),
        DeviceRole.VMS: (AssetRole.VMS_SERVER, 0.6),
        DeviceRole.INTERCOM: (AssetRole.INTERCOM_ACCESS_CONTROL, 0.6),
        DeviceRole.GATEWAY: (AssetRole.VIDEO_GATEWAY, 0.6),
    }

    #: Stable tie-break: earlier roles win on equal score.
    _PRIORITY: tuple[AssetRole, ...] = tuple(AssetRole)

    #: Short hints that must match a whole token ("nas" must not match "canvas").
    _WORD_BOUNDED_HINTS = frozenset({"nas", "san"})

    def __init__(self, device_classifier: DeviceRoleClassifier | None = None) -> None:
        self._device_classifier = device_classifier or DeviceRoleClassifier()

    @classmethod
    def _matches(cls, hint: str, haystack: str) -> bool:
        if hint in cls._WORD_BOUNDED_HINTS:
            return re.search(
                rf"(?<![a-z0-9]){re.escape(hint)}(?![a-z0-9])", haystack
            ) is not None
        return hint in haystack

    # ------------------------------------------------------------------ public
    def classify(
        self,
        services: Iterable[Service] | None = None,
        capabilities: Iterable[Capability] | None = None,
        observations: Iterable[Observation] | None = None,
        *,
        text_hints: Iterable[str] | None = None,
    ) -> RoleClassification:
        """Classify one asset from recon signals plus optional product text."""
        service_list = list(services or ())
        capability_list = list(capabilities or ())
        observation_list = list(observations or ())

        base = self._device_classifier.classify(
            service_list, capability_list, observation_list
        )

        scores: dict[AssetRole, float] = {role: 0.0 for role in AssetRole}
        reasons: list[str] = []

        prior = self._BASE_PRIORS.get(base.role)
        if prior is not None:
            role, weight = prior
            scores[role] += weight * max(base.confidence, 0.1)
            reasons.append(f"recon role {base.role.value} ({base.confidence:.2f})")

        haystack = " ".join(
            [
                *(f"{s.service_name} {s.banner} {s.product} {s.version}" for s in service_list),
                *(f"{c.capability_type.value} {c.evidence}" for c in capability_list),
                *(f"{o.protocol} {o.source_module} {o.probe_id}" for o in observation_list),
                *(str(hint) for hint in (text_hints or ())),
            ]
        ).lower()

        matched = [
            (hint, role, weight)
            for hint, role, weight in self._TEXT_HINTS
            if self._matches(hint, haystack)
        ]
        # A specific role hint (thermal, VMS, storage, encoder, NVR, ...) must
        # not be drowned out by the generic "camera"/"rtsp"/"onvif" hints that
        # almost every CCTV device carries.  Generic camera hints are kept only
        # as weak corroboration in that case.
        specific_roles = {role for _, role, _ in matched if role is not AssetRole.IP_CAMERA}
        for hint, role, weight in matched:
            effective = weight * 0.1 if role is AssetRole.IP_CAMERA and specific_roles else weight
            scores[role] += effective
            reasons.append(f"hint {hint!r} -> {role.value}")

        best = max(scores, key=lambda role: (scores[role], -self._PRIORITY.index(role)))
        best_score = scores[best]

        if best_score <= 0.0 or best is AssetRole.UNKNOWN_CAMERA_CLASS:
            return RoleClassification(
                role=AssetRole.UNKNOWN_CAMERA_CLASS,
                confidence=0.0,
                evidence="; ".join(reasons) or "no role signals observed",
                base_role=base.role,
            )

        # Agreement between independent families (recon + text) is worth more
        # than a single strong hint, but the result is always capped at 1.0.
        confidence = min(1.0, 0.5 * max(base.confidence, 0.0) + 0.5 * min(best_score, 1.0))
        competing = tuple(
            role
            for role in sorted(
                (r for r in scores if r is not best and scores[r] > 0),
                key=lambda r: (-scores[r], self._PRIORITY.index(r)),
            )[:3]
        )
        if competing:
            runner_up = competing[0]
            if scores[runner_up] >= best_score * 0.8:
                confidence *= 0.8
                reasons.append(f"ambiguous with {runner_up.value} ({scores[runner_up]:.2f})")

        return RoleClassification(
            role=best,
            confidence=confidence,
            evidence="; ".join(reasons),
            base_role=base.role,
            competing=competing,
        )
