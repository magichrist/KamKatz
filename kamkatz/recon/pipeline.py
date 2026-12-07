"""Staged adaptive reconnaissance pipeline.

Twelve ordered stages evolve reconnaissance from a target list into a structured
asset/capability model:

* Stage 0 - scope/environment preflight (validate scope, budget preview)
* Stage 1 - passive/low-impact discovery (supplied data only, no probes)
* Stage 2 - protocol-native discovery (ONVIF WS-Discovery, SSDP, mDNS)
* Stage 3 - adaptive transport/service mapping (port scan integration)
* Stage 4 - web management-surface intelligence (HTTP fingerprint integration)
* Stage 5 - ONVIF service/capability intelligence (integration point)
* Stage 6 - RTSP/RTP media behavior (integration point)
* Stage 7 - vendor API/protocol recognition (integration point)
* Stage 8 - camera functionality map (capability graph construction)
* Stage 9 - OEM/firmware/SoC/stack inference (identity fusion)
* Stage 10 - adaptive check planning (produce a check plan)
* Stage 11 - unknown-device research mode

Stages 2, 4-7 are *integration points*: Phase 4 supplies the real ONVIF WS-
Discovery, SSDP, mDNS, RTSP/SDP, HTTP fingerprinter and vendor adapters.  Until
then every stage is a pluggable async callable whose default is a safe stub that
performs no network activity.  Every stage emits observations into a shared
:class:`~kamkatz.recon.evidence_store.EvidenceStore`.

Nothing here guesses credentials or runs exploit checks: this is passive and
read-only discovery only.
"""

from __future__ import annotations

import asyncio
import itertools
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any

from ..scope import Scope, ScopePolicy
from . import models
from .evidence_store import EvidenceStore, SkippedProbe
from .role_classifier import DeviceRoleClassifier

#: human-readable name per stage number, used in explanations and progress.
_STAGE_NAMES = {
    0: "scope/environment preflight",
    1: "passive/low-impact discovery",
    2: "protocol-native discovery",
    3: "adaptive transport/service mapping",
    4: "web management-surface intelligence",
    5: "ONVIF service/capability intelligence",
    6: "RTSP/RTP media behavior",
    7: "vendor API/protocol recognition",
    8: "camera functionality map",
    9: "OEM/firmware/SoC/stack inference",
    10: "adaptive check planning",
    11: "unknown-device research mode",
}

#: stages that would perform network probes; never run under --dry-run.
_PROBE_STAGES = frozenset({3, 4, 5, 6, 7, 11})

#: default read-only camera/NVR/DVR ports used when the scope does not restrict.
_DEFAULT_PORTS = [80, 443, 554, 8000, 8080, 8554, 37777, 34567, 8899]


@dataclass(slots=True)
class ReconResult:
    """Outcome of one :class:`ReconPipeline` run."""

    run_id: str
    scope_id: str
    targets: list[str]
    assets: list[models.Asset]
    observations: list[models.Observation]
    capabilities: list[models.Capability]
    relationships: list[models.Relationship]
    skipped_probes: list[SkippedProbe]
    confidence_explanations: dict[str, str]
    duration_seconds: float
    stages_completed: list[int]
    stopped: bool
    stop_reason: str | None
    dry_run: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "scope_id": self.scope_id,
            "targets": list(self.targets),
            "assets": [asset.to_dict() for asset in self.assets],
            "observations": [obs.to_dict() for obs in self.observations],
            "capabilities": [cap.to_dict() for cap in self.capabilities],
            "relationships": [rel.to_dict() for rel in self.relationships],
            "skipped_probes": [asdict(skip) for skip in self.skipped_probes],
            "confidence_explanations": dict(self.confidence_explanations),
            "duration_seconds": round(self.duration_seconds, 4),
            "stages_completed": list(self.stages_completed),
            "stopped": self.stopped,
            "stop_reason": self.stop_reason,
            "dry_run": self.dry_run,
        }


class ReconPipeline:
    """Run the staged adaptive recon pipeline against ``targets``."""

    def __init__(
        self,
        *,
        scope: Scope | None = None,
        dry_run: bool = False,
        evidence_store: EvidenceStore | None = None,
        cancellation: asyncio.Event | None = None,
        port_scan: Callable[[list[str], list[int], Any], Any] | None = None,
        http_fingerprint: Callable[[str, int, Any], Any] | None = None,
        onvif_ws_discovery: Callable[[], Any] | None = None,
        ssdp: Callable[[], Any] | None = None,
        mdns: Callable[[], Any] | None = None,
        rtsp_media: Callable[[str, int, Any], Any] | None = None,
        vendor_api: Callable[[str, int, Any], Any] | None = None,
    ) -> None:
        self.scope = scope
        self.dry_run = dry_run
        self.store = evidence_store or EvidenceStore()
        self.cancellation = cancellation
        self.policy = ScopePolicy(scope) if scope is not None else None

        # Pluggable adapters; Phase 4 replaces the stubs with real adapters.  The
        # defaults perform no network activity.
        self.port_scan = port_scan or self._stub_port_scan
        self.http_fingerprint = http_fingerprint or self._stub_http_fingerprint
        self.onvif_ws_discovery = onvif_ws_discovery or self._stub_discovery("onvif-ws-discovery")
        self.ssdp = ssdp or self._stub_discovery("ssdp")
        self.mdns = mdns or self._stub_discovery("mdns")
        self.rtsp_media = rtsp_media or self._stub_media("rtsp")
        self.vendor_api = vendor_api or self._stub_vendor("vendor-api")

        self.run_id = f"recon-{int(time.time())}"
        self._started: float | None = None
        self._stop_reason: str | None = None
        self._stages_completed: list[int] = []
        self._targets: list[str] = []
        self._assets: dict[str, models.Asset] = {}
        self._services: list[models.Service] = []
        self._capabilities: list[models.Capability] = []
        self._relationships: list[models.Relationship] = []
        self._emitted: list[models.Observation] = []
        self._confidence_explanations: dict[str, str] = {}
        self._counter = itertools.count()

    # ------------------------------------------------------------------ control

    def _check_cancelled(self) -> None:
        """Raise :exc:`asyncio.CancelledError` when the cancellation token is set."""
        if self.cancellation is not None and self.cancellation.is_set():
            raise asyncio.CancelledError("recon pipeline cancelled")

    def _stop(self, reason: str) -> None:
        """Latch a stop reason (first wins) so later stages do not run."""
        if not self._stop_reason:
            self._stop_reason = reason

    # ------------------------------------------------------------------ emission helpers

    def _emit(
        self,
        *,
        asset_id: str,
        probe_id: str,
        source_module: str,
        protocol: str = "",
        source: str = "",
        destination: str = "",
        transport: str = "",
        request_metadata: dict[str, Any] | None = None,
        response_status: int | None = None,
        response_fault: str | None = None,
        attributes: dict[str, Any] | None = None,
        scope_decision_ref: str | None = None,
        confidence: float = 0.0,
        evidence_quality: str = "",
        data_set_version: str = "",
        duration: float = 0.0,
    ) -> models.Observation:
        """Record one observation in the store and track it for this run."""
        observation = models.Observation(
            observation_id=f"obs-{self.run_id}-{next(self._counter)}",
            run_id=self.run_id,
            asset_id=asset_id,
            protocol=protocol,
            source_module=source_module,
            probe_id=probe_id,
            source=source,
            destination=destination,
            transport=transport,
            request_metadata=request_metadata or {},
            response_status=response_status,
            response_fault=response_fault,
            attributes=attributes or {},
            scope_decision_ref=scope_decision_ref,
            confidence=confidence,
            evidence_quality=evidence_quality,
            data_set_version=data_set_version,
            duration=duration,
        )
        self.store.add(observation)
        self._emitted.append(observation)
        return observation

    def _asset_for(self, host: str) -> models.Asset:
        """Get-or-create the asset for ``host`` (asset_id == host)."""
        asset = self._assets.get(host)
        if asset is None:
            asset = models.Asset(
                asset_id=host,
                host=host,
                scope_id=self.scope.scope_id if self.scope is not None else "",
                status=models.AssetStatus.NEW,
            )
            self._assets[host] = asset
        return asset

    def _merge_service(self, svc: models.Service) -> None:
        """Record one discovered service on its host asset."""
        self._services.append(svc)
        asset = self._asset_for(svc.host)
        if not any(existing.port == svc.port for existing in asset.services):
            asset.services.append(svc)

    def _plan_ports(self) -> list[int]:
        """Ports stage 3 will scan: scope-allowed ports, else a default set."""
        if self.scope is not None and self.scope.allowed_ports:
            return sorted(self.scope.allowed_ports)
        return list(_DEFAULT_PORTS)

    def _record_skipped(self, probe_id: str, reason: str, *, asset_id: str | None = None) -> None:
        self.store.record_skipped(probe_id, reason, asset_id=asset_id)

    # ------------------------------------------------------------------ stages

    async def _stage_0(self, targets: list[str]) -> None:
        """Scope/environment preflight: validate scope, preview budget."""
        self._check_cancelled()
        self._stages_completed.append(0)
        self._targets = list(targets)

        scope_id = self.scope.scope_id if self.scope is not None else ""
        self._emit(
            asset_id="",
            probe_id="stage0-preflight",
            source_module="recon.stage0",
            protocol="",
            attributes={
                "scope_id": scope_id,
                "target_count": len(targets),
                "max_hosts": self.scope.max_hosts if self.scope is not None else None,
                "max_requests": self.scope.max_requests if self.scope is not None else None,
                "dry_run": self.dry_run,
            },
            confidence=1.0,
            evidence_quality="authoritative",
        )

        if self.scope is not None and self.scope.expired():
            self._stop("scope has expired")
            self._record_skipped("all-probes", "scope expired")
            return

        if self.dry_run:
            # Nothing beyond stage 0 may touch the network under --dry-run.
            for stage in range(1, 12):
                self._record_skipped(f"stage{stage}", "dry-run: no network activity")
            return

    async def _stage_1(self, targets: list[str]) -> None:
        """Passive/low-impact discovery: record supplied targets, no probes."""
        self._check_cancelled()
        self._stages_completed.append(1)
        for host in targets:
            self._check_cancelled()
            if self.policy is not None and not self.policy.authorize(host, "passive").allowed:
                self._record_skipped(f"passive:{host}", "out of scope", asset_id=host)
                continue
            asset = self._asset_for(host)
            asset.status = models.AssetStatus.NEW
            asset.last_seen = models._now()
            self._emit(
                asset_id=host,
                probe_id="passive-discovery",
                source_module="recon.stage1",
                protocol="tcp",
                attributes={"method": "supplied-data", "host": host},
                confidence=1.0,
                evidence_quality="authoritative",
            )

    async def _stage_2(self) -> None:
        """Protocol-native discovery stub (ONVIF WS-Discovery, SSDP, mDNS)."""
        self._check_cancelled()
        self._stages_completed.append(2)
        for probe_id, adapter in (
            ("onvif-ws-discovery", self.onvif_ws_discovery),
            ("ssdp", self.ssdp),
            ("mdns", self.mdns),
        ):
            self._check_cancelled()
            try:
                services = await adapter()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                services = []
                self._record_skipped(probe_id, f"adapter error: {type(exc).__name__}")
            if not services:
                self._record_skipped(probe_id, "stub: Phase 4 adapter not implemented")
            for svc in services or []:
                self._merge_service(svc)
            self._emit(
                asset_id="",
                probe_id=probe_id,
                source_module="recon.stage2",
                protocol=probe_id,
                attributes={"returned_services": len(services or [])},
                confidence=0.0,
                evidence_quality="stub",
            )

    async def _stage_3(self, targets: list[str]) -> None:
        """Adaptive transport/service mapping (port scan integration point)."""
        self._check_cancelled()
        self._stages_completed.append(3)
        ports = self._plan_ports()
        for host in targets:
            self._check_cancelled()
            if self.policy is not None:
                decision = self.policy.authorize(host, "safe-read-only", protocol="tcp")
                if not decision.allowed:
                    self._record_skipped(f"port-scan:{host}", decision.reason, asset_id=host)
                    continue
            try:
                services = await self.port_scan(hosts=[host], ports=ports, cfg=None)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                services = []
                self._record_skipped(
                    f"port-scan:{host}", f"scanner error: {type(exc).__name__}", asset_id=host
                )
            for svc in services or []:
                self._merge_service(svc)
                self._emit(
                    asset_id=svc.host,
                    probe_id=f"port:{svc.port}",
                    source_module="recon.stage3",
                    protocol=svc.protocol,
                    source=svc.host,
                    destination=f"{svc.host}:{svc.port}",
                    transport=svc.transport,
                    attributes={
                        "banner": svc.banner,
                        "service_name": svc.service_name,
                        "product": svc.product,
                        "version": svc.version,
                        "state": svc.state.value,
                    },
                    response_status=1 if svc.state is models.ServiceState.OPEN else 0,
                    confidence=svc.confidence,
                    evidence_quality="observed",
                )

    async def _run_adapter(self, probe_id: str, source_module: str, adapter: Callable, *args: Any) -> None:
        """Run one stub/adapter integration point, recording skips on empty results."""
        self._check_cancelled()
        try:
            services = await adapter(*args)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            services = []
            self._record_skipped(probe_id, f"adapter error: {type(exc).__name__}")
        if not services:
            self._record_skipped(probe_id, "stub: Phase 4 adapter not implemented")
        for svc in services or []:
            self._merge_service(svc)
        self._emit(
            asset_id="",
            probe_id=probe_id,
            source_module=source_module,
            protocol=getattr(services[0], "protocol", "") if services else "",
            attributes={"returned_services": len(services or [])},
            confidence=0.0,
            evidence_quality="stub",
        )

    async def _stage_4(self) -> None:
        """Web management-surface intelligence (HTTP fingerprint integration point)."""
        self._check_cancelled()
        self._stages_completed.append(4)
        for host in self._targets:
            self._check_cancelled()
            if (
                self.policy is not None
                and not self.policy.authorize(host, "safe-read-only", protocol="http").allowed
            ):
                self._record_skipped(f"http-fingerprint:{host}", "out of scope", asset_id=host)
                continue
            await self._run_adapter(
                f"http-fingerprint:{host}", "recon.stage4", self.http_fingerprint, host, 80, None
            )

    async def _stage_5(self) -> None:
        """ONVIF service/capability intelligence (integration point)."""
        self._check_cancelled()
        self._stages_completed.append(5)
        await self._run_adapter("onvif-service", "recon.stage5", self.onvif_ws_discovery)

    async def _stage_6(self) -> None:
        """RTSP/RTP media behavior (integration point)."""
        self._check_cancelled()
        self._stages_completed.append(6)
        for host in self._targets:
            self._check_cancelled()
            await self._run_adapter(f"rtsp-media:{host}", "recon.stage6", self.rtsp_media, host, 554, None)

    async def _stage_7(self) -> None:
        """Vendor API/protocol recognition (integration point)."""
        self._check_cancelled()
        self._stages_completed.append(7)
        for host in self._targets:
            self._check_cancelled()
            await self._run_adapter(f"vendor-api:{host}", "recon.stage7", self.vendor_api, host, 80, None)

    async def _stage_8(self) -> None:
        """Camera functionality map: build capabilities and classify each asset."""
        self._check_cancelled()
        self._stages_completed.append(8)
        classifier = DeviceRoleClassifier()
        for _host, asset in list(self._assets.items()):
            self._check_cancelled()
            capabilities = self._capabilities_for_services(asset.asset_id, list(asset.services))
            asset.capabilities.extend(capabilities)
            self._capabilities.extend(capabilities)
            classification = classifier.classify(
                list(asset.services), list(asset.capabilities), []
            )
            asset.role = classification.role
            asset.confidence = classification.confidence
            self._confidence_explanations[asset.asset_id] = classification.evidence

    async def _stage_9(self) -> None:
        """OEM/firmware/SoC/stack inference (identity fusion integration point)."""
        self._check_cancelled()
        self._stages_completed.append(9)
        for _host, asset in list(self._assets.items()):
            self._check_cancelled()
            hypotheses: list[str] = []
            for svc in asset.services:
                if svc.product:
                    hypotheses.append(svc.product)
                if svc.version:
                    hypotheses.append(f"{svc.product} {svc.version}".strip())
            if hypotheses:
                asset.vendor_hypotheses = list(dict.fromkeys(hypotheses))[:5]
            self._emit(
                asset_id=_host,
                probe_id="identity-fusion",
                source_module="recon.stage9",
                protocol="",
                attributes={"vendor_hypotheses": asset.vendor_hypotheses},
                confidence=asset.confidence,
                evidence_quality="inferred",
            )

    async def _stage_10(self) -> None:
        """Adaptive check planning: produce a check plan, do not execute checks."""
        self._check_cancelled()
        self._stages_completed.append(10)
        plan: dict[str, list[str]] = {}
        for host, asset in self._assets.items():
            self._check_cancelled()
            probes: list[str] = []
            for svc in asset.services:
                if svc.state is models.ServiceState.OPEN:
                    probes.append(f"check-{svc.service_name or 'service'}:{svc.port}")
            plan[host] = probes
            self._emit(
                asset_id=host,
                probe_id="check-plan",
                source_module="recon.stage10",
                protocol="",
                attributes={"check_plan": probes},
                confidence=0.5,
                evidence_quality="planned",
            )

    async def _stage_11(self) -> None:
        """Unknown-device research mode: flag assets whose role is still unknown."""
        self._check_cancelled()
        self._stages_completed.append(11)
        for host, asset in self._assets.items():
            self._check_cancelled()
            if asset.role is models.DeviceRole.UNKNOWN:
                self._emit(
                    asset_id=host,
                    probe_id="unknown-device-research",
                    source_module="recon.stage11",
                    protocol="",
                    attributes={"role": asset.role.value, "hypotheses": asset.vendor_hypotheses},
                    confidence=0.0,
                    evidence_quality="unresolved",
                )
                self._record_skipped(
                    f"active-research:{host}",
                    "unknown-device research not automated; requires operator review",
                    asset_id=host,
                )

    # ------------------------------------------------------------------ stub adapters (Phase 4 placeholders)

    async def _stub_port_scan(self, hosts: list[str], ports: list[int], cfg: Any) -> list[models.Service]:
        return []

    async def _stub_http_fingerprint(self, host: str, port: int, cfg: Any) -> list[models.Service]:
        return []

    def _stub_discovery(self, probe_id: str) -> Callable[[], list[models.Service]]:
        async def _stub() -> list[models.Service]:
            return []

        return _stub

    def _stub_media(self, probe_id: str) -> Callable[[str, int, Any], list[models.Service]]:
        async def _stub(host: str, port: int, cfg: Any) -> list[models.Service]:
            return []

        return _stub

    def _stub_vendor(self, probe_id: str) -> Callable[[str, int, Any], list[models.Service]]:
        async def _stub(host: str, port: int, cfg: Any) -> list[models.Service]:
            return []

        return _stub

    # ------------------------------------------------------------------ capability mapping

    def _capabilities_for_services(
        self, asset_id: str, services: list[models.Service]
    ) -> list[models.Capability]:
        """Map open services to capability records (read-only inference)."""
        capabilities: list[models.Capability] = []
        for svc in services:
            if svc.state is not models.ServiceState.OPEN:
                continue
            ctype = self._service_to_capability_type(svc)
            if ctype is None:
                continue
            cap = models.Capability(
                capability_id=f"cap-{asset_id}-{svc.port}-{ctype.value}",
                asset_id=asset_id,
                capability_type=ctype,
                state=models.CapabilityState.OBSERVED,
                evidence=f"{svc.service_name or 'service'} on {svc.host}:{svc.port}",
                confidence=svc.confidence,
                evidence_refs=list(svc.evidence_refs),
            )
            capabilities.append(cap)
        return capabilities

    def _service_to_capability_type(self, svc: models.Service) -> models.CapabilityType | None:
        name = (svc.service_name or "").lower()
        text = f"{name} {svc.banner} {svc.product} {svc.version}".lower()
        if "rtsp" in name or "rtsp" in text or svc.port in {554, 8554, 10554}:
            return models.CapabilityType.MEDIA
        if any(k in name for k in ("http", "https")):
            return models.CapabilityType.MANAGEMENT
        if any(k in text for k in ("dvrip", "dahua", "nvr", "dvr")):
            return models.CapabilityType.RECORDING
        if "onvif" in text or svc.port == 3702:
            return models.CapabilityType.MANAGEMENT
        if "sip" in name:
            return models.CapabilityType.MEDIA  # audio/intercom signalling
        return None

    # ------------------------------------------------------------------ entry point

    async def run(self, targets: list[str]) -> ReconResult:
        """Run stages 0..11 in order and return a :class:`ReconResult`.

        Stops at the first stage that latches a stop reason (expired scope,
        authorization denial, budget exhaustion) or when the cancellation token
        is set.  Cancellation yields a partial result (stopped=True) rather than
        raising, so callers always receive whatever was discovered.
        """
        self._started = time.monotonic()
        try:
            await self._stage_0(list(targets))
            if self._stop_reason:
                return self._finalize(stopped=True)
            if self.dry_run:
                return self._finalize(stopped=False)
            stage_factories = [
                (self._stage_1, (list(targets),)),
                (self._stage_2, ()),
                (self._stage_3, (list(targets),)),
                (self._stage_4, ()),
                (self._stage_5, ()),
                (self._stage_6, ()),
                (self._stage_7, ()),
                (self._stage_8, ()),
                (self._stage_9, ()),
                (self._stage_10, ()),
                (self._stage_11, ()),
            ]
            for factory, args in stage_factories:
                await factory(*args)
                if self._stop_reason:
                    break
        except asyncio.CancelledError:
            self._stop_reason = self._stop_reason or "cancelled"
        return self._finalize(stopped=bool(self._stop_reason))

    def _finalize(self, *, stopped: bool) -> ReconResult:
        duration = (time.monotonic() - self._started) if self._started is not None else 0.0
        return ReconResult(
            run_id=self.run_id,
            scope_id=self.scope.scope_id if self.scope is not None else "",
            targets=list(self._targets),
            assets=list(self._assets.values()),
            observations=list(self._emitted),
            capabilities=list(self._capabilities),
            relationships=list(self._relationships),
            skipped_probes=self.store.skipped_probes(),
            confidence_explanations=dict(self._confidence_explanations),
            duration_seconds=duration,
            stages_completed=list(self._stages_completed),
            stopped=stopped,
            stop_reason=self._stop_reason,
            dry_run=self.dry_run,
        )
