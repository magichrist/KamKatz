"""The scan pipeline.

    targets -> authorization gate -> port scan -> fingerprint -> correlate
            -> local checks -> templates -> report

Correlation is the step that makes this more than a port scanner: the fingerprint decides
which knowledge-base entries are plausible, and only those entries' checks and templates
get run. A Hikvision camera is never tested with Dahua payloads.
"""

from __future__ import annotations

import asyncio
import dataclasses
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from ..checks import base as checks_base
from ..checks.dedup import deduplicate_findings
from ..network.workers import CancellationToken
from ..recon import mdns, snmp, ssdp_upnp
from ..recon.adapters.base import AdapterCredentials, AdapterResult, AdapterTarget
from ..recon.onvif_adapter import ONVIFAdapter
from ..scope.policy import ScopePolicy
from ..templates import loader as template_loader
from . import kb
from .models import Confidence, Device, Finding, ScanResult, Severity, StreamEndpoint
from .net import CAMERA_PORTS, QUICK_PORTS, HttpProbe, NetConfig, build_client
from .runmeta import RunMetadata

ProgressFn = Callable[[str, dict], None]

#: Minimum vendor confidence before a vendor adapter is invoked.  A weak
#: "maybe Hikvision" match must never be enough to speak a vendor protocol.
ADAPTER_MIN_VENDOR_CONFIDENCE = 0.5

#: Checks that are not driven by a knowledge-base entry.  They run for every device
#: with a web service, under the same central --only/--skip filter as everything else.
#: All of them are read-only; the posture checks never move PTZ, capture media, write
#: configuration, export footage or toggle I/O.
POSTURE_CHECK_IDS: tuple[str, ...] = (
    "posture_auth",
    "posture_media",
    "posture_tls",
    "posture_api_authz",
    "posture_storage_events",
    "posture_camera_functions",
)
STANDALONE_CHECK_IDS: tuple[str, ...] = ("stack_banner_review", *POSTURE_CHECK_IDS)

_ADAPTER_SEVERITY = {
    "info": Severity.INFO,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

_ADAPTER_CONFIDENCE = {
    "possible": Confidence.POSSIBLE,
    "likely": Confidence.LIKELY,
    "confirmed": Confidence.CONFIRMED,
}


@dataclass
class ScanOptions:
    """Everything the CLI can tune about a run."""

    ports: list[int] = field(default_factory=lambda: list(QUICK_PORTS))
    deep_fingerprint: bool = True
    run_checks: bool = True
    run_templates: bool = True
    run_creds: bool = False          # credential spraying is opt-in, never on by default
    run_rtsp: bool = True
    run_onvif: bool = True
    run_adapters: bool = True
    allow_intrusive: bool = False
    only: list[str] = field(default_factory=list)      # restrict to these KB entry ids
    skip: list[str] = field(default_factory=list)      # skip these KB entry ids
    min_severity: Severity = Severity.INFO
    cred_attempts: int = 8
    cred_delay: float = 0.3
    host_parallelism: int = 16
    run_streams: bool = True
    run_login_discovery: bool = True
    run_screenshots: bool = False
    snmp_communities: list[str] = field(default_factory=list)
    """Operator-supplied SNMP community strings.  SNMP is never probed without
    an explicitly supplied community (no guessing)."""
    run_geoip: bool = False
    geoip_provider: str = ""
    screenshot_timeout: float = 12.0
    templates: template_loader.TemplateConfig = field(
        default_factory=template_loader.TemplateConfig
    )
    outdir: Path = field(default_factory=lambda: Path("kamkatz-out"))
    scope_policy: ScopePolicy | None = None
    """Optional :class:`~kamkatz.scope.ScopePolicy`; when set the run is
    bound to an authorized scope (enforced by the CLI before ``run``)."""
    cancel_token: CancellationToken | None = None
    """Optional cooperative cancellation token (shared with the TUI run
    monitor).  When cancelled the engine stops scheduling new probes, drains
    open tasks and returns the partial :class:`ScanResult` instead of losing
    everything discovered so far."""

    @classmethod
    def full_ports(cls) -> list[int]:
        return list(CAMERA_PORTS)


class Engine:
    def __init__(
        self,
        cfg: NetConfig,
        options: ScanOptions,
        meta: RunMetadata,
        progress: ProgressFn | None = None,
    ) -> None:
        self.cfg = cfg
        self.options = options
        self.meta = meta
        self.progress = progress or (lambda stage, data: None)
        checks_base.load_all()

    # ------------------------------------------------------------------ stages
    def _check_cancelled(self) -> None:
        """Raise :class:`asyncio.CancelledError` once the shared token is cancelled."""
        token = self.options.cancel_token
        if token is not None:
            token.raise_if_cancelled()

    @property
    def cancelled(self) -> bool:
        token = self.options.cancel_token
        return token is not None and token.cancelled

    async def run(self, hosts: list[str]) -> ScanResult:
        result = ScanResult(run=self.meta.to_dict())
        self.progress("start", {"hosts": len(hosts), "ports": len(self.options.ports)})

        try:
            self._check_cancelled()
            devices = await self._portscan(hosts)
            result.devices = devices
            self._check_cancelled()
            alive = [d for d in devices if d.services]
            self.progress("portscan-done", {"alive": len(alive), "scanned": len(devices)})

            if alive:
                async with build_client(self.cfg) as client:
                    probe = HttpProbe(client, self.cfg)
                    await self._fingerprint(alive, probe)
                    self.progress(
                        "fingerprint-done", {"identified": sum(1 for d in alive if d.vendor)}
                    )
                    self._check_cancelled()

                    if self.options.run_checks:
                        await self._run_checks(alive, probe)
                        self.progress(
                            "checks-done", {"findings": sum(len(d.findings) for d in alive)}
                        )
                        self._check_cancelled()

                    if self.options.run_adapters:
                        await self._run_adapters(alive, probe)
                        self._check_cancelled()

                    await self._enrich(alive, probe, result)
                    self._check_cancelled()

                if self.options.run_templates:
                    async with build_client(self.cfg) as client:
                        await self._run_templates(alive, HttpProbe(client, self.cfg), result)
        except asyncio.CancelledError:
            # Token-based cancellation is a graceful stop: keep the partial
            # result.  A real task cancellation must always propagate.
            if not self.cancelled:
                raise
            reason = (
                self.options.cancel_token.reason if self.options.cancel_token else "cancelled"
            )
            result.stats["cancelled"] = True
            result.stats["cancel_reason"] = reason
            self.progress(
                "cancelled",
                {"reason": reason, "partial": True, "hosts": len(result.devices)},
            )

        self._finalise(result)
        return result

    async def _portscan(self, hosts: list[str]) -> list[Device]:
        from ..recon.portscan import scan_hosts

        done = 0

        def on_host(device: Device) -> None:
            nonlocal done
            done += 1
            self.progress("host-scanned", {"host": device.host, "done": done,
                                           "open": len(device.services)})

        return await scan_hosts(
            hosts,
            self.options.ports,
            self.cfg,
            on_host=on_host,
            cancel_token=self.options.cancel_token,
        )

    async def _fingerprint(self, devices: list[Device], probe: HttpProbe) -> None:
        from ..recon.fingerprint import fingerprint

        sem = asyncio.Semaphore(self.options.host_parallelism)

        async def one(device: Device) -> None:
            async with sem:
                self._check_cancelled()
                try:
                    await fingerprint(device, probe, self.cfg, deep=self.options.deep_fingerprint)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    device.errors.append(f"fingerprint failed: {type(exc).__name__}: {exc}")
                self.progress("host-fingerprinted",
                              {"host": device.host, "vendor": device.vendor or "unknown"})

        await asyncio.gather(*(one(d) for d in devices))

    # ---------------------------------------------------------- vendor adapters
    async def _run_adapters(self, devices: list[Device], probe: HttpProbe) -> None:
        """Invoke vendor protocol adapters, but only with sufficient evidence.

        An adapter runs only when the device's vendor was identified with real
        confidence, the adapter declares that vendor, the device has the
        transport the adapter needs, and (when a model is known) the model is
        inside a declared family.  Adapters are safe read-only by default;
        credentials are passed only when the operator opted into credential
        testing and a usable pair was already discovered - adapters never guess.
        """
        from ..recon.adapters import adapters_for_vendor, all_adapters

        sem = asyncio.Semaphore(self.options.host_parallelism)
        invoked = 0

        async def one(device: Device) -> None:
            nonlocal invoked
            async with sem:
                self._check_cancelled()
                if not device.vendor or device.vendor_confidence < ADAPTER_MIN_VENDOR_CONFIDENCE:
                    return
                adapters = list(adapters_for_vendor(device.vendor))
                if not adapters:
                    return
                credentials = self._adapter_credentials(device)
                for adapter_cls in adapters:
                    self._check_cancelled()
                    if device.model and not adapter_cls.supports_model(device.model):
                        continue
                    target = self._adapter_target(device, adapter_cls)
                    if target is None:
                        continue
                    try:
                        adapter = adapter_cls.for_engine(probe)
                        result = await adapter.inspect(target, credentials)
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:      # one adapter must not kill the host
                        device.errors.append(
                            f"adapter {adapter_cls.protocol_id} failed: "
                            f"{type(exc).__name__}: {exc}"
                        )
                        continue
                    invoked += 1
                    added = self._record_adapter_result(device, adapter_cls, target, result)
                    self.progress(
                        "adapter-done",
                        {
                            "host": device.host,
                            "adapter": adapter_cls.protocol_id,
                            "reachable": result.reachable,
                            "authenticated": result.authenticated,
                            "model": result.model,
                            "findings": added,
                        },
                    )

        await asyncio.gather(*(one(d) for d in devices))
        self.progress("adapters-done", {"adapters": len(all_adapters()), "invoked": invoked})

    def _adapter_credentials(self, device: Device) -> AdapterCredentials | None:
        """First usable discovered credential, only under an explicit opt-in."""
        if not self.options.run_creds:
            return None
        for cred in device.credentials:
            if cred.password.startswith("<"):
                continue                      # placeholder, not a real secret
            return AdapterCredentials(cred.username, cred.password)
        return None

    def _adapter_target(self, device: Device, adapter_cls: type) -> AdapterTarget | None:
        """The endpoint an adapter should inspect, or None when the transport is absent."""
        requirements = {str(req).casefold() for req in adapter_cls.transport_requirements}
        if requirements & {"http", "https"}:
            web = device.primary_web()
            if web is None:
                return None
            return AdapterTarget(
                host=device.host, port=web.port, transport="https" if web.tls else "http"
            )
        if "tcp" in requirements:
            for service in device.services:
                if service.proto != "tcp":
                    continue
                if service.name in ("dvrip", "dahua-dvrip") or service.port in (34567, 8899):
                    return AdapterTarget(host=device.host, port=service.port, transport="tcp")
        return None

    def _record_adapter_result(
        self, device: Device, adapter_cls: type, target: AdapterTarget, result: AdapterResult
    ) -> int:
        """Enrich the device and convert adapter observations into findings."""
        if result.model and not device.model:
            device.model = result.model
        if result.firmware and not device.firmware:
            device.firmware = result.firmware
        if result.serial and not device.serial:
            device.serial = result.serial
        added = 0
        for observation in result.observations:
            finding = Finding(
                host=device.host,
                port=target.port,
                title=observation.title,
                severity=_ADAPTER_SEVERITY.get(observation.severity, Severity.INFO),
                confidence=_ADAPTER_CONFIDENCE.get(
                    observation.confidence, Confidence.POSSIBLE
                ),
                source=adapter_cls.protocol_id,
                vendor=device.vendor,
                evidence=observation.evidence,
                tags=["vendor-adapter", *observation.tags],
                matched_at=observation.matched_at or target.base_url,
                extra={
                    "protocol_id": adapter_cls.protocol_id,
                    "schema_version": adapter_cls.schema_version,
                    **observation.extra,
                },
            )
            if device.add_finding(finding):
                added += 1
        return added

    # --------------------------------------------------------------- planning
    def plan(self, device: Device) -> list[kb.KBEntry]:
        """Knowledge-base entries worth testing against this device."""
        from ..recon.fingerprint import stacks_for

        entries = kb.entries_for(device.vendor, stacks_for(device.host))
        selected: list[kb.KBEntry] = []
        for entry in entries:
            if self.options.only and entry.id not in self.options.only:
                continue
            if entry.id in self.options.skip:
                continue
            if entry.intrusive and not self.options.allow_intrusive:
                # still reported, as an unverified candidate, by _report_candidates
                continue
            if entry.id == "default-credentials" and not self.options.run_creds:
                continue
            if entry.id == "rtsp-no-auth" and (
                not self.options.run_rtsp or self.options.run_streams
            ):
                # the media stage covers RTSP across every port and transport, so running
                # the standalone check as well would just probe the same paths twice
                continue
            if entry.id == "onvif-anonymous" and not self.options.run_onvif:
                continue
            if not entry.check:
                continue
            selected.append(entry)
        return selected

    async def _run_checks(self, devices: list[Device], probe: HttpProbe) -> None:
        sem = asyncio.Semaphore(self.options.host_parallelism)

        async def one(device: Device) -> None:
            async with sem:
                self._check_cancelled()
                await self._check_host(device, probe)

        await asyncio.gather(*(one(d) for d in devices))
        await self._run_standalone_checks(devices, probe)

    def _check_selected(self, check_id: str) -> bool:
        """Central --only/--skip decision for a non-KB check source."""
        return check_id not in self.options.skip and (
            not self.options.only or check_id in self.options.only
        )

    async def _run_standalone_checks(self, devices: list[Device], probe: HttpProbe) -> None:
        """Banner review and posture checks, filtered exactly like the KB checks.

        Posture checks are read-only by construction, so they are on whenever checks
        are on; --only/--skip still applies to each individual check id.
        """
        selected = [check_id for check_id in STANDALONE_CHECK_IDS if self._check_selected(check_id)]
        if not selected:
            return
        for device in devices:
            self._check_cancelled()
            if not device.web_services():
                continue
            ctx = self._context(device, probe, [])
            counts: dict[str, int] = {}
            for check_id in selected:
                self._check_cancelled()
                fn = checks_base.REGISTRY.get(check_id)
                if fn is None:
                    continue
                try:
                    findings = await fn(ctx)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:      # one check must not kill the host
                    device.errors.append(
                        f"check {check_id} failed: {type(exc).__name__}: {exc}"
                    )
                    continue
                added = sum(1 for finding in findings if device.add_finding(finding))
                counts[check_id] = added
            self.progress("posture-checked", {"host": device.host, "checks": counts})

    async def _check_host(self, device: Device, probe: HttpProbe) -> None:
        entries = self.plan(device)
        by_check: dict[str, list[kb.KBEntry]] = {}
        for entry in entries:
            by_check.setdefault(entry.check or "", []).append(entry)

        for check_id, bound in by_check.items():
            self._check_cancelled()
            fn = checks_base.REGISTRY.get(check_id)
            if fn is None:
                device.errors.append(f"knowledge base references unknown check {check_id!r}")
                continue
            ctx = self._context(device, probe, bound)
            try:
                findings = await fn(ctx)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                device.errors.append(f"check {check_id} failed: {type(exc).__name__}: {exc}")
                continue
            for finding in findings:
                device.add_finding(finding)
        self._report_candidates(device)
        self.progress("host-checked", {"host": device.host, "findings": len(device.findings)})

    def _context(
        self, device: Device, probe: HttpProbe, entries: list[kb.KBEntry]
    ) -> checks_base.CheckContext:
        return checks_base.CheckContext(
            device=device,
            probe=probe,
            cfg=self.cfg,
            entries=entries,
            allow_intrusive=self.options.allow_intrusive,
            # Credential attempts are an explicit opt-in: never populate the check
            # context with credential pairs unless the operator asked for them.
            credentials=(
                kb.cred_db().for_vendor(device.vendor, limit=self.options.cred_attempts)
                if self.options.run_creds
                else []
            ),
            options={
                "cred_attempts": self.options.cred_attempts,
                "cred_delay": self.options.cred_delay,
                "snmp_communities": list(self.options.snmp_communities),
            },
        )

    def _report_candidates(self, device: Device) -> None:
        """Record applicable-but-unverified issues so nothing silently disappears.

        An intrusive entry skipped for safety, or one with no local check and no bundled
        template, still belongs in the report - as a POSSIBLE finding the operator can
        confirm by hand, not as a confirmed vulnerability.
        """
        from ..recon.fingerprint import stacks_for

        if not device.vendor:
            return
        verified_sources = {f.source for f in device.findings}
        verified_cves = {c for f in device.findings for c in f.cve}
        for entry in kb.entries_for(device.vendor, stacks_for(device.host)):
            if "*" in entry.vendors and not entry.stacks:
                continue                      # generic hygiene items are not "candidates"
            if self.options.only and entry.id not in self.options.only:
                continue
            if entry.id in self.options.skip or entry.id in verified_sources:
                continue
            if entry.cves and verified_cves & set(entry.cves):
                continue
            reason = (
                "verification requires --exploit (state-changing)"
                if entry.intrusive and not self.options.allow_intrusive
                else "no safe remote verification available in this run"
            )
            device.add_finding(
                Finding(
                    host=device.host,
                    port=(device.primary_web().port if device.primary_web() else None),
                    title=f"[unverified] {entry.title}",
                    severity=Severity.INFO,
                    confidence=Confidence.POSSIBLE,
                    source=entry.id,
                    cve=list(entry.cves),
                    vendor=device.vendor,
                    evidence=(
                        f"{device.vendor} devices are in scope for this issue"
                        + (f" (affected: {entry.affected})" if entry.affected else "")
                        + f". Not verified: {reason}."
                    ),
                    remediation=entry.remediation,
                    references=list(entry.references),
                    tags=["candidate", "unverified"] + (["exploited-in-wild"] if entry.wild else []),
                )
            )

    async def _enrich(
        self, devices: list[Device], probe: HttpProbe, result: ScanResult
    ) -> None:
        """Attack-surface and context stages: login surfaces, media, OSINT, screenshots."""
        from ..recon import loginpages, osint, streams

        sem = asyncio.Semaphore(self.options.host_parallelism)

        async def one(device: Device) -> None:
            async with sem:
                self._check_cancelled()
                creds = kb.cred_db().for_vendor(device.vendor, limit=self.options.cred_attempts)
                if self.options.run_login_discovery:
                    await self._safe(device, "login-discovery",
                                     loginpages.discover(device, probe))
                if self.options.run_streams:
                    await self._safe(
                        device, "stream-discovery",
                        streams.discover(device, probe, self.cfg,
                                         credentials=creds if self.options.run_creds else None),
                    )
                    self.progress(
                        "rtsp-media-done",
                        {"host": device.host, "streams": len(device.streams)},
                    )
                    # SSDP (udp/1900) and mDNS (udp/5353) are multicast discovery.
                    # They only run when the scope policy authorizes the udp
                    # protocol on the relevant port - the safe default is off.
                    policy = self.options.scope_policy
                    if policy is not None:
                        for proto, port, stage, _factory in (
                            ("udp", 1900, "ssdp", ssdp_upnp.discover),
                            ("udp", 5353, "mdns", mdns.browse),
                        ):
                            self._check_cancelled()
                            decision = policy.authorize(
                                device.host, "safe-read-only", protocol=proto, port=port
                            )
                            if not decision.allowed:
                                continue
                            try:
                                if stage == "ssdp":
                                    responses = await ssdp_upnp.discover(allow_multicast=True)
                                else:
                                    responses = await mdns.browse(allow_multicast=True)
                            except asyncio.CancelledError:
                                raise
                            except Exception as exc:  # one stage must not kill the host
                                device.errors.append(f"{stage} failed: {type(exc).__name__}: {exc}")
                                responses = []
                            recorded = self._record_discovery(device, stage, responses)
                            self.progress(
                                f"{stage}-done",
                                {"host": device.host, "responses": len(responses), **recorded},
                            )
                    # SNMP read-only inventory: only with operator-supplied communities.
                    if self.options.snmp_communities:
                        for community in self.options.snmp_communities:
                            self._check_cancelled()
                            try:
                                inventory = await snmp.system_inventory(
                                    device.host, community=community, timeout=self.cfg.timeout,
                                )
                            except asyncio.CancelledError:
                                raise
                            except Exception as exc:
                                device.errors.append(
                                    f"snmp failed: {type(exc).__name__}: {exc}"
                                )
                                inventory = snmp.SNMPInventory(error=str(exc))
                            if inventory.attempted and (
                                inventory.sys_descr or inventory.sys_name
                                or inventory.interfaces
                            ):
                                device.extra.setdefault("snmp_inventory", []).append(
                                    dataclasses.asdict(inventory)
                                )
                                self._snmp_findings(device, inventory)
                            self.progress(
                                "snmp-done",
                                {
                                    "host": device.host, "community": "***",
                                    "sys_descr": bool(inventory.sys_descr),
                                    "interfaces": len(inventory.interfaces),
                                    "error": inventory.error,
                                },
                            )
                            break  # one successful community is enough
                if self.options.run_onvif:
                    await self._safe(
                        device, "onvif-enrichment",
                        self._onvif_enrich(device, probe, creds if self.options.run_creds else None),
                    )
                device.osint = osint.pivot_links(
                    device.host, device.vendor,
                    device.primary_web().port if device.primary_web() else None,
                )
                if self.options.run_geoip:
                    provider = self.options.geoip_provider or osint.DEFAULT_PROVIDER
                    intel = await osint.ip_intel(device.host, probe, provider=provider)
                    if intel is not None:
                        device.intel = intel.to_dict()

        await asyncio.gather(*(one(d) for d in devices))
        self.progress(
            "enrich-done",
            {
                "streams": sum(len(d.streams) for d in devices),
                "login_surfaces": sum(len(d.login_surfaces) for d in devices),
            },
        )

        if self.options.run_screenshots:
            from ..recon import screenshot

            note = await screenshot.capture(
                devices, self.options.outdir, timeout=self.options.screenshot_timeout,
                user_agent=self.cfg.user_agent,
            )
            result.stats["screenshots_note"] = note
            self.progress("screenshots-done", {"note": note})

    def _record_discovery(self, device: Device, stage: str, responses: list) -> dict[str, int]:
        """Store discovery responses on the device and surface UPnP locations."""
        recorded: dict[str, int] = {}
        if stage == "ssdp":
            entries = []
            for resp in responses:
                entry = {
                    "st": resp.st, "usn": resp.usn, "server": resp.server,
                    "location": resp.location, "source": f"{resp.source_host}:{resp.source_port}",
                }
                entries.append(entry)
                if resp.location:
                    device.add_finding(
                        Finding(
                            host=device.host,
                            port=None,
                            title=f"UPnP device advertised ({resp.st or 'ssdp:all'})",
                            severity=Severity.INFO,
                            confidence=Confidence.LIKELY,
                            source="ssdp",
                            vendor=device.vendor,
                            evidence=f"{resp.source_host}:{resp.source_port} -> {resp.location}",
                            tags=["ssdp", "upnp", "discovery"],
                            matched_at=resp.location,
                        )
                    )
            device.extra.setdefault("ssdp_responses", []).extend(entries)
            recorded["upnp_devices"] = sum(1 for e in entries if e["location"])
        elif stage == "mdns":
            entries = [
                {
                    "name": r.name, "service_type": r.service_type, "host": r.host,
                    "port": r.port, "txt": r.txt,
                    "source": f"{r.source_host}:{r.source_port}",
                }
                for r in responses
            ]
            device.extra.setdefault("mdns_services", []).extend(entries)
            recorded["mdns_services"] = len(entries)
            recorded["camera_hints"] = sum(1 for r in responses if mdns.looks_like_camera(r))
        return recorded

    def _snmp_findings(self, device: Device, inventory: snmp.SNMPInventory) -> None:
        """Surface read-only SNMP system identification as an info finding."""
        parts = [inventory.sys_descr, inventory.sys_name, inventory.sys_object_id]
        evidence = " | ".join(p for p in parts if p)
        if inventory.interfaces:
            iface = ", ".join(f"{i.index}:{i.description}" for i in inventory.interfaces[:4])
            evidence = (evidence + " | interfaces: " + iface).strip(" |")
        if not evidence:
            evidence = "SNMP responded with no usable system objects"
        device.add_finding(
            Finding(
                host=device.host,
                port=None,
                title="SNMP system identification",
                severity=Severity.INFO,
                confidence=Confidence.CONFIRMED,
                source="snmp",
                vendor=device.vendor,
                evidence=evidence[:1000],
                tags=["snmp", "inventory"],
            )
        )

    async def _onvif_enrich(
        self, device: Device, probe: HttpProbe, credentials: list[tuple[str, str]]
    ) -> None:
        """Read-only ONVIF enrichment: device info, media profiles and stream URIs.

        Never moves the camera, never captures stream content, never toggles I/O.
        Stream URIs are only requested when approved credentials are supplied.
        """
        web = device.primary_web()
        if web is None:
            return
        scheme = "https" if web.tls else "http"
        adapter = ONVIFAdapter(probe=probe, cfg=self.cfg)
        try:
            result = await adapter.inspect_device(device.host, web.port, scheme=scheme,
                                                  credentials=credentials[0] if credentials else None)
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # pragma: no cover - defensive, recorded on device
            device.errors.append(f"onvif enrichment failed: {type(exc).__name__}: {exc}")
            return

        info = result.device_info
        if info.manufacturer and not device.vendor:
            device.vendor = info.manufacturer
            device.vendor_confidence = 1.0
            device.fingerprint_reasons.append(f"onvif manufacturer={info.manufacturer}")
        if info.model and not device.model:
            device.model = info.model
        if info.firmware and not device.firmware:
            device.firmware = info.firmware
        if info.serial and not device.serial:
            device.serial = info.serial

        # Anonymous device-information exposure is a confirmed info leak.
        if any(s.name == "device" and s.auth_result == "anonymous-ok" for s in result.services):
            device.add_finding(
                Finding(
                    host=device.host,
                    port=web.port,
                    title="ONVIF device information exposed anonymously",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    source="onvif-anonymous",
                    vendor=device.vendor,
                    evidence=(
                        "GetDeviceInformation succeeded without credentials: "
                        + ", ".join(
                            f"{k}={v}" for k, v in {
                                "Manufacturer": info.manufacturer,
                                "Model": info.model,
                                "Firmware": info.firmware,
                                "SerialNumber": info.serial,
                            }.items() if v
                        )
                    ),
                    remediation="Restrict ONVIF device service access to authenticated operators.",
                    tags=["onvif", "exposure", "info-leak"],
                    matched_at=result.xaddr,
                )
            )

        # Record ONVIF-derived stream URIs (credentials required).
        for uri in result.stream_uris:
            device.add_stream(StreamEndpoint(
                url=uri, protocol="rtsp",
                authenticated=bool(credentials), verified=True,
                note="onvif get-stream-uri",
            ))
        for uri in result.snapshot_uris:
            device.add_stream(StreamEndpoint(
                url=uri, protocol="http-snapshot",
                authenticated=bool(credentials), verified=True,
                note="onvif get-snapshot-uri",
            ))

        # Surface observed capability evidence as lightweight info findings.
        for letter in result.profiles_observed:
            device.add_finding(
                Finding(
                    host=device.host, port=web.port,
                    title=f"ONVIF profile {letter} capability observed",
                    severity=Severity.INFO,
                    confidence=Confidence.CONFIRMED,
                    source="onvif",
                    vendor=device.vendor,
                    evidence=f"ONVIF profile {letter} read-only capability confirmed on {result.xaddr}",
                    tags=["onvif", f"profile-{letter.lower()}"],
                    matched_at=result.xaddr,
                )
            )

    async def _safe(self, device: Device, stage: str, coro: object) -> None:
        """Await a stage, recording failures on the device instead of aborting the scan."""
        try:
            findings = await coro            # type: ignore[misc]
        except asyncio.CancelledError:
            raise                            # cancellation is never a device error
        except Exception as exc:
            device.errors.append(f"{stage} failed: {type(exc).__name__}: {exc}")
            return
        for finding in findings or []:
            device.add_finding(finding)

    async def _run_templates(
        self, devices: list[Device], probe: HttpProbe, result: ScanResult
    ) -> None:
        cfg = self.options.templates
        cfg.allow_intrusive = self.options.allow_intrusive
        cfg.only = list(self.options.only)
        cfg.skip = list(self.options.skip)
        plan = template_loader.select(devices, cfg)
        selected = sum(len(v) for v in plan.values())
        if not selected:
            result.stats["templates"] = {"templates_selected": 0, "matches": 0}
            return
        self.progress(
            "templates-start",
            {"templates": selected,
             "targets": sum(len(template_loader.endpoints(d)) for d in devices)},
        )
        findings, stats = await template_loader.run(devices, probe, cfg)
        by_host = {d.host: d for d in devices}
        added = 0
        for finding in findings:
            device = by_host.get(finding.host)
            if device is not None and device.add_finding(finding):
                added += 1
        stats["matches"] = added
        result.stats["templates"] = stats
        self.progress("templates-done", {"findings": added})

    def _finalise(self, result: ScanResult) -> None:
        from ..recon.fingerprint import refine_device_type

        threshold = self.options.min_severity.rank
        for device in result.devices:
            refine_device_type(device)
            device.findings = [f for f in device.findings if f.severity.rank >= threshold]
            device.findings.sort(
                key=lambda f: (-f.severity.rank, f.confidence != Confidence.CONFIRMED, f.title)
            )
        for device in result.devices:
            device.findings = deduplicate_findings(device.findings)
        result.finished_at = time.time()
        counts = {s.value: 0 for s in Severity}
        for finding in result.findings:
            counts[finding.severity.value] += 1
        result.stats.update(
            {
                "hosts_scanned": len(result.devices),
                "hosts_responding": len(result.alive),
                "devices_identified": sum(1 for d in result.devices if d.vendor),
                "findings_total": len(result.findings),
                "findings_confirmed": sum(
                    1 for f in result.findings if f.confidence == Confidence.CONFIRMED
                ),
                "by_severity": counts,
                "credentials_found": sum(len(d.credentials) for d in result.devices),
                "streams_found": sum(
                    1 for d in result.devices for s in d.streams if s.verified
                ),
                "stream_leads": sum(
                    1 for d in result.devices for s in d.streams if not s.verified
                ),
                "login_surfaces": sum(len(d.login_surfaces) for d in result.devices),
                "screenshots": sum(len(d.screenshots) for d in result.devices),
                "geolocated": sum(1 for d in result.devices if d.intel.get("country")),
            }
        )

