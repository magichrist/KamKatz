"""Deterministic run-to-run comparison for reports and inventories.

Timestamps, durations and other run-local noise are deliberately ignored: two
documents describing the same state diff to an empty result no matter when
they were produced, so a repeat test only shows what actually changed.

Inputs are plain JSON documents - a ``report.json`` (``ScanResult.to_dict()``),
a ``run.json``, an inventory entry, or a wrapper such as ``{"report": ...}``.
Ordering of assets, services and findings in the output is always stable, so
the diff can be committed, reviewed and compared byte for byte.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_CONFIDENCE_RANK = {"possible": 0, "likely": 1, "confirmed": 2}
_IDENTITY_FIELDS = ("vendor", "brand", "oem", "model", "firmware", "serial", "device_type")


def _mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, dict) else {}


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _severity_name(value: Any) -> str:
    name = str(getattr(value, "value", value) or "info").strip().lower()
    return name if name in _SEVERITY_RANK else "info"


def _confidence_name(value: Any) -> str:
    name = str(getattr(value, "value", value) or "likely").strip().lower()
    return name if name in _CONFIDENCE_RANK else "likely"


def _devices(document: Any) -> list[dict[str, Any]]:
    """Extract device mappings from a report, run record, inventory entry or wrapper."""
    data = _mapping(document)
    if not data:
        return []
    devices = data.get("devices")
    if isinstance(devices, list):
        return [item for item in devices if isinstance(item, dict)]
    for key in ("report", "inventory", "result", "asset"):
        nested = data.get(key)
        if isinstance(nested, dict):
            found = _devices(nested)
            if found:
                return found
    if data.get("host") or data.get("asset_id"):
        return [data]
    return []


def run_identity(document: Any, fallback: str = "run") -> str:
    """Stable human label for a run: explicit id/label first, never a timestamp."""
    data = _mapping(document)
    run = _mapping(data.get("run"))
    for candidate in (
        data.get("run_id"),
        run.get("run_id"),
        run.get("label"),
        data.get("label"),
    ):
        text = _text(candidate)
        if text:
            return text
    return fallback


def run_timestamp(document: Any) -> float | None:
    """The run's start time when the document records one."""
    data = _mapping(document)
    run = _mapping(data.get("run"))
    for candidate in (data.get("started_at"), run.get("started_at"), data.get("finished_at")):
        if isinstance(candidate, (int, float)):
            return float(candidate)
    return None


def _asset_key(device: dict[str, Any]) -> str:
    host = _text(device.get("host") or device.get("asset_id") or device.get("id"))
    return host.lower() or "unknown"


def _asset_identity(device: dict[str, Any]) -> dict[str, str]:
    identity = {name: _text(device.get(name)) for name in _IDENTITY_FIELDS}
    extra = _mapping(device.get("extra"))
    for name in ("brand", "oem", "soc", "stack"):
        value = _text(device.get(name)) or _text(extra.get(name))
        if value:
            identity[name] = value
    return identity


def _service_pair(service: Any) -> tuple[int, str] | None:
    if isinstance(service, dict):
        port = service.get("port")
        protocol = service.get("protocol") or service.get("proto") or "tcp"
    elif isinstance(service, (tuple, list)) and service:
        port = service[0]
        protocol = service[1] if len(service) > 1 else "tcp"
    else:
        port = getattr(service, "port", None)
        protocol = getattr(service, "proto", None) or getattr(service, "protocol", None) or "tcp"
    if port is None:
        return None
    try:
        return int(port), str(protocol or "tcp").strip().lower()
    except (TypeError, ValueError):
        return None


def _asset_services(device: dict[str, Any]) -> set[tuple[int, str]]:
    pairs = {_service_pair(raw) for raw in device.get("services") or []}
    return {pair for pair in pairs if pair is not None}


def _service_dicts(asset: str, pairs: set[tuple[int, str]]) -> list[dict[str, Any]]:
    return [
        {"asset": asset, "port": port, "protocol": protocol}
        for port, protocol in sorted(pairs)
    ]


def _finding_summary(finding: dict[str, Any], fallback_host: str) -> dict[str, Any]:
    host = _text(finding.get("host")) or fallback_host
    port = finding.get("port")
    source = _text(finding.get("source"))
    cve = finding.get("cve") or []
    cves = cve if isinstance(cve, (list, tuple, set)) else [cve]
    normalized_cves = sorted({str(item).strip().upper() for item in cves if str(item).strip()})
    title = _text(finding.get("title"))
    key = "|".join(
        (
            host.lower(),
            "-" if port in (None, "") else str(port),
            ",".join(normalized_cves) or "-",
            source.lower() or "-",
            title,
        )
    )
    return {
        "key": key,
        "asset": host,
        "port": port,
        "source": source,
        "cve": normalized_cves,
        "title": title,
        "severity": _severity_name(finding.get("severity")),
        "confidence": _confidence_name(finding.get("confidence")),
    }


def _finding_rank(summary: dict[str, Any]) -> tuple[int, int, str]:
    return (
        -_SEVERITY_RANK.get(summary["severity"], 0),
        -_CONFIDENCE_RANK.get(summary["confidence"], 0),
        summary["key"],
    )


def _findings_by_key(devices: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}
    for device in devices:
        host = _asset_key(device)
        for finding in device.get("findings") or []:
            if not isinstance(finding, dict):
                continue
            summary = _finding_summary(finding, host)
            previous = entries.get(summary["key"])
            if previous is None or _finding_rank(summary) < _finding_rank(previous):
                entries[summary["key"]] = summary
    return entries


def _finding_changed(old: dict[str, Any], new: dict[str, Any]) -> bool:
    return (old["severity"], old["confidence"]) != (new["severity"], new["confidence"])


@dataclass(slots=True)
class RunDiff:
    """Everything that meaningfully differs between two runs."""

    run_a: str = ""
    run_b: str = ""
    new_assets: list[str] = field(default_factory=list)
    removed_assets: list[str] = field(default_factory=list)
    changed_assets: list[dict[str, Any]] = field(default_factory=list)
    new_findings: list[dict[str, Any]] = field(default_factory=list)
    resolved_findings: list[dict[str, Any]] = field(default_factory=list)
    unchanged_findings: list[dict[str, Any]] = field(default_factory=list)
    new_services: list[dict[str, Any]] = field(default_factory=list)
    removed_services: list[dict[str, Any]] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)

    @property
    def empty(self) -> bool:
        return not (
            self.new_assets
            or self.removed_assets
            or self.changed_assets
            or self.new_findings
            or self.resolved_findings
            or self.new_services
            or self.removed_services
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def diff_runs(run_a_doc: Any, run_b_doc: Any) -> RunDiff:
    """Compare two run documents deterministically.

    Assets are matched by host, findings by ``host|port|cve|source|title``.
    A finding whose severity or confidence changed is reported both as
    resolved (the old state) and new (the new state) rather than silently
    disappearing from both lists.
    """
    devices_a = _devices(run_a_doc)
    devices_b = _devices(run_b_doc)
    assets_a = {_asset_key(device): device for device in devices_a}
    assets_b = {_asset_key(device): device for device in devices_b}

    new_assets = sorted(set(assets_b) - set(assets_a))
    removed_assets = sorted(set(assets_a) - set(assets_b))

    changed_assets: list[dict[str, Any]] = []
    new_services: list[dict[str, Any]] = []
    removed_services: list[dict[str, Any]] = []
    for asset in sorted(set(assets_a) | set(assets_b)):
        services_a = _asset_services(assets_a[asset]) if asset in assets_a else set()
        services_b = _asset_services(assets_b[asset]) if asset in assets_b else set()
        new_services.extend(_service_dicts(asset, services_b - services_a))
        removed_services.extend(_service_dicts(asset, services_a - services_b))
        if asset not in assets_a or asset not in assets_b:
            continue
        identity_a = _asset_identity(assets_a[asset])
        identity_b = _asset_identity(assets_b[asset])
        identity_changes = [
            {"field": name, "old": identity_a.get(name, ""), "new": identity_b.get(name, "")}
            for name in sorted(set(identity_a) | set(identity_b))
            if identity_a.get(name, "") != identity_b.get(name, "")
        ]
        added = services_b - services_a
        removed = services_a - services_b
        if identity_changes or added or removed:
            changed_assets.append(
                {
                    "asset": asset,
                    "identity": identity_changes,
                    "services_added": [
                        {"port": port, "protocol": protocol} for port, protocol in sorted(added)
                    ],
                    "services_removed": [
                        {"port": port, "protocol": protocol} for port, protocol in sorted(removed)
                    ],
                }
            )

    findings_a = _findings_by_key(devices_a)
    findings_b = _findings_by_key(devices_b)
    new_keys = set(findings_b) - set(findings_a)
    resolved_keys = set(findings_a) - set(findings_b)
    unchanged_keys: list[str] = []
    for key in sorted(set(findings_a) & set(findings_b)):
        if _finding_changed(findings_a[key], findings_b[key]):
            resolved_keys.add(key)
            new_keys.add(key)
        else:
            unchanged_keys.append(key)

    new_findings = [findings_b[key] for key in sorted(new_keys)]
    resolved_findings = [findings_a[key] for key in sorted(resolved_keys)]
    unchanged_findings = [findings_b[key] for key in unchanged_keys]

    summary = {
        "new_assets": len(new_assets),
        "removed_assets": len(removed_assets),
        "changed_assets": len(changed_assets),
        "new_findings": len(new_findings),
        "resolved_findings": len(resolved_findings),
        "unchanged_findings": len(unchanged_findings),
        "new_services": len(new_services),
        "removed_services": len(removed_services),
    }
    return RunDiff(
        run_a=run_identity(run_a_doc, "run-a"),
        run_b=run_identity(run_b_doc, "run-b"),
        new_assets=new_assets,
        removed_assets=removed_assets,
        changed_assets=changed_assets,
        new_findings=new_findings,
        resolved_findings=resolved_findings,
        unchanged_findings=unchanged_findings,
        new_services=new_services,
        removed_services=removed_services,
        summary=summary,
    )


def _md(value: Any) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def _finding_line(finding: dict[str, Any]) -> str:
    cve = f" ({', '.join(finding['cve'])})" if finding.get("cve") else ""
    return (
        f"- [{finding.get('severity', 'info').upper()}] `{finding.get('asset', '?')}` "
        f"{finding.get('title', '')}{cve} - source `{finding.get('source') or '-'}`"
        + (f", port {finding['port']}" if finding.get("port") not in (None, "") else "")
    )


def render_diff_markdown(diff: RunDiff) -> str:
    """Render a diff as a stable, reviewable Markdown document."""
    lines: list[str] = ["# KAMKATZ run diff", ""]
    lines.append(f"- A: `{diff.run_a}`")
    lines.append(f"- B: `{diff.run_b}`")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| Metric | Count |")
    lines.append("| --- | --- |")
    for name in (
        "new_assets",
        "removed_assets",
        "changed_assets",
        "new_services",
        "removed_services",
        "new_findings",
        "resolved_findings",
        "unchanged_findings",
    ):
        lines.append(f"| {name.replace('_', ' ')} | {diff.summary.get(name, 0)} |")
    lines.append("")
    lines.append("## Assets")
    lines.append("")
    if not (diff.new_assets or diff.removed_assets or diff.changed_assets):
        lines.append("No asset changes.")
    for asset in diff.new_assets:
        lines.append(f"- new: `{asset}`")
    for asset in diff.removed_assets:
        lines.append(f"- removed: `{asset}`")
    for change in diff.changed_assets:
        details: list[str] = []
        for item in change.get("identity") or []:
            details.append(f"{item['field']}: `{_md(item['old']) or '-'}` -> `{_md(item['new']) or '-'}`")
        for item in change.get("services_added") or []:
            details.append(f"+{item['port']}/{item['protocol']}")
        for item in change.get("services_removed") or []:
            details.append(f"-{item['port']}/{item['protocol']}")
        lines.append(f"- changed: `{change['asset']}` ({'; '.join(details) or 'metadata'})")
    lines.append("")
    lines.append("## Services")
    lines.append("")
    if not (diff.new_services or diff.removed_services):
        lines.append("No service changes.")
    for service in diff.new_services:
        lines.append(f"- new: `{service['asset']}` {service['port']}/{service['protocol']}")
    for service in diff.removed_services:
        lines.append(f"- removed: `{service['asset']}` {service['port']}/{service['protocol']}")
    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not (diff.new_findings or diff.resolved_findings):
        lines.append("No finding changes.")
    if diff.new_findings:
        lines.append("")
        lines.append("### New")
        lines.append("")
        lines.extend(_finding_line(finding) for finding in diff.new_findings)
    if diff.resolved_findings:
        lines.append("")
        lines.append("### Resolved")
        lines.append("")
        lines.extend(_finding_line(finding) for finding in diff.resolved_findings)
    lines.append("")
    lines.append(
        f"{len(diff.unchanged_findings)} finding(s) unchanged; timestamps and durations are ignored."
    )
    return "\n".join(lines) + "\n"
