"""KAMKATZ command line.

One command. Give it targets and it scans them.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from rich.console import Console

from . import __version__
from .checks import base as checks_base
from .core import kb
from .core.engine import ScanOptions
from .core.models import Device, Severity
from .core.net import PORT_PROFILES, NetConfig, profile_ports
from .core.runmeta import default_operator
from .core.targets import TargetError, iter_targets
from .firmware.coverage import generate_coverage_report, load_vendor_profiles
from .recon.fingerprint_fusion import FingerprintFusion
from .recon.planner import (
    AdaptiveProbePlanner,
    Budget,
    Observation,
)
from .recon.service_graph import Relationship, RelationshipType, ServiceGraph
from .recon.unknown_device import UnknownDeviceResearcher
from .report import console as console_report
from .reporting.diff import RunDiff, diff_runs, render_diff_markdown, run_identity, run_timestamp
from .scope import ScopeError, ScopePolicy, load_scope
from .services import AssessmentService, ReportService, ScopeService
from .storage.asset_history import DEFAULT_HISTORY_PATH, AssetHistory, AssetSnapshot
from .storage.io import write_private_json
from .storage.migrations import (
    DEFAULT_BUNDLE_VERSION,
    Bundle,
    export_bundle,
    import_bundle,
)
from .storage.suppression import (
    DEFAULT_SUPPRESSION_PATH,
    Suppression,
    SuppressionError,
    SuppressionRegistry,
)
from .templates import loader as template_loader

USAGE = """\
  kamkatz 192.168.1.0/24                 scan a subnet
  kamkatz 10.0.5.10 --screenshots        scan one device, grab its web UI
  kamkatz 10.0.0.0/22 --profile full     every known camera port
  kamkatz 10.0.5.10 --exploit            allow state-changing verification
  kamkatz --exploits                     what it can find, and how
  kamkatz --vendors                      the fingerprint database
  kamkatz --adapters                     the vendor protocol adapters
  kamkatz vendors coverage               tested-model/firmware coverage matrix
  kamkatz msf status                     Metasploit discovery and RPC configuration
  kamkatz msf index --path DIR           index module metadata statically
  kamkatz msf search --vendor hikvision  search the local module catalogue
  kamkatz msf map --asset <id>           modules justified by one asset's evidence
  kamkatz msf check <module> --target <id>   run module.check only (never executes)
  kamkatz msf run <module> --target <id> --confirm-impact --scope FILE
                                          separate intrusive run, explicitly approved
  kamkatz integrations doctor            diagnose optional external tools
  kamkatz doctor                        platform support, runtime deps and tools
  kamkatz templates import DIR          import Nuclei YAML metadata (never executes)
  kamkatz templates validate [DIR]      validate native template grammar (never executes)
  kamkatz nse index --path DIR          index NSE metadata (never runs Lua)
  kamkatz poc import ./local-poc-repo   import PoC metadata and trust-classify (never executes)
  kamkatz poc list --status review-required  list imported artifacts
  kamkatz poc execute-preview <id>      show the sandbox policy preview (never runs)
  kamkatz firmware inspect FILE         hash and identify a firmware image (offline)
  kamkatz firmware analyze FILE         static workspace: extraction, rootfs, ELF, SBOM
  kamkatz firmware tools                optional firmware tool availability
  kamkatz firmware report ANALYSIS_ID   re-print a stored firmware analysis
  kamkatz inventory diff A B            what changed between two run reports
  kamkatz inventory history <asset>     one asset's timeline and lifecycle
  kamkatz report diff A B               deterministic run diff (markdown)
  kamkatz report list                   list immutable run records
  kamkatz report show <run-id>          show one run record
  kamkatz report export <run-id> --format json,md,csv,html
  kamkatz evidence list [--run ID]      list stored evidence artifacts
  kamkatz evidence show <evidence-id>   show one evidence record
  kamkatz evidence verify <evidence-id> verify stored evidence against its hash
  kamkatz suppress add <key> --reason TEXT --expires DAYS
  kamkatz suppress list [--active|--expired]
  kamkatz suppress remove <id>          delete one accepted-risk decision
  kamkatz export bundle --out FILE      export runs, assets, evidence, suppressions
  kamkatz import bundle FILE           verify (and optionally restore) a bundle
  kamkatz data list                    installed offline data packs
  kamkatz data validate DIR            validate a pack before installing it
  kamkatz data update DIR --offline    install/update a pack from a local bundle
  kamkatz data rollback PACK           restore the previous pack version
  kamkatz data sign DIR --key-id ID    sign a pack (key from env/file, never argv)
  kamkatz data verify DIR              verify a pack signature
  kamkatz release check                mechanical release checks and blockers
  kamkatz release notes                print the release notes
  kamkatz completion bash|zsh|fish      print a shell completion script
  kamkatz version                      version and runtime information
  kamkatz capture interfaces           bounded, scope-checked camera traffic capture
  kamkatz capture media FILE           reconstruct RTP media from a capture
  kamkatz traffic conversations FILE   offline capture analysis (protocols/streams/rtp/findings)
  kamkatz replay inspect FILE          replay a capture offline, semantically or in a lab
  kamkatz playback FILE                play a recorded media file
  kamkatz camera streams <asset>       live view; camera capabilities/controls/ptz
  kamkatz assets list|show             inventoried assets; assets traffic-history <asset>
  kamkatz scope validate|explain FILE  validate or explain a scope/policy file
  kamkatz targets expand|validate ...  expand or validate target specifications
  kamkatz plan 192.168.1.0/24           dry-run the scan plan (no network activity)
  kamkatz vuln list|search|show         browse the vulnerability knowledge base
"""

#: Where ``msf index`` writes its catalogue by default.
DEFAULT_MSF_CATALOGUE = Path(".kamkatz-msf") / "catalogue.json"
#: Where ``msf check``/``msf run`` append their audit records by default.
DEFAULT_MSF_AUDIT = Path(".kamkatz-msf") / "audit.jsonl"
#: Where ``templates import`` records Nuclei template metadata by default.
DEFAULT_NUCLEI_INDEX = Path(".kamkatz-templates") / "nuclei-index.json"
#: Where ``nse index`` records NSE script metadata by default.
DEFAULT_NSE_INDEX = Path(".kamkatz-nse") / "index.json"
#: Where ``poc import`` and the review commands keep artifact metadata by default.
DEFAULT_POC_STORE = Path(".kamkatz-poc")
#: Where ``poc execute-preview`` looks for artifact metadata by default (the store manifest).
DEFAULT_POC_MANIFEST = DEFAULT_POC_STORE / "artifacts.json"
#: Where the offline firmware workspace keeps analysis records and handoff metadata.
DEFAULT_FIRMWARE_STORE = Path(".kamkatz-firmware")

#: Sub-commands dispatched before the top-level parser.  The completion
#: generator (``kamkatz.app.completions``) reuses this list so the generated
#: shell scripts never drift from the CLI.
SUBCOMMANDS: tuple[str, ...] = (
    "scan",
    "assess",
    "discover",
    "inspect",
    "inventory",
    "profile",
    "checks",
    "protocols",
    "vendors",
    "firmware",
    "msf",
    "integrations",
    "templates",
    "nse",
    "poc",
    "report",
    "evidence",
    "suppress",
    "export",
    "import",
    "doctor",
    "data",
    "release",
    "completion",
    "version",
    "config",
    # KAMKATZ 2.0 families
    "camera",
    "capture",
    "traffic",
    "replay",
    "playback",
    "assets",
    "scope",
    "targets",
    "plan",
    "vuln",
)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kamkatz",
        description="Camera, NVR and DVR exploitation framework.",
        epilog=USAGE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("targets", nargs="*", help="IP, CIDR, 10.0.0.1-50 range, hostname or URL")
    p.add_argument("-f", "--file", dest="target_file", help="file with one target per line")
    p.add_argument("--version", action="version", version=f"kamkatz {__version__}")

    mode = p.add_argument_group("modes")
    mode.add_argument("--exploits", action="store_true", help="list the exploit catalogue")
    mode.add_argument("--vendors", action="store_true", help="list the fingerprint database")
    mode.add_argument("--adapters", action="store_true", help="list the vendor protocol adapters")
    mode.add_argument("--templates", action="store_true", help="list the template library")
    mode.add_argument("--checks", action="store_true", help="list the verification modules")
    mode.add_argument("--enrich-nvd", action="store_true",
                      help="enrich the --checks vulnerability catalogue from NVD (network, opt-in)")
    mode.add_argument("--enrich-kev", action="store_true",
                      help="enrich the --checks vulnerability catalogue from CISA KEV (network, opt-in)")
    mode.add_argument("--expand", action="store_true", help="expand targets without scanning")

    disc = p.add_argument_group("discovery")
    disc.add_argument("--profile", choices=sorted(PORT_PROFILES), default="quick",
                      help="port profile: quick (10), standard (131), full (202), wide (536)")
    disc.add_argument("-p", "--ports", help="explicit ports, e.g. 80,443,8000-8100")
    disc.add_argument("--shallow", action="store_true",
                      help="skip vendor path probing while fingerprinting (faster, rougher)")
    disc.add_argument("--screenshots", action="store_true",
                      help="capture the web interface of every device found")
    disc.add_argument("--screenshot-timeout", type=float, default=12.0, metavar="SEC",
                      help="per-page screenshot timeout (default 12)")
    disc.add_argument("--geoip", action="store_true",
                      help="geolocation / ASN lookup for public targets")
    disc.add_argument("--geoip-url", default="", metavar="URL",
                      help="geolocation provider URL template containing {ip}")

    test = p.add_argument_group("exploitation")
    test.add_argument("--exploit", action="store_true",
                      help="allow state-changing verification (command execution, file writes)")
    test.add_argument("--only", default="", metavar="IDS",
                      help="comma-separated exploit ids to run exclusively")
    test.add_argument("--skip", default="", metavar="IDS", help="comma-separated exploit ids to skip")
    test.add_argument("--no-checks", action="store_true", help="skip the built-in exploit checks")
    test.add_argument("--no-templates", action="store_true", help="skip the template stage")
    test.add_argument(
        "--creds", "--credentials", action="store_true", default=False, dest="creds",
        help="enable default-credential testing (disabled by default)",
    )
    test.add_argument("--no-creds", action="store_false", default=False, dest="creds",
                      help="disable default-credential testing (default: off; kept for compatibility)")
    test.add_argument("--no-streams", action="store_true", help="skip media discovery")
    test.add_argument("--snmp-community", action="append", default=[], metavar="COMMUNITY",
                      help="SNMP community string for read-only device inventory (repeatable)")
    test.add_argument("--no-logins", action="store_true", help="skip login-surface enumeration")
    test.add_argument("--no-onvif", action="store_true", help="skip ONVIF probing")
    test.add_argument("--onvif", action="store_true", default=False, dest="onvif",
                      help="force ONVIF probing (overrides --no-onvif)")
    test.add_argument("--cred-attempts", type=int, default=8, metavar="N",
                      help="credential pairs per surface (default 8, keeps under lockout)")
    test.add_argument("--cred-delay", type=float, default=0.3, metavar="SEC",
                      help="delay between credential attempts (default 0.3)")
    test.add_argument("--template-dir", action="append", default=[], metavar="DIR",
                      help="load extra templates from this directory (repeatable)")

    perf = p.add_argument_group("pacing")
    perf.add_argument("-c", "--concurrency", type=int, default=300, help="socket concurrency")
    perf.add_argument("--hosts-at-once", type=int, default=16, help="hosts assessed in parallel")
    perf.add_argument("-t", "--timeout", type=float, default=4.0, help="read timeout (default 4s)")
    perf.add_argument("--connect-timeout", type=float, default=2.0, help="connect timeout")
    perf.add_argument("--rate-delay", type=float, default=0.0,
                      help="delay between requests per host, for fragile devices")
    perf.add_argument("--retries", type=int, default=0, help="HTTP retries (default 0)")
    perf.add_argument("--proxy", help="HTTP proxy, e.g. http://127.0.0.1:8080")

    out = p.add_argument_group("output")
    out.add_argument("-o", "--out", default="kamkatz-out", help="report directory")
    out.add_argument("--format", default="json,md,html",
                     help="report formats: json,csv,md,html (default json,md,html)")
    out.add_argument("--min-severity", default="info", choices=[s.value for s in Severity],
                     help="drop findings below this severity")
    out.add_argument("--label", default="", metavar="TEXT", help="label for this run")
    out.add_argument("--operator", default="", help="operator name for the report")
    out.add_argument("-q", "--quiet", action="store_true", help="only print the summary")
    out.add_argument("--no-banner", action="store_true", help="suppress the banner")
    out.add_argument(
        "--profile-resources", action="store_true", dest="profile_resources",
        help="record RSS/file-descriptor/task samples during the scan "
             "(writes resource-profile.json to the report directory)",
    )

    scp = p.add_argument_group("scope / safety")
    scp.add_argument(
        "--scope", metavar="FILE", help="YAML scope file enforcing targets, ports and action classes"
    )
    scp.add_argument(
        "--config", metavar="FILE",
        help="operator configuration file providing defaults (default: ./kamkatz.toml)",
    )
    scp.add_argument(
        "--dry-run", action="store_true",
        help="validate scope and targets, print the plan, no network activity",
    )

    p.add_argument("--vendor", default="", help="filter --exploits by vendor")
    p.add_argument("--cve", default="", help="filter --exploits by CVE")
    p.add_argument("--details", action="store_true", help="include descriptions in --exploits")
    p.add_argument("--tui", action="store_true", help="launch the minimal keyboard-first TUI")
    return p


def _add_inventory_asset_commands(sub: argparse._SubParsersAction) -> None:
    """Register ``list`` and ``show`` (shared by ``inventory`` and ``assets``)."""
    inv_list = sub.add_parser("list", help="list inventoried assets")
    inv_list.add_argument("--dry-run", action="store_true", help="no filesystem writes")
    inv_show = sub.add_parser("show", help="show one inventoried asset")
    inv_show.add_argument("asset_id", help="asset id to show")
    inv_show.add_argument("--dry-run", action="store_true", help="no filesystem reads")


def _build_inventory_parser() -> argparse.ArgumentParser:
    """Dedicated parser for the ``inventory`` command (it has list/show sub-commands)."""
    p = argparse.ArgumentParser(prog="kamkatz inventory", add_help=True)
    p.add_argument("--dir", default=".kamkatz-inventory", help="inventory directory")
    sub = p.add_subparsers(dest="inventory_command")
    _add_inventory_asset_commands(sub)
    inv_diff = sub.add_parser("diff", help="diff two run report documents")
    inv_diff.add_argument("run_a", help="first run report file or run directory")
    inv_diff.add_argument("run_b", help="second run report file or run directory")
    inv_diff.add_argument("--json", action="store_true", help="machine-readable diff")
    inv_diff.add_argument("--markdown", action="store_true", help="render the diff as Markdown")
    inv_diff.add_argument(
        "--record", action="store_true", help="append both runs to the asset history"
    )
    inv_diff.add_argument(
        "--history", default=str(DEFAULT_HISTORY_PATH), help="asset history file"
    )
    inv_history = sub.add_parser("history", help="show one asset's history timeline")
    inv_history.add_argument("asset_id", help="asset id (host) to show")
    inv_history.add_argument(
        "--history", default=str(DEFAULT_HISTORY_PATH), help="asset history file"
    )
    inv_history.add_argument("--json", action="store_true", help="machine-readable timeline")
    return p


def _build_report_parser() -> argparse.ArgumentParser:
    """Dedicated parser for the ``report`` command.

    Phase 11a owns ``report list/show/export``; Phase 11b adds ``diff`` to the
    same parser so both extend one command instead of racing on the CLI.
    """
    from .storage.database import DEFAULT_RUN_STORE

    p = argparse.ArgumentParser(prog="kamkatz report", add_help=True)
    sub = p.add_subparsers(dest="report_command")
    diff = sub.add_parser("diff", help="diff two run report documents")
    diff.add_argument("run_a", help="first run report file or run directory")
    diff.add_argument("run_b", help="second run report file or run directory")
    diff.add_argument("--json", action="store_true", help="machine-readable diff")

    listing = sub.add_parser("list", help="list immutable run records")
    listing.add_argument(
        "--dir", default=str(DEFAULT_RUN_STORE), help=f"run store (default {DEFAULT_RUN_STORE})"
    )
    listing.add_argument("--json", action="store_true", help="machine-readable output")

    show = sub.add_parser("show", help="show one immutable run record")
    show.add_argument("run_id", help="run id")
    show.add_argument(
        "--dir", default=str(DEFAULT_RUN_STORE), help=f"run store (default {DEFAULT_RUN_STORE})"
    )

    export = sub.add_parser("export", help="export a run report")
    export.add_argument("run_id", help="run id")
    export.add_argument(
        "--format", default="json,md", help="comma-separated formats: json,md,csv,html"
    )
    export.add_argument("-o", "--out", default=".kamkatz-reports", help="output directory")
    export.add_argument(
        "--dir", default=str(DEFAULT_RUN_STORE), help=f"run store (default {DEFAULT_RUN_STORE})"
    )
    return p


def _build_evidence_parser() -> argparse.ArgumentParser:
    """Dedicated parser for inspecting and verifying stored evidence."""
    from .evidence.storage import DEFAULT_EVIDENCE_ROOT

    p = argparse.ArgumentParser(prog="kamkatz evidence", add_help=True)
    sub = p.add_subparsers(dest="evidence_command")
    listing = sub.add_parser("list", help="list stored evidence artifacts")
    listing.add_argument(
        "--dir", default=str(DEFAULT_EVIDENCE_ROOT),
        help=f"evidence store (default {DEFAULT_EVIDENCE_ROOT})",
    )
    listing.add_argument("--run", default="", help="only artifacts from this run id")
    listing.add_argument("--json", action="store_true", help="machine-readable output")
    show = sub.add_parser("show", help="show one evidence record")
    show.add_argument("evidence_id")
    show.add_argument(
        "--dir", default=str(DEFAULT_EVIDENCE_ROOT),
        help=f"evidence store (default {DEFAULT_EVIDENCE_ROOT})",
    )
    verify = sub.add_parser("verify", help="verify an artifact against its SHA-256")
    verify.add_argument("evidence_id")
    verify.add_argument(
        "--dir", default=str(DEFAULT_EVIDENCE_ROOT),
        help=f"evidence store (default {DEFAULT_EVIDENCE_ROOT})",
    )
    return p


def _build_suppress_parser() -> argparse.ArgumentParser:
    """Dedicated parser for accepted-risk suppression management."""
    p = argparse.ArgumentParser(prog="kamkatz suppress", add_help=True)
    p.add_argument(
        "--registry", default=str(DEFAULT_SUPPRESSION_PATH), help="suppression registry file"
    )
    sub = p.add_subparsers(dest="suppress_command")
    add = sub.add_parser("add", help="accept the risk of one finding key")
    add.add_argument("finding_key", help="host/port/cve/source")
    add.add_argument("--reason", required=True, help="why the risk is accepted")
    add.add_argument(
        "--expires", type=int, required=True, metavar="DAYS",
        help="expire after DAYS days",
    )
    add.add_argument(
        "--operator", default="", help="who accepted the risk (default: current user)"
    )
    add.add_argument("--scope", default="", dest="scope_id", help="engagement scope id")
    add.add_argument(
        "--not-accepted-risk", action="store_true",
        help="mark as suppressed/false-positive instead of accepted-risk",
    )
    listing = sub.add_parser("list", help="list suppressions")
    group = listing.add_mutually_exclusive_group()
    group.add_argument("--active", action="store_true", help="only entries still in effect")
    group.add_argument("--expired", action="store_true", help="only expired entries")
    listing.add_argument("--json", action="store_true", help="machine-readable output")
    remove = sub.add_parser("remove", help="delete one suppression by id")
    remove.add_argument("suppression_id")
    return p


def _build_export_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``export`` (currently only ``bundle``)."""
    p = argparse.ArgumentParser(prog="kamkatz export", add_help=True)
    sub = p.add_subparsers(dest="export_command")
    bundle = sub.add_parser("bundle", help="export runs, assets, evidence and suppressions")
    bundle.add_argument("--out", required=True, help="bundle file to write")
    bundle.add_argument(
        "--run", action="append", default=[], dest="runs",
        help="run report file or directory (repeatable)",
    )
    bundle.add_argument(
        "--inventory", default=".kamkatz-inventory", help="asset inventory directory"
    )
    bundle.add_argument(
        "--suppressions", default=str(DEFAULT_SUPPRESSION_PATH),
        help="suppression registry file",
    )
    bundle.add_argument("--evidence", default="", help="evidence manifest JSON file")
    bundle.add_argument(
        "--schema-version", type=int, default=DEFAULT_BUNDLE_VERSION,
        help=f"bundle schema version (default {DEFAULT_BUNDLE_VERSION})",
    )
    return p


def _build_import_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``import`` (currently only ``bundle``)."""
    p = argparse.ArgumentParser(prog="kamkatz import", add_help=True)
    sub = p.add_subparsers(dest="import_command")
    bundle = sub.add_parser("bundle", help="verify (and optionally restore) an engagement bundle")
    bundle.add_argument("file", help="bundle file to import")
    bundle.add_argument(
        "--to-version", type=int, default=None,
        help="migrate every document to this schema version",
    )
    bundle.add_argument("--out", default="", help="materialize the bundle into this directory")
    bundle.add_argument("--json", action="store_true", help="machine-readable summary")
    return p


def _build_vendors_parser() -> argparse.ArgumentParser:
    """Dedicated parser for the ``vendors`` command (list / show / coverage / validate)."""
    p = argparse.ArgumentParser(prog="kamkatz vendors", add_help=True)
    sub = p.add_subparsers(dest="vendors_command")
    sub.add_parser("list", help="list vendor/OEM profile documents")
    show = sub.add_parser("show", help="show one vendor/OEM profile document")
    show.add_argument("profile_id", help="profile id, canonical name or alias")
    coverage = sub.add_parser("coverage", help="print the tested-model/firmware coverage matrix")
    coverage.add_argument(
        "--matrix", action="store_true", help="print the cross-vendor coverage matrix"
    )
    coverage.add_argument(
        "--json", action="store_true", help="print the coverage matrix and summary as JSON"
    )
    validate = sub.add_parser("validate", help="validate a vendor/OEM profile YAML file")
    validate.add_argument("file", help="path to a profile YAML file")
    return p


def _build_msf_parser() -> argparse.ArgumentParser:
    """Dedicated parser for the ``msf`` command (status / index / search / info)."""
    p = argparse.ArgumentParser(
        prog="kamkatz msf",
        add_help=True,
        description="Metasploit module catalogue. Modules are indexed statically and never executed.",
    )
    sub = p.add_subparsers(dest="msf_command")

    status = sub.add_parser("status", help="locate the Metasploit installation and RPC configuration")
    status.add_argument("--path", default=None, help="explicit Metasploit Framework root")
    status.add_argument("--rpc-url", default="", help="configured RPC endpoint URL (never the token)")

    index = sub.add_parser("index", help="statically index auxiliary/exploit metadata (never runs Ruby)")
    index.add_argument("--path", default=None, help="explicit Metasploit Framework root")
    index.add_argument("--catalogue", default=str(DEFAULT_MSF_CATALOGUE),
                       help=f"catalogue output file (default {DEFAULT_MSF_CATALOGUE})")
    index.add_argument("--min-relevance", type=float, default=0.0, metavar="SCORE",
                       help="drop modules below this camera relevance score (0-1)")
    index.add_argument("--force", action="store_true",
                       help="re-index even when the framework version and module tree are unchanged")

    search = sub.add_parser("search", help="search the local module catalogue")
    search.add_argument("--catalogue", default=str(DEFAULT_MSF_CATALOGUE),
                        help=f"catalogue file (default {DEFAULT_MSF_CATALOGUE})")
    search.add_argument("--vendor", default=None, help="vendor or product keyword, e.g. hikvision")
    search.add_argument("--cve", default=None, help="CVE reference, with or without the CVE- prefix")
    search.add_argument("--protocol", default=None, help="protocol keyword, e.g. rtsp, onvif, dvrip")
    search.add_argument("--service", default=None, help="service keyword, e.g. http, telnet")
    search.add_argument("--port", type=int, default=None, help="target port")
    search.add_argument("--platform", default=None, help="module platform, e.g. linux, windows")
    search.add_argument("--rank", default=None, help="module rank, e.g. excellent, good")
    search.add_argument("--check-supported", dest="check_supported", action="store_true", default=None,
                        help="only modules with a textual check method")
    search.add_argument("--no-check", dest="check_supported", action="store_false",
                        help="only modules without a check method")
    search.add_argument("--type", dest="module_type", choices=["auxiliary", "exploit"],
                        help="module type")
    search.add_argument("--text", default=None, help="free-text match")
    search.add_argument("--limit", type=int, default=50, help="maximum rows to print (default 50)")
    search.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")

    info = sub.add_parser("info", help="show one indexed module")
    info.add_argument("module", help="module path, path suffix or substring")
    info.add_argument("--catalogue", default=str(DEFAULT_MSF_CATALOGUE),
                      help=f"catalogue file (default {DEFAULT_MSF_CATALOGUE})")
    info.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")

    mapping = sub.add_parser("map", help="show modules justified by one asset's evidence")
    mapping.add_argument("--asset", required=True, help="asset id (or host) from the inventory")
    mapping.add_argument("--inventory-dir", default=".kamkatz-inventory",
                         help="asset inventory directory")
    mapping.add_argument("--catalogue", default=str(DEFAULT_MSF_CATALOGUE),
                         help=f"catalogue file (default {DEFAULT_MSF_CATALOGUE})")
    mapping.add_argument("--all", action="store_true", help="include not-applicable modules")
    mapping.add_argument("--json", action="store_true", dest="as_json",
                         help="machine-readable output")

    check = sub.add_parser("check", help="run module.check against one asset (never executes)")
    check.add_argument("module", help="full module path, e.g. auxiliary/scanner/http/...")
    check.add_argument("--target", required=True, help="asset id (or host) from the inventory")
    check.add_argument("--inventory-dir", default=".kamkatz-inventory",
                       help="asset inventory directory")
    check.add_argument("--catalogue", default=str(DEFAULT_MSF_CATALOGUE),
                       help=f"catalogue file (default {DEFAULT_MSF_CATALOGUE})")
    check.add_argument("--option", action="append", default=[], metavar="KEY=VALUE",
                       help="module option (repeatable)")
    _add_msf_rpc_arguments(check)

    run = sub.add_parser("run", help="intrusive module run (separate, explicitly approved)")
    run.add_argument("module", help="full module path, e.g. auxiliary/admin/...")
    run.add_argument("--target", required=True, help="asset id (or host) from the inventory")
    run.add_argument("--inventory-dir", default=".kamkatz-inventory",
                     help="asset inventory directory")
    run.add_argument("--catalogue", default=str(DEFAULT_MSF_CATALOGUE),
                     help=f"catalogue file (default {DEFAULT_MSF_CATALOGUE})")
    run.add_argument("--option", action="append", default=[], metavar="KEY=VALUE",
                     help="module option (repeatable)")
    run.add_argument("--confirm-impact", action="store_true",
                     help="first explicit approval flag; an interactive second confirmation follows")
    run.add_argument("--dry-run", action="store_true",
                     help="show the impact preview and stop before execution")
    _add_msf_rpc_arguments(run)
    return p


def _add_msf_rpc_arguments(sub: argparse.ArgumentParser) -> None:
    """RPC connection flags shared by ``msf check`` and ``msf run``.

    The token itself is never accepted here: only a reference to a secret file
    or an OS-keychain credential.
    """
    sub.add_argument("--scope", default="", help="scope YAML to enforce authorization")
    sub.add_argument("--rpc-host", default="127.0.0.1", help="RPC host (loopback by default)")
    sub.add_argument("--rpc-port", type=int, default=55553, help="RPC port (default 55553)")
    sub.add_argument("--rpc-tls", action="store_true", help="use authenticated TLS")
    sub.add_argument("--allow-remote-rpc", action="store_true",
                     help="explicitly permit a non-loopback RPC endpoint (TLS required)")
    sub.add_argument("--rpc-secret-file", default="",
                     help="0600 file holding the RPC token")
    sub.add_argument("--rpc-credential", default="", metavar="REF",
                     help="OS-keychain credential reference id for the RPC token")
    sub.add_argument("--operator", default="", help="operator name recorded in the audit log")
    sub.add_argument("--run-id", default="", help="run id for the audit log (generated when empty)")
    sub.add_argument("--audit-log", default=str(DEFAULT_MSF_AUDIT),
                     help=f"append-only audit log (default {DEFAULT_MSF_AUDIT})")


def _build_integrations_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``integrations`` (list / doctor)."""
    p = argparse.ArgumentParser(prog="kamkatz integrations", add_help=True)
    sub = p.add_subparsers(dest="integrations_command")
    sub.add_parser("list", help="list known integrations and their availability")
    doctor = sub.add_parser("doctor", help="diagnose integration problems")
    doctor.add_argument("--path", default=None, help="explicit Metasploit Framework root")
    doctor.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    return p


def _build_templates_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``templates`` (Nuclei import / translate)."""
    p = argparse.ArgumentParser(
        prog="kamkatz templates",
        add_help=True,
        description="Import Nuclei YAML templates as metadata. Nothing is executed.",
    )
    sub = p.add_subparsers(dest="templates_command")

    imp = sub.add_parser("import", help="parse a Nuclei template file/directory (never executes)")
    imp.add_argument("path", help="template file or directory to import")
    imp.add_argument("--index", default=str(DEFAULT_NUCLEI_INDEX),
                     help=f"metadata index output file (default {DEFAULT_NUCLEI_INDEX})")
    imp.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")

    tr = sub.add_parser("translate", help="translate one imported template to the native grammar")
    tr.add_argument("template_id", help="template id recorded by ``templates import``")
    tr.add_argument("--index", default=str(DEFAULT_NUCLEI_INDEX),
                    help=f"metadata index file (default {DEFAULT_NUCLEI_INDEX})")
    tr.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")

    val = sub.add_parser("validate", help="validate native KAMKATZ YAML templates (data only)")
    val.add_argument("path", nargs="?", default="",
                     help="template file or directory (default: the bundled library)")
    val.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    return p


def _build_nse_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``nse`` (metadata index / list)."""
    p = argparse.ArgumentParser(
        prog="kamkatz nse",
        add_help=True,
        description="Index Nmap NSE script metadata. Lua is never executed and Nmap is never invoked.",
    )
    sub = p.add_subparsers(dest="nse_command")

    idx = sub.add_parser("index", help="index NSE metadata from Lua headers (never runs Lua)")
    idx.add_argument("--path", required=True, help="NSE script file or scripts directory")
    idx.add_argument("--index", default=str(DEFAULT_NSE_INDEX),
                     help=f"metadata index output file (default {DEFAULT_NSE_INDEX})")
    idx.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")

    lst = sub.add_parser("list", help="list indexed NSE scripts")
    lst.add_argument("--index", default=str(DEFAULT_NSE_INDEX),
                     help=f"metadata index file (default {DEFAULT_NSE_INDEX})")
    lst.add_argument("--category", default="",
                     help="only scripts approved for this profile (safe, default, vuln)")
    lst.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    return p


def _build_poc_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``poc`` (import/review plus the execution preview)."""
    p = argparse.ArgumentParser(
        prog="kamkatz poc",
        add_help=True,
        description="PoC artifact ingestion and the declared execution policy.",
    )
    sub = p.add_subparsers(dest="poc_command")

    imp = sub.add_parser(
        "import", help="import a PoC file or repository as metadata (never executes)"
    )
    imp.add_argument("path", help="PoC file or repository directory")
    imp.add_argument("--store", default=str(DEFAULT_POC_STORE),
                     help=f"artifact store directory (default {DEFAULT_POC_STORE})")
    imp.add_argument("--revision", default="", help="commit/tag of the imported source")
    imp.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")

    lst = sub.add_parser("list", help="list stored artifacts")
    lst.add_argument("--status", default="",
                     help="trust status filter, e.g. review-required or untrusted-executable")
    lst.add_argument("--cve", default="", help="CVE substring filter")
    lst.add_argument("--vendor", default="", help="vendor/brand substring filter")
    lst.add_argument("--language", default="", help="language filter")
    lst.add_argument("--text", default="", help="free-text filter over the manifest")
    lst.add_argument("--store", default=str(DEFAULT_POC_STORE),
                     help=f"artifact store directory (default {DEFAULT_POC_STORE})")
    lst.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")

    ins = sub.add_parser("inspect", help="show one stored artifact")
    ins.add_argument("artifact_id", help="artifact id (a CVE or unique substring also resolves)")
    ins.add_argument("--store", default=str(DEFAULT_POC_STORE),
                     help=f"artifact store directory (default {DEFAULT_POC_STORE})")
    ins.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")

    val = sub.add_parser("validate", help="re-validate one stored artifact and its source file")
    val.add_argument("artifact_id", help="artifact id (a CVE or unique substring also resolves)")
    val.add_argument("--store", default=str(DEFAULT_POC_STORE),
                     help=f"artifact store directory (default {DEFAULT_POC_STORE})")
    val.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")

    preview = sub.add_parser(
        "execute-preview",
        help="show the sandboxed command a future executor would use (never runs)",
    )
    preview.add_argument("artifact_id", help="artifact id in the metadata manifest")
    preview.add_argument("--artifact", default="",
                         help=f"artifact metadata JSON (default {DEFAULT_POC_MANIFEST})")
    preview.add_argument("--store", default="",
                         help="artifact store directory (its artifacts.json is used when "
                              "--artifact is omitted)")
    preview.add_argument("--policy", default="",
                         help="execution policy JSON (default: the restrictive built-in policy)")
    return p


def _build_firmware_parser() -> argparse.ArgumentParser:
    """Dedicated parser for the offline ``firmware`` workspace.

    Firmware files are untrusted input: commands here never execute extracted
    content.  Emulation is delegated to an isolated, resource-limited external
    tool and is reported honestly when it cannot run.

    The static-inspection subcommands (inspect/analyze/tools/report) are owned
    by the firmware workspace modules and are registered alongside these.
    """
    from .firmware.emulation import FIRMAE_SUPPORTED_ARCHES

    p = argparse.ArgumentParser(
        prog="kamkatz firmware",
        add_help=True,
        description=(
            "Offline firmware analysis workspace. Firmware files are untrusted input "
            "and are never executed; emulation only runs through an isolated external tool."
        ),
    )
    sub = p.add_subparsers(dest="firmware_command")

    emulate = sub.add_parser(
        "emulate",
        help="emulate firmware with FirmAE (isolated, time and memory limited)",
    )
    emulate.add_argument("file", help="firmware image to emulate")
    emulate.add_argument(
        "--arch", default="",
        help=(
            "architecture (default: probe the image); FirmAE supports "
            + ", ".join(sorted(FIRMAE_SUPPORTED_ARCHES))
        ),
    )
    emulate.add_argument(
        "--out", default="",
        help=f"output directory (default {DEFAULT_FIRMWARE_STORE}/emulation/<name>)",
    )
    emulate.add_argument("--timeout", type=float, default=900.0, metavar="SEC",
                         help="wall-clock limit (default 900)")
    emulate.add_argument("--memory-mb", type=int, default=4096, metavar="MB",
                         help="address-space limit for the emulator process tree (default 4096)")
    emulate.add_argument("--json", action="store_true", dest="as_json",
                         help="machine-readable output")

    sec = sub.add_parser(
        "secrets",
        help="scan an analysis or rootfs for secrets and debug interfaces (redacted)",
    )
    sec.add_argument("target", help="analysis id in the firmware store, or a rootfs/file path")
    sec.add_argument("--store", default=str(DEFAULT_FIRMWARE_STORE),
                     help=f"firmware store directory (default {DEFAULT_FIRMWARE_STORE})")
    sec.add_argument("--show-hashes", action="store_true",
                     help="include each value's SHA-256 (values themselves stay redacted)")
    sec.add_argument("--json", action="store_true", dest="as_json",
                     help="machine-readable output")

    corr = sub.add_parser(
        "correlate",
        help="correlate a firmware analysis with one inventory asset (exact evidence only)",
    )
    corr.add_argument("analysis_id", help="analysis id in the firmware store")
    corr.add_argument("--asset", required=True, help="asset id in the inventory")
    corr.add_argument("--store", default=str(DEFAULT_FIRMWARE_STORE),
                      help=f"firmware store directory (default {DEFAULT_FIRMWARE_STORE})")
    corr.add_argument("--inventory", default=".kamkatz-inventory",
                      help="asset inventory directory (default .kamkatz-inventory)")
    corr.add_argument("--json", action="store_true", dest="as_json",
                      help="machine-readable output")

    hand = sub.add_parser(
        "handoff",
        help="print Ghidra handoff metadata (Ghidra is never invoked)",
    )
    hand.add_argument("analysis_id", help="analysis id in the firmware store, or a firmware file")
    hand.add_argument("--ghidra", action="store_true",
                      help="Ghidra handoff metadata (project path suggestion + sha256)")
    hand.add_argument("--store", default=str(DEFAULT_FIRMWARE_STORE),
                      help=f"firmware store directory (default {DEFAULT_FIRMWARE_STORE})")
    hand.add_argument("--out", default="",
                      help="base directory for the suggested Ghidra project path")
    hand.add_argument("--json", action="store_true", dest="as_json",
                      help="machine-readable output")

    insp = sub.add_parser(
        "inspect",
        help="hash and identify one firmware file (no extraction, no execution)",
    )
    insp.add_argument("file", help="firmware image to inspect")
    insp.add_argument("--source", default="", help="operator URL/path the image came from")
    insp.add_argument("--max-size", type=int, default=512, metavar="MB",
                      help="artifact size cap in MiB (default 512)")
    insp.add_argument("--json", action="store_true", dest="as_json",
                      help="machine-readable output")

    ana = sub.add_parser(
        "analyze",
        help="offline static workspace: extraction, rootfs, ELF and SBOM inspection",
    )
    ana.add_argument("file", help="firmware image to analyze")
    ana.add_argument("--out", default=str(DEFAULT_FIRMWARE_STORE),
                     help=f"firmware workspace directory (default {DEFAULT_FIRMWARE_STORE})")
    ana.add_argument("--source", default="", help="operator URL/path the image came from")
    ana.add_argument("--profile", default="offline",
                     help="analysis profile (only 'offline' is supported)")
    ana.add_argument("--no-extract", action="store_true",
                     help="hash and inventory only; skip binwalk extraction")
    ana.add_argument("--max-size", type=int, default=512, metavar="MB",
                     help="artifact size cap in MiB (default 512)")
    ana.add_argument("--json", action="store_true", dest="as_json",
                     help="machine-readable output")

    tools = sub.add_parser("tools", help="show availability of optional firmware tools")
    tools.add_argument("--json", action="store_true", dest="as_json",
                       help="machine-readable output")

    rep = sub.add_parser("report", help="re-print a stored firmware analysis")
    rep.add_argument("analysis_id", help="analysis id printed by 'firmware analyze'")
    rep.add_argument("--out", default=str(DEFAULT_FIRMWARE_STORE),
                     help=f"firmware workspace directory (default {DEFAULT_FIRMWARE_STORE})")
    rep.add_argument("--json", action="store_true", dest="as_json",
                     help="machine-readable output")
    return p


def _build_completion_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``completion`` (print a shell completion script)."""
    from .app.completions import SHELLS

    p = argparse.ArgumentParser(
        prog="kamkatz completion",
        add_help=True,
        description="Print a shell completion script generated from the argparse parsers.",
    )
    p.add_argument("shell", choices=SHELLS, help="shell to generate the completion script for")
    return p


def _build_data_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``data`` (offline data packs)."""
    from .app.data_packs import DEFAULT_PACK_STORE
    from .app.data_signing import DEFAULT_HMAC_ENV

    p = argparse.ArgumentParser(
        prog="kamkatz data",
        add_help=True,
        description=(
            "Offline data packs (vendor profiles, vulnerability catalog, templates). "
            "Nothing here downloads anything."
        ),
    )
    sub = p.add_subparsers(dest="data_command")

    def add_store(parser: argparse.ArgumentParser) -> None:
        parser.add_argument(
            "--store",
            default=str(DEFAULT_PACK_STORE),
            help=f"data pack store directory (default {DEFAULT_PACK_STORE})",
        )

    def add_key_source(
        parser: argparse.ArgumentParser, *, env_help: str = "environment variable holding the HMAC key"
    ) -> None:
        parser.add_argument(
            "--key-file",
            default=None,
            help="file containing the HMAC key (the key itself is never an argument)",
        )
        parser.add_argument(
            "--env",
            default=DEFAULT_HMAC_ENV,
            help=f"{env_help} (default {DEFAULT_HMAC_ENV})",
        )

    listing = sub.add_parser("list", help="list installed data packs")
    add_store(listing)
    listing.add_argument("--json", action="store_true", dest="as_json",
                         help="machine-readable output")

    validate = sub.add_parser("validate", help="validate a local data pack directory")
    validate.add_argument("path", help="data pack directory containing manifest.yaml")
    validate.add_argument("--json", action="store_true", dest="as_json",
                          help="machine-readable output")

    update = sub.add_parser("update", help="install or update a pack from a local bundle")
    update.add_argument("path", help="data pack directory containing manifest.yaml")
    update.add_argument("--offline", action="store_true",
                        help="declare offline operation (updates never use the network)")
    update.add_argument("--require-signed", action="store_true",
                        help="refuse a bundle whose HMAC signature does not verify")
    add_key_source(update)
    add_store(update)
    update.add_argument("--json", action="store_true", dest="as_json",
                        help="machine-readable output")

    rollback = sub.add_parser("rollback", help="restore the previous installed pack version")
    rollback.add_argument("pack_id", help="data pack id")
    add_store(rollback)
    rollback.add_argument("--json", action="store_true", dest="as_json",
                          help="machine-readable output")

    sign = sub.add_parser("sign", help="sign a data pack with a shared HMAC key")
    sign.add_argument("path", help="data pack directory containing manifest.yaml")
    sign.add_argument("--key-id", required=True, help="operator-facing name of the key (not the key)")
    add_key_source(sign)
    sign.add_argument("--json", action="store_true", dest="as_json",
                      help="machine-readable output")

    verify = sub.add_parser("verify", help="verify a data pack signature")
    verify.add_argument("path", help="signed data pack directory")
    add_key_source(verify)
    verify.add_argument("--json", action="store_true", dest="as_json",
                        help="machine-readable output")
    return p


def _build_release_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``release`` (readiness checks and notes)."""
    p = argparse.ArgumentParser(
        prog="kamkatz release",
        add_help=True,
        description=(
            "Release discipline: run the mechanical readiness checks or print the "
            "release notes. A release is never claimed automatically."
        ),
    )
    sub = p.add_subparsers(dest="release_command")

    check = sub.add_parser("check", help="run the mechanical release checks")
    check.add_argument("--root", default=None, help="repository root (default: this checkout)")
    check.add_argument("--json", action="store_true", dest="as_json",
                       help="machine-readable output")

    notes = sub.add_parser("notes", help="print the release notes")
    notes.add_argument(
        "--path", default="RELEASE_NOTES.md", help="release notes file (default RELEASE_NOTES.md)"
    )
    return p


def _build_version_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``version`` (version plus runtime information)."""
    p = argparse.ArgumentParser(
        prog="kamkatz version",
        add_help=True,
        description="Print the KAMKATZ version and the runtime it is running on.",
    )
    p.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    return p


def _build_doctor_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``doctor`` (platform support plus tool diagnostics)."""
    p = argparse.ArgumentParser(
        prog="kamkatz doctor",
        add_help=True,
        description=(
            "Diagnose the platform, required runtime libraries and optional external tools."
        ),
    )
    p.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    return p


def _build_profile_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``profile`` (scan profiles and scope/policy files)."""
    p = argparse.ArgumentParser(
        prog="kamkatz profile",
        add_help=True,
        description="Inspect built-in scan profiles and validate scope/policy profile files.",
    )
    sub = p.add_subparsers(dest="profile_cmd")
    sub.add_parser("list", help="list port profiles and policy classes")
    show = sub.add_parser("show", help="show one port profile or policy class")
    show.add_argument("name")
    validate = sub.add_parser("validate", help="validate a scope/policy YAML file")
    validate.add_argument("file")
    explain = sub.add_parser("explain", help="explain what a scope/policy YAML file permits")
    explain.add_argument("file")
    return p


def _build_checks_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``checks`` (list, show, search, run)."""
    p = argparse.ArgumentParser(
        prog="kamkatz checks",
        add_help=True,
        description="Browse the verification modules and run one check through the scan engine.",
    )
    sub = p.add_subparsers(dest="checks_cmd")
    sub.add_parser("list", help="list every registered verification module")
    show = sub.add_parser("show", help="show one module and the exploits it proves")
    show.add_argument("check_id")
    search = sub.add_parser("search", help="search modules by id or description")
    search.add_argument("text")
    run = sub.add_parser("run", help="run one check against targets via the scan engine")
    run.add_argument("check_id")
    run.add_argument("targets", nargs="+")
    run.add_argument("--dry-run", action="store_true", help="print the plan without scanning")
    return p


def _build_protocols_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``protocols`` (adapters and protocol availability)."""
    p = argparse.ArgumentParser(
        prog="kamkatz protocols",
        add_help=True,
        description="Inspect the vendor protocol adapters and protocol tooling.",
    )
    sub = p.add_subparsers(dest="protocols_cmd")
    sub.add_parser("list", help="list vendor adapters and recon protocol modules")
    show = sub.add_parser("show", help="show one adapter contract")
    show.add_argument("protocol_id")
    sub.add_parser("doctor", help="check optional protocol tooling availability")
    return p


def _build_config_parser() -> argparse.ArgumentParser:
    """Dedicated parser for ``config`` (show, init, validate)."""
    p = argparse.ArgumentParser(
        prog="kamkatz config",
        add_help=True,
        description=(
            "Inspect, create and validate kamkatz.toml operator configuration. "
            "Configuration provides defaults only; explicit flags always win."
        ),
    )
    sub = p.add_subparsers(dest="config_cmd")
    show = sub.add_parser("show", help="show the effective configuration")
    show.add_argument("--file", help="configuration file (default: ./kamkatz.toml)")
    init = sub.add_parser("init", help="write a commented starter configuration")
    init.add_argument("--file", default="kamkatz.toml", help="destination (default: kamkatz.toml)")
    init.add_argument("--force", action="store_true", help="overwrite an existing file")
    validate = sub.add_parser("validate", help="validate a configuration file")
    validate.add_argument("file", nargs="?", default="kamkatz.toml")
    return p


# ------------------------------------------------------- KAMKATZ 2.0 families
def _subsystem_family(
    register: Callable[[argparse._SubParsersAction], argparse.ArgumentParser],
) -> tuple[argparse.ArgumentParser, argparse.ArgumentParser]:
    """Compose one subsystem command tree under a minimal ``kamkatz`` root.

    Subsystem CLI modules register themselves through
    ``add_parser(subparsers)`` and return their own parser.  This hosts that
    contract exactly, so the main CLI never duplicates their definitions.  The
    returned root only parses that one family; the family name stays in argv.
    """
    root = argparse.ArgumentParser(prog="kamkatz", add_help=False)
    sub = root.add_subparsers(dest="command")
    family_parser = register(sub)
    return root, family_parser


def _build_capture_parser() -> argparse.ArgumentParser:
    """``capture`` tree, extended with the reconstruction ``media`` sub-command."""
    from .network.capture.cli import add_parser as add_capture_parser
    from .network.reconstruction.cli import add_media_command

    root, capture_parser = _subsystem_family(add_capture_parser)
    add_media_command(capture_parser)
    return root


def _build_traffic_parser() -> argparse.ArgumentParser:
    from .network.analysis.cli import add_parser as add_traffic_parser

    return _subsystem_family(add_traffic_parser)[0]


def _build_replay_parser() -> argparse.ArgumentParser:
    from .network.replay.cli import add_parser as add_replay_parser

    return _subsystem_family(add_replay_parser)[0]


def _build_playback_parser() -> argparse.ArgumentParser:
    from .camera.media.cli import add_playback_parser

    return _subsystem_family(add_playback_parser)[0]


def _build_camera_parser() -> argparse.ArgumentParser:
    """One composed ``camera`` group: media (streams/view/snapshot) plus hardware."""
    from .camera.hardware.cli import add_hardware_commands
    from .camera.media.cli import add_media_commands

    p = argparse.ArgumentParser(
        prog="kamkatz camera",
        add_help=True,
        description="Live video playback, snapshots and camera hardware controls.",
    )
    sub = p.add_subparsers(dest="camera_command", metavar="COMMAND")
    add_media_commands(sub)
    add_hardware_commands(sub)
    return p


def _build_assets_parser() -> argparse.ArgumentParser:
    """``assets`` group: inventory list/show plus linked traffic history."""
    from .network.correlation.cli import add_traffic_history_commands

    p = argparse.ArgumentParser(
        prog="kamkatz assets",
        add_help=True,
        description="Browse inventoried assets and the traffic history linked to them.",
    )
    p.add_argument("--dir", default=".kamkatz-inventory", help="inventory directory")
    sub = p.add_subparsers(dest="assets_command", metavar="COMMAND")
    _add_inventory_asset_commands(sub)
    add_traffic_history_commands(sub)
    return p


def _build_scope_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kamkatz scope",
        add_help=True,
        description="Validate or explain a scope/policy YAML file.",
    )
    sub = p.add_subparsers(dest="scope_command", metavar="COMMAND")
    validate = sub.add_parser("validate", help="validate a scope/policy YAML file")
    validate.add_argument("file")
    explain = sub.add_parser("explain", help="explain what a scope/policy YAML file permits")
    explain.add_argument("file")
    return p


def _add_target_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "targets", nargs="*", help="IP, CIDR, 10.0.0.1-50 range, hostname or URL"
    )
    parser.add_argument(
        "-f", "--file", dest="target_file", help="file with one target per line"
    )


def _build_targets_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kamkatz targets",
        add_help=True,
        description="Expand or validate target specifications without scanning.",
    )
    sub = p.add_subparsers(dest="targets_command", metavar="COMMAND")
    expand = sub.add_parser("expand", help="print every host a target list expands to")
    _add_target_arguments(expand)
    validate = sub.add_parser("validate", help="check that a target list parses")
    _add_target_arguments(validate)
    return p


def _build_plan_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kamkatz plan",
        add_help=True,
        description=(
            "Dry-run the scan plan: scope and targets are validated and the plan is "
            "printed, with no network activity."
        ),
    )
    _add_target_arguments(p)
    p.add_argument(
        "--profile", choices=sorted(PORT_PROFILES), default=None, help="port profile to plan"
    )
    p.add_argument("--scope", metavar="FILE", default=None, help="scope YAML file")
    return p


def _add_vuln_filters(command: argparse.ArgumentParser) -> None:
    command.add_argument("--vendor", default=None, help="vendor keyword")
    command.add_argument("--cve", default=None, help="CVE reference")
    command.add_argument(
        "--severity", default=None, choices=[s.value for s in Severity], help="severity"
    )
    command.add_argument("--product", default=None, help="product or model pattern")
    command.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")


def _build_vuln_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kamkatz vuln",
        add_help=True,
        description="Browse the local vulnerability knowledge base (read-only).",
    )
    sub = p.add_subparsers(dest="vuln_command", metavar="COMMAND")
    listing = sub.add_parser("list", help="list every knowledge-base entry")
    _add_vuln_filters(listing)
    show = sub.add_parser("show", help="show one entry by id")
    show.add_argument("entry_id")
    show.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    search = sub.add_parser("search", help="search entries by text")
    search.add_argument("text")
    _add_vuln_filters(search)
    return p


# ------------------------------------------------------------------ listings
def cmd_vendors(console: Console) -> int:
    from rich.table import Table

    db = kb.vendor_db()
    table = Table(title=f"{len(db.vendors)} vendors in the fingerprint database",
                  title_justify="left")
    table.add_column("vendor")
    table.add_column("device types")
    table.add_column("rules", justify="right")
    table.add_column("aliases", overflow="fold")
    for v in db.vendors:
        table.add_row(v.name, ", ".join(v.device_types), str(len(v.rules)), ", ".join(v.aliases))
    console.print(table)
    console.print(
        "\n[bold]Embedded web stacks[/bold]: "
        + ", ".join(f"{s.name} ({', '.join(s.cves) or 'no cve'})" for s in db.stacks)
    )
    return 0


def _joined(value: Any) -> str:
    """Render a YAML list field as one table cell, never as ``None``."""
    if not value:
        return "-"
    if isinstance(value, (list, tuple)):
        return ", ".join(str(item) for item in value) or "-"
    return str(value)


def cmd_adapters(console: Console) -> int:
    """List the vendor protocol adapter contracts."""
    from rich.table import Table

    from .recon.adapters import all_adapters

    adapters = list(all_adapters().values())
    table = Table(
        title=f"{len(adapters)} vendor protocol adapters", title_justify="left"
    )
    table.add_column("adapter", overflow="fold")
    table.add_column("vendors", overflow="fold")
    table.add_column("transports", overflow="fold")
    table.add_column("roles", overflow="fold")
    table.add_column("safe ops", overflow="fold")
    table.add_column("auth ops", overflow="fold")
    table.add_column("intrusive", overflow="fold")
    for adapter in adapters:
        contract = adapter.contract()
        table.add_row(
            f"{contract['protocol_id']} v{contract['schema_version']}",
            _joined(contract["vendors"]),
            _joined(contract["transport_requirements"]),
            _joined(contract["device_roles"]),
            _joined(contract["safe_read_only_operations"]),
            _joined(contract["authenticated_operations"]),
            _joined(contract["intrusive_operations"]) + " [dim](disabled)[/dim]"
            if contract["intrusive_operations"]
            else "-",
        )
    console.print(table)
    console.print(
        "\n[dim]intrusive operations are declared for planning only and are never enabled[/dim]"
    )
    return 0


def cmd_vendor_profile_list(console: Console) -> int:
    from rich.table import Table

    profiles = load_vendor_profiles()
    table = Table(title=f"{len(profiles)} vendor profiles", title_justify="left")
    table.add_column("profile", overflow="fold")
    table.add_column("kind")
    table.add_column("name", overflow="fold")
    table.add_column("roles", overflow="fold")
    table.add_column("protocols", overflow="fold")
    table.add_column("status")
    for profile in sorted(profiles, key=lambda item: str(item.get("profile_id", ""))):
        names = profile.get("names") if isinstance(profile.get("names"), dict) else {}
        products = profile.get("products") if isinstance(profile.get("products"), dict) else {}
        protocols = profile.get("protocols") if isinstance(profile.get("protocols"), dict) else {}
        table.add_row(
            str(profile.get("profile_id", "")),
            str(profile.get("kind", "")),
            str(names.get("canonical", "")),
            _joined(products.get("device_roles")),
            _joined(protocols.get("supported_candidates")),
            str(profile.get("status", "")),
        )
    console.print(table)
    return 0


def cmd_vendor_coverage(console: Console, *, matrix: bool = False, as_json: bool = False) -> int:
    from rich.table import Table

    if matrix or as_json:
        from .app.coverage import build_coverage_matrix, coverage_summary, render_coverage_matrix

        rows = build_coverage_matrix()
        summary = coverage_summary(rows)
        if as_json:
            console.print(
                json.dumps(
                    {
                        "rows": [row.to_dict() for row in rows],
                        "summary": summary,
                        "physical_lab": summary["physical_lab"],
                    },
                    indent=2,
                ),
                markup=False,
                highlight=False,
            )
        else:
            console.print(render_coverage_matrix(rows), markup=False, highlight=False)
            console.print(
                f"\n[dim]{summary['measured']} measured, {summary['simulated']} simulated, "
                f"{summary['unmeasured']} unmeasured; "
                f"physical lab: {summary['physical_lab']['status']} "
                f"({summary['physical_lab']['reason']}); never complete coverage[/dim]"
            )
        return 0

    reports = generate_coverage_report()
    table = Table(title=f"{len(reports)} vendor coverage rows", title_justify="left")
    table.add_column("profile", overflow="fold")
    table.add_column("tested models", overflow="fold")
    table.add_column("tested firmware", overflow="fold")
    table.add_column("last verified")
    table.add_column("precision", justify="right")
    table.add_column("recall", justify="right")
    table.add_column("known limitations", overflow="fold")
    for report in reports:
        table.add_row(
            report.profile_id,
            ", ".join(report.tested_models) or "-",
            ", ".join(report.tested_firmware) or "-",
            report.last_verified or "-",
            "-" if report.precision is None else f"{report.precision:.2f}",
            "-" if report.recall is None else f"{report.recall:.2f}",
            "; ".join(report.known_limitations) or "-",
        )
    console.print(table)
    console.print("\n[dim]empty fields mean unmeasured, not complete coverage[/dim]")
    return 0


def cmd_vendor_profile_show(console: Console, profile_id: str) -> int:
    from .fingerprint.vendor import bundled_registry

    profile = bundled_registry().get(profile_id)
    if profile is None:
        console.print(f"[red]no vendor profile: {profile_id}[/red]")
        return 1
    console.print(json.dumps(profile.to_dict(), indent=2), markup=False, highlight=False)
    return 0


def cmd_vendor_profile_validate(console: Console, path: str) -> int:
    from .fingerprint.vendor import validate_profile_file

    errors = validate_profile_file(path)
    if errors:
        console.print(f"[red]{path}: {len(errors)} problem(s)[/red]")
        for error in errors:
            console.print(f"  - {error}", markup=False)
        return 1
    console.print(f"[green]{path}: valid vendor profile[/green]")
    return 0


def cmd_vendor_profiles(console: Console, args: argparse.Namespace) -> int:
    if args.vendors_command == "list":
        return cmd_vendor_profile_list(console)
    if args.vendors_command == "show":
        return cmd_vendor_profile_show(console, args.profile_id)
    if args.vendors_command == "coverage":
        return cmd_vendor_coverage(console, matrix=args.matrix, as_json=args.json)
    if args.vendors_command == "validate":
        return cmd_vendor_profile_validate(console, args.file)
    console.print("[red]vendors subcommand required: list | show | coverage | validate[/red]")
    return 2


# ------------------------------------------------------------ external integrations
def _known_integrations(path: str | None = None) -> list[Any]:
    """Instantiate every integration KAMKATZ knows about."""
    from .integrations.metasploit import MetasploitIntegration

    return [MetasploitIntegration(path)]


def _load_msf_catalogue(console: Console, path: str) -> Any | None:
    """Load a saved module catalogue, explaining how to build it when missing."""
    from .integrations.metasploit import CatalogueError, ModuleCatalogue

    try:
        return ModuleCatalogue.load(path)
    except CatalogueError as exc:
        console.print(str(exc), style="red", markup=False)
        if not Path(path).is_file():
            console.print(
                f"[dim]run: kamkatz msf index --path /path/to/metasploit-framework "
                f"--catalogue {path}[/dim]"
            )
        return None


def cmd_msf_status(console: Console, args: argparse.Namespace) -> int:
    from rich.table import Table

    from .integrations.metasploit import MetasploitIntegration

    integration = MetasploitIntegration(args.path, rpc_url=args.rpc_url or None)
    status = integration.status()
    if not status.available:
        console.print("[red]Metasploit Framework not found[/red]")
        console.print(
            f"RPC endpoint: {status.rpc_endpoint or 'not configured'}", markup=False
        )
        console.print(integration.missing_tool_report(), markup=False)
        return 1

    table = Table(title="Metasploit Framework", title_justify="left")
    table.add_column("property")
    table.add_column("value", overflow="fold")
    table.add_row("root", status.location or "-")
    table.add_row("version", status.version or "unknown")
    table.add_row("source kind", status.source_kind or "unknown")
    install = integration.install
    if install is not None and install.modules_path is not None:
        table.add_row("modules", str(install.modules_path))
        table.add_row(
            "module trees",
            ", ".join(
                name
                for name in ("auxiliary", "exploit")
                if (install.modules_path / name).is_dir()
            )
            or "none",
        )
    table.add_row("RPC endpoint", status.rpc_endpoint or "not configured (optional)")
    console.print(table)
    console.print(
        "[dim]RPC tokens are never read, stored or displayed; "
        "module.check and module.execute are separate operations.[/dim]"
    )
    return 0


def cmd_msf_index(console: Console, args: argparse.Namespace) -> int:
    from rich.table import Table

    from .integrations.metasploit import (
        CatalogueError,
        MetasploitIndexer,
        ModuleCatalogue,
        diff_indexes,
        discover_metasploit,
    )

    install = discover_metasploit(args.path)
    if install is None:
        console.print("[red]Metasploit Framework not found[/red]")
        console.print(
            "Install it or pass --path pointing at the directory containing "
            "modules/ and lib/msf/.",
            markup=False,
        )
        return 1
    if install.modules_path is None:
        console.print(f"[red]{install.root}: modules/ directory not found[/red]")
        return 1

    indexer = MetasploitIndexer(install, min_relevance=args.min_relevance)
    catalogue_path = Path(args.catalogue)
    previous = None
    if catalogue_path.is_file() and not args.force:
        try:
            previous = ModuleCatalogue.load(catalogue_path)
        except CatalogueError as exc:
            console.print(f"[yellow]ignoring previous catalogue: {exc}[/yellow]")
        if previous is not None and not indexer.needs_reindex(previous):
            console.print(
                f"catalogue up to date: [bold]{catalogue_path}[/bold] "
                f"(framework {install.version or 'unknown'}, no module changes)"
            )
            return 0

    index = indexer.index()
    catalogue = ModuleCatalogue.from_index(index)
    saved = catalogue.save(catalogue_path)
    camera_relevant = sum(1 for module in catalogue.modules if module.camera_relevant)
    check_supported = sum(1 for module in catalogue.modules if module.check_supported)

    table = Table(title="Metasploit module index", title_justify="left")
    table.add_column("property")
    table.add_column("value", overflow="fold")
    table.add_row("framework", install.version or "unknown")
    table.add_row("root", str(install.root))
    table.add_row("modules indexed", str(len(catalogue.modules)))
    table.add_row("camera-relevant", str(camera_relevant))
    table.add_row("check-supported", str(check_supported))
    table.add_row("catalogue", str(saved))
    console.print(table)
    if previous is not None:
        diff = diff_indexes(previous, catalogue)
        console.print(
            f"diff: [green]+{len(diff.added)}[/green] "
            f"[red]-{len(diff.removed)}[/red] "
            f"[yellow]~{len(diff.changed)}[/yellow] changed "
            f"({diff.unchanged} unchanged)"
        )
    console.print("[dim]modules were indexed from source text only; no Ruby was executed[/dim]")
    return 0


def cmd_msf_search(console: Console, args: argparse.Namespace) -> int:
    from rich.markup import escape
    from rich.table import Table

    catalogue = _load_msf_catalogue(console, args.catalogue)
    if catalogue is None:
        return 1
    results = catalogue.search(
        vendor=args.vendor,
        cve=args.cve,
        protocol=args.protocol,
        service=args.service,
        port=args.port,
        platform=args.platform,
        rank=args.rank,
        check_supported=args.check_supported,
        module_type=args.module_type,
        text=args.text,
    )
    shown = results[: max(0, args.limit)]
    if args.as_json:
        console.print(
            json.dumps([module.to_dict() for module in shown], indent=2), markup=False
        )
        return 0
    if not results:
        console.print("no matching modules in the catalogue")
        return 0
    table = Table(title=f"{len(results)} matching module(s)", title_justify="left")
    table.add_column("module", overflow="fold")
    table.add_column("type")
    table.add_column("rank")
    table.add_column("check")
    table.add_column("score", justify="right")
    table.add_column("cve", overflow="fold")
    for module in shown:
        table.add_row(
            escape(module.module_path),
            module.module_type,
            module.rank or "-",
            "yes" if module.check_supported else "-",
            f"{module.relevance_score:.2f}",
            ", ".join(module.cves) or "-",
        )
    console.print(table)
    if len(results) > len(shown):
        console.print(f"[dim]{len(results) - len(shown)} more; raise --limit[/dim]")
    return 0


def cmd_msf_info(console: Console, args: argparse.Namespace) -> int:
    from rich.markup import escape
    from rich.table import Table

    from .integrations.metasploit import ModuleNotFound, module_info

    catalogue = _load_msf_catalogue(console, args.catalogue)
    if catalogue is None:
        return 1
    try:
        info = module_info(args.module, catalogue)
    except ModuleNotFound as exc:
        console.print(str(exc), style="red", markup=False)
        return 1
    if args.as_json:
        console.print(json.dumps(info.to_dict(), indent=2), markup=False)
        return 0

    table = Table(title=info.module_path, title_justify="left")
    table.add_column("field")
    table.add_column("value", overflow="fold")
    table.add_row("name", escape(info.name))
    table.add_row("type", info.module_type)
    table.add_row("description", escape(info.description or "-"))
    table.add_row("authors", escape(", ".join(info.authors) or "-"))
    table.add_row("references", escape(", ".join(info.references) or "-"))
    table.add_row("disclosure", info.disclosure_date or "-")
    table.add_row("rank", info.rank or "-")
    table.add_row("platform", escape(", ".join(info.platforms) or "-"))
    table.add_row("arch", escape(", ".join(info.arch) or "-"))
    table.add_row("targets", escape(", ".join(info.targets) or "-"))
    table.add_row("check", "supported (textual)" if info.check_supported else "not found")
    table.add_row("sha256", info.sha256 or "-")
    table.add_row("relevance", f"{info.relevance_score:.2f}")
    console.print(table)
    if info.default_options or info.required_options:
        options = Table(title="options", title_justify="left")
        options.add_column("option")
        options.add_column("required")
        options.add_column("default", overflow="fold")
        for name in sorted(set(info.default_options) | set(info.required_options)):
            options.add_row(
                escape(name),
                "yes" if name in info.required_options else "-",
                escape(info.default_options.get(name, "")),
            )
        console.print(options)
    console.print(
        "[dim]metadata is static: check support is textual, not a verified capability[/dim]"
    )
    return 0


# --------------------------------------------------- msf map / check / run gate
def _msf_asset(store: AssetStore, asset_id: str) -> dict[str, Any] | None:
    """Resolve an inventory asset by id, falling back to an exact host match."""
    data = store.get(asset_id)
    if data is not None:
        return {"asset_id": asset_id, **data}
    for item in store.list():
        if str(item.get("host", "")) == asset_id:
            return item
    return None


def _msf_asset_host(asset: dict[str, Any]) -> str:
    return str(asset.get("host") or asset.get("ip") or asset.get("address") or "").strip()


def _msf_module_spec(spec: str) -> tuple[str, str]:
    """Split ``<type>/<path>`` and refuse module types outside the catalogue."""
    value = (spec or "").strip().strip("/").removesuffix(".rb")
    parts = value.split("/")
    if len(parts) < 3:
        raise ValueError(f"module must look like auxiliary/<category>/<name>, got {spec!r}")
    module_type = parts[0].lower()
    if module_type not in ("auxiliary", "exploit"):
        raise ValueError("only auxiliary/ and exploit/ modules are supported")
    return module_type, "/".join([module_type, *parts[1:]])


def _msf_options(values: list[str]) -> dict[str, str]:
    options: dict[str, str] = {}
    for item in values:
        key, separator, value = item.partition("=")
        if not separator or not key.strip():
            raise ValueError(f"bad option {item!r}: expected KEY=VALUE")
        options[key.strip()] = value.strip()
    return options


def _msf_run_id(args: argparse.Namespace) -> str:
    from datetime import datetime, timezone
    from uuid import uuid4

    if args.run_id.strip():
        return args.run_id.strip()
    return f"msf-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}-{uuid4().hex[:8]}"


def _msf_rpc(args: argparse.Namespace) -> Any:
    """Build the RPC client; the token only ever comes from a reference."""
    from datetime import datetime, timezone

    from .credentials.references import CredentialReference, KeychainVault
    from .integrations.metasploit.rpc import MetasploitRPC

    credential = None
    vault = None
    if args.rpc_credential:
        credential = CredentialReference(
            reference_id=args.rpc_credential,
            type="keychain",
            scope_id="metasploit-rpc",
            label="Metasploit RPC token",
            created_at=datetime.now(timezone.utc),
        )
        vault = KeychainVault()
    return MetasploitRPC(
        host=args.rpc_host,
        port=args.rpc_port,
        tls=args.rpc_tls,
        allow_remote=args.allow_remote_rpc,
        secret_file=args.rpc_secret_file or None,
        credential=credential,
        vault=vault,
    )


def _msf_scope(
    console: Console, scope_file: str, target: str, action_class: Any
) -> ScopePolicy | None:
    """Load a scope, authorize one action and spend one request from it."""
    try:
        scope = load_scope(scope_file)
    except ScopeError as exc:
        console.print(f"[red]bad scope:[/red] {exc}")
        return None
    if scope.expired():
        console.print(f"[red]scope expired:[/red] {scope.scope_id}")
        return None
    policy = ScopePolicy(scope)
    decision = policy.authorize(target, action_class)
    if not decision.allowed:
        console.print(f"[red]scope denied:[/red] {decision.reason}")
        return None
    if not policy.consume(1):
        console.print("[red]scope request budget exhausted[/red]")
        return None
    return policy


def _msf_resolved_in_scope(
    target: str, policy: ScopePolicy, action_class: Any
) -> tuple[bool, str]:
    """Re-check every resolved address, not just the operator-typed name."""
    import socket

    try:
        infos = socket.getaddrinfo(target, None)
    except OSError as exc:
        return False, f"cannot resolve target {target!r}: {exc}"
    addresses = sorted({str(info[4][0]) for info in infos})
    if not addresses:
        return False, f"target {target!r} resolved to no address"
    for address in addresses:
        decision = policy.authorize(address, action_class)
        if not decision.allowed:
            return False, f"resolved address {address} is not authorized: {decision.reason}"
    return True, ""


def _msf_module_facts(catalogue: Any | None, module_path: str) -> Any | None:
    """Look up one indexed module's normalized facts, if the catalogue has it."""
    from .integrations.metasploit.mapping import module_facts

    if catalogue is None:
        return None
    getter = getattr(catalogue, "get", None)
    if callable(getter):
        module = getter(module_path)
        if module is not None:
            return module_facts(module)
    for entry in getattr(catalogue, "modules", catalogue):
        facts = module_facts(entry)
        if facts.path == module_path:
            return facts
    return None


def _msf_check_supported(info: dict[str, Any]) -> bool | None:
    value = info.get("check")
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"true", "yes", "1", "supported"}


def _msf_audit(
    console: Console,
    args: argparse.Namespace,
    *,
    run_id: str,
    module: str,
    module_hash: str,
    module_version: str,
    target: str,
    action: str,
    check_code: str = "",
    approval: dict[str, Any] | None = None,
    outcome: str = "",
) -> bool:
    from .integrations.metasploit.audit import MsfAuditError, MsfAuditLog, MsfAuditRecord

    record = MsfAuditRecord(
        run_id=run_id,
        module_path=module,
        module_hash=module_hash or "unknown",
        module_version=module_version or "unknown",
        target=target,
        operator=args.operator,
        action=action,
        check_code=check_code,
        approval=approval,
        outcome=outcome,
    )
    try:
        MsfAuditLog(args.audit_log).record(record)
    except MsfAuditError as exc:
        console.print(f"[red]audit log error:[/red] {exc}")
        return False
    return True


def _msf_print_impact_preview(
    console: Console, module: str, target: str, info: dict[str, Any], facts: Any
) -> None:
    from rich.markup import escape
    from rich.panel import Panel

    required = facts.required_options or tuple(info.get("required_options") or ())
    lines = [
        f"module: {module} ({facts.module_type})",
        f"rank: {facts.rank or 'unknown'}",
        f"target: {target}",
        f"module sha256: {facts.source_hash}",
        f"description: {info.get('description') or facts.description or '-'}",
        f"references: {', '.join(facts.references) or '-'}",
        f"targets: {', '.join(facts.targets) or '-'}",
        f"required options: {', '.join(required) or '-'}",
        "expected side effects: the module can change state on the target device",
        "timeout: bounded by the RPC poll budget; Ctrl+C cancels the client",
        "recovery: no automatic rollback; follow the module's cleanup and your rollback plan",
    ]
    console.print(
        Panel(
            "\n".join(escape(line) for line in lines),
            title="impact preview",
            border_style="yellow",
        )
    )


def cmd_msf_map(console: Console, args: argparse.Namespace) -> int:
    from rich.markup import escape
    from rich.table import Table

    from .integrations.metasploit.mapping import MappingState, map_modules_to_asset

    catalogue = _load_msf_catalogue(console, args.catalogue)
    if catalogue is None:
        return 1
    asset = _msf_asset(AssetStore(args.inventory_dir), args.asset)
    if asset is None:
        console.print(
            f"[red]asset not found in {args.inventory_dir}:[/red] {escape(args.asset)}"
        )
        return 1
    candidates = map_modules_to_asset(asset, catalogue)
    shown = (
        candidates
        if args.all
        else [c for c in candidates if c.state is not MappingState.NOT_APPLICABLE]
    )
    if args.as_json:
        console.print(
            json.dumps([candidate.to_dict() for candidate in shown], indent=2),
            markup=False,
        )
        return 0
    if not shown:
        console.print("no module is justified by this asset's evidence")
        return 0
    table = Table(
        title=f"{len(shown)} module candidate(s) for {args.asset}", title_justify="left"
    )
    table.add_column("state")
    table.add_column("module", overflow="fold")
    table.add_column("rationale", overflow="fold")
    table.add_column("credentials", overflow="fold")
    table.add_column("target constraints", overflow="fold")
    for candidate in shown:
        table.add_row(
            candidate.state.value,
            escape(candidate.module),
            escape("; ".join(candidate.rationale) or "-"),
            escape(", ".join(candidate.required_credentials) or "-"),
            escape(", ".join(candidate.target_constraints) or "-"),
        )
    console.print(table)
    console.print(
        "[dim]a candidate is not a vulnerability: only check-supported or verified "
        "rows carry module-level evidence[/dim]"
    )
    return 0


def cmd_msf_check(console: Console, args: argparse.Namespace) -> int:
    from rich.markup import escape

    from .integrations.metasploit.rpc import (
        MetasploitRPCError,
        prepare_target_options,
        validate_single_target,
    )
    from .scope.models import ActionClass

    try:
        module_type, module = _msf_module_spec(args.module)
        options = _msf_options(args.option)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2

    asset = _msf_asset(AssetStore(args.inventory_dir), args.target)
    if asset is None:
        console.print(f"[red]asset not found:[/red] {escape(args.target)}")
        return 1
    try:
        target = validate_single_target(_msf_asset_host(asset))
        effective = prepare_target_options(options, target)
    except MetasploitRPCError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2

    if args.scope and _msf_scope(console, args.scope, target, ActionClass.SAFE_READ_ONLY) is None:
        return 2

    catalogue = None
    if Path(args.catalogue).is_file():
        catalogue = _load_msf_catalogue(console, args.catalogue)
        if catalogue is None:
            return 1

    rpc = _msf_rpc(args)
    try:
        rpc.login()
        info = rpc.module_info(module_type, module)
    except MetasploitRPCError as exc:
        console.print(f"[red]RPC error:[/red] {exc}")
        return 2
    if _msf_check_supported(info) is False:
        console.print(f"[red]{escape(module)} does not declare a check method[/red]")
        return 2

    console.print(f"[bold]module.check[/bold] {escape(module)} -> [bold]{escape(target)}[/bold]")
    console.print(
        "options: "
        + escape(", ".join(f"{key}={value}" for key, value in sorted(effective.items()))),
        markup=True,
    )
    try:
        code = rpc.module_check(module_type, module, target, effective)
    except MetasploitRPCError as exc:
        console.print(f"[red]module.check failed:[/red] {exc}")
        return 2

    facts = _msf_module_facts(catalogue, module)
    run_id = _msf_run_id(args)
    if not _msf_audit(
        console,
        args,
        run_id=run_id,
        module=module,
        module_hash=facts.source_hash if facts is not None else "",
        module_version=rpc.framework_version,
        target=target,
        action="check",
        check_code=code.value,
        outcome=f"check:{code.value}",
    ):
        return 2
    console.print(
        f"check code: [bold]{code.value}[/bold]"
        + (f" - {escape(rpc.last_check_message)}" if rpc.last_check_message else "")
    )
    console.print(f"[dim]audit: {escape(str(args.audit_log))} (run {escape(run_id)})[/dim]")
    return 1 if code.value in {"vulnerable", "appears-vulnerable"} else 0


def cmd_msf_run(console: Console, args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from rich.markup import escape

    from .integrations.metasploit.rpc import (
        ExecutionApproval,
        MetasploitRPCError,
        prepare_target_options,
        validate_single_target,
    )
    from .scope.models import ActionClass

    if not args.confirm_impact:
        console.print(
            "[red]refusing to run:[/red] pass --confirm-impact after reviewing the impact preview"
        )
        return 2
    if not args.scope:
        console.print(
            "[red]refusing to run:[/red] --scope is required for target-level authorization"
        )
        return 2
    if not args.operator.strip():
        console.print("[red]refusing to run:[/red] --operator is required for the run record")
        return 2

    try:
        module_type, module = _msf_module_spec(args.module)
        options = _msf_options(args.option)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2
    if module_type == "exploit":
        console.print(
            "[red]exploit execution is disabled:[/red] payload and session handling are "
            "out of scope; use `kamkatz msf check`"
        )
        return 2

    asset = _msf_asset(AssetStore(args.inventory_dir), args.target)
    if asset is None:
        console.print(f"[red]asset not found:[/red] {escape(args.target)}")
        return 1
    try:
        target = validate_single_target(_msf_asset_host(asset))
        effective = prepare_target_options(options, target)
    except MetasploitRPCError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2

    policy = _msf_scope(console, args.scope, target, ActionClass.INTRUSIVE_STATE_CHANGE)
    if policy is None:
        return 2
    allowed, reason = _msf_resolved_in_scope(
        target, policy, ActionClass.INTRUSIVE_STATE_CHANGE
    )
    if not allowed:
        console.print(f"[red]{escape(reason)}[/red]")
        return 2

    catalogue = _load_msf_catalogue(console, args.catalogue)
    if catalogue is None:
        console.print(
            "[red]refusing to run:[/red] an indexed catalogue is required for the exact "
            "module hash"
        )
        return 2
    facts = _msf_module_facts(catalogue, module)
    if facts is None or not facts.source_hash:
        console.print(
            "[red]refusing to run:[/red] no indexed module hash; run `kamkatz msf index` first"
        )
        return 2

    rpc = _msf_rpc(args)
    try:
        rpc.login()
        info = rpc.module_info(module_type, module)
    except MetasploitRPCError as exc:
        console.print(f"[red]RPC error:[/red] {exc}")
        return 2

    _msf_print_impact_preview(console, module, target, info, facts)
    if args.dry_run:
        console.print("[dim]dry run: impact preview only, nothing was executed[/dim]")
        return 0
    try:
        answer = input(f"Type RUN to execute {module} against {target}: ")
    except EOFError:
        answer = ""
    if answer.strip() != "RUN":
        console.print("[yellow]aborted: second confirmation was not given[/yellow]")
        return 2

    approval = ExecutionApproval(
        module_path=module,
        module_hash=facts.source_hash,
        target=target,
        operator=args.operator.strip(),
        approved_at=datetime.now(timezone.utc),
        impact_preview_ack=True,
        second_confirmation=True,
    )
    run_id = _msf_run_id(args)
    try:
        result = rpc.module_execute(
            module_type,
            module,
            target,
            effective,
            approval=approval,
            expected_module_hash=facts.source_hash,
        )
    except MetasploitRPCError as exc:
        _msf_audit(
            console,
            args,
            run_id=run_id,
            module=module,
            module_hash=facts.source_hash,
            module_version=rpc.framework_version,
            target=target,
            action="run",
            approval=approval.to_dict(),
            outcome=f"denied:{exc}",
        )
        console.print(f"[red]module.execute refused:[/red] {exc}")
        return 2

    if not _msf_audit(
        console,
        args,
        run_id=run_id,
        module=module,
        module_hash=facts.source_hash,
        module_version=rpc.framework_version,
        target=target,
        action="run",
        check_code=result.code,
        approval=approval.to_dict(),
        outcome=result.outcome,
    ):
        return 2
    console.print(
        f"[green]run completed:[/green] {escape(result.outcome)}"
        + (f" ({escape(result.code)})" if result.code else "")
    )
    console.print(f"[dim]audit: {escape(str(args.audit_log))} (run {escape(run_id)})[/dim]")
    return 0


def cmd_msf(console: Console, args: argparse.Namespace) -> int:
    if args.msf_command == "status":
        return cmd_msf_status(console, args)
    if args.msf_command == "index":
        return cmd_msf_index(console, args)
    if args.msf_command == "search":
        return cmd_msf_search(console, args)
    if args.msf_command == "info":
        return cmd_msf_info(console, args)
    if args.msf_command == "map":
        return cmd_msf_map(console, args)
    if args.msf_command == "check":
        return cmd_msf_check(console, args)
    if args.msf_command == "run":
        return cmd_msf_run(console, args)
    console.print(
        "[red]msf subcommand required: status | index | search | info | map | check | run[/red]"
    )
    return 2


def cmd_integrations_list(console: Console) -> int:
    from rich.markup import escape
    from rich.table import Table

    table = Table(title="external integrations", title_justify="left")
    table.add_column("integration")
    table.add_column("available")
    table.add_column("version")
    table.add_column("source")
    table.add_column("RPC endpoint", overflow="fold")
    table.add_column("location", overflow="fold")
    for integration in _known_integrations():
        status = integration.status()
        table.add_row(
            integration.name,
            "yes" if status.available else "no",
            status.version or "-",
            status.source_kind or "-",
            status.rpc_endpoint or "-",
            escape(status.location or "-"),
        )
    console.print(table)
    console.print("[dim]integrations are optional; missing tools never block the scanner[/dim]")
    return 0


def cmd_integrations_doctor(console: Console, args: argparse.Namespace) -> int:
    from rich.markup import escape

    reports: list[dict[str, Any]] = []
    for integration in _known_integrations(args.path):
        status = integration.status()
        health = integration.health()
        reports.append(
            {
                "status": status.to_dict(),
                "health": health,
                "capabilities": list(integration.capabilities()),
            }
        )
        if args.as_json:
            continue
        state = "available" if status.available else "not found"
        console.print(f"[bold]{integration.name}[/bold]: {state}")
        if status.version:
            console.print(f"  version: {status.version}", markup=False)
        if status.location:
            console.print(f"  location: {status.location}", markup=False)
        console.print(
            "  capabilities: "
            + (", ".join(integration.capabilities()) or "-"),
            markup=False,
        )
        problems = health.get("problems") or []
        if problems:
            for problem in problems:
                console.print(f"  [yellow]![/yellow] {escape(str(problem))}")
        else:
            console.print("  [green]ok[/green]")
    if args.as_json:
        console.print(json.dumps(reports, indent=2), markup=False)
    return 0


def cmd_integrations(console: Console, args: argparse.Namespace) -> int:
    if args.integrations_command == "list":
        return cmd_integrations_list(console)
    if args.integrations_command == "doctor":
        return cmd_integrations_doctor(console, args)
    console.print("[red]integrations subcommand required: list | doctor[/red]")
    return 2


# ------------------------------------------------- PoC / Nuclei / NSE policy
def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def cmd_templates_import(console: Console, args: argparse.Namespace) -> int:
    from rich.table import Table

    from .poc.nuclei import NucleiTemplateError, compatibility, import_nuclei_directory

    try:
        templates = import_nuclei_directory(args.path)
    except NucleiTemplateError as exc:
        console.print(str(exc), style="red", markup=False)
        return 2
    if not templates:
        console.print(f"[yellow]no Nuclei templates found under {args.path}[/yellow]")
        return 1

    index: dict[str, Any] = {}
    counts: dict[str, int] = {}
    for template in templates:
        report = compatibility(template)
        counts[report.status] = counts.get(report.status, 0) + 1
        index[template.template_id] = {
            "path": str(template.path) if template.path else "",
            "name": template.name,
            "severity": template.severity,
            "source_hash": template.source_hash,
            "status": report.status,
            "protocols": list(report.protocols),
            "translatable": report.translatable,
            "reasons": list(report.reasons),
        }
    try:
        _write_json(Path(args.index), index)
    except OSError as exc:
        console.print(f"[red]could not write index {args.index}: {exc}[/red]")
        return 1

    if args.as_json:
        console.print(json.dumps(index, indent=2), markup=False)
        return 0

    table = Table(title=f"{len(templates)} Nuclei templates", title_justify="left")
    table.add_column("id", overflow="fold")
    table.add_column("sev", width=8)
    table.add_column("status", width=11)
    table.add_column("protocols", overflow="fold")
    table.add_column("name", overflow="fold")
    for template_id, entry in sorted(index.items()):
        table.add_row(
            template_id,
            str(entry["severity"]),
            str(entry["status"]),
            ", ".join(entry["protocols"]) or "-",
            str(entry["name"]),
        )
    console.print(table)
    summary = ", ".join(f"{key}: {counts[key]}" for key in sorted(counts))
    console.print(f"[dim]{summary}[/dim]")
    console.print(
        f"[dim]index: {args.index} (metadata only; no template was executed)[/dim]"
    )
    return 0


def cmd_templates_translate(console: Console, args: argparse.Namespace) -> int:
    from .poc.nuclei import (
        NucleiTemplateError,
        compatibility,
        import_nuclei_template,
        translate_to_native,
    )

    try:
        index = _read_json(Path(args.index))
    except (OSError, json.JSONDecodeError) as exc:
        console.print(f"[red]cannot read index {args.index}: {exc}[/red]")
        console.print("[dim]run: kamkatz templates import ./nuclei-templates[/dim]")
        return 1
    entry = index.get(args.template_id) if isinstance(index, dict) else None
    if not isinstance(entry, dict) or not entry.get("path"):
        console.print(f"[red]template {args.template_id} is not in the index[/red]")
        return 1

    try:
        template = import_nuclei_template(entry["path"])
    except NucleiTemplateError as exc:
        console.print(str(exc), style="red", markup=False)
        return 1

    report = compatibility(template)
    native = translate_to_native(template)
    if native is None:
        console.print(f"[yellow]{template.template_id}: {report.status}[/yellow]")
        for reason in report.reasons:
            console.print(f"  - {reason}", markup=False)
        return 1

    if args.as_json:
        console.print(json.dumps(native, indent=2), markup=False)
    else:
        import yaml

        console.print(yaml.safe_dump(native, sort_keys=False), markup=False)
    return 0


def cmd_templates_tools(console: Console, args: argparse.Namespace) -> int:
    if args.templates_command == "import":
        return cmd_templates_import(console, args)
    if args.templates_command == "translate":
        return cmd_templates_translate(console, args)
    if args.templates_command == "validate":
        return cmd_templates_validate(console, args)
    console.print("[red]templates subcommand required: import | translate | validate[/red]")
    return 2


def cmd_templates_validate(console: Console, args: argparse.Namespace) -> int:
    """Validate native KAMKATZ YAML templates as data. Nothing is executed."""
    from rich.table import Table

    from .templates.loader import library_dir
    from .templates.schema import validate_template_dir

    target = args.path or str(library_dir())
    try:
        summary = validate_template_dir(target)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2

    if args.as_json:
        console.print(json.dumps(summary, indent=2), markup=False)
        return 0 if summary["invalid"] == 0 else 1

    table = Table(
        title=f"{summary['files']} template file(s) under {summary['path']}", title_justify="left"
    )
    table.add_column("result")
    table.add_column("count", justify="right")
    table.add_row("valid", str(summary["valid"]))
    table.add_row("invalid", str(summary["invalid"]))
    table.add_row("intrusive (--exploit only)", str(summary["intrusive"]))
    for severity, count in sorted(summary["by_severity"].items()):
        table.add_row(f"severity {severity}", str(count))
    console.print(table)
    for file_path, errors in summary["errors"].items():
        console.print(f"\n[red]{file_path}[/red]")
        for error in errors:
            console.print(f"  - {error}", markup=False)
    if summary["invalid"] == 0:
        console.print("[dim]templates are data: validation never executes them[/dim]")
    return 0 if summary["invalid"] == 0 else 1


def cmd_nse_index(console: Console, args: argparse.Namespace) -> int:
    from rich.table import Table

    from .poc.nse import NSEIndexError, approved_for_profile, index_nse_scripts

    try:
        scripts = index_nse_scripts(args.path)
    except NSEIndexError as exc:
        console.print(str(exc), style="red", markup=False)
        return 2
    if not scripts:
        console.print(f"[yellow]no NSE scripts found under {args.path}[/yellow]")
        return 1

    try:
        _write_json(Path(args.index), [script.to_dict() for script in scripts])
    except OSError as exc:
        console.print(f"[red]could not write index {args.index}: {exc}[/red]")
        return 1

    if args.as_json:
        console.print(json.dumps([script.to_dict() for script in scripts], indent=2), markup=False)
        return 0

    table = Table(title=f"{len(scripts)} NSE scripts", title_justify="left")
    table.add_column("script", overflow="fold")
    table.add_column("categories", overflow="fold")
    table.add_column("safe", width=6)
    table.add_column("description", overflow="fold")
    for script in scripts:
        table.add_row(
            script.script_id,
            ", ".join(script.categories) or "-",
            "yes" if approved_for_profile(script, "safe") else "no",
            " ".join(script.description.split())[:80],
        )
    console.print(table)
    console.print(
        f"[dim]index: {args.index} (metadata only; Lua was never executed and Nmap was not invoked)[/dim]"
    )
    return 0


def cmd_nse_list(console: Console, args: argparse.Namespace) -> int:
    from rich.table import Table

    from .poc.nse import NSEScript, approved_for_profile

    try:
        raw = _read_json(Path(args.index))
    except (OSError, json.JSONDecodeError) as exc:
        console.print(f"[red]cannot read index {args.index}: {exc}[/red]")
        console.print("[dim]run: kamkatz nse index --path /path/to/nmap/scripts[/dim]")
        return 1
    scripts = [NSEScript.from_dict(item) for item in raw if isinstance(item, dict)]
    if args.category:
        scripts = [script for script in scripts if approved_for_profile(script, args.category)]

    if args.as_json:
        console.print(json.dumps([script.to_dict() for script in scripts], indent=2), markup=False)
        return 0

    table = Table(title=f"{len(scripts)} NSE scripts", title_justify="left")
    table.add_column("script", overflow="fold")
    table.add_column("categories", overflow="fold")
    table.add_column("safe", width=6)
    table.add_column("description", overflow="fold")
    for script in scripts:
        table.add_row(
            script.script_id,
            ", ".join(script.categories) or "-",
            "yes" if approved_for_profile(script, "safe") else "no",
            " ".join(script.description.split())[:80],
        )
    console.print(table)
    return 0


def cmd_nse(console: Console, args: argparse.Namespace) -> int:
    if args.nse_command == "index":
        return cmd_nse_index(console, args)
    if args.nse_command == "list":
        return cmd_nse_list(console, args)
    console.print("[red]nse subcommand required: index | list[/red]")
    return 2


def _load_poc_artifact(path: Path, artifact_id: str) -> dict[str, Any] | None:
    """Find one artifact in a manifest: a versioned document, a list, or an id map."""
    data = _read_json(path)
    if isinstance(data, dict) and isinstance(data.get("artifacts"), list):
        data = data["artifacts"]
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and item.get("artifact_id") == artifact_id:
                return item
        return None
    if not isinstance(data, dict):
        return None
    if data.get("artifact_id") == artifact_id:
        return data
    for key, value in data.items():
        if not isinstance(value, dict):
            continue
        if key == artifact_id or value.get("artifact_id") == artifact_id:
            return value
    return None


def cmd_poc_execute_preview(console: Console, args: argparse.Namespace) -> int:
    from .poc.execution_policy import ExecutionPolicy, execution_preview, is_execution_allowed

    manifest = Path(args.artifact) if args.artifact else DEFAULT_POC_MANIFEST
    if not args.artifact and args.store:
        manifest = Path(args.store) / "artifacts.json"
    try:
        artifact = _load_poc_artifact(manifest, args.artifact_id)
    except FileNotFoundError:
        console.print(f"[red]artifact manifest not found: {manifest}[/red]")
        console.print("[dim]pass --artifact FILE with the artifact metadata[/dim]")
        return 1
    except (OSError, json.JSONDecodeError) as exc:
        console.print(f"[red]cannot read {manifest}: {exc}[/red]")
        return 1
    if artifact is None:
        console.print(f"[red]artifact {args.artifact_id} not found in {manifest}[/red]")
        return 1

    policy = ExecutionPolicy()
    if args.policy:
        try:
            policy = ExecutionPolicy.from_dict(_read_json(Path(args.policy)))
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
            console.print(f"[red]cannot read execution policy {args.policy}: {exc}[/red]")
            return 1

    console.print(execution_preview(artifact, policy), markup=False)
    allowed, reason = is_execution_allowed(artifact, policy)
    verdict = "ALLOWED" if allowed else "DENIED"
    console.print(f"\npolicy verdict (no operator approval supplied): {verdict} - {reason}", markup=False)
    return 0


def _resolve_poc_artifact(store: Any, artifact_id: str) -> tuple[Any | None, list[str]]:
    """Resolve an exact id first, then a unique CVE or id substring."""
    artifact = store.load(artifact_id)
    if artifact is not None:
        return artifact, []
    matches = store.search(cve=artifact_id)
    if not matches:
        needle = artifact_id.lower()
        matches = [item for item in store.all() if needle in item.artifact_id.lower()]
    if len(matches) == 1:
        return matches[0], []
    return None, [item.artifact_id for item in matches]


def cmd_poc_import(console: Console, args: argparse.Namespace) -> int:
    """Import external PoC files as metadata. The imported code is never run."""
    from rich.table import Table

    from .poc.importer import PoCImporter, PoCImportError
    from .poc.store import PoCStore

    try:
        artifacts = PoCImporter(revision=args.revision).import_path(args.path)
    except PoCImportError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2
    if not artifacts:
        console.print(f"[yellow]no importable files under {args.path}[/yellow]")
        return 1
    store = PoCStore(args.store)
    store.save_many(artifacts)

    if args.as_json:
        console.print(json.dumps([a.to_dict() for a in artifacts], indent=2), markup=False)
        return 0

    table = Table(title=f"{len(artifacts)} imported artifact(s)", title_justify="left")
    table.add_column("artifact", overflow="fold")
    table.add_column("kind", overflow="fold")
    table.add_column("trust", overflow="fold")
    table.add_column("lang", overflow="fold")
    table.add_column("cve", overflow="fold")
    for artifact in sorted(artifacts, key=lambda item: (item.trust.status.rank, item.artifact_id)):
        table.add_row(
            artifact.artifact_id,
            artifact.kind.value,
            artifact.trust.status.value,
            artifact.execution.language or "-",
            ", ".join(artifact.applicability.cves) or "-",
        )
    console.print(table)
    counts: dict[str, int] = {}
    for artifact in artifacts:
        key = artifact.trust.status.value
        counts[key] = counts.get(key, 0) + 1
    console.print("[dim]" + ", ".join(f"{key}: {counts[key]}" for key in sorted(counts)) + "[/dim]")
    console.print(f"[dim]store: {store.directory} (metadata only; nothing was executed)[/dim]")
    return 0


def cmd_poc_list(console: Console, args: argparse.Namespace) -> int:
    from rich.table import Table

    from .poc.metadata import TrustStatus
    from .poc.store import PoCStore

    valid_statuses = {status.value for status in TrustStatus}
    if args.status and args.status not in valid_statuses:
        console.print(
            f"[red]unknown trust status {args.status!r}:[/red] "
            + ", ".join(sorted(valid_statuses))
        )
        return 2
    store = PoCStore(args.store)
    artifacts = store.search(
        cve=args.cve, vendor=args.vendor, language=args.language, text=args.text
    )
    if args.status:
        artifacts = [item for item in artifacts if item.trust.status.value == args.status]
    artifacts.sort(key=lambda item: (item.trust.status.rank, item.artifact_id))

    if args.as_json:
        console.print(json.dumps([a.to_dict() for a in artifacts], indent=2), markup=False)
        return 0
    if not artifacts:
        console.print("no matching artifacts")
        return 0

    table = Table(title=f"{len(artifacts)} artifact(s)", title_justify="left")
    table.add_column("artifact", overflow="fold")
    table.add_column("trust", overflow="fold")
    table.add_column("kind", overflow="fold")
    table.add_column("lang", overflow="fold")
    table.add_column("cve", overflow="fold")
    table.add_column("vendors", overflow="fold")
    for artifact in artifacts:
        table.add_row(
            artifact.artifact_id,
            artifact.trust.status.value,
            artifact.kind.value,
            artifact.execution.language or "-",
            ", ".join(artifact.applicability.cves) or "-",
            ", ".join(artifact.applicability.vendors) or "-",
        )
    console.print(table)
    return 0


def _poc_artifact_rows(artifact: Any) -> list[tuple[str, str]]:
    from .poc.trust import eligible_for_execution

    execution = artifact.execution
    trust = artifact.trust
    return [
        ("kind", artifact.kind.value),
        ("trust", trust.status.value),
        ("eligible for execution", "yes" if eligible_for_execution(artifact) else "no"),
        ("language", execution.language or "-"),
        ("sha256", artifact.source.sha256 or "-"),
        ("source", artifact.source.uri or "-"),
        ("revision", artifact.source.revision or "-"),
        ("license", artifact.source.license or "-"),
        ("author", artifact.source.author or "-"),
        (
            "file",
            f"{artifact.file.path} ({artifact.file.size_bytes} bytes, "
            f"{artifact.file.file_type})",
        ),
        ("mtime", artifact.file.mtime or "-"),
        ("cves", _joined(artifact.applicability.cves)),
        ("vendors", _joined(artifact.applicability.vendors)),
        ("brands", _joined(artifact.applicability.brands)),
        ("models", _joined(artifact.applicability.models)),
        ("firmware", _joined(artifact.applicability.firmware_ranges)),
        ("services", _joined(artifact.applicability.services)),
        ("requires network", "yes" if execution.requires_network else "no"),
        ("destinations", _joined(execution.destinations)),
        ("state change", execution.state_change),
        ("privilege", execution.privilege_required),
        ("check only", "yes" if execution.check_only else "no"),
        ("dependencies", _joined(execution.dependencies)),
        ("side effects", _joined(execution.side_effects)),
        ("reviewed by", trust.reviewed_by or "-"),
        ("reviewed at", trust.reviewed_at or "-"),
        ("static analysis", trust.static_analysis),
        ("lab test", trust.lab_test),
        ("sandbox required", "yes" if trust.sandbox_required else "no"),
    ]


def cmd_poc_inspect(console: Console, args: argparse.Namespace) -> int:
    from rich.table import Table

    from .poc.store import PoCStore

    store = PoCStore(args.store)
    artifact, ambiguous = _resolve_poc_artifact(store, args.artifact_id)
    if artifact is None:
        if ambiguous:
            console.print(
                f"[red]{args.artifact_id} is ambiguous:[/red] " + ", ".join(ambiguous)
            )
        else:
            console.print(f"[red]artifact not found: {args.artifact_id}[/red]")
        return 1
    if args.as_json:
        console.print(json.dumps(artifact.to_dict(), indent=2), markup=False)
        return 0
    table = Table(title=artifact.artifact_id, title_justify="left")
    table.add_column("field")
    table.add_column("value", overflow="fold")
    for name, value in _poc_artifact_rows(artifact):
        table.add_row(name, value)
    console.print(table)
    return 0


def cmd_poc_validate(console: Console, args: argparse.Namespace) -> int:
    """Re-check a stored artifact and, when available, its source file."""
    import hashlib

    from .poc.metadata import ArtifactKind, validate_artifact
    from .poc.store import PoCStore
    from .templates.schema import validate_template_file

    store = PoCStore(args.store)
    artifact, ambiguous = _resolve_poc_artifact(store, args.artifact_id)
    if artifact is None:
        if ambiguous:
            console.print(
                f"[red]{args.artifact_id} is ambiguous:[/red] " + ", ".join(ambiguous)
            )
        else:
            console.print(f"[red]artifact not found: {args.artifact_id}[/red]")
        return 1

    problems = validate_artifact(artifact)
    notes: list[str] = []
    source = Path(artifact.source.uri) if artifact.source.uri else None
    if source is not None and source.is_file():
        actual = hashlib.sha256(source.read_bytes()).hexdigest()
        if artifact.source.sha256 and actual != artifact.source.sha256:
            problems.append(
                f"source hash changed: recorded {artifact.source.sha256[:12]}..., "
                f"on disk {actual[:12]}..."
            )
        if artifact.kind in (
            ArtifactKind.KAMKATZ_TEMPLATE,
            ArtifactKind.NUCLEI_TEMPLATE,
        ):
            problems.extend(f"template: {error}" for error in validate_template_file(source))
    else:
        notes.append(f"source file not available, metadata-only validation: {source}")

    if args.as_json:
        console.print(
            json.dumps(
                {
                    "artifact_id": artifact.artifact_id,
                    "valid": not problems,
                    "problems": problems,
                    "notes": notes,
                },
                indent=2,
            ),
            markup=False,
        )
    elif problems:
        console.print(f"[red]{artifact.artifact_id}: {len(problems)} problem(s)[/red]")
        for problem in problems:
            console.print(f"  - {problem}", markup=False)
        for note in notes:
            console.print(f"[dim]{note}[/dim]")
    else:
        console.print(f"[green]{artifact.artifact_id}: valid[/green]")
        for note in notes:
            console.print(f"[dim]{note}[/dim]")
    return 0 if not problems else 1


def cmd_poc(console: Console, args: argparse.Namespace) -> int:
    if args.poc_command == "import":
        return cmd_poc_import(console, args)
    if args.poc_command == "list":
        return cmd_poc_list(console, args)
    if args.poc_command == "inspect":
        return cmd_poc_inspect(console, args)
    if args.poc_command == "validate":
        return cmd_poc_validate(console, args)
    if args.poc_command == "execute-preview":
        return cmd_poc_execute_preview(console, args)
    console.print(
        "[red]poc subcommand required: import | list | inspect | validate | execute-preview[/red]"
    )
    return 2


# ------------------------------------------------------------- firmware workspace
def _read_json_file(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _firmware_record_from_index(data: Any, analysis_id: str) -> dict[str, Any] | None:
    if not isinstance(data, dict):
        return None
    direct = data.get(analysis_id)
    if isinstance(direct, dict):
        return direct
    for key in ("analyses", "artifacts", "items"):
        items = data.get(key)
        if isinstance(items, dict) and isinstance(items.get(analysis_id), dict):
            return items[analysis_id]
        if isinstance(items, list):
            for item in items:
                if not isinstance(item, dict):
                    continue
                ids = {str(item.get(name, "")) for name in ("artifact_id", "analysis_id", "id")}
                if analysis_id in ids:
                    return item
    return None


def _firmware_record(store: Path, analysis_id: str) -> dict[str, Any] | None:
    """Load a firmware analysis record without owning the artifact-store format.

    ``kamkatz/firmware/artifacts.py`` owns the store layout.  Until its
    types are imported here this accepts the common shapes: one JSON file per
    artifact (``<store>/<id>.json``, ``analyses/``, ``artifacts/``) and index
    files that map ids to records.
    """
    for candidate in (
        store / f"{analysis_id}.json",
        store / "analyses" / f"{analysis_id}.json",
        store / "artifacts" / f"{analysis_id}.json",
    ):
        data = _read_json_file(candidate)
        if isinstance(data, dict):
            return data
    for index_name in ("index.json", "analyses.json", "artifacts.json"):
        record = _firmware_record_from_index(_read_json_file(store / index_name), analysis_id)
        if record is not None:
            return record
    return None


def _firmware_rootfs(record: dict[str, Any]) -> Path | None:
    for key in (
        "rootfs", "rootfs_path", "extracted_rootfs", "filesystem_root",
        "extraction_dir", "extracted_dir", "output_dir", "outdir",
    ):
        value = record.get(key)
        if isinstance(value, str) and Path(value).exists():
            return Path(value)
    extraction = record.get("extraction")
    if isinstance(extraction, dict):
        return _firmware_rootfs(extraction)
    return None


def _firmware_source(record: dict[str, Any]) -> Path | None:
    for key in ("firmware_path", "source_path", "artifact_path", "image_path", "path", "file"):
        value = record.get(key)
        if isinstance(value, str) and Path(value).is_file():
            return Path(value)
    return None


def _firmware_target(argument: str, store: Path) -> tuple[Path | None, dict[str, Any] | None]:
    """Resolve an analysis id or a filesystem path to a scan target."""
    path = Path(argument)
    if path.exists():
        return path, None
    record = _firmware_record(store, argument)
    if record is None:
        return None, None
    return _firmware_rootfs(record), record


def _slug(text: str, fallback: str = "firmware") -> str:
    cleaned = "".join(c if c.isalnum() or c in ("-", "_", ".") else "_" for c in text).strip("._")
    return cleaned[:80] or fallback


def _print_emulation_result(console: Console, result: Any) -> None:
    console.print(f"[bold]{result.tool}[/bold]  available={'yes' if result.available else 'no'}")
    console.print(f"  ran:          {'yes' if result.ran else 'no'}")
    if result.success is True:
        console.print("  result:       [green]SUCCESS[/green]")
    elif result.success is False:
        console.print("  result:       [red]FAILURE[/red]")
    else:
        console.print("  result:       [yellow]NOT RUN[/yellow]")
    if result.architecture:
        console.print(f"  architecture: {result.architecture}")
    if result.output_dir:
        console.print(f"  output:       {result.output_dir}")
    if result.failure_reason:
        console.print(f"  reason:       {result.failure_reason}")
    elif result.success is None:
        console.print("  reason:       nothing was emulated")
    for limitation in result.limitations:
        console.print(f"  [dim]limitation: {limitation}[/dim]")
    if result.summary:
        console.print("  summary:")
        for key, value in result.summary.items():
            console.print(f"    {key}: {value}", markup=False)
    if result.log_excerpt:
        console.print("  [dim]log excerpt (redacted):[/dim]")
        console.print(result.log_excerpt, markup=False)


def _cmd_firmware_emulate(console: Console, args: argparse.Namespace) -> int:
    from .firmware.emulation import FirmAERunner, detect_architecture, normalize_architecture

    firmware = Path(args.file)
    if not firmware.is_file():
        console.print(f"[red]firmware file not found: {firmware}[/red]")
        return 1
    arch = normalize_architecture(args.arch) if args.arch else detect_architecture(firmware)
    outdir = (
        Path(args.out)
        if args.out
        else DEFAULT_FIRMWARE_STORE / "emulation" / _slug(firmware.name)
    )
    runner = FirmAERunner(timeout=args.timeout, memory_limit_mb=args.memory_mb)
    result = runner.emulate(firmware, arch, outdir)
    if args.as_json:
        console.print_json(json.dumps(result.to_dict()))
    else:
        _print_emulation_result(console, result)
    return 0 if result.success is True else 1


def _cmd_firmware_secrets(console: Console, args: argparse.Namespace) -> int:
    from rich.table import Table

    from .firmware.secrets import scan_firmware_secrets

    target, record = _firmware_target(args.target, Path(args.store))
    if target is None:
        console.print(f"[red]analysis or path not found: {args.target}[/red]")
        if record is not None:
            console.print("[dim]the analysis record has no existing rootfs/extraction path[/dim]")
        return 1
    findings = scan_firmware_secrets(target)
    if args.as_json:
        payload: list[dict[str, Any]] = [finding.to_dict() for finding in findings]
        if not args.show_hashes:
            payload = [
                {key: value for key, value in item.items() if key != "sha256_of_value"}
                for item in payload
            ]
        console.print_json(json.dumps(payload))
        return 0
    table = Table(
        title=f"{len(findings)} secret/debug finding(s) in {target}", title_justify="left"
    )
    table.add_column("kind")
    table.add_column("path", overflow="fold")
    table.add_column("line", justify="right")
    table.add_column("confidence")
    table.add_column("value")
    if args.show_hashes:
        table.add_column("sha256", overflow="fold")
    for finding in findings:
        row = [
            finding.kind,
            finding.path,
            str(finding.line) if finding.line else "-",
            finding.confidence,
            finding.redacted_value,
        ]
        if args.show_hashes:
            row.append(finding.sha256_of_value)
        table.add_row(*row)
    console.print(table)
    console.print(
        "[dim]values are always redacted; --show-hashes adds each value's SHA-256 "
        "so repeated secrets can be matched[/dim]"
    )
    return 0


def _cmd_firmware_correlate(console: Console, args: argparse.Namespace) -> int:
    from .firmware.correlation import correlate_firmware_to_asset

    record = _firmware_record(Path(args.store), args.analysis_id)
    if record is None:
        console.print(f"[red]analysis not found: {args.analysis_id}[/red]")
        return 1
    inventory = Path(args.inventory)
    if not inventory.is_dir():
        console.print(f"[red]inventory not found: {inventory}[/red]")
        return 1
    asset = AssetStore(inventory).get(args.asset)
    if asset is None:
        console.print(f"[red]asset not found: {args.asset}[/red]")
        return 1
    correlation = correlate_firmware_to_asset(record, {"asset_id": args.asset, **asset})
    if correlation is None:
        console.print(
            "[yellow]no exact evidence correlates this firmware analysis with the asset[/yellow]"
        )
        console.print("[dim]vendor names alone are never used as correlation evidence[/dim]")
        return 1
    if args.as_json:
        console.print_json(json.dumps(correlation.to_dict()))
        return 0
    console.print(
        f"[bold]correlation[/bold] {correlation.artifact_id or '?'} -> "
        f"{correlation.asset_id or args.asset}"
    )
    console.print(f"  basis:      {correlation.match_basis}")
    console.print(f"  confidence: {correlation.confidence}")
    console.print(f"  rationale:  {correlation.rationale}")
    for ref in correlation.evidence_refs:
        console.print(f"  evidence:   {ref}", markup=False)
    return 0


def _cmd_firmware_handoff(console: Console, args: argparse.Namespace) -> int:
    from .firmware.emulation import build_ghidra_handoff

    if not args.ghidra:
        console.print("[red]handoff target required: --ghidra[/red]")
        return 2
    store = Path(args.store)
    record: dict[str, Any] | None = None
    source = Path(args.analysis_id) if Path(args.analysis_id).is_file() else None
    if source is None:
        record = _firmware_record(store, args.analysis_id)
        if record is not None:
            source = _firmware_source(record)
    if source is None or not source.is_file():
        console.print(f"[red]firmware source not found for: {args.analysis_id}[/red]")
        return 1
    architecture = ""
    if record is not None:
        architecture = str(record.get("architecture") or record.get("arch") or "")
    handoff = build_ghidra_handoff(
        source,
        architecture=architecture,
        outdir=Path(args.out) if args.out else store / "ghidra",
    )
    if args.as_json:
        console.print_json(json.dumps(handoff.to_dict()))
        return 0
    console.print("[bold]Ghidra handoff metadata[/bold] [dim](Ghidra is not invoked)[/dim]")
    console.print(f"  firmware:       {handoff.firmware_path}")
    console.print(f"  sha256:         {handoff.sha256}")
    console.print(f"  architecture:   {handoff.architecture or 'unknown'}")
    console.print(f"  project path:   {handoff.project_path_suggestion}")
    console.print(f"  ghidra on PATH: {'yes' if handoff.ghidra_available else 'no'}")
    for note in handoff.notes:
        console.print(f"  [dim]{note}[/dim]")
    return 0


def _cmd_firmware_inspect(console: Console, args: argparse.Namespace) -> int:
    """Hash and identify one firmware file. Nothing is stored, extracted or run."""
    from rich.table import Table

    from .firmware.artifacts import FirmwareArtifactError, inspect_artifact

    try:
        artifact = inspect_artifact(
            Path(args.file), source=args.source, max_size_bytes=args.max_size * 1024 * 1024
        )
    except FileNotFoundError:
        console.print(f"[red]firmware file not found: {args.file}[/red]")
        return 1
    except FirmwareArtifactError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2
    if args.as_json:
        console.print_json(json.dumps(artifact.to_dict()))
        return 0
    table = Table(title=f"firmware {artifact.artifact_id}", title_justify="left")
    table.add_column("field")
    table.add_column("value", overflow="fold")
    for name, value in (
        ("sha256", artifact.sha256),
        ("sha512", artifact.sha512),
        ("size", f"{artifact.size} bytes"),
        ("file type", artifact.file_type),
        ("architecture", artifact.architecture or "-"),
        ("vendor hint", artifact.vendor_hint or "-"),
        ("model hint", artifact.model_hint or "-"),
        ("version hint", artifact.version_hint or "-"),
        ("source", artifact.source or "-"),
    ):
        table.add_row(name, value)
    console.print(table)
    console.print("[dim]metadata only: nothing was extracted or executed[/dim]")
    return 0


def _cmd_firmware_analyze(console: Console, args: argparse.Namespace) -> int:
    """Run the offline static workspace and store the analysis document."""
    from rich.table import Table

    from .firmware.analysis import analyze_artifact, save_analysis, summarize_analysis
    from .firmware.artifacts import FirmwareArtifactError, import_artifact

    workspace = Path(args.out)
    try:
        artifact = import_artifact(
            Path(args.file),
            source=args.source,
            store_dir=workspace,
            max_size_bytes=args.max_size * 1024 * 1024,
        )
    except FileNotFoundError:
        console.print(f"[red]firmware file not found: {args.file}[/red]")
        return 1
    except FirmwareArtifactError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2
    analysis = analyze_artifact(
        artifact,
        profile=args.profile,
        workspace=workspace,
        extract=not args.no_extract,
    )
    saved = save_analysis(analysis, workspace)
    if args.as_json:
        console.print_json(json.dumps(analysis.to_dict()))
        return 0
    digest = summarize_analysis(analysis)
    table = Table(title=f"firmware analysis {analysis.analysis_id}", title_justify="left")
    table.add_column("stage")
    table.add_column("result", overflow="fold")
    for name, value in (
        ("artifact", artifact.artifact_id),
        ("sha256", artifact.sha256),
        ("extraction entries", str(digest["extraction_entries"])),
        ("files extracted", str(digest["files_extracted"])),
        ("extraction truncated", "yes" if digest["extraction_truncated"] else "no"),
        ("rootfs files", str(digest["rootfs_files"])),
        ("ELF binaries", str(digest["elf_binaries"])),
        ("init services", str(digest["init_services"])),
        ("SBOM components", str(digest["sbom_components"])),
        ("findings", f"{digest['findings']} (highest: {digest['highest_severity']})"),
    ):
        table.add_row(name, value)
    console.print(table)
    console.print("[dim]dynamic analysis: not performed (nothing was emulated or executed)[/dim]")
    for limitation in analysis.limitations[:10]:
        console.print(f"[dim]limitation: {limitation}[/dim]")
    if len(analysis.limitations) > 10:
        console.print(f"[dim]... {len(analysis.limitations) - 10} more limitations in the report[/dim]")
    console.print(f"[dim]analysis saved: {saved}[/dim]")
    return 0


def _cmd_firmware_tools(console: Console, args: argparse.Namespace) -> int:
    """Report which optional firmware tools exist on this host."""
    from rich.table import Table

    from .firmware.analysis import tool_availability

    tools = tool_availability()
    if args.as_json:
        console.print_json(json.dumps(tools))
        return 0
    table = Table(title="firmware tool availability", title_justify="left")
    table.add_column("tool")
    table.add_column("status")
    for name in sorted(tools):
        table.add_row(name, "available" if tools[name] else "[yellow]missing[/yellow]")
    console.print(table)
    console.print(
        "[dim]a missing tool disables only the stages that need it; analysis degrades gracefully[/dim]"
    )
    return 0


def _cmd_firmware_report(console: Console, args: argparse.Namespace) -> int:
    """Re-print one stored analysis document."""
    from .firmware.analysis import load_analysis_document

    try:
        document = load_analysis_document(Path(args.out), args.analysis_id)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2
    if document is None:
        console.print(f"[red]analysis not found: {args.analysis_id}[/red]")
        console.print("[dim]run: kamkatz firmware analyze FILE[/dim]")
        return 1
    if args.as_json:
        console.print_json(json.dumps(document))
        return 0
    artifact = document.get("artifact") or {}
    extraction = document.get("extraction") or {}
    rootfs = document.get("rootfs") or {}
    console.print(f"[bold]firmware analysis {document.get('analysis_id', args.analysis_id)}[/bold]")
    console.print(f"  profile:           {document.get('profile', '-')}")
    console.print(
        "  dynamic analysis:  " + ("yes" if document.get("dynamic_analysis") else "not performed")
    )
    console.print(
        f"  artifact:          {artifact.get('artifact_id', '-')} ({artifact.get('file_type', '-')})"
    )
    console.print(f"  sha256:            {artifact.get('sha256', '-')}")
    console.print(f"  extraction files:  {extraction.get('files_extracted', 0)}")
    console.print(f"  rootfs files:      {rootfs.get('total_files', 0)}")
    console.print(f"  ELF binaries:      {len(document.get('elf_inventory') or [])}")
    console.print(f"  SBOM components:   {len(document.get('sbom') or [])}")
    console.print(f"  findings:          {len(document.get('findings') or [])}")
    for limitation in (document.get("limitations") or [])[:10]:
        console.print(f"  [dim]limitation: {limitation}[/dim]")
    console.print("[dim]full document:[/dim]")
    console.print(json.dumps(document, indent=2), markup=False)
    return 0


def cmd_firmware(console: Console, args: argparse.Namespace) -> int:
    if args.firmware_command == "emulate":
        return _cmd_firmware_emulate(console, args)
    if args.firmware_command == "secrets":
        return _cmd_firmware_secrets(console, args)
    if args.firmware_command == "correlate":
        return _cmd_firmware_correlate(console, args)
    if args.firmware_command == "handoff":
        return _cmd_firmware_handoff(console, args)
    if args.firmware_command == "inspect":
        return _cmd_firmware_inspect(console, args)
    if args.firmware_command == "analyze":
        return _cmd_firmware_analyze(console, args)
    if args.firmware_command == "tools":
        return _cmd_firmware_tools(console, args)
    if args.firmware_command == "report":
        return _cmd_firmware_report(console, args)
    console.print(
        "[red]firmware subcommand required: inspect | analyze | tools | report | "
        "emulate | secrets | correlate | handoff[/red]"
    )
    return 2


def cmd_exploits(console: Console, args: argparse.Namespace) -> int:
    from rich.table import Table

    entries = list(kb.kb_entries())
    if args.vendor:
        entries = [e for e in entries if e.applies_to(args.vendor, [args.vendor])]
    if args.cve:
        needle = args.cve.upper()
        entries = [e for e in entries if any(needle in c.upper() for c in e.cves)]
    table = Table(title=f"{len(entries)} exploits", title_justify="left")
    table.add_column("id", overflow="fold")
    table.add_column("sev", width=8)
    table.add_column("vendors", overflow="fold")
    table.add_column("cve", overflow="fold")
    table.add_column("check", overflow="fold")
    table.add_column("templates", overflow="fold")
    table.add_column("flags")
    for e in sorted(entries, key=lambda x: (-x.severity.rank, x.id)):
        flags = []
        if e.intrusive:
            flags.append("--exploit")
        if e.advisory:
            flags.append("advisory")
        if e.wild:
            flags.append("in the wild")
        table.add_row(
            e.id, e.severity.value,
            ", ".join(e.vendors) + (" +" + ",".join(e.stacks) if e.stacks else ""),
            ", ".join(e.cves) or "-", e.check or "-", ", ".join(e.templates) or "-",
            ", ".join(flags),
        )
    console.print(table)
    if args.details:
        for e in entries:
            console.print(f"\n[bold]{e.id}[/bold] - {e.title}")
            console.print(f"  {e.description}")
            if e.affected:
                console.print(f"  [dim]affected: {e.affected}[/dim]")
            for ref in e.references:
                console.print(f"  [dim]{ref}[/dim]")
    return 0


def cmd_checks(console: Console, args: argparse.Namespace | None = None) -> int:
    from rich.table import Table

    from .vuln.knowledge_base import bundled_knowledge_base

    checks_base.load_all()
    by_check = kb.entries_by_check()
    table = Table(title=f"{len(checks_base.REGISTRY)} verification modules", title_justify="left")
    table.add_column("module")
    table.add_column("proves", overflow="fold")
    table.add_column("exploits", overflow="fold")
    for name in checks_base.available_checks():
        table.add_row(name, checks_base.DESCRIPTIONS.get(name, ""),
                      ", ".join(e.id for e in by_check.get(name, [])) or "-")
    console.print(table)

    catalog = bundled_knowledge_base()
    entries = _enrich_catalog_entries(catalog, args) if args is not None else catalog.all_entries()
    vuln_table = Table(
        title=f"{len(entries)} vulnerability catalogue entries", title_justify="left"
    )
    vuln_table.add_column("entry", overflow="fold")
    vuln_table.add_column("sev", width=8)
    vuln_table.add_column("confidence", overflow="fold")
    vuln_table.add_column("vendors", overflow="fold")
    vuln_table.add_column("cve", overflow="fold")
    vuln_table.add_column("flags")
    for entry in entries:
        flags = []
        if entry.wild_exploited:
            flags.append("in the wild" + (f" (KEV due {entry.kev_due_date})" if entry.kev_due_date else ""))
        if entry.cvss:
            flags.append(f"cvss {max(s.base_score for s in entry.cvss):.1f}")
        vuln_table.add_row(
            entry.entry_id, entry.severity.value, entry.confidence.value,
            ", ".join(entry.vendors()) or "any", ", ".join(entry.cves) or "-",
            ", ".join(flags) or "-",
        )
    console.print(vuln_table)
    console.print(
        "\n[dim]--enrich-nvd / --enrich-kev fetch live data; without them everything above is local[/dim]"
    )
    return 0


def _enrich_catalog_entries(catalog: Any, args: argparse.Namespace) -> list[Any]:
    """Apply opt-in NVD / KEV enrichment to catalog entries for display."""
    from .vuln import cve_sources

    entries = list(catalog.all_entries())
    kev_catalog: dict[str, Any] = {}
    nvd_client = None
    if getattr(args, "enrich_kev", False):
        kev_catalog = cve_sources.CISAKEVClient(
            enabled=True, cache_dir=cve_sources.default_cache_dir()
        ).fetch()
        if not kev_catalog:
            return entries
    if getattr(args, "enrich_nvd", False):
        nvd_client = cve_sources.NVDClient(
            enabled=True, cache_dir=cve_sources.default_cache_dir()
        )
    enriched = []
    for entry in entries:
        if kev_catalog:
            entry = cve_sources.apply_kev_enrichment(entry, kev_catalog)
        if nvd_client is not None:
            for cve in entry.cves:
                entry = cve_sources.apply_nvd_enrichment(
                    entry, cve_sources.parse_nvd_item(nvd_client.fetch(cve))
                )
        enriched.append(entry)
    return enriched


def cmd_templates(console: Console, args: argparse.Namespace) -> int:
    from rich.table import Table

    cfg = template_loader.TemplateConfig(
        extra_dirs=[Path(d) for d in args.template_dir], allow_intrusive=True
    )
    rows = template_loader.catalogue(cfg)
    table = Table(title=f"{len(rows)} templates", title_justify="left")
    table.add_column("id", overflow="fold")
    table.add_column("sev", width=8)
    table.add_column("name", overflow="fold")
    table.add_column("cve", overflow="fold")
    table.add_column("flags")
    for row in rows:
        flags = []
        if row["intrusive"]:
            flags.append("--exploit")
        if "generic" in row["tags"]:
            flags.append("any device")
        table.add_row(str(row["id"]), str(row["severity"]), str(row["name"]),
                      ", ".join(row["cves"]) or "-", ", ".join(flags))
    console.print(table)
    console.print(f"\n[dim]library: {template_loader.library_dir()}[/dim]")
    return 0


def cmd_expand(console: Console, args: argparse.Namespace) -> int:
    try:
        hosts = list(iter_targets(args.targets, args.target_file))
    except TargetError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2
    for host in hosts:
        console.print(host, highlight=False)
    console.print(f"[dim]{len(hosts)} host(s)[/dim]", highlight=False)
    return 0


# ---------------------------------------------------------------------- scan
def _parse_ports(args: argparse.Namespace) -> list[int]:
    if args.ports:
        out: list[int] = []
        for token in args.ports.replace(" ", "").split(","):
            if not token:
                continue
            if "-" in token:
                lo, _, hi = token.partition("-")
                out.extend(range(int(lo), int(hi) + 1))
            else:
                out.append(int(token))
        return sorted(set(out))
    return profile_ports(args.profile)


def _split(value: str | list[str]) -> list[str]:
    if isinstance(value, list):
        return [v.strip() for v in value if v.strip()]
    return [v.strip() for v in value.split(",") if v.strip()]


def cmd_scan(console: Console, args: argparse.Namespace) -> int:
    if not args.no_banner and not args.quiet:
        console_report.banner(console, __version__)

    scope = ScopeService()
    try:
        meta, hosts = scope.prepare(args.targets, target_file=args.target_file,
                                    operator=args.operator, label=args.label)
    except TargetError as exc:
        console.print(f"\n[bold red]bad target:[/bold red] {exc}\n")
        return 2
    if not hosts:
        console.print("[red]no targets resolved[/red]")
        return 2

    policy: ScopePolicy | None = None
    if args.scope:
        try:
            engagement_scope = load_scope(args.scope)
        except ScopeError as exc:
            console.print(f"\n[bold red]bad scope:[/bold red] {exc}\n")
            return 2
        if engagement_scope.expired():
            console.print(
                f"\n[bold red]scope expired:[/bold red] {engagement_scope.scope_id}\n"
            )
            return 2
        policy = ScopePolicy(engagement_scope)
        out_of_scope = [
            host for host in hosts if not engagement_scope.is_in_scope(host)
        ]
        if out_of_scope:
            console.print(
                f"\n[bold red]out of scope:[/bold red] {', '.join(out_of_scope)}\n"
            )
            return 2

    if args.dry_run:
        console.print(
            "[dim]dry run: validating scope and targets only, no network activity[/dim]"
        )
        if policy is not None:
            window = engagement_scope.time_window
            console.print(
                f"scope {engagement_scope.scope_id} "
                f"(operator {engagement_scope.operator})"
                + (
                    f", expires {window.not_after.isoformat()}"
                    if window is not None and window.not_after is not None
                    else ""
                )
            )
        console.print(f"targets: {', '.join(hosts)}")
        console.print(f"{len(hosts)} host(s) in the plan\n")
        return 0

    outdir = Path(args.out)
    run_path = meta.write(outdir)

    net = NetConfig(
        timeout=args.timeout, connect_timeout=args.connect_timeout,
        concurrency=args.concurrency, host_concurrency=max(8, args.concurrency // 8),
        retries=args.retries, rate_delay=args.rate_delay, proxy=args.proxy,
    )
    options = ScanOptions(
        ports=_parse_ports(args),
        deep_fingerprint=not args.shallow,
        run_checks=not args.no_checks,
        run_templates=not args.no_templates,
        run_creds=args.creds,
        run_streams=not args.no_streams,
        run_login_discovery=not args.no_logins,
        run_onvif=(not args.no_onvif) or args.onvif,
        run_screenshots=args.screenshots,
        snmp_communities=_split(args.snmp_community),
        run_geoip=args.geoip,
        geoip_provider=args.geoip_url,
        screenshot_timeout=args.screenshot_timeout,
        allow_intrusive=args.exploit,
        only=_split(args.only),
        skip=_split(args.skip),
        min_severity=Severity(args.min_severity),
        cred_attempts=args.cred_attempts,
        cred_delay=args.cred_delay,
        host_parallelism=args.hosts_at_once,
        templates=template_loader.TemplateConfig(
            extra_dirs=[Path(d) for d in args.template_dir],
            allow_intrusive=args.exploit,
            timeout=args.timeout,
        ),
        outdir=outdir,
        scope_policy=policy,
    )

    if args.exploit:
        console.print(
            "[yellow]--exploit is on:[/yellow] verification may execute commands and write "
            "marker files on target devices. Artifacts are named in the report.\n"
        )

    def progress(stage: str, data: dict) -> None:
        if args.quiet:
            return
        if stage == "start":
            console.print(
                f"[dim]scanning {data['hosts']} host(s) across {data['ports']} port(s)"
                f" - operator {meta.operator}"
                + (f", label {meta.label}" if meta.label else "") + "[/dim]"
            )
        elif stage == "portscan-done":
            console.print(f"[green]{data['alive']}[/green] host(s) responding of {data['scanned']}")
        elif stage == "host-fingerprinted" and data.get("vendor") != "unknown":
            console.print(f"  [dim]{data['host']}[/dim] -> {data['vendor']}")
        elif stage == "fingerprint-done":
            console.print(f"identified [green]{data['identified']}[/green] device(s)")
        elif stage == "rtsp-media-done":
            console.print(
                f"  [dim]{data['host']}[/dim] media: {data['streams']} stream(s)"
            )
        elif stage == "ssdp-done":
            console.print(
                f"  [dim]{data['host']}[/dim] ssdp: {data['responses']} response(s)"
                + (f", {data.get('upnp_devices', 0)} upnp" if data.get("upnp_devices") else "")
            )
        elif stage == "mdns-done":
            console.print(
                f"  [dim]{data['host']}[/dim] mdns: {data['responses']} service(s)"
                + (f", {data.get('camera_hints', 0)} camera-hint" if data.get("camera_hints") else "")
            )
        elif stage == "snmp-done":
            console.print(
                f"  [dim]{data['host']}[/dim] snmp: "
                + ("sys-descr" if data.get("sys_descr") else "no sys-descr")
                + f", {data['interfaces']} interface(s)"
                + (f" - {data['error']}" if data.get("error") else "")
            )
        elif stage == "checks-done":
            console.print(f"exploit checks complete: {data['findings']} finding(s)")
        elif stage == "adapter-done":
            console.print(
                f"  [dim]{data['host']}[/dim] adapter {data['adapter']}: "
                + ("reachable" if data.get("reachable") else "no response")
                + (" authenticated" if data.get("authenticated") else "")
                + (f", model {data['model']}" if data.get("model") else "")
                + (f", {data['findings']} finding(s)" if data.get("findings") else "")
            )
        elif stage == "adapters-done":
            console.print(
                f"vendor adapters: {data['adapters']} declared, {data['invoked']} invoked"
            )
        elif stage == "enrich-done":
            console.print(
                f"media endpoints: {data['streams']}  |  login surfaces: {data['login_surfaces']}"
            )
        elif stage == "screenshots-done":
            console.print(data["note"])
        elif stage == "templates-start":
            console.print(
                f"running {data['templates']} correlated template(s) "
                f"against {data['targets']} endpoint(s)"
            )
        elif stage == "templates-done":
            console.print(f"templates added {data['findings']} finding(s)")

    # Delegate scanner internals to the application services.  The CLI owns
    # argument parsing and presentation; the services own the scan pipeline.
    assessment = AssessmentService(net, options, meta, progress=progress)
    if args.profile_resources:
        from .app.profiling import profile_scan

        async def _profiled_run():
            async with profile_scan(outdir / "resource-profile.json") as profiler:
                scanned = await assessment.run(hosts)
            return scanned, profiler

        result, profiler = asyncio.run(_profiled_run())
        if not args.quiet:
            console.print(
                f"resource profile: {profiler.report()} "
                f"-> {outdir / 'resource-profile.json'}",
                markup=False,
            )
    else:
        result = asyncio.run(assessment.run(hosts))

    report = ReportService()
    written = report.write_all(result, outdir, _split(args.format))
    if not args.quiet:
        console_report.findings_table(console, result)
        console_report.credentials_table(console, result)
        console_report.streams_list(console, result)
    console_report.summary(console, result)
    console.print(f"\nrun record: [bold]{run_path}[/bold]")
    for path in written:
        console.print(f"report: [bold]{path}[/bold]")

    counts = result.stats.get("by_severity", {})
    return 1 if (counts.get("critical") or counts.get("high")) else 0


# ------------------------------------------------------------------ recon orchestrator

ProgressFn = Callable[[str, dict], None]


@dataclass(slots=True)
class _ReconContext:
    """Bundles the reusable pieces of one discover/inspect run."""

    net: NetConfig
    options: ScanOptions
    meta: Any
    progress: ProgressFn
    policy: ScopePolicy | None
    budget: Budget


def _asset_capabilities(device: Device) -> list[str]:
    """Derive executable capabilities from what we actually observed on a device."""
    capabilities = {"tcp-connect"}
    for svc in device.services:
        if svc.name in ("http", "https"):
            capabilities.add("http-get")
        if svc.name == "rtsp" or svc.port in (554, 8554, 10554):
            capabilities.add("rtsp-options")
            capabilities.add("rtsp-describe")
        if svc.port in (3702, 3703) or svc.name == "ws-discovery":
            capabilities.add("onvif-probe")
        if svc.name in ("dvrip", "dahua-dvrip") or svc.port in (37777, 34567, 8899):
            capabilities.add("vendor-api")
    return sorted(capabilities)


def _observations_for_device(device: Device) -> list[Observation]:
    """Build observations from a scanned device, preserving whatever was seen."""
    observations: list[Observation] = []
    for svc in device.services:
        data: dict[str, Any] = {}
        if svc.banner:
            data["banner"] = svc.banner
        if svc.http_status:
            data["status"] = svc.http_status
        if svc.http_server:
            data["server"] = svc.http_server
        if svc.http_title:
            data["title"] = svc.http_title
        if svc.http_realm:
            data["realm"] = svc.http_realm
        data["tls"] = svc.tls
        observations.append(
            Observation(
                id=f"obs:{device.host}:{svc.port}:banner",
                source="banner",
                target=f"{device.host}:{svc.port}",
                port=svc.port,
                protocol=svc.proto,
                data=data,
            )
        )
        if svc.name in ("http", "https"):
            observations.append(
                Observation(
                    id=f"obs:{device.host}:{svc.port}:http",
                    source="https" if svc.tls else "http",
                    target=f"{device.host}:{svc.port}",
                    port=svc.port,
                    protocol="https" if svc.tls else "http",
                    data=data,
                )
            )
    return observations


def _enrich_with_recon(ctx: _ReconContext, devices: list[Device]) -> dict[str, Any]:
    """Run the Phase 3b recon integration points over every live device.

    Returns a serializable summary (probe plans, graph, unknown-device reports).
    """
    planner = AdaptiveProbePlanner()
    fusion = FingerprintFusion()
    graph = ServiceGraph()
    summary: dict[str, Any] = {"devices": []}

    for device in devices:
        if not device.services:
            continue
        observations = _observations_for_device(device)
        capabilities = _asset_capabilities(device)

        # Multi-source identity fusion (explainable).
        hypothesis = fusion.fuse(observations)
        if hypothesis.vendor and not device.vendor:
            device.vendor = hypothesis.vendor or ""
            device.fingerprint_reasons = [hypothesis.explanation][:12]
        if hypothesis.model and not device.model:
            device.model = hypothesis.model
        if hypothesis.firmware and not device.firmware:
            device.firmware = hypothesis.firmware

        # Adaptive probe plan under budget and policy.
        plan = planner.plan_probes(device, observations, capabilities, ctx.budget, ctx.policy)

        # Service graph: assets, services, relationships.
        graph.add_asset(
            {"id": device.host, "type": device.device_type or "unknown",
             "host": device.host, "label": device.host,
             "attributes": {"vendor": device.vendor, "model": device.model}})
        for svc in device.services:
            graph.add_service(
                {"id": f"{device.host}:{svc.port}", "asset_id": device.host,
                 "port": svc.port, "protocol": svc.proto, "name": svc.name,
                 "attributes": {"banner": svc.banner, "http_server": svc.http_server}})
            graph.add_relationship(
                Relationship(
                    source=device.host, target=f"{device.host}:{svc.port}",
                    relationship=RelationshipType.HOSTS_SERVICE,
                    evidence=f"open port {svc.port} ({svc.name})",
                ))

        # Unknown-device safe research mode when no profile matched.
        unknown_report = None
        if not device.vendor:
            researcher = UnknownDeviceResearcher(bundle_dir=ctx.options.outdir)
            unknown_report = researcher.research(device, observations)
            # Never escalate merely because the device is unknown: safe-read-only only.
            capabilities = [c for c in capabilities if c in ("tcp-connect", "http-get",
                                                            "rtsp-options", "onvif-probe")]

        summary["devices"].append({
            "host": device.host,
            "hypothesis": _hypothesis_dict(hypothesis),
            "plan": {
                "probes_to_run": [p.id for p in plan.probes_to_run],
                "skipped_probes": plan.skipped_probes,
                "estimated_request_count": plan.estimated_request_count,
                "estimated_duration": plan.estimated_duration,
                "stopped": plan.stopped,
                "stop_reason": plan.stop_reason,
            },
            "unknown_device": (
                {
                    "role": unknown_report.role,
                    "confidence": unknown_report.confidence,
                    "unknown_confirmed": unknown_report.unknown_confirmed,
                    "summary": unknown_report.summary,
                }
                if unknown_report else None
            ),
        })

    summary["graph"] = graph.to_dict()
    return summary


def _hypothesis_dict(h: Any) -> dict[str, Any]:
    return {
        "vendor": h.vendor, "brand": h.brand, "oem": h.oem, "model": h.model,
        "firmware": h.firmware, "soc": h.soc, "stack": h.stack,
        "confidence": h.confidence.value,
        "evidence_refs": h.evidence_refs,
        "explanation": h.explanation,
        "alternatives": [_hypothesis_dict(a) for a in h.alternatives],
    }


class AssetStore:
    """Small JSON file-based local asset inventory (the evidence store)."""

    def __init__(self, directory: str | Path = ".kamkatz-inventory") -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    def _path(self, asset_id: str) -> Path:
        safe = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in asset_id)
        return self.directory / f"{safe}.json"

    def save(self, asset_id: str, data: dict[str, Any]) -> Path:
        path = self._path(asset_id)
        path.write_text(json.dumps(data, indent=2, default=str) + "\n", encoding="utf-8")
        return path

    def list(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for path in sorted(self.directory.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            out.append({"asset_id": path.stem, **data})
        return out

    def get(self, asset_id: str) -> dict[str, Any] | None:
        path = self._path(asset_id)
        if not path.is_file():
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None


# ------------------------------------------------------------------ subcommands
def cmd_discover(console: Console, args: argparse.Namespace) -> int:
    if not args.no_banner and not args.quiet:
        console_report.banner(console, __version__)

    scope = ScopeService()
    try:
        meta, hosts = scope.prepare(args.targets, target_file=args.target_file,
                                    operator=args.operator, label=args.label)
    except TargetError as exc:
        console.print(f"\n[bold red]bad target:[/bold red] {exc}\n")
        return 2
    if not hosts:
        console.print("[red]no targets resolved[/red]")
        return 2

    policy: ScopePolicy | None = None
    engagement_scope = None
    if args.scope:
        try:
            engagement_scope = load_scope(args.scope)
        except ScopeError as exc:
            console.print(f"\n[bold red]bad scope:[/bold red] {exc}\n")
            return 2
        if engagement_scope.expired():
            console.print(f"\n[bold red]scope expired:[/bold red] {engagement_scope.scope_id}\n")
            return 2
        policy = ScopePolicy(engagement_scope)
        out_of_scope = [host for host in hosts if not engagement_scope.is_in_scope(host)]
        if out_of_scope:
            console.print(f"\n[bold red]out of scope:[/bold red] {', '.join(out_of_scope)}\n")
            return 2

    if args.dry_run:
        console.print("[dim]dry run: validating scope and targets only, no network activity[/dim]")
        if policy is not None and engagement_scope is not None:
            window = engagement_scope.time_window
            console.print(
                f"scope {engagement_scope.scope_id} "
                f"(operator {engagement_scope.operator})"
                + (
                    f", expires {window.not_after.isoformat()}"
                    if window is not None and window.not_after is not None
                    else ""
                )
            )
        console.print(f"targets: {', '.join(hosts)}")
        console.print(f"{len(hosts)} host(s) in the plan\n")
        return 0

    outdir = Path(args.out)
    run_path = meta.write(outdir)

    net = NetConfig(
        timeout=args.timeout, connect_timeout=args.connect_timeout,
        concurrency=args.concurrency, host_concurrency=max(8, args.concurrency // 8),
        retries=args.retries, rate_delay=args.rate_delay, proxy=args.proxy,
    )
    options = ScanOptions(
        ports=_parse_ports(args),
        deep_fingerprint=not args.shallow,
        run_checks=True,
        run_templates=True,
        run_streams=True,
        run_login_discovery=True,
        run_onvif=True,
        snmp_communities=_split(args.snmp_community),
        outdir=outdir,
        scope_policy=policy,
        templates=template_loader.TemplateConfig(
            extra_dirs=[Path(d) for d in args.template_dir],
            allow_intrusive=args.exploit,
            timeout=args.timeout,
        ),
    )

    budget = Budget(
        max_requests_per_host=engagement_scope.max_requests if engagement_scope else 1000,
        max_requests_global=engagement_scope.max_requests if engagement_scope else 10000,
        rate_per_host=engagement_scope.rate_limit if engagement_scope else 10.0,
        concurrency_per_host=max(1, options.host_concurrency),
    )

    def show_progress(stage: str, data: dict) -> None:
        if args.quiet:
            return
        if stage == "start":
            console.print(
                f"[dim]discovering {data['hosts']} host(s) across {data['ports']} port(s)"
                f" - operator {meta.operator}" + (f", label {meta.label}" if meta.label else "")
                + "[/dim]"
            )
        elif stage == "portscan-done":
            console.print(f"[green]{data['alive']}[/green] host(s) responding of {data['scanned']}")
        elif stage == "fingerprint-done":
            console.print(f"identified [green]{data['identified']}[/green] device(s)")
        elif stage == "rtsp-media-done":
            console.print(f"  [dim]{data['host']}[/dim] media: {data['streams']} stream(s)")
        elif stage == "ssdp-done":
            console.print(f"  [dim]{data['host']}[/dim] ssdp: {data['responses']} response(s)")
        elif stage == "mdns-done":
            console.print(f"  [dim]{data['host']}[/dim] mdns: {data['responses']} service(s)")
        elif stage == "snmp-done":
            console.print(f"  [dim]{data['host']}[/dim] snmp: {data.get('error','') or 'ok'}")
        elif stage == "adapter-done":
            console.print(
                f"  [dim]{data['host']}[/dim] adapter {data['adapter']}: "
                + ("reachable" if data.get("reachable") else "no response")
                + (" authenticated" if data.get("authenticated") else "")
            )
        elif stage == "adapters-done":
            console.print(
                f"vendor adapters: {data['adapters']} declared, {data['invoked']} invoked"
            )
        elif stage == "enrich-done":
            console.print(
                f"media endpoints: {data['streams']}  |  login surfaces: {data['login_surfaces']}"
            )
        elif stage == "templates-done":
            console.print(f"templates added {data['findings']} finding(s)")

    assessment = AssessmentService(net, options, meta, progress=show_progress)
    result = asyncio.run(assessment.run(hosts))

    recon_ctx = _ReconContext(net, options, meta, show_progress, policy, budget)
    recon_summary = _enrich_with_recon(recon_ctx, result.devices)

    report = ReportService()
    written = report.write_all(result, outdir, _split(args.format))
    console_report.findings_table(console, result)
    console_report.summary(console, result)
    console.print(f"\nrun record: [bold]{run_path}[/bold]")
    for path in written:
        console.print(f"report: [bold]{path}[/bold]")

    console.print("\n[bold]recon integration[/bold]")
    console.print(json.dumps(recon_summary, indent=2)[:4000])
    counts = result.stats.get("by_severity", {})
    return 1 if (counts.get("critical") or counts.get("high")) else 0


def cmd_inspect(console: Console, args: argparse.Namespace) -> int:
    target = getattr(args, "target", None) or (args.targets[0] if args.targets else None)
    if not target:
        console.print("[red]inspect requires one target[/red]")
        return 2
    if args.dry_run:
        console.print(f"[dim]dry run: would inspect {target}[/dim]")
        return 0

    scope = ScopeService()
    try:
        meta, hosts = scope.prepare([target], operator=args.operator, label=args.label)
    except TargetError as exc:
        console.print(f"\n[bold red]bad target:[/bold red] {exc}\n")
        return 2

    net = NetConfig(timeout=4.0, connect_timeout=2.0, concurrency=32,
                    host_concurrency=8, retries=0)
    options = ScanOptions(ports=[80, 443, 554, 8000, 8080], outdir=Path(args.out))
    budget = Budget(max_requests_per_host=50, max_requests_global=200,
                    rate_per_host=5.0, concurrency_per_host=4)

    assessment = AssessmentService(net, options, meta)
    result = asyncio.run(assessment.run(hosts))

    ctx = _ReconContext(net, options, meta, lambda stage, data: None, None, budget)
    recon_summary = _enrich_with_recon(ctx, result.devices)

    if getattr(args, "expert_fixture", False):
        device = result.devices[0] if result.devices else None
        if device is not None:
            researcher = UnknownDeviceResearcher()
            report = researcher.research(device, _observations_for_device(device))
            console.print(json.dumps(researcher.expert_fixture_workflow(report), indent=2))
        else:
            console.print("[red]no device to inspect[/red]")
    else:
        console.print(json.dumps(recon_summary, indent=2)[:4000])
    return 0


def _load_run_document(argument: str) -> dict[str, Any]:
    """Load a run document from a report file, run directory or inventory directory."""
    path = Path(argument)
    if path.is_dir():
        for name in ("report.json", "run.json"):
            candidate = path / name
            if candidate.is_file():
                data = _read_json(candidate)
                if not isinstance(data, dict):
                    raise ValueError(f"{candidate}: run document must be a JSON object")
                return data
        assets = AssetStore(path).list()
        if assets:
            return {"devices": assets, "run": {"label": path.name}}
        raise FileNotFoundError(f"no report.json or run.json in {path}")
    if not path.is_file():
        raise FileNotFoundError(f"run document not found: {path}")
    data = _read_json(path)
    if not isinstance(data, dict):
        raise ValueError(f"{path}: run document must be a JSON object")
    return data


def _record_run_snapshots(history: AssetHistory, document: dict[str, Any]) -> int:
    """Record one snapshot per device in a run document; returns changed entries."""
    run_id = run_identity(document, "run")
    timestamp = run_timestamp(document)
    recorded = 0
    for device in document.get("devices") or []:
        if not isinstance(device, dict):
            continue
        try:
            snapshot = AssetSnapshot.from_device(device, run_id=run_id, timestamp=timestamp)
        except (TypeError, ValueError):
            continue
        if history.record(snapshot):
            recorded += 1
    return recorded


def _print_asset_diff(console: Console, diff: RunDiff) -> None:
    console.print(
        f"assets: [green]+{len(diff.new_assets)}[/green] "
        f"[red]-{len(diff.removed_assets)}[/red] ~{len(diff.changed_assets)}  "
        f"services: +{len(diff.new_services)} -{len(diff.removed_services)}  "
        f"findings: +{len(diff.new_findings)} -{len(diff.resolved_findings)}"
    )
    for asset in diff.new_assets:
        console.print(f"  [green]+ {asset}[/green]")
    for asset in diff.removed_assets:
        console.print(f"  [red]- {asset}[/red]")
    for change in diff.changed_assets:
        details: list[str] = []
        for item in change.get("identity") or []:
            details.append(f"{item['field']} {item['old'] or '-'} -> {item['new'] or '-'}")
        for item in change.get("services_added") or []:
            details.append(f"+{item['port']}/{item['protocol']}")
        for item in change.get("services_removed") or []:
            details.append(f"-{item['port']}/{item['protocol']}")
        console.print(f"  [yellow]~ {change['asset']}[/yellow] ({'; '.join(details) or 'metadata'})")


def cmd_inventory(console: Console, args: argparse.Namespace) -> int:
    if args.inventory_command == "diff":
        try:
            document_a = _load_run_document(args.run_a)
            document_b = _load_run_document(args.run_b)
        except (OSError, ValueError) as exc:
            console.print(f"[red]{exc}[/red]")
            return 1
        diff = diff_runs(document_a, document_b)
        if args.json:
            console.print(json.dumps(diff.to_dict(), indent=2), soft_wrap=True)
        elif args.markdown:
            console.print(render_diff_markdown(diff), markup=False)
        else:
            _print_asset_diff(console, diff)
        if args.record:
            history = AssetHistory(args.history)
            recorded = _record_run_snapshots(history, document_a)
            recorded += _record_run_snapshots(history, document_b)
            console.print(f"[dim]{recorded} snapshot(s) recorded in {args.history}[/dim]")
        return 0
    if args.inventory_command == "history":
        history = AssetHistory(args.history)
        timeline = history.timeline(args.asset_id)
        if not timeline:
            console.print(f"[red]no history for asset: {args.asset_id}[/red]")
            return 1
        changes = history.changes(args.asset_id)
        if args.json:
            console.print(
                json.dumps(
                    {
                        "asset_id": args.asset_id,
                        "lifecycle": history.lifecycle(args.asset_id),
                        "aliases": history.aliases(args.asset_id),
                        "timeline": [snapshot.to_dict() for snapshot in timeline],
                        "changes": [change.to_dict() for change in changes],
                    },
                    indent=2,
                ),
                soft_wrap=True,
            )
            return 0
        console.print(
            f"[bold]{args.asset_id}[/bold] lifecycle: {history.lifecycle(args.asset_id)}"
        )
        aliases = history.aliases(args.asset_id)
        if aliases:
            console.print(f"  aliases (same hardware fingerprint): {', '.join(aliases)}")
        for snapshot in timeline:
            services = ", ".join(
                f"{service['port']}/{service['protocol']}" for service in snapshot.services
            ) or "-"
            vendor = snapshot.identity.get("vendor") or "unknown"
            model = snapshot.identity.get("model") or ""
            console.print(
                f"  [dim]{time.strftime('%Y-%m-%d %H:%M', time.gmtime(snapshot.timestamp))}[/dim] "
                f"{snapshot.run_id}  {vendor} {model}  services: {services}"
            )
        if changes:
            console.print("[bold]changes[/bold]")
            for change in changes:
                console.print(
                    f"  {change.run_b or change.run_a}  {change.change_type}: "
                    f"{change.field} {change.old_value!r} -> {change.new_value!r}"
                )
        return 0
    store = AssetStore(args.dir)
    if args.inventory_command == "list":
        if args.dry_run:
            console.print(f"[dim]dry run: would list inventory in {args.dir}[/dim]")
            return 0
        assets = store.list()
        for asset in assets:
            console.print(f"{asset.get('asset_id')}  {asset.get('type','')}  {asset.get('host','')}")
        console.print(f"[dim]{len(assets)} asset(s)[/dim]")
        return 0
    if args.inventory_command == "show":
        if args.dry_run:
            console.print(f"[dim]dry run: would show {args.asset_id}[/dim]")
            return 0
        data = store.get(args.asset_id)
        if data is None:
            console.print(f"[red]asset not found: {args.asset_id}[/red]")
            return 1
        console.print(json.dumps(data, indent=2))
        return 0
    console.print(
        "[red]inventory subcommand required: list | show | diff | history[/red]"
    )
    return 2


def _report_document_for_run(record: Any) -> Any:
    """Build a :class:`ReportDocument` from the data frozen into a run record.

    ``findings_summary`` is the run's free-form result block: when it carries
    ``findings``/``assets``/``stats``/``limitations`` lists they become the
    report body, otherwise everything except those keys is exported as stats.
    """
    from .reporting.schema import ReportDocument

    summary = dict(record.findings_summary)
    findings = summary.get("findings")
    assets = summary.get("assets")
    limitations = summary.get("limitations")
    stats = summary.get("stats")
    if not isinstance(stats, dict):
        stats = {
            key: value
            for key, value in summary.items()
            if key not in ("findings", "assets", "limitations")
        }
    return ReportDocument(
        run=record,
        assets=list(assets) if isinstance(assets, list) else [],
        findings=list(findings) if isinstance(findings, list) else [],
        evidence_refs=record.evidence_ids,
        stats=stats,
        limitations=(
            [str(item) for item in limitations]
            if isinstance(limitations, list)
            else [
                "Exported from the immutable run record: only data recorded at "
                "finalization is included."
            ]
        ),
    )


def cmd_report(console: Console, args: argparse.Namespace) -> int:
    if args.report_command == "diff":
        try:
            document_a = _load_run_document(args.run_a)
            document_b = _load_run_document(args.run_b)
        except (OSError, ValueError) as exc:
            console.print(f"[red]{exc}[/red]")
            return 1
        diff = diff_runs(document_a, document_b)
        if args.json:
            console.print(json.dumps(diff.to_dict(), indent=2), soft_wrap=True)
        else:
            console.print(render_diff_markdown(diff), markup=False)
        return 0
    if args.report_command == "list":
        from .storage.database import RunStore

        records = RunStore(args.dir).list_runs()
        if args.json:
            console.print(
                json.dumps([record.to_dict() for record in records], indent=2), markup=False
            )
            return 0
        if not records:
            console.print("[dim]no run records[/dim]")
            return 0
        for record in records:
            console.print(
                f"{record.run_id}  {record.status}  {record.started_at}  "
                f"{record.operator or '-'}  {record.label or '-'}",
                markup=False,
            )
        return 0
    if args.report_command == "show":
        from .storage.database import RunStore

        record = RunStore(args.dir).get(args.run_id)
        if record is None:
            console.print(f"[red]run not found: {args.run_id}[/red]")
            return 1
        console.print(json.dumps(record.to_dict(), indent=2, sort_keys=True), markup=False, soft_wrap=True)
        return 0
    if args.report_command == "export":
        from .reporting.csv import write_csv_report
        from .reporting.html_static import write_static_html_report
        from .reporting.json import write_json_report
        from .reporting.markdown import write_markdown_report
        from .reporting.schema import validate_report
        from .storage.database import RunStore

        record = RunStore(args.dir).get(args.run_id)
        if record is None:
            console.print(f"[red]run not found: {args.run_id}[/red]")
            return 1
        try:
            document = _report_document_for_run(record)
        except ValueError as exc:
            console.print(f"[red]cannot build report: {exc}[/red]")
            return 1
        errors = validate_report(document)
        if errors:
            console.print("[red]report is not valid:[/red]")
            for error in errors:
                console.print(f"  - {error}", markup=False)
            return 1
        writers = {
            "json": (write_json_report, "json"),
            "md": (write_markdown_report, "md"),
            "markdown": (write_markdown_report, "md"),
            "csv": (write_csv_report, "csv"),
            "html": (write_static_html_report, "html"),
        }
        formats = [item.strip().lower() for item in args.format.split(",") if item.strip()]
        unknown = [item for item in formats if item not in writers]
        if not formats or unknown:
            console.print(
                f"[red]unknown format(s): {', '.join(unknown) or 'none given'} "
                f"(choose from {', '.join(sorted(writers))})[/red]"
            )
            return 2
        outdir = Path(args.out)
        written = []
        try:
            for fmt in formats:
                writer, extension = writers[fmt]
                written.append(writer(document, outdir / f"report-{record.run_id}.{extension}"))
        except (OSError, ValueError) as exc:
            console.print(f"[red]cannot export report: {exc}[/red]")
            return 1
        for path in written:
            console.print(f"wrote {path}", markup=False, soft_wrap=True)
        return 0
    console.print("[red]report subcommand required: diff | list | show | export[/red]")
    return 2


def cmd_evidence(console: Console, args: argparse.Namespace) -> int:
    from .evidence.storage import EvidenceStore

    store = EvidenceStore(args.dir)
    if args.evidence_command == "list":
        artifacts = store.list_for_run(args.run) if args.run else store.artifacts()
        if args.json:
            console.print(
                json.dumps([artifact.to_dict() for artifact in artifacts], indent=2), markup=False
            )
            return 0
        if not artifacts:
            console.print("[dim]no evidence artifacts[/dim]")
            return 0
        for artifact in artifacts:
            console.print(
                f"{artifact.evidence_id}  {artifact.redaction_state}  "
                f"{artifact.size:>8}  {artifact.mime_type}  {artifact.run_id}",
                markup=False,
            )
        return 0
    if args.evidence_command == "show":
        artifact = store.get(args.evidence_id)
        if artifact is None:
            console.print(f"[red]evidence not found: {args.evidence_id}[/red]")
            return 1
        payload = artifact.to_dict()
        payload["verified"] = store.verify(args.evidence_id)
        console.print(json.dumps(payload, indent=2, sort_keys=True), markup=False, soft_wrap=True)
        return 0
    if args.evidence_command == "verify":
        if store.get(args.evidence_id) is None:
            console.print(f"[red]evidence not found: {args.evidence_id}[/red]")
            return 1
        if store.verify(args.evidence_id):
            console.print(f"[green]verified[/green] {args.evidence_id}")
            return 0
        console.print(f"[red]verification failed[/red] {args.evidence_id}")
        return 1
    console.print("[red]evidence subcommand required: list | show | verify[/red]")
    return 2


def cmd_suppress(console: Console, args: argparse.Namespace) -> int:
    registry = SuppressionRegistry(args.registry)
    if args.suppress_command == "add":
        if args.expires is not None and args.expires < 0:
            console.print("[red]--expires must be zero or more days[/red]")
            return 2
        now = time.time()
        suppression = Suppression(
            finding_key=args.finding_key,
            reason=args.reason,
            operator=args.operator or default_operator(),
            created_at=now,
            expires_at=None if args.expires is None else now + args.expires * 86400,
            accepted_risk=not args.not_accepted_risk,
            scope_id=args.scope_id,
        )
        try:
            registry.add(suppression)
        except SuppressionError as exc:
            console.print(f"[red]{exc}[/red]")
            return 2
        console.print(
            f"[green]suppressed[/green] {suppression.finding_key} "
            f"({suppression.suppression_id}), expires {suppression.expires_at_iso or 'never'}"
        )
        return 0
    if args.suppress_command == "list":
        if args.active:
            entries = registry.active()
        elif args.expired:
            entries = registry.expired()
        else:
            entries = registry.all()
        if args.json:
            console.print(
                json.dumps([item.to_dict() for item in entries], indent=2), soft_wrap=True
            )
            return 0
        if not entries:
            console.print("[dim]no suppressions[/dim]")
            return 0
        now = time.time()
        for item in entries:
            state = "expired" if item.is_expired(now) else "active"
            label = "accepted-risk" if item.accepted_risk else "suppressed"
            console.print(
                f"{item.suppression_id}  {state}  {label}  {item.finding_key}  "
                f"expires {item.expires_at_iso or 'never'}  {item.reason} ({item.operator})"
            )
        return 0
    if args.suppress_command == "remove":
        if registry.remove(args.suppression_id):
            console.print(f"removed {args.suppression_id}")
            return 0
        console.print(f"[red]suppression not found: {args.suppression_id}[/red]")
        return 1
    console.print("[red]suppress subcommand required: add | list | remove[/red]")
    return 2


def cmd_export(console: Console, args: argparse.Namespace) -> int:
    if args.export_command != "bundle":
        console.print("[red]export subcommand required: bundle[/red]")
        return 2
    try:
        runs = [_load_run_document(item) for item in args.runs]
        assets = AssetStore(args.inventory).list()
        suppression_path = Path(args.suppressions)
        suppressions = (
            SuppressionRegistry(suppression_path).all() if suppression_path.is_file() else []
        )
        evidence = _read_json(Path(args.evidence)) if args.evidence else []
    except (OSError, ValueError) as exc:
        console.print(f"[red]{exc}[/red]")
        return 1
    try:
        path = export_bundle(
            runs,
            assets,
            evidence,
            suppressions,
            args.out,
            schema_version=args.schema_version,
            tool_version=__version__,
        )
    except (OSError, ValueError) as exc:
        console.print(f"[red]{exc}[/red]")
        return 1
    console.print(
        f"exported bundle: [bold]{path}[/bold] "
        f"({len(runs)} run(s), {len(assets)} asset(s), {len(suppressions)} suppression(s))"
    )
    return 0


def _materialize_bundle(bundle: Bundle, directory: Path) -> list[Path]:
    """Restore a bundle's documents under ``directory`` with private permissions."""
    written: list[Path] = []
    for index, document in enumerate(bundle.runs):
        run_id = run_identity(document, f"run-{index:02d}")
        safe = "".join(char if char.isalnum() or char in ("-", "_") else "_" for char in run_id)
        written.append(
            write_private_json(directory / "runs" / f"{index:02d}-{safe}.json", document)
        )
    for index, asset in enumerate(bundle.assets):
        asset_id = str(asset.get("asset_id") or asset.get("host") or f"asset-{index:02d}")
        safe = "".join(char if char.isalnum() or char in ("-", "_") else "_" for char in asset_id)
        written.append(write_private_json(directory / "inventory" / f"{safe}.json", asset))
    if bundle.suppressions:
        written.append(
            write_private_json(
                directory / "suppressions.json",
                {
                    "kind": "suppression_registry",
                    "schema_version": max(
                        (int(item.get("schema_version", 1)) for item in bundle.suppressions),
                        default=1,
                    ),
                    "suppressions": bundle.suppressions,
                },
            )
        )
    if bundle.evidence_manifest:
        written.append(
            write_private_json(directory / "evidence-manifest.json", bundle.evidence_manifest)
        )
    return written


def cmd_import(console: Console, args: argparse.Namespace) -> int:
    if args.import_command != "bundle":
        console.print("[red]import subcommand required: bundle[/red]")
        return 2
    try:
        bundle = import_bundle(args.file)
        if args.to_version is not None:
            bundle = bundle.migrate_to(args.to_version)
    except (OSError, ValueError) as exc:
        console.print(f"[red]{exc}[/red]")
        return 1
    problems = bundle.validate()
    if problems:
        console.print("[red]bundle validation failed:[/red]")
        for problem in problems:
            console.print(f"  - {problem}")
        return 1
    counts = bundle.counts()
    if args.json:
        console.print(
            json.dumps(
                {
                    "source": bundle.source_path,
                    "schema_version": bundle.schema_version,
                    "created_at": bundle.created_at,
                    "tool_version": bundle.tool_version,
                    "counts": counts,
                },
                indent=2,
            ),
            soft_wrap=True,
        )
    else:
        console.print(f"bundle {bundle.source_path} (schema v{bundle.schema_version})")
        console.print(
            f"  runs: {counts['runs']}  assets: {counts['assets']}  "
            f"evidence: {counts['evidence']}  suppressions: {counts['suppressions']}"
        )
    if args.out:
        written = _materialize_bundle(bundle, Path(args.out))
        console.print(f"[dim]{len(written)} file(s) restored under {args.out}[/dim]")
    return 0


def cmd_completion(console: Console, args: argparse.Namespace) -> int:
    """Print a shell completion script. Pure string rendering, no sockets."""
    from .app.completions import CompletionError, generate_completion

    try:
        script = generate_completion(args.shell)
    except CompletionError as exc:
        console.print(f"[red]{exc}[/red]")
        return 2
    console.print(script.rstrip("\n"), soft_wrap=True, markup=False, highlight=False)
    return 0


def cmd_version(console: Console, args: argparse.Namespace) -> int:
    """Print the tool version and the runtime it is running on."""
    import platform

    info = {
        "kamkatz": __version__,
        "python": platform.python_version(),
        "platform": (platform.system() or "unknown").lower(),
        "machine": platform.machine() or "unknown",
    }
    if args.as_json:
        console.print(json.dumps(info, indent=2), markup=False, soft_wrap=True)
        return 0
    console.print(f"kamkatz {info['kamkatz']}")
    console.print(f"python {info['python']} ({info['platform']} {info['machine']})", markup=False)
    return 0


# ------------------------------------------------------------------ profile family
def _render_scope_profile(console: Console, path: str, action: str) -> int:
    """Validate or explain one scope/policy YAML file.

    Shared by ``profile validate|explain`` and ``scope validate|explain`` so the
    two spellings can never drift apart.
    """
    from rich.table import Table

    from .scope import ScopeError, load_scope

    try:
        scope = load_scope(path)
    except ScopeError as exc:
        console.print(f"[red]invalid scope/policy profile:[/red] {exc}")
        return 2
    if action == "validate":
        console.print(f"[green]valid[/green] scope/policy profile: {path}")
        return 0
    rows = [
        ("scope id", scope.scope_id),
        ("operator", scope.operator),
        ("engagement", scope.engagement),
        ("authorized", ", ".join(scope.authorized) or "-"),
        ("exclusions", ", ".join(scope.exclusions) or "-"),
        ("action classes", ", ".join(sorted(c.value for c in scope.allowed_action_classes))),
        ("max hosts", str(scope.max_hosts)),
        ("max requests", str(scope.max_requests)),
        ("rate limit", str(scope.rate_limit)),
        ("concurrency", str(scope.concurrency)),
    ]
    table = Table(title=f"scope/policy: {path}", title_justify="left")
    table.add_column("field")
    table.add_column("value", overflow="fold")
    for label, value in rows:
        table.add_row(label, value)
    console.print(table)
    if scope.exclusions:
        console.print("[dim]exclusions are enforced before any request leaves the process.[/dim]")
    return 0


def cmd_profile(console: Console, args: argparse.Namespace) -> int:
    """Inspect built-in scan profiles and validate scope/policy files."""
    from rich.table import Table

    from .core.net import PORT_PROFILES, profile_ports
    from .network.policy import PolicyClasses

    action = getattr(args, "profile_cmd", None) or "list"
    if action == "list":
        table = Table(title="port profiles", title_justify="left")
        table.add_column("profile")
        table.add_column("ports", justify="right")
        for name in sorted(PORT_PROFILES):
            table.add_row(name, str(len(profile_ports(name))))
        console.print(table)
        presets = sorted(name for name in vars(PolicyClasses) if name.isupper() and not name.startswith("_"))
        console.print("policy classes: " + ", ".join(presets))
        return 0
    if action == "show":
        name = args.name
        if name in PORT_PROFILES:
            ports = profile_ports(name)
            console.print(f"[bold]{name}[/bold]: {len(ports)} port(s)")
            console.print(", ".join(str(port) for port in ports))
            return 0
        preset_name = name.upper().replace("-", "_")
        preset = getattr(PolicyClasses, preset_name, None)
        if preset is None:
            console.print(f"[red]unknown profile:[/red] {name}")
            return 2
        console.print(f"[bold]{preset_name}[/bold]: {preset.description}")
        console.print(
            "action classes: " + ", ".join(sorted(c.value for c in preset.action_classes))
        )
        return 0
    # validate / explain a scope-policy YAML file
    return _render_scope_profile(console, args.file, action)


# ------------------------------------------------------------------ checks family
def _resolve_check_entry_ids(check_id: str) -> list[str]:
    """Map a verification-module name (or KB entry id) to knowledge-base entry ids."""
    checks_base.load_all()
    by_check = kb.entries_by_check()
    if check_id in checks_base.REGISTRY:
        return [entry.id for entry in by_check.get(check_id, [])]
    return [check_id]


def cmd_checks_family(console: Console, args: argparse.Namespace) -> int:
    """List, show, search or run one verification module."""
    from rich.table import Table

    checks_base.load_all()
    by_check = kb.entries_by_check()
    action = getattr(args, "checks_cmd", None) or "list"
    if action == "list":
        return cmd_checks(console, None)
    if action == "show":
        name = args.check_id
        if name not in checks_base.REGISTRY:
            console.print(f"[red]unknown check:[/red] {name}")
            return 2
        console.print(f"[bold]{name}[/bold]: {checks_base.DESCRIPTIONS.get(name, '')}")
        bound = by_check.get(name, [])
        if bound:
            console.print("proves: " + ", ".join(entry.id for entry in bound))
        else:
            console.print("proves: [dim]no knowledge-base entry bound[/dim]")
        return 0
    if action == "search":
        needle = args.text.lower()
        table = Table(title=f"checks matching {args.text!r}", title_justify="left")
        table.add_column("module")
        table.add_column("proves", overflow="fold")
        for name in checks_base.available_checks():
            description = checks_base.DESCRIPTIONS.get(name, "")
            if needle in name.lower() or needle in description.lower():
                table.add_row(name, description)
        console.print(table)
        return 0
    # run <check-id> <targets...>: delegate to the scan engine with --only
    entry_ids = _resolve_check_entry_ids(args.check_id)
    if not entry_ids:
        console.print(
            f"[red]{args.check_id}[/red] is not bound to any knowledge-base entry; "
            "run it through the scan engine with --only <entry-id> instead."
        )
        return 2
    parser = build_parser()
    argv = [*args.targets, "--only", ",".join(entry_ids)]
    if args.dry_run:
        argv.append("--dry-run")
    scan_args = parser.parse_args(argv)
    return cmd_scan(console, scan_args)


# ------------------------------------------------------------------ protocols family
#: Recon protocol modules and the capability each contributes.
RECON_PROTOCOLS: tuple[tuple[str, str], ...] = (
    ("onvif", "WS-Discovery, device/media/PTZ services"),
    ("rtsp", "OPTIONS/DESCRIBE, SDP parsing, auth challenges"),
    ("rtp-rtcp", "RTP/RTCP metadata and stream classification"),
    ("http-surface", "HTTP/TLS/web-root characterization"),
    ("ssdp", "SSDP/UPnP discovery"),
    ("mdns", "mDNS/Bonjour service discovery"),
    ("snmp", "read-only SNMP inventory (operator credentials)"),
    ("pcap", "offline PCAP import"),
    ("dvrip", "Xiongmai/Sofia DVRIP framing"),
)


def cmd_protocols(console: Console, args: argparse.Namespace) -> int:
    """List, show or diagnose protocol adapters and recon modules."""
    from rich.table import Table

    from .recon.adapters import all_adapters

    action = getattr(args, "protocols_cmd", None) or "list"
    adapters = all_adapters()
    if action == "list":
        table = Table(title=f"{len(adapters)} vendor protocol adapters", title_justify="left")
        table.add_column("protocol id")
        table.add_column("vendor family")
        table.add_column("roles", overflow="fold")
        for protocol_id, cls in sorted(adapters.items()):
            table.add_row(protocol_id, getattr(cls, "oem_family", "-"), ", ".join(cls.device_roles))
        console.print(table)
        proto = Table(title=f"{len(RECON_PROTOCOLS)} recon protocol modules", title_justify="left")
        proto.add_column("protocol")
        proto.add_column("contributes", overflow="fold")
        for name, what in RECON_PROTOCOLS:
            proto.add_row(name, what)
        console.print(proto)
        return 0
    if action == "show":
        cls = adapters.get(args.protocol_id)
        if cls is None:
            console.print(f"[red]unknown protocol adapter:[/red] {args.protocol_id}")
            return 2
        contract = cls.contract()
        table = Table(title=f"adapter contract: {args.protocol_id}", title_justify="left")
        table.add_column("field")
        table.add_column("value", overflow="fold")
        for key, value in contract.items():
            if isinstance(value, (list, tuple)):
                value = ", ".join(str(v) for v in value) or "-"
            elif isinstance(value, dict):
                value = ", ".join(f"{k}={v}" for k, v in value.items()) or "-"
            table.add_row(str(key), str(value))
        console.print(table)
        return 0
    # doctor
    from .app.diagnostics import diagnose_tools, diagnostics_report

    console.print(diagnostics_report(diagnose_tools(probe_versions=True)), markup=False)
    return 0


# ------------------------------------------------------------------ config family
def cmd_config(console: Console, args: argparse.Namespace) -> int:
    """Show, create or validate kamkatz.toml."""
    from pathlib import Path as _Path

    from .app.config import (
        OperatorConfig,
        find_config,
        load_config,
        validate_config_file,
        write_config,
    )

    action = getattr(args, "config_cmd", None) or "show"
    if action == "init":
        path = _Path(args.file)
        try:
            written = write_config(path, force=args.force)
        except FileExistsError as exc:
            console.print(f"[red]{exc}[/red]")
            return 2
        console.print(f"wrote [bold]{written}[/bold]")
        return 0
    if action == "validate":
        path = _Path(args.file)
        if not path.is_file():
            console.print(f"[red]no such file:[/red] {path}")
            return 2
        try:
            errors = validate_config_file(path)
        except Exception as exc:  # malformed TOML
            console.print(f"[red]invalid TOML:[/red] {exc}")
            return 2
        if errors:
            for error in errors:
                console.print(f"[red]✗[/red] {error}")
            return 2
        console.print(f"[green]valid[/green] configuration: {path}")
        return 0
    # show
    path = _Path(args.file) if args.file else find_config()
    if path is None:
        cfg = OperatorConfig()
        source = "(built-in defaults; no kamkatz.toml found)"
    else:
        cfg = load_config(path)
        source = str(path)
    console.print(f"configuration: {source}", markup=False)
    for key, value in cfg.to_dict().items():
        console.print(f"  {key} = {value!r}", markup=False)
    return 0


def cmd_doctor(console: Console, args: argparse.Namespace) -> int:
    """Print platform support and tool diagnostics; nonzero if a required tool is missing."""
    from .app.diagnostics import (
        diagnose_tools,
        diagnostics_report,
        diagnostics_to_dict,
    )
    from .app.platform import PLATFORM_MATRIX, current_platform, validate_platform

    info = current_platform()
    warnings = validate_platform(info)
    row = PLATFORM_MATRIX.lookup(info.os, info.arch)
    diags = diagnose_tools(probe_versions=True)

    if getattr(args, "as_json", False):
        payload = {
            "platform": info.to_dict(),
            "support": row.to_dict() if row is not None else None,
            "warnings": warnings,
            **diagnostics_to_dict(diags),
        }
        console.print(json.dumps(payload, indent=2), markup=False, soft_wrap=True)
    else:
        console.print(
            f"[bold]platform[/bold] {info.os}/{info.arch}  "
            f"python {info.python_version}  "
            f"curses {'available' if info.curses_available else 'unavailable'}",
            markup=True,
        )
        console.print(
            f"support: {row.status if row is not None else 'best-effort'}"
            + (f" - {row.note}" if row is not None and row.note else ""),
            markup=False,
        )
        for warning in warnings:
            console.print(f"[yellow]warning[/yellow]: {warning}")
        console.print("")
        console.print("platform matrix:")
        for support in PLATFORM_MATRIX.rows:
            console.print(
                f"  {support.os}/{support.arch:<7} {support.status:<11} {support.note}",
                markup=False,
            )
        console.print("")
        console.print(diagnostics_report(diags), markup=False, highlight=False)

    return 1 if any(d.required and not d.found for d in diags) else 0


def cmd_data(console: Console, args: argparse.Namespace) -> int:
    """Manage offline data packs: list, validate, update, rollback."""
    from .app.data_packs import (
        DataPackError,
        list_data_packs,
        rollback_data_pack,
        update_from_bundle,
        validate_data_pack,
    )

    if args.data_command == "list":
        packs = list_data_packs(args.store)
        if getattr(args, "as_json", False):
            console.print(json.dumps(packs, indent=2), markup=False, soft_wrap=True)
            return 0
        if not packs:
            console.print("no data packs installed")
            return 0
        for pack in packs:
            console.print(
                f"{pack['pack_id']} {pack['version']} "
                f"({pack['files']} file(s), installed {pack['installed_at'] or 'unknown'})",
                markup=False,
            )
        return 0

    if args.data_command == "validate":
        from rich.markup import escape

        report = validate_data_pack(args.path)
        if args.as_json:
            console.print(json.dumps(report.to_dict(), indent=2), markup=False, soft_wrap=True)
            return 0 if report.valid else 1
        if report.manifest is not None:
            console.print(
                f"pack {report.manifest.pack_id} {report.manifest.version} "
                f"(schema v{report.manifest.schema_version}, {len(report.files)} file(s))"
            )
        for warning in report.warnings:
            console.print(f"[yellow]warning[/yellow]: {escape(warning)}")
        for error in report.errors:
            console.print(f"[red]error[/red]: {escape(error)}")
        if report.valid:
            console.print(f"[green]{escape(args.path)}: valid data pack[/green]")
            return 0
        console.print(f"[red]{escape(args.path)}: {len(report.errors)} problem(s)[/red]")
        return 1

    if args.data_command == "update":
        from .app.data_signing import DataPackSignatureError, load_hmac_key

        hmac_key = None
        if args.require_signed or args.key_file:
            try:
                hmac_key = load_hmac_key(key_file=args.key_file, env_var=args.env)
            except DataPackSignatureError as exc:
                console.print(f"[red]{exc}[/red]")
                return 1
        try:
            result = update_from_bundle(
                args.path,
                args.store,
                offline=args.offline,
                require_signed=args.require_signed,
                hmac_key=hmac_key,
            )
        except DataPackError as exc:
            console.print(f"[red]{exc}[/red]")
            return 1
        if args.as_json:
            console.print(json.dumps(result.to_dict(), indent=2), markup=False, soft_wrap=True)
            return 0
        if not result.changed:
            console.print(
                f"{result.pack_id} {result.version} is already installed and unchanged"
            )
            return 0
        console.print(
            f"installed {result.pack_id} {result.version} "
            f"(was {result.previous_version or 'not installed'})"
        )
        console.print(f"  diff: {result.diff.summary()}")
        console.print(f"  path: {result.installed_path}", markup=False)
        if result.backup_path is not None:
            console.print(f"  backup: {result.backup_path}", markup=False)
        console.print("[dim]offline update: only local files were read[/dim]")
        return 0

    if args.data_command == "rollback":
        try:
            restored = rollback_data_pack(args.pack_id, args.store)
        except DataPackError as exc:
            console.print(f"[red]{exc}[/red]")
            return 1
        if args.as_json:
            console.print(json.dumps({"pack_id": args.pack_id, "path": str(restored)}, indent=2),
                          markup=False, soft_wrap=True)
            return 0
        console.print(f"restored {args.pack_id} to {restored}", markup=False)
        return 0

    if args.data_command == "sign":
        from .app.data_signing import DataPackSignatureError, load_hmac_key, sign_pack

        try:
            key = load_hmac_key(key_file=args.key_file, env_var=args.env)
            signature = sign_pack(args.path, args.key_id, key)
        except DataPackSignatureError as exc:
            console.print(f"[red]{exc}[/red]")
            return 1
        if args.as_json:
            console.print(json.dumps(signature.to_dict(), indent=2), markup=False, soft_wrap=True)
            return 0
        console.print(
            f"signed {signature.pack_id} {signature.version} with key {signature.key_id}",
            markup=False,
        )
        console.print(f"  manifest sha256: {signature.manifest_sha256}", markup=False)
        console.print(f"  signature: {signature.signature}", markup=False)
        console.print("[dim]symmetric integrity only: this is not vendor PKI[/dim]")
        return 0

    if args.data_command == "verify":
        from .app.data_signing import DataPackSignatureError, load_hmac_key, verify_pack

        try:
            key = load_hmac_key(key_file=args.key_file, env_var=args.env)
        except DataPackSignatureError as exc:
            console.print(f"[red]{exc}[/red]")
            return 1
        verified = verify_pack(args.path, hmac_key=key)
        if args.as_json:
            console.print(
                json.dumps({"path": args.path, "verified": verified}, indent=2),
                markup=False,
                soft_wrap=True,
            )
            return 0 if verified else 1
        if verified:
            console.print(f"[green]{args.path}: signature verified[/green]")
            return 0
        console.print(f"[red]{args.path}: signature did NOT verify[/red]")
        return 1

    console.print(
        "[red]data subcommand required: list | validate | update | rollback | sign | verify[/red]"
    )
    return 2


def cmd_release(console: Console, args: argparse.Namespace) -> int:
    """Release readiness: mechanical checks or the release notes."""
    from rich.markup import escape

    if args.release_command == "check":
        from .app.release import check_release

        result = check_release(args.root)
        if args.as_json:
            console.print(json.dumps(result, indent=2), markup=False, soft_wrap=True)
            return 0 if result["ready"] else 1
        console.print("[bold]mechanical checks[/bold]")
        for name, item in result["mechanical"].items():
            marker = "[green]pass[/green]" if item["status"] == "pass" else "[red]fail[/red]"
            console.print(f"  {marker} {name}: {escape(item['detail'])}")
        console.print("[bold]release checklist[/bold]")
        for name, status in result["items"].items():
            style = {"pass": "green", "confirmed": "green", "fail": "red"}.get(status, "yellow")
            console.print(f"  [{style}]{status}[/{style}] {name}")
        if result["ready"]:
            console.print("[green]all checks pass and every item is confirmed[/green]")
            return 0
        console.print(f"[red]release blocked: {len(result['blocked_reasons'])} reason(s)[/red]")
        for reason in result["blocked_reasons"]:
            console.print(f"  - {escape(reason)}", markup=False)
        return 1

    if args.release_command == "notes":
        from pathlib import Path

        path = Path(args.path)
        if not path.is_file():
            console.print(f"[red]{path}: release notes file not found[/red]")
            return 1
        console.print(path.read_text(encoding="utf-8"), markup=False, highlight=False, end="")
        return 0

    console.print("[red]release subcommand required: check | notes[/red]")
    return 2


def _apply_config_defaults(args: argparse.Namespace, argv: list[str]) -> argparse.Namespace:
    """Apply ``kamkatz.toml`` defaults for options the operator did not pass.

    An explicit CLI flag always wins; configuration only fills defaults.  When no
    configuration file exists this is a no-op.
    """
    from pathlib import Path as _Path

    from .app.config import find_config, load_config

    explicit = getattr(args, "config", None)
    path = _Path(explicit) if explicit else find_config()
    if path is None or not path.is_file():
        return args
    cfg = load_config(path)
    flags = set(argv)
    if not ({"-o", "--out"} & flags):
        args.out = cfg.outdir
    if "--format" not in flags:
        args.format = cfg.format
    if "--operator" not in flags and cfg.operator:
        args.operator = cfg.operator
    if "--profile" not in flags:
        args.profile = cfg.profile
    if not ({"--creds", "--credentials", "--no-creds"} & flags):
        args.creds = cfg.creds
    if "--screenshots" not in flags and cfg.screenshots:
        args.screenshots = True
    if not ({"-c", "--concurrency"} & flags):
        args.concurrency = cfg.concurrency
    return args


# ------------------------------------------------------- KAMKATZ 2.0 handlers
def cmd_camera(console: Console, args: argparse.Namespace) -> int:
    """Dispatch ``camera`` to the media or hardware family by sub-command name."""
    if getattr(args, "hardware_command", None):
        from .camera.hardware.cli import cmd_camera_hardware

        return cmd_camera_hardware(console, args)
    if getattr(args, "media_command", None):
        from .camera.media.cli import cmd_camera_media

        return cmd_camera_media(console, args)
    console.print(
        "[red]camera subcommand required: streams | view | snapshot | "
        "capabilities | controls | ptz[/red]"
    )
    return 2


def cmd_assets(console: Console, args: argparse.Namespace) -> int:
    """Dispatch ``assets`` to traffic history or the existing inventory handler."""
    if getattr(args, "traffic_command", None):
        from .network.correlation.cli import cmd_traffic_history

        return cmd_traffic_history(console, args)
    if getattr(args, "assets_command", None) in ("list", "show"):
        # reuse cmd_inventory unchanged by giving it the dest it expects
        args.inventory_command = args.assets_command
        return cmd_inventory(console, args)
    console.print(
        "[red]assets subcommand required: list | show | traffic-history | traffic-diff[/red]"
    )
    return 2


def cmd_scope(console: Console, args: argparse.Namespace) -> int:
    action = getattr(args, "scope_command", None)
    if action not in ("validate", "explain"):
        console.print("[red]scope subcommand required: validate | explain[/red]")
        return 2
    return _render_scope_profile(console, args.file, action)


def cmd_targets(console: Console, args: argparse.Namespace) -> int:
    action = getattr(args, "targets_command", None)
    if action == "expand":
        # exactly the ``scan --expand`` path
        return cmd_expand(console, args)
    if action == "validate":
        try:
            hosts = list(iter_targets(args.targets, args.target_file))
        except TargetError as exc:
            console.print(f"[red]{exc}[/red]")
            return 2
        console.print(f"[green]valid[/green] target list: {len(hosts)} host(s)")
        return 0
    console.print("[red]targets subcommand required: expand | validate[/red]")
    return 2


def cmd_plan(console: Console, args: argparse.Namespace) -> int:
    """Print the scan plan by reusing ``scan --dry-run`` (scope checks, no sockets)."""
    argv = list(args.targets)
    if getattr(args, "target_file", None):
        argv += ["--file", args.target_file]
    if getattr(args, "profile", None):
        argv += ["--profile", args.profile]
    if getattr(args, "scope", None):
        argv += ["--scope", args.scope]
    argv.append("--dry-run")
    scan_args = build_parser().parse_args(argv)
    return cmd_scan(console, scan_args)


def _vuln_table(console: Console, entries: list[Any]) -> None:
    from rich.table import Table
    from rich.text import Text

    table = Table(title=f"{len(entries)} vulnerability entries", title_justify="left")
    table.add_column("entry", overflow="fold")
    table.add_column("sev", width=8)
    table.add_column("confidence", overflow="fold")
    table.add_column("cve", overflow="fold")
    table.add_column("title", overflow="fold")
    for entry in entries:
        table.add_row(
            Text(entry.entry_id),
            Text(entry.severity.value),
            Text(entry.confidence.value),
            Text(", ".join(entry.cves) or "-"),
            Text(entry.title),
        )
    console.print(table)


def _vuln_detail(console: Console, entry: Any) -> None:
    from rich.text import Text

    console.print(Text(f"{entry.entry_id}: {entry.title}", style="bold"))
    console.print(
        f"  severity {entry.severity.value}, confidence {entry.confidence.value}",
        markup=False,
    )
    if entry.cves:
        console.print(f"  cve: {', '.join(entry.cves)}", markup=False)
    if entry.vendors():
        console.print(f"  vendors: {', '.join(entry.vendors())}", markup=False)
    if entry.description:
        console.print(f"  {entry.description}", markup=False)
    if entry.remediation:
        console.print(f"  remediation: {entry.remediation}", markup=False)
    for reference in entry.references:
        console.print(f"  reference: {reference.url}", markup=False)


def cmd_vuln(console: Console, args: argparse.Namespace) -> int:
    """Read-only access to the bundled vulnerability knowledge base."""
    from .vuln.knowledge_base import CatalogError, bundled_knowledge_base

    action = getattr(args, "vuln_command", None)
    if action not in ("list", "show", "search"):
        console.print("[red]vuln subcommand required: list | show | search[/red]")
        return 2
    try:
        catalog = bundled_knowledge_base()
    except (CatalogError, OSError) as exc:
        console.print(f"[red]cannot load the vulnerability knowledge base:[/red] {exc}")
        return 1
    if action == "show":
        entry = catalog.get(args.entry_id)
        if entry is None:
            console.print(f"[red]unknown vulnerability entry:[/red] {args.entry_id}")
            return 2
        if getattr(args, "as_json", False):
            console.print(json.dumps(entry.to_dict(), indent=2), markup=False, soft_wrap=True)
        else:
            _vuln_detail(console, entry)
        return 0
    entries = catalog.search(
        vendor=getattr(args, "vendor", None),
        cve=getattr(args, "cve", None),
        severity=getattr(args, "severity", None),
        product=getattr(args, "product", None),
    )
    if action == "search":
        needle = args.text.strip().lower()
        entries = [
            entry
            for entry in entries
            if needle in entry.entry_id.lower()
            or needle in entry.title.lower()
            or needle in entry.description.lower()
            or any(needle in cve.lower() for cve in entry.cves)
        ]
    if getattr(args, "as_json", False):
        console.print(
            json.dumps([entry.to_dict() for entry in entries], indent=2),
            markup=False,
            soft_wrap=True,
        )
    else:
        _vuln_table(console, entries)
    return 0


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    # Allow both ``kamkatz --tui`` and ``kamkatz tui`` syntax.
    argv = list(argv)
    if argv and argv[0] == "tui":
        argv.pop(0)
        argv.insert(0, "--tui")
    # Subcommands are detected before parsing so the top-level positional
    # ``targets`` (used by ``kamkatz <host>``) never swallows a sub-command
    # name, and a bare target list keeps working exactly as before.
    subcommand = None
    if argv and argv[0] in SUBCOMMANDS:
        subcommand = argv.pop(0)
    parser = build_parser()
    console = Console()
    try:
        if subcommand in ("discover", "inspect"):
            args = parser.parse_args(argv)
            if subcommand == "discover":
                return cmd_discover(console, args)
            return cmd_inspect(console, args)
        if subcommand in ("scan", "assess"):
            args = parser.parse_args(argv)
            args = _apply_config_defaults(args, argv)
            if args.expand:
                return cmd_expand(console, args)
            if subcommand == "assess":
                # the assessment profile is explicitly non-destructive: never
                # guess credentials and never run state-changing verification
                args.creds = False
                args.exploit = False
            return cmd_scan(console, args)
        if subcommand == "profile":
            args = _build_profile_parser().parse_args(argv)
            return cmd_profile(console, args)
        if subcommand == "checks":
            args = _build_checks_parser().parse_args(argv)
            return cmd_checks_family(console, args)
        if subcommand == "protocols":
            args = _build_protocols_parser().parse_args(argv)
            return cmd_protocols(console, args)
        if subcommand == "config":
            args = _build_config_parser().parse_args(argv)
            return cmd_config(console, args)
        if subcommand == "capture":
            from .network.capture.cli import cmd_capture
            from .network.reconstruction.cli import cmd_capture_media

            args = _build_capture_parser().parse_args([subcommand, *argv])
            if getattr(args, "capture_handler", None) == "media":
                return cmd_capture_media(console, args)
            return cmd_capture(console, args)
        if subcommand == "traffic":
            from .network.analysis.cli import cmd_traffic

            args = _build_traffic_parser().parse_args([subcommand, *argv])
            return cmd_traffic(console, args)
        if subcommand == "replay":
            from .network.replay.cli import cmd_replay

            args = _build_replay_parser().parse_args([subcommand, *argv])
            return cmd_replay(console, args)
        if subcommand == "playback":
            from .camera.media.cli import cmd_playback

            args = _build_playback_parser().parse_args([subcommand, *argv])
            return cmd_playback(console, args)
        if subcommand == "camera":
            args = _build_camera_parser().parse_args(argv)
            return cmd_camera(console, args)
        if subcommand == "assets":
            args = _build_assets_parser().parse_args(argv)
            return cmd_assets(console, args)
        if subcommand == "scope":
            args = _build_scope_parser().parse_args(argv)
            return cmd_scope(console, args)
        if subcommand == "targets":
            args = _build_targets_parser().parse_args(argv)
            return cmd_targets(console, args)
        if subcommand == "plan":
            args = _build_plan_parser().parse_args(argv)
            return cmd_plan(console, args)
        if subcommand == "vuln":
            args = _build_vuln_parser().parse_args(argv)
            return cmd_vuln(console, args)
        if subcommand == "inventory":
            args = _build_inventory_parser().parse_args(argv)
            return cmd_inventory(console, args)
        if subcommand == "vendors":
            args = _build_vendors_parser().parse_args(argv)
            return cmd_vendor_profiles(console, args)
        if subcommand == "firmware":
            args = _build_firmware_parser().parse_args(argv)
            return cmd_firmware(console, args)
        if subcommand == "msf":
            args = _build_msf_parser().parse_args(argv)
            return cmd_msf(console, args)
        if subcommand == "integrations":
            args = _build_integrations_parser().parse_args(argv)
            return cmd_integrations(console, args)
        if subcommand == "templates":
            args = _build_templates_parser().parse_args(argv)
            return cmd_templates_tools(console, args)
        if subcommand == "nse":
            args = _build_nse_parser().parse_args(argv)
            return cmd_nse(console, args)
        if subcommand == "poc":
            args = _build_poc_parser().parse_args(argv)
            return cmd_poc(console, args)
        if subcommand == "report":
            args = _build_report_parser().parse_args(argv)
            return cmd_report(console, args)
        if subcommand == "evidence":
            args = _build_evidence_parser().parse_args(argv)
            return cmd_evidence(console, args)
        if subcommand == "suppress":
            args = _build_suppress_parser().parse_args(argv)
            return cmd_suppress(console, args)
        if subcommand == "export":
            args = _build_export_parser().parse_args(argv)
            return cmd_export(console, args)
        if subcommand == "import":
            args = _build_import_parser().parse_args(argv)
            return cmd_import(console, args)
        if subcommand == "doctor":
            args = _build_doctor_parser().parse_args(argv)
            return cmd_doctor(console, args)
        if subcommand == "data":
            args = _build_data_parser().parse_args(argv)
            return cmd_data(console, args)
        if subcommand == "release":
            args = _build_release_parser().parse_args(argv)
            return cmd_release(console, args)
        if subcommand == "completion":
            args = _build_completion_parser().parse_args(argv)
            return cmd_completion(console, args)
        if subcommand == "version":
            args = _build_version_parser().parse_args(argv)
            return cmd_version(console, args)
        args = parser.parse_args(argv)
        args = _apply_config_defaults(args, argv)
        if args.tui:
            # Imported lazily so parser-only consumers (shell completions) never
            # pull in the TUI.
            from .tui import main as tui_main

            return tui_main(
                targets=args.targets, profile=args.profile,
                concurrency=args.concurrency, outdir=args.out,
            )
        if args.exploits:
            return cmd_exploits(console, args)
        if args.vendors:
            return cmd_vendors(console)
        if args.adapters:
            return cmd_adapters(console)
        if args.templates:
            return cmd_templates(console, args)
        if args.checks:
            return cmd_checks(console, args)
        if args.expand:
            return cmd_expand(console, args)
        if args.targets or args.target_file:
            return cmd_scan(console, args)
    except KeyboardInterrupt:
        console.print("\n[yellow]interrupted[/yellow]")
        return 130
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
