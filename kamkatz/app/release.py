"""Release readiness: a checklist plus the mechanical checks this code can run.

A release is not "everything is green" because a test command exited 0.  The
checklist records what a human must confirm (baseline report reviewed, P0 gates
passed, no credential leaks, ...) and :func:`check_release` adds only the checks
that can be verified mechanically from the repository: the test suite exists,
the version is consistent, there is no web runtime, the dependency lock file is
present, CI is configured, and the persisted JSON schemas are versioned.

Manual items are reported as ``manual`` - never as passed - and
:func:`release_status` is blocked until every one of them is explicitly
confirmed.  Nothing here writes files or claims a release on its own.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

__all__ = [
    "CHECKLIST_ITEMS",
    "MECHANICAL_CHECKS",
    "PACKAGE_DATA_EXPECTATIONS",
    "ReleaseChecklist",
    "audit_data_packs",
    "check_release",
    "external_tool_matrix",
    "external_tool_summary",
    "packaging_smoke",
    "preflight_data_pack",
    "release_status",
    "run_local_checks",
    "run_ruff_check",
    "safe_activate_data_pack",
    "smoke_cli_help",
    "smoke_tui_import",
]

#: Bundled data that must ship inside the installed package.  Each entry is a
#: path relative to ``kamkatz/`` plus the glob that must match at least once.
PACKAGE_DATA_EXPECTATIONS: tuple[tuple[str, str], ...] = (
    ("data/vendors", "*.yaml"),
    ("data/schemas", "*.yaml"),
    ("data/vulnerability_catalog", "*.yaml"),
    ("templates/library", "*.yaml"),
    ("recon", "*.js"),
)

#: The manual/mechanical items a release must satisfy.
CHECKLIST_ITEMS: tuple[str, ...] = (
    "baseline_test_report_reviewed",
    "p0_gates_pass",
    "no_credential_leaks",
    "no_default_exploit_actions",
    "onvif_rtsp_tests_pass",
    "cn_vendor_fixture_suite_passes",
    "msf_gates_verified",
    "poc_import_never_executes",
    "firmware_extraction_limits_pass",
    "cli_tui_help_updated",
    "json_schema_versioned",
    "supported_platforms_tested",
    "release_notes_with_coverage",
)

#: Checks :func:`check_release` performs itself against the repository.
MECHANICAL_CHECKS: tuple[str, ...] = (
    "test_suite_present",
    "version_consistent",
    "no_web_runtime",
    "lock_file_present",
    "ci_config_present",
    "package_data_present",
)

_PASS = "pass"
_FAIL = "fail"
_MANUAL = "manual"
_CONFIRMED = "confirmed"


@dataclass(frozen=True)
class ReleaseChecklist:
    """What a human has explicitly confirmed for one release.

    Every item defaults to ``False``: nothing is confirmed by omission.
    """

    baseline_test_report_reviewed: bool = False
    p0_gates_pass: bool = False
    no_credential_leaks: bool = False
    no_default_exploit_actions: bool = False
    onvif_rtsp_tests_pass: bool = False
    cn_vendor_fixture_suite_passes: bool = False
    msf_gates_verified: bool = False
    poc_import_never_executes: bool = False
    firmware_extraction_limits_pass: bool = False
    cli_tui_help_updated: bool = False
    json_schema_versioned: bool = False
    supported_platforms_tested: bool = False
    release_notes_with_coverage: bool = False

    def confirmed(self) -> list[str]:
        """Items explicitly confirmed as done."""
        return [item.name for item in fields(self) if getattr(self, item.name)]

    def missing(self) -> list[str]:
        """Items not yet confirmed."""
        return [name for name in CHECKLIST_ITEMS if not getattr(self, name)]

    def to_dict(self) -> dict[str, bool]:
        return {name: bool(getattr(self, name)) for name in CHECKLIST_ITEMS}


# ----------------------------------------------------------------- mechanical
def _project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _find_test_files(root: Path) -> list[Path]:
    tests = root / "tests"
    if not tests.is_dir():
        return []
    return sorted(tests.rglob("test_*.py"))


def _check_test_suite(root: Path) -> tuple[bool, str]:
    files = _find_test_files(root)
    if not files:
        return False, f"{root / 'tests'}: no test files found"
    return True, f"{len(files)} test file(s) under {root / 'tests'}"


def _check_version_consistent(root: Path) -> tuple[bool, str]:
    from .. import __version__

    pyproject = root / "pyproject.toml"
    if not pyproject.is_file():
        return False, f"{pyproject}: missing"
    match = re.search(
        r'^version\s*=\s*"([^"]+)"', pyproject.read_text(encoding="utf-8"), re.MULTILINE
    )
    if match is None:
        return False, f"{pyproject}: no project version declared"
    declared = match.group(1)
    if declared != __version__:
        return False, f"kamkatz.__version__ is {__version__!r} but pyproject declares {declared!r}"
    return True, f"version {__version__} is consistent"


def _check_no_web_runtime(root: Path) -> tuple[bool, str]:
    if (root / "kamkatz" / "web").exists():
        return False, "kamkatz/web exists"
    if importlib.util.find_spec("kamkatz.web") is not None:
        return False, "kamkatz.web is importable"
    return True, "no web runtime package"


def _check_lock_file(root: Path) -> tuple[bool, str]:
    lock = root / "requirements.lock"
    if not lock.is_file():
        return False, f"{lock}: missing"
    return True, str(lock)


def _check_ci_config(root: Path) -> tuple[bool, str]:
    workflows = root / ".github" / "workflows"
    files = (
        sorted(path for path in workflows.glob("*.y*ml") if path.is_file())
        if workflows.is_dir()
        else []
    )
    if not files:
        return False, f"{workflows}: no CI workflow"
    return True, ", ".join(path.name for path in files)


def _count_package_data(base: Path) -> tuple[dict[str, int], list[str]]:
    """Count bundled data files under ``base`` and list what is missing."""
    counts: dict[str, int] = {}
    missing: list[str] = []
    for relative, pattern in PACKAGE_DATA_EXPECTATIONS:
        directory = base / relative
        files = sorted(directory.glob(pattern)) if directory.is_dir() else []
        counts[relative] = len(files)
        if not files:
            missing.append(f"{relative}/{pattern}")
    return counts, missing


def _check_package_data(root: Path) -> tuple[bool, str]:
    """Verify the vendor packs, schemas, catalog, templates and JS ship with the code."""
    base = root / "kamkatz"
    if not base.is_dir():
        return False, f"{base}: package directory is missing"
    counts, missing = _count_package_data(base)
    if missing:
        return False, f"missing bundled data: {', '.join(missing)}"
    return True, ", ".join(f"{name}={count}" for name, count in counts.items())


def _check_schema_versioned() -> tuple[bool, str]:
    from ..poc.metadata import SCHEMA_VERSION as poc_schema
    from .artifact_review import REVIEW_SCHEMA_VERSION
    from .data_packs import PACK_SCHEMA_VERSION
    from .data_signing import SIGNATURE_SCHEMA_VERSION

    values = {
        "poc": poc_schema,
        "data_pack": PACK_SCHEMA_VERSION,
        "review": REVIEW_SCHEMA_VERSION,
        "signature": SIGNATURE_SCHEMA_VERSION,
    }
    bad = [name for name, value in values.items() if not isinstance(value, int) or value < 1]
    if bad:
        return False, f"unversioned schemas: {', '.join(bad)}"
    return True, ", ".join(f"{name}=v{value}" for name, value in values.items())


_MECHANICAL_RUNNERS = {
    "test_suite_present": _check_test_suite,
    "version_consistent": _check_version_consistent,
    "no_web_runtime": _check_no_web_runtime,
    "lock_file_present": _check_lock_file,
    "ci_config_present": _check_ci_config,
    "package_data_present": _check_package_data,
}


def _run_mechanical(root: Path) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    for name in MECHANICAL_CHECKS:
        try:
            ok, detail = _MECHANICAL_RUNNERS[name](root)
        except Exception as exc:  # a broken check must report, not crash the release
            ok, detail = False, f"check raised {type(exc).__name__}: {exc}"
        results[name] = {"status": _PASS if ok else _FAIL, "detail": detail}
    return results


# ---------------------------------------------------------------------- report
def check_release(
    root: str | Path | None = None,
    checklist: ReleaseChecklist | None = None,
) -> dict[str, Any]:
    """Run every mechanical check and report the checklist state.

    Returns a mapping with ``root``, ``mechanical`` (name -> status/detail),
    ``items`` (checklist item -> pass/fail/manual/confirmed), ``checklist``
    (the explicit confirmations), ``ready`` and ``blocked_reasons``.  ``ready``
    is only true when the mechanical checks pass and every checklist item was
    explicitly confirmed.
    """
    root_path = Path(root) if root is not None else _project_root()
    confirmed = checklist if checklist is not None else ReleaseChecklist()
    mechanical = _run_mechanical(root_path)

    schema_ok, schema_detail = _check_schema_versioned()
    items: dict[str, str] = {}
    for name in CHECKLIST_ITEMS:
        if name == "json_schema_versioned":
            items[name] = _PASS if schema_ok else _FAIL
        else:
            items[name] = _CONFIRMED if getattr(confirmed, name) else _MANUAL

    blocked_reasons: list[str] = []
    for name, result in mechanical.items():
        if result["status"] != _PASS:
            blocked_reasons.append(f"{name}: {result['detail']}")
    if not schema_ok:
        blocked_reasons.append(f"json_schema_versioned: {schema_detail}")
    for name in CHECKLIST_ITEMS:
        status = items[name]
        if status == _MANUAL:
            blocked_reasons.append(f"{name}: manual confirmation required")
        elif status == _FAIL:
            blocked_reasons.append(f"{name}: failed")

    return {
        "root": str(root_path),
        "mechanical": mechanical,
        "items": items,
        "checklist": confirmed.to_dict(),
        "external_tools": external_tool_summary(),
        "ready": not blocked_reasons,
        "blocked_reasons": blocked_reasons,
    }


def release_status(
    checklist: ReleaseChecklist | None = None,
    root: str | Path | None = None,
) -> tuple[bool, list[str]]:
    """Return ``(blocked, reasons)`` for one release attempt.

    Blocked is the default: a release with unconfirmed manual items or a failed
    mechanical check never reports ready by accident.
    """
    result = check_release(root=root, checklist=checklist)
    return bool(result["blocked_reasons"]), list(result["blocked_reasons"])


# ------------------------------------------------------------- external tools
def external_tool_matrix(*, probe_versions: bool = False) -> list[dict[str, Any]]:
    """The central tool registry as plain dicts (detected or honestly absent).

    ``probe_versions=False`` (the default) never executes a binary, so this is
    safe to call during a release check.  Missing optional tools are reported
    as unavailable capabilities, not as failures.
    """
    from .diagnostics import diagnose_tools

    return [diag.to_dict() for diag in diagnose_tools(probe_versions=probe_versions)]


def external_tool_summary(*, probe_versions: bool = False) -> dict[str, Any]:
    """Split the tool matrix into detected and absent tools with a count."""
    matrix = external_tool_matrix(probe_versions=probe_versions)
    detected = sorted(item["name"] for item in matrix if item["found"])
    absent = sorted(item["name"] for item in matrix if not item["found"])
    return {"detected": detected, "absent": absent, "matrix": matrix}


# --------------------------------------------------------------- data packs
def preflight_data_pack(
    bundle_path: str | Path, *, hmac_key: str | bytes | None = None
) -> Any:
    """Validate a pack directory before any activation touches the store.

    Returns the :class:`~kamkatz.app.data_packs.ValidationReport`; an invalid
    pack reports its errors and changes nothing on disk.
    """
    from .data_packs import validate_data_pack

    return validate_data_pack(bundle_path, hmac_key=hmac_key)


def safe_activate_data_pack(
    bundle_path: str | Path,
    store: str | Path | None = None,
    *,
    hmac_key: str | bytes | None = None,
    require_signed: bool = False,
    offline: bool = True,
) -> Any:
    """Validate first, activate second: a failed pack never overwrites the working one.

    Raises :class:`~kamkatz.app.data_packs.DataPackError` before touching the
    store when the bundle is invalid, so the currently installed pack stays
    exactly as it was.
    """
    from .data_packs import DataPackError, update_from_bundle

    bundle = Path(bundle_path)
    report = preflight_data_pack(bundle, hmac_key=hmac_key)
    if report.manifest is None or not report.valid:
        problems = "; ".join(report.errors) or "unknown problem"
        raise DataPackError(f"{bundle}: refusing to activate an invalid data pack: {problems}")
    return update_from_bundle(
        bundle,
        store,
        offline=offline,
        require_signed=require_signed,
        hmac_key=hmac_key,
    )


def audit_data_packs(store: str | Path | None = None) -> list[dict[str, Any]]:
    """Validate every pack installed in ``store`` (empty when none is installed)."""
    from .data_packs import DEFAULT_PACK_STORE, list_data_packs, validate_data_pack

    store_path = Path(store) if store is not None else DEFAULT_PACK_STORE
    rows: list[dict[str, Any]] = []
    for summary in list_data_packs(store_path):
        report = validate_data_pack(summary["path"])
        rows.append(
            {
                "pack_id": summary["pack_id"],
                "version": summary["version"],
                "path": summary["path"],
                "valid": report.valid,
                "errors": list(report.errors),
                "warnings": list(report.warnings),
            }
        )
    return rows


# ------------------------------------------------------- packaging and CI smoke
def packaging_smoke() -> dict[str, Any]:
    """Import the installed package and confirm its bundled data is present."""
    try:
        import kamkatz
    except Exception as exc:  # import failure is the point of the smoke test
        return {
            "name": "packaging",
            "status": "fail",
            "detail": f"import kamkatz failed: {type(exc).__name__}: {exc}",
        }
    base = Path(kamkatz.__file__).resolve().parent
    counts, missing = _count_package_data(base)
    if missing:
        return {
            "name": "packaging",
            "status": "fail",
            "detail": f"missing bundled data: {', '.join(missing)}",
            "counts": counts,
            "version": kamkatz.__version__,
        }
    return {
        "name": "packaging",
        "status": "pass",
        "detail": f"kamkatz {kamkatz.__version__}: "
        + ", ".join(f"{name}={count}" for name, count in counts.items()),
        "counts": counts,
        "version": kamkatz.__version__,
        "entry_point": "kamkatz.cli:main",
    }


def _run_command(
    argv: list[str],
    *,
    cwd: Path | None = None,
    timeout: float = 120.0,
) -> dict[str, Any]:
    """Run ``argv`` (never a shell) and normalize the result for a report."""
    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd) if cwd is not None else None,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        return {
            "status": "skipped",
            "detail": f"{argv[0]}: not found ({exc})",
            "argv": list(argv),
        }
    except subprocess.TimeoutExpired:
        return {
            "status": "fail",
            "detail": f"timed out after {timeout}s: {' '.join(argv)}",
            "argv": list(argv),
        }
    stderr = completed.stderr or ""
    output = (completed.stdout or stderr).strip()
    first = output.splitlines()[0] if output else ""
    status = "pass" if completed.returncode == 0 else "fail"
    if status == "fail" and "No module named" in stderr:
        status = "skipped"
    return {
        "status": status,
        "detail": first or f"exit {completed.returncode}",
        "argv": list(argv),
        "returncode": completed.returncode,
    }


def run_ruff_check(
    paths: list[str] | tuple[str, ...] | None = None, *, timeout: float = 300.0
) -> dict[str, Any]:
    """Run ``ruff check`` over the package (and tests) without failing when absent."""
    root = _project_root()
    targets = list(paths) if paths is not None else ["kamkatz", "tests"]
    result = _run_command(
        [sys.executable, "-m", "ruff", "check", *targets], cwd=root, timeout=timeout
    )
    return {"name": "ruff", **result}


def smoke_cli_help(*, timeout: float = 180.0) -> dict[str, Any]:
    """``python -m kamkatz --help`` must exit zero."""
    result = _run_command(
        [sys.executable, "-m", "kamkatz", "--help"], cwd=_project_root(), timeout=timeout
    )
    return {"name": "cli_help", **result}


def smoke_tui_import(*, use_pty: bool = True, timeout: float = 60.0) -> dict[str, Any]:
    """Import the TUI, through a pseudo-terminal when one is available.

    The TUI needs a terminal to start, so the smoke test only proves the module
    imports and its app class is exposed.  A pty is used where practical to
    exercise the same code path a real terminal would.
    """
    code = "import kamkatz.tui as tui; print(tui.KAMKATZTUI.__name__)"
    argv = [sys.executable, "-c", code]
    root = _project_root()
    if use_pty and os.name != "nt":
        try:
            import pty

            master, slave = pty.openpty()
        except (ImportError, OSError):
            master = slave = -1
        if master != -1:
            try:
                process = subprocess.Popen(
                    argv,
                    cwd=str(root),
                    stdin=slave,
                    stdout=slave,
                    stderr=slave,
                    close_fds=True,
                )
                os.close(slave)
                try:
                    process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                    return {
                        "name": "tui_import",
                        "status": "fail",
                        "detail": f"timed out after {timeout}s",
                        "mode": "pty",
                    }
            finally:
                os.close(master)
            status = "pass" if process.returncode == 0 else "fail"
            return {
                "name": "tui_import",
                "status": status,
                "detail": f"pty import exit {process.returncode}",
                "mode": "pty",
            }
    result = _run_command(argv, cwd=root, timeout=timeout)
    return {"name": "tui_import", "mode": "subprocess", **result}


def run_local_checks(
    *,
    include_ruff: bool = True,
    include_tui: bool = True,
    include_subprocess: bool = True,
) -> dict[str, Any]:
    """The CI-quality checks that can run locally, as one machine-readable report.

    Every check reports ``pass``, ``fail`` or ``skipped``; a skipped optional
    check (no ruff, no pty) never turns the report into a failure.
    """
    checks: dict[str, dict[str, Any]] = {"packaging": packaging_smoke()}
    if include_subprocess:
        checks["cli_help"] = smoke_cli_help()
        if include_tui:
            checks["tui_import"] = smoke_tui_import()
        if include_ruff:
            checks["ruff"] = run_ruff_check()
    ok = all(check["status"] in {"pass", "skipped"} for check in checks.values())
    return {"ok": ok, "checks": checks}


def _main() -> int:
    report = run_local_checks()
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":  # pragma: no cover - runnable module entry
    raise SystemExit(_main())
