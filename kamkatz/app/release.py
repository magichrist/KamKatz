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
import re
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any

__all__ = [
    "CHECKLIST_ITEMS",
    "MECHANICAL_CHECKS",
    "ReleaseChecklist",
    "check_release",
    "release_status",
]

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
