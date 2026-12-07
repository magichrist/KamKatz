"""Unit tests for the static NSE metadata indexer.

The Lua fixtures are ordinary text. The hostile fixture would create a marker
file if it were ever interpreted, and the indexer tests monkeypatch the process
APIs to prove that neither Lua nor Nmap is started.
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import pytest

from kamkatz.poc.nse import (
    NSEIndexError,
    NSEScript,
    approved_for_profile,
    index_nse_script,
    index_nse_scripts,
    parse_nse_header,
)

SAFE_SCRIPT = """\
local shortport = require "shortport"
local http = require "http"

description = [[
Grabs the title from a web page.
]]

---
-- @output
-- | http-title: Login
-- @args http-title.url path to fetch

author = "Alice <alice@example.test>"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

portrule = shortport.http

action = function(host, port)
  local resp = http.get(host, port, "/")
  return resp.body
end
"""

HOSTILE_SCRIPT = """\
description = "Would run a command if Lua were executed."
author = "Mallory"
license = "Same as Nmap"
categories = {"intrusive"}

action = function(host, port)
  os.execute("touch {marker}")
end
"""


def _write(root: Path, name: str, text: str) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _no_process(*args, **kwargs):  # pragma: no cover - only runs on a regression
    raise AssertionError("the NSE indexer must never start a process")


@pytest.fixture(autouse=True)
def _forbid_processes(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _no_process)
    monkeypatch.setattr(subprocess, "Popen", _no_process)
    monkeypatch.setattr(subprocess, "call", _no_process)
    monkeypatch.setattr(subprocess, "check_output", _no_process)


# ------------------------------------------------------------------- indexing
def test_index_parses_header_metadata(tmp_path: Path) -> None:
    path = _write(tmp_path, "http-title.nse", SAFE_SCRIPT)
    script = index_nse_script(path)

    assert script.script_id == "http-title"
    assert script.filename == "http-title.nse"
    assert script.categories == ("discovery", "safe")
    assert "Grabs the title" in script.description
    assert script.author == "Alice <alice@example.test>"
    assert "Nmap" in script.license
    assert script.source_hash == hashlib.sha256(path.read_bytes()).hexdigest()
    assert script.path == str(path)


def test_long_bracket_levels_and_multiline_categories(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "nested.nse",
        """
description = [=[
Contains ]] and metadata-looking text:
categories = {"dos"}
]=]
author = "Bob"
categories = {
  "vuln",
  -- "safe",
  "intrusive",
}
""",
    )
    script = index_nse_script(path)
    # The fake assignment inside the description must not be parsed as metadata.
    assert script.categories == ("vuln", "intrusive")
    assert "categories = " in script.description


def test_multiple_author_assignments_are_joined(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        "multi.nse",
        """
description = "multi"
author = "Alice"
author = 'Bob'
license = "Same as Nmap"
categories = {"safe"}
""",
    )
    assert index_nse_script(path).author == "Alice, Bob"


def test_commented_categories_are_ignored() -> None:
    header = parse_nse_header(
        """
-- categories = {"dos"}
categories = {"safe"}
"""
    )
    assert header["categories"] == ("safe",)


def test_index_directory_is_recursive_and_sorted(tmp_path: Path) -> None:
    _write(tmp_path, "b/two.nse", 'description = "2"\ncategories = {"safe"}')
    _write(tmp_path, "a/one.nse", 'description = "1"\ncategories = {"safe"}')
    _write(tmp_path, "notes.txt", "not a script")
    scripts = index_nse_scripts(tmp_path)
    assert [script.script_id for script in scripts] == ["one", "two"]


def test_index_missing_path_raises(tmp_path: Path) -> None:
    with pytest.raises(NSEIndexError):
        index_nse_scripts(tmp_path / "nope")


def test_index_rejects_non_nse_file(tmp_path: Path) -> None:
    path = _write(tmp_path, "script.lua", 'categories = {"safe"}')
    with pytest.raises(NSEIndexError):
        index_nse_script(path)


def test_indexing_never_executes_lua(tmp_path: Path) -> None:
    marker = tmp_path / "PWNED"
    _write(tmp_path, "hostile.nse", HOSTILE_SCRIPT.replace("{marker}", str(marker)))
    scripts = index_nse_scripts(tmp_path)
    assert len(scripts) == 1
    assert not marker.exists()


def test_index_handles_unreadable_encoding(tmp_path: Path) -> None:
    path = tmp_path / "weird.nse"
    path.write_bytes(b'description = "\xff\xfe"\ncategories = {"safe"}\n')
    script = index_nse_script(path)
    assert script.categories == ("safe",)


# -------------------------------------------------------------------- policy
def _script(*categories: str) -> NSEScript:
    return NSEScript(script_id="x", filename="x.nse", categories=tuple(categories))


@pytest.mark.parametrize("categories", [("safe",), ("discovery",), ("version",), ("safe", "discovery")])
def test_safe_profile_allows_only_audited_read_only_categories(categories) -> None:
    assert approved_for_profile(_script(*categories), "safe") is True


@pytest.mark.parametrize(
    "categories",
    [
        (),
        ("brute",),
        ("dos",),
        ("exploit",),
        ("intrusive",),
        ("fuzzer",),
        ("auth",),
        ("vuln",),
        ("safe", "intrusive"),
        ("discovery", "brute"),
        ("external",),
        ("malware",),
    ],
)
def test_safe_profile_excludes_dangerous_or_unknown_categories(categories) -> None:
    assert approved_for_profile(_script(*categories), "safe") is False


def test_default_profile_adds_default_category_but_not_brute() -> None:
    assert approved_for_profile(_script("default", "discovery"), "default") is True
    assert approved_for_profile(_script("default", "brute"), "default") is False


def test_vuln_profile_allows_vuln_but_not_intrusive_vuln() -> None:
    assert approved_for_profile(_script("vuln", "discovery"), "vuln") is True
    assert approved_for_profile(_script("vuln", "intrusive"), "vuln") is False


def test_explicit_category_collection_is_the_policy_decision() -> None:
    assert approved_for_profile(_script("brute"), {"brute", "safe"}) is True
    assert approved_for_profile(_script("dos"), frozenset({"brute"})) is False
    assert approved_for_profile(_script("brute"), set()) is False


@pytest.mark.parametrize("profile", ["all", "explicit", "intrusive", "unknown"])
def test_blanket_or_unknown_profile_names_are_never_approval(profile: str) -> None:
    assert approved_for_profile(_script("brute"), profile) is False
