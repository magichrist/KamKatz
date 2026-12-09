"""Behaviour of the reconciled KAMKATZ 2.0 CLI families.

The new spellings must reuse the existing machinery instead of forking it:
expansion, ``vuln`` reads the existing
knowledge base handlers.
"""

from __future__ import annotations

import json

import pytest

from kamkatz.cli import main

# ------------------------------------------------------------------- vuln family


def test_vuln_search_finds_an_existing_entry(capsys: pytest.CaptureFixture[str]) -> None:
    from kamkatz.vuln.knowledge_base import bundled_knowledge_base

    entry = bundled_knowledge_base().all_entries()[0]
    assert main(["vuln", "search", entry.entry_id, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert entry.entry_id in [item["entry_id"] for item in payload]


def test_vuln_show_known_and_unknown(capsys: pytest.CaptureFixture[str]) -> None:
    from kamkatz.vuln.knowledge_base import bundled_knowledge_base

    entry = bundled_knowledge_base().all_entries()[0]
    assert main(["vuln", "show", entry.entry_id]) == 0
    assert entry.entry_id in capsys.readouterr().out

    assert main(["vuln", "show", "no-such-entry"]) == 2
    assert "unknown vulnerability entry" in capsys.readouterr().out


def test_vuln_list_filters_by_severity(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["vuln", "list", "--severity", "critical", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload
    assert all(item["severity"] == "critical" for item in payload)


