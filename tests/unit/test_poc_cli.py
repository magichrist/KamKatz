"""Smoke tests for the ``templates``/``nse``/``poc`` CLI subcommands."""

from __future__ import annotations

import json
from pathlib import Path

from kamkatz.cli import main

NUCLEI_TEMPLATE = """\
id: CVE-2024-0001
info:
  name: Example camera disclosure
  severity: high
  tags: cve,cve2024
http:
  - method: GET
    path: ["{{BaseURL}}/System/deviceInfo"]
    matchers:
      - type: status
        status: [200]
"""


def _write(root: Path, name: str, text: str) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _nuclei_dir(tmp_path: Path) -> Path:
    root = tmp_path / "nuclei"
    _write(root, "simple.yaml", NUCLEI_TEMPLATE)
    _write(
        root,
        "unsafe.yaml",
        """
id: evil
info:
  name: evil
  tags: code
code:
  - engine: [sh, -c]
    source: "touch PWNED"
""",
    )
    return root


def _nse_dir(tmp_path: Path) -> Path:
    root = tmp_path / "scripts"
    _write(
        root,
        "http-title.nse",
        'description = "title"\nauthor = "alice"\ncategories = {"discovery", "safe"}',
    )
    _write(
        root,
        "http-brute.nse",
        'description = "brute"\nauthor = "bob"\ncategories = {"brute", "intrusive"}',
    )
    return root


def _manifest(tmp_path: Path) -> Path:
    path = tmp_path / "artifacts.json"
    path.write_text(
        json.dumps(
            {
                "poc-0001": {
                    "artifact_id": "poc-0001",
                    "kind": "poc",
                    "source": {"sha256": "a" * 64},
                    "execution": {"language": "python", "requires_network": False},
                    "trust": {
                        "status": "declarative-safe-candidate",
                        "reviewed_by": "alice",
                        "reviewed_at": "2026-01-02",
                        "static_analysis": "passed",
                        "lab_test": "passed",
                        "sandbox_required": True,
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    return path


# ------------------------------------------------------------------ templates
def test_templates_import_and_translate(tmp_path: Path, capsys) -> None:
    index = tmp_path / "index.json"
    assert main(["templates", "import", str(_nuclei_dir(tmp_path)), "--index", str(index)]) == 0
    output = capsys.readouterr().out
    assert "CVE-2024-0001" in output
    assert "evil" in output
    saved = json.loads(index.read_text(encoding="utf-8"))
    assert saved["CVE-2024-0001"]["status"] == "compatible"
    assert saved["evil"]["status"] == "unsafe"

    assert main(["templates", "translate", "CVE-2024-0001", "--index", str(index)]) == 0
    translated = capsys.readouterr().out
    assert "CVE-2024-0001" in translated
    assert "http:" in translated

    # unsafe templates never translate
    assert main(["templates", "translate", "evil", "--index", str(index)]) == 1
    assert "unsafe" in capsys.readouterr().out


def test_templates_translate_unknown_id(tmp_path: Path, capsys) -> None:
    index = tmp_path / "index.json"
    index.write_text("{}", encoding="utf-8")
    assert main(["templates", "translate", "missing", "--index", str(index)]) == 1
    assert "not in the index" in capsys.readouterr().out


def test_templates_import_missing_path(tmp_path: Path, capsys) -> None:
    assert main(["templates", "import", str(tmp_path / "nope")]) == 2
    assert "no such file" in capsys.readouterr().out


def test_templates_requires_a_subcommand(capsys) -> None:
    assert main(["templates"]) == 2
    assert "subcommand required" in capsys.readouterr().out


# ------------------------------------------------------------------------ nse
def test_nse_index_and_list_safe(tmp_path: Path, capsys) -> None:
    index = tmp_path / "nse-index.json"
    assert main(["nse", "index", "--path", str(_nse_dir(tmp_path)), "--index", str(index)]) == 0
    assert "http-title" in capsys.readouterr().out

    assert main(["nse", "list", "--index", str(index), "--category", "safe"]) == 0
    listed = capsys.readouterr().out
    assert "http-title" in listed
    assert "http-brute" not in listed

    assert main(["nse", "list", "--index", str(index)]) == 0
    everything = capsys.readouterr().out
    assert "http-title" in everything
    assert "http-brute" in everything


def test_nse_list_missing_index(tmp_path: Path, capsys) -> None:
    assert main(["nse", "list", "--index", str(tmp_path / "none.json")]) == 1
    assert "nse index" in capsys.readouterr().out


def test_nse_index_missing_path(tmp_path: Path, capsys) -> None:
    assert main(["nse", "index", "--path", str(tmp_path / "nope")]) == 2


# ------------------------------------------------------------------------ poc
def test_poc_execute_preview_never_runs(tmp_path: Path, capsys) -> None:
    manifest = _manifest(tmp_path)
    assert main(["poc", "execute-preview", "poc-0001", "--artifact", str(manifest)]) == 0
    output = capsys.readouterr().out
    assert "EXECUTION PREVIEW" in output
    assert "nothing is executed" in output
    assert "DENIED" in output


def test_poc_execute_preview_reads_a_policy(tmp_path: Path, capsys) -> None:
    manifest = _manifest(tmp_path)
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps(
            {
                "allowed_runtimes": ["python"],
                "allowed_destinations": [],
                "cpu_seconds": 10,
                "memory_mb": 128,
                "max_pids": 16,
                "timeout_seconds": 30,
                "explicit_operator_approval": True,
                "per_artifact_authorization": True,
            }
        ),
        encoding="utf-8",
    )
    assert main(
        ["poc", "execute-preview", "poc-0001", "--artifact", str(manifest), "--policy", str(policy)]
    ) == 0
    output = capsys.readouterr().out
    assert "limits: cpu=10s memory=128MB pids=16 time=30.0s" in output
    # Still denied: a policy alone never substitutes for operator approval.
    assert "DENIED" in output
    assert "approval" in output


def test_poc_execute_preview_unknown_artifact(tmp_path: Path, capsys) -> None:
    manifest = _manifest(tmp_path)
    assert main(["poc", "execute-preview", "poc-9999", "--artifact", str(manifest)]) == 1
    assert "not found" in capsys.readouterr().out


def test_poc_execute_preview_reads_the_versioned_store_manifest(tmp_path: Path, capsys) -> None:
    store = tmp_path / "store"
    store.mkdir()
    manifest = store / "artifacts.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "artifact_count": 1,
                "artifacts": [
                    {
                        "artifact_id": "poc-0001",
                        "kind": "poc",
                        "source": {"sha256": "a" * 64},
                        "execution": {"language": "python", "requires_network": False},
                        "trust": {
                            "status": "declarative-safe-candidate",
                            "reviewed_by": "alice",
                            "reviewed_at": "2026-01-02",
                            "static_analysis": "passed",
                            "lab_test": "passed",
                            "sandbox_required": True,
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert main(["poc", "execute-preview", "poc-0001", "--store", str(store)]) == 0
    assert "poc-0001" in capsys.readouterr().out


def test_poc_execute_preview_missing_manifest(tmp_path: Path, capsys) -> None:
    assert main(["poc", "execute-preview", "poc-0001", "--artifact", str(tmp_path / "none.json")]) == 1
    assert "not found" in capsys.readouterr().out


def test_poc_requires_a_subcommand(capsys) -> None:
    assert main(["poc"]) == 2
    assert "subcommand required" in capsys.readouterr().out
