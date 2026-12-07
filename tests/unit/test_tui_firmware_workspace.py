"""Headless unit tests for the firmware analysis workspace."""

from __future__ import annotations

from typing import Any

from kamkatz.tui.screens.firmware import FirmwareScreen


def analysis_document(analysis_id: str = "fa-abc-offline", **overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "analysis_id": analysis_id,
        "profile": "offline",
        "dynamic_analysis": False,
        "created_at": "2026-01-01T00:00:00Z",
        "artifact": {
            "artifact_id": "art-1",
            "source_path": "/evidence/fw.bin",
            "sha256": "a" * 64,
            "file_type": "firmware image",
            "architecture": "MIPS",
            "vendor_hint": "Hikvision",
            "model_hint": "DS-2CD",
        },
        "extraction": {
            "entries": [{"name": "squashfs"}],
            "files_extracted": 120,
            "truncated": False,
            "extracted_root": "/tmp/extract",
            "errors": [],
        },
        "rootfs": {"total_files": 100, "services": ["telnetd", "httpd"]},
        "findings": [
            {
                "finding_id": "F-1",
                "title": "hardcoded root password",
                "severity": "high",
                "evidence": "etc/passwd",
            },
            {
                "finding_id": "F-2",
                "title": "telnet enabled",
                "severity": "medium",
                "evidence": "init",
            },
        ],
        "tool_availability": {
            "binwalk": True,
            "emba": False,
            "firmae": False,
            "ghidra": False,
        },
        "limitations": ["static inspection only"],
    }
    document.update(overrides)
    return document


def make_screen(**kwargs: Any) -> FirmwareScreen:
    kwargs.setdefault("documents", [analysis_document()])
    kwargs.setdefault("tools", {"binwalk": True, "emba": False, "firmae": True, "ghidra": False})
    return FirmwareScreen(**kwargs)


def render(screen: FirmwareScreen, width: int = 100, height: int = 30) -> str:
    return "\n".join(screen.render(width, height))


def test_listing_shows_analyses_and_tool_line() -> None:
    text = render(make_screen())
    assert "fa-abc-offline" in text
    assert "Hikvision" in text
    assert "findings:2" in text
    assert "highest:high" in text
    assert "binwalk ✓" in text
    assert "emba ✗" in text


def test_detail_shows_artifact_tools_extraction_findings_and_report() -> None:
    screen = make_screen()
    screen.handle_key("\r")
    assert screen.detail is not None
    text = render(screen, height=60)
    assert "[artifact]" in text
    assert "/evidence/fw.bin" in text
    assert "aaaaaaaaaaaa" in text  # truncated sha256, not the full digest
    assert "[tool availability]" in text
    assert "binwalk" in text and "✓ available" in text
    assert "ghidra" in text and "✗ missing" in text
    assert "[extraction]" in text
    assert "files extracted" in text and "120" in text
    assert "hardcoded root password" in text
    assert "[analysis report]" in text
    assert "not performed" in text
    assert "static inspection only" in text


def test_escape_returns_to_the_list() -> None:
    screen = make_screen()
    screen.handle_key("\r")
    screen.handle_key("\x1b")
    assert screen.detail is None


def test_detail_scrolls_and_clamps() -> None:
    screen = make_screen()
    screen.handle_key("\r")
    screen.handle_key("j")
    screen.handle_key("j")
    assert screen.detail_scroll == 2
    screen.handle_key("k")
    assert screen.detail_scroll == 1
    screen.handle_key("G")
    screen.render(80, 20)
    assert screen.detail_scroll >= 0


def test_refresh_rereads_the_loader_only() -> None:
    calls: list[int] = []

    def loader() -> list[dict[str, Any]]:
        calls.append(1)
        return [analysis_document()]

    screen = FirmwareScreen(loader=loader, tools={})
    assert len(calls) == 1
    screen.handle_key("r")
    assert len(calls) == 2
    assert screen.refresh_count == 2


def test_render_never_calls_the_loader() -> None:
    calls: list[int] = []

    def loader() -> list[dict[str, Any]]:
        calls.append(1)
        return [analysis_document()]

    screen = FirmwareScreen(loader=loader, tools={})
    before = len(calls)
    for _ in range(3):
        screen.render(80, 20)
        screen.handle_key("j")
        screen.handle_key("?")
        screen.handle_key("?")
    assert len(calls) == before


def test_unknown_keys_do_not_start_anything() -> None:
    screen = make_screen()
    for key in ("x", "c", "!", "R"):
        before = screen.refresh_count
        screen.handle_key(key)
        assert screen.refresh_count == before
    assert not hasattr(screen, "run_analysis")
    assert not hasattr(screen, "start_scan")


def test_corrupt_documents_are_skipped() -> None:
    screen = FirmwareScreen(
        documents=[None, 42, "nope", analysis_document("fa-good")],
        tools={},
    )
    assert [doc["analysis_id"] for doc in screen.documents] == ["fa-good"]


def test_documents_are_sorted_by_analysis_id() -> None:
    screen = FirmwareScreen(
        documents=[analysis_document("fa-b"), analysis_document("fa-a")],
        tools={},
    )
    assert [doc["analysis_id"] for doc in screen.documents] == ["fa-a", "fa-b"]


def test_narrow_render_fits_width() -> None:
    lines = make_screen().render(40, 16)
    assert len(lines) <= 16
    assert all(len(line) <= 40 for line in lines)
