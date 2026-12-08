"""Inert import of Metasploit, Nuclei, NSE and generic PoC artifacts.

Imported exploit content is **data**, never a program.  :func:`import_artifact`
reads bytes, hashes them, decodes them as text and records static indicators.
It contains no ``exec``/``eval``/``compile``/subprocess call and never imports
the artifact as a module, so a hostile Metasploit module, Nuclei template, NSE
script or PoC cannot run during import, indexing or preview.

Executing any of these artifacts is a separate, explicitly governed operation
that does not exist in this module.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

#: Refuse to load absurdly large artifacts into memory; they are still hashed.
MAX_ARTIFACT_BYTES = 2 * 1024 * 1024


class ArtifactKind(str, Enum):
    """The ecosystem an imported artifact belongs to."""

    METASPLOIT = "metasploit"
    NUCLEI = "nuclei"
    NSE = "nse"
    POC = "poc"
    EXPLOITDB = "exploitdb"
    UNKNOWN = "unknown"


#: Static substrings used to classify (and flag) an artifact.  Purely textual.
_INDICATORS: dict[ArtifactKind, tuple[str, ...]] = {
    ArtifactKind.METASPLOIT: (
        "msf::exploit",
        "msf::auxiliary",
        "register_options",
        "def exploit",
        "def check",
        "def run",
    ),
    ArtifactKind.NUCLEI: ("id:", "info:", "http:", "requests:", "matchers:", "template"),
    ArtifactKind.NSE: ("description =", "portrule", "hostrule", "action =", "local nmap"),
    ArtifactKind.POC: ("import requests", "#!/usr/bin/env python", "#!/bin/sh", "curl ", "payload"),
    ArtifactKind.EXPLOITDB: ("exploit title", "edb-id", "cve-"),
}


@dataclass(frozen=True, slots=True)
class ImportedArtifact:
    """One artifact read as inert data with its static classification."""

    path: str
    kind: ArtifactKind
    sha256: str
    size: int
    text: str
    truncated: bool = False
    indicators: tuple[str, ...] = ()
    executable: bool = False
    executed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "kind": self.kind.value,
            "sha256": self.sha256,
            "size": self.size,
            "text": self.text,
            "truncated": self.truncated,
            "indicators": list(self.indicators),
            "executable": self.executable,
            "executed": self.executed,
        }


def classify_text(text: str, filename: str = "") -> ArtifactKind:
    """Best-effort static classification from filename and text markers."""
    lowered_name = filename.lower()
    if lowered_name.endswith(".rb") or "/modules/" in lowered_name:
        return ArtifactKind.METASPLOIT
    if lowered_name.endswith((".yaml", ".yml")) and "nuclei" in lowered_name:
        return ArtifactKind.NUCLEI
    if lowered_name.endswith(".nse") or lowered_name.endswith(".lua"):
        return ArtifactKind.NSE
    lowered = text.lower()
    scores = {
        kind: sum(1 for marker in markers if marker in lowered)
        for kind, markers in _INDICATORS.items()
    }
    best = max(scores, key=lambda kind: scores[kind])
    return best if scores[best] > 0 else ArtifactKind.UNKNOWN


def import_artifact(
    path: str | Path, kind: ArtifactKind | str | None = None
) -> ImportedArtifact:
    """Read one artifact as inert text; never executes it.

    The original bytes are hashed, at most :data:`MAX_ARTIFACT_BYTES` are
    decoded for preview, and the file's executable bit is recorded but never
    acted on.
    """
    file = Path(path)
    raw = file.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    truncated = len(raw) > MAX_ARTIFACT_BYTES
    preview = raw[:MAX_ARTIFACT_BYTES]
    text = preview.decode("utf-8", errors="replace")
    resolved_kind = (
        ArtifactKind(kind) if kind is not None else classify_text(text, file.name)
    )
    indicators = tuple(
        marker for marker in _INDICATORS.get(resolved_kind, ()) if marker in text.lower()
    )
    executable = False
    try:
        executable = bool(file.stat().st_mode & 0o111)
    except OSError:
        executable = False
    return ImportedArtifact(
        path=str(file),
        kind=resolved_kind,
        sha256=digest,
        size=len(raw),
        text=text,
        truncated=truncated,
        indicators=indicators,
        executable=executable,
        executed=False,
    )
