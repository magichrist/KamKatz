"""Defensive parsers for SearchSploit output.

Two output families are supported and both are tested against captured real
output:

* **text** (the default) - an ``Exploit Title | Path`` (or ``| URL``) table with
  ANSI highlighting, truncated titles and trailing ``Shellcodes:`` sections;
* **JSON** (``-j``/``--json``) - ``RESULTS_EXPLOIT`` / ``RESULTS_SHELLCODE``
  arrays.

The parser never executes the files it names.  It only reads the text that
``searchsploit`` already printed.  When the output cannot be understood it
raises :class:`SearchSploitParseError` instead of returning a silently wrong
result set, and the raw output is always retained on the returned object.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from ...vuln.models import Reference
from ...vuln.records import APPLICABILITY_CAVEAT, VulnerabilityRecord, content_sha256

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_EDB_FROM_PATH_RE = re.compile(r"(\d+)(?:\.[A-Za-z0-9]+)?$")
_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
_SEPARATOR_RE = re.compile(r"^[\s\-=_]+$")
_NO_RESULTS_RE = re.compile(
    r"\b(no results|no matches)\b", re.IGNORECASE
)
_HEADER_TOKENS = ("exploit title", "edb-id", "path", "url", "date")


class SearchSploitParseError(ValueError):
    """The output shape is not one this parser understands."""


@dataclass(frozen=True, slots=True)
class ExploitDBResult:
    """One Exploit-DB row, normalized but not executed."""

    edb_id: str = ""
    title: str = ""
    path: str = ""
    source: str = "exploitdb"
    date: str = ""
    cves: tuple[str, ...] = ()
    content_hash: str = ""
    raw: str = ""
    metadata: Mapping[str, str] = field(default_factory=dict)

    @property
    def source_url(self) -> str:
        if self.edb_id:
            return f"https://www.exploit-db.com/exploits/{self.edb_id}"
        return self.path

    def to_record(
        self,
        *,
        provider: str = "searchsploit",
        retrieved_at: str = "",
        data_pack_version: str = "",
        database_path: str = "",
    ) -> VulnerabilityRecord:
        """Normalize into a :class:`VulnerabilityRecord` with full provenance."""
        identifier = f"EDB-{self.edb_id}" if self.edb_id else self.content_hash[:12]
        reference_id = f"{provider}:{identifier}"
        references = (
            (Reference(url=self.source_url, source="research", tags=["exploitdb"]),)
            if self.source_url
            else ()
        )
        return VulnerabilityRecord(
            reference_id=reference_id,
            provider=provider,
            provider_ids=(f"EDB-{self.edb_id}",) if self.edb_id else (),
            cve=self.cves[0] if self.cves else "",
            title=self.title,
            source_url=self.source_url,
            published_at=self.date,
            retrieved_at=retrieved_at,
            references=references,
            content_hash=self.content_hash,
            data_pack_version=data_pack_version,
            confidence="reference",
            missing_fields=("cvss", "epss", "cpe", "affected_ranges", "fixed_versions"),
            raw=self.raw,
            raw_format="searchsploit-text",
            applicability=APPLICABILITY_CAVEAT,
            provenance={
                "edb_id": self.edb_id,
                "path": self.path,
                "database_path": database_path,
                "cves": list(self.cves),
                "metadata": dict(self.metadata),
                "source": self.source,
            },
        )


@dataclass(frozen=True, slots=True)
class SearchSploitOutput:
    """Parsed SearchSploit output plus the untouched raw text."""

    raw: str
    format: str
    results: tuple[ExploitDBResult, ...] = ()
    warnings: tuple[str, ...] = ()

    @property
    def empty(self) -> bool:
        return not self.results


def strip_ansi(text: str) -> str:
    """Remove ANSI SGR/erase sequences from captured terminal output."""
    return _ANSI_RE.sub("", text or "")


def looks_like_json(text: str) -> bool:
    stripped = strip_ansi(text).strip()
    if not stripped or stripped[0] not in "{[":
        return False
    try:
        json.loads(stripped)
    except ValueError:
        return False
    return True


def extract_cves(*chunks: str) -> tuple[str, ...]:
    found: dict[str, None] = {}
    for chunk in chunks:
        for match in _CVE_RE.findall(chunk or ""):
            found.setdefault(match.upper(), None)
    return tuple(found)


def _edb_id_from_path(path: str) -> str:
    match = _EDB_FROM_PATH_RE.search(path.strip().rstrip("/"))
    return match.group(1) if match else ""


# ------------------------------------------------------------------------ text
def parse_text_output(raw: str) -> SearchSploitOutput:
    """Parse the default human-readable table output.

    Handles the path table, the ``-w`` URL table, ANSI colour codes, truncated
    titles and the trailing ``Shellcodes:``/``Papers:`` sections.  Raises when
    the output is non-empty but none of it matches a known shape.
    """
    cleaned = strip_ansi(raw)
    results: list[ExploitDBResult] = []
    warnings: list[str] = []
    malformed: list[str] = []
    no_results = False

    for line in cleaned.splitlines():
        stripped = line.strip()
        if not stripped or _SEPARATOR_RE.match(stripped):
            continue
        if _NO_RESULTS_RE.search(stripped):
            no_results = True
            continue
        if "|" not in stripped:
            # Section labels ("Shellcodes:", "Papers:") and banners are ignored.
            continue
        left, _, right = stripped.partition("|")
        title = left.strip()
        column = right.strip()
        lowered_title = title.lower()
        lowered_column = column.lower()
        if any(token in lowered_title for token in _HEADER_TOKENS) and any(
            token in lowered_column for token in ("path", "url")
        ):
            continue  # header row
        if not title and not column:
            continue
        if not column:
            malformed.append(stripped)
            continue

        date = ""
        date_match = _DATE_RE.search(column)
        if date_match:
            date = date_match.group(1)
            column = (column[: date_match.start()] + column[date_match.end() :]).strip()

        if column.startswith(("http://", "https://")):
            path = column.split()[0]
            metadata = {"column": "url"}
        else:
            tokens = column.split()
            path = next((token for token in tokens if "/" in token), tokens[0] if tokens else "")
            metadata = {"column": "path"}
        if not path:
            malformed.append(stripped)
            continue
        if not title:
            warnings.append(f"row without a title: {stripped}")
        edb_id = _edb_id_from_path(path)
        results.append(
            ExploitDBResult(
                edb_id=edb_id,
                title=title,
                path=path,
                date=date,
                cves=extract_cves(title),
                content_hash=content_sha256(stripped),
                raw=stripped,
                metadata=metadata,
            )
        )

    if not results and not no_results and cleaned.strip():
        raise SearchSploitParseError(
            "unsupported searchsploit text output: no result rows or "
            "'No Results' marker found (raw output retained by the caller)"
        )
    if malformed and not results:
        raise SearchSploitParseError(
            f"unsupported searchsploit text output: {len(malformed)} malformed row(s), "
            f"first: {malformed[0]!r}"
        )
    if malformed:
        warnings.append(f"{len(malformed)} malformed row(s) were skipped")
    return SearchSploitOutput(
        raw=raw, format="text", results=tuple(results), warnings=tuple(warnings)
    )


# ------------------------------------------------------------------------ JSON
_JSON_RESULT_KEYS = ("RESULTS_EXPLOIT", "RESULTS_SHELLCODE")
_JSON_ITEM_KEYS = {
    "title": ("Title", "title"),
    "edb_id": ("EDB-ID", "EDB_ID", "edb_id", "id"),
    "path": ("Path", "path"),
    "date": ("Date_Published", "Date", "date_published", "date"),
    "codes": ("Codes", "codes"),
    "author": ("Author", "author"),
    "type": ("Type", "type"),
    "platform": ("Platform", "platform"),
    "port": ("Port", "port"),
    "verified": ("Verified", "verified"),
    "tags": ("Tags", "tags"),
}


def _item_value(item: Mapping[str, Any], key: str) -> str:
    for candidate in _JSON_ITEM_KEYS[key]:
        if candidate in item and item[candidate] not in (None, ""):
            return str(item[candidate])
    return ""


def parse_json_output(raw: str) -> SearchSploitOutput:
    """Parse ``searchsploit -j`` output into the same normalized shape."""
    cleaned = strip_ansi(raw).strip()
    try:
        document = json.loads(cleaned)
    except ValueError as exc:
        raise SearchSploitParseError(f"invalid searchsploit JSON: {exc}") from exc
    if not isinstance(document, Mapping):
        raise SearchSploitParseError(
            f"unexpected searchsploit JSON root {type(document).__name__}; expected an object"
        )
    present = [key for key in _JSON_RESULT_KEYS if key in document]
    if not present:
        raise SearchSploitParseError(
            "unsupported searchsploit JSON: no RESULTS_EXPLOIT/RESULTS_SHELLCODE keys"
        )
    results: list[ExploitDBResult] = []
    warnings: list[str] = []
    for key in present:
        items = document.get(key)
        if items is None:
            continue
        if not isinstance(items, list):
            raise SearchSploitParseError(f"{key} must be a list, got {type(items).__name__}")
        for item in items:
            if not isinstance(item, Mapping):
                warnings.append(f"{key}: non-object entry skipped")
                continue
            title = _item_value(item, "title")
            path = _item_value(item, "path")
            edb_id = _item_value(item, "edb_id")
            if not edb_id:
                edb_id = _edb_id_from_path(path)
            codes = _item_value(item, "codes")
            metadata = {
                "section": key,
                "author": _item_value(item, "author"),
                "type": _item_value(item, "type"),
                "platform": _item_value(item, "platform"),
                "port": _item_value(item, "port"),
                "verified": _item_value(item, "verified"),
                "tags": _item_value(item, "tags"),
            }
            results.append(
                ExploitDBResult(
                    edb_id=edb_id,
                    title=title,
                    path=path,
                    date=_item_value(item, "date"),
                    cves=extract_cves(codes, title),
                    content_hash=content_sha256(
                        json.dumps(item, sort_keys=True, separators=(",", ":"))
                    ),
                    raw=json.dumps(item, sort_keys=True),
                    metadata={key_: value for key_, value in metadata.items() if value},
                )
            )
    return SearchSploitOutput(
        raw=raw, format="json", results=tuple(results), warnings=tuple(warnings)
    )


def parse_output(raw: str, *, format: str = "text") -> SearchSploitOutput:
    """Parse ``raw`` in the named format (``"text"`` or ``"json"``)."""
    if format == "json":
        return parse_json_output(raw)
    if format == "text":
        return parse_text_output(raw)
    raise SearchSploitParseError(f"unknown searchsploit output format {format!r}")
