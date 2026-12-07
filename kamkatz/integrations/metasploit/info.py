"""Module information, option validation and target mapping.

Everything here works on statically indexed metadata (:class:`ModuleMetadata`)
- it never loads or runs a Metasploit module.  ``module_info`` is a pure view;
``validate_options`` checks an operator-supplied option dict against what the
module declares; the mapping helpers translate between a KAMKATZ target
string (``host`` or ``host:port``) and Metasploit's ``RHOSTS``/``RPORT`` options.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from .catalogue import ModuleCatalogue
from .indexer import ModuleMetadata

#: Options any Metasploit module may accept because a mixin registers them,
#: even though they do not appear in the module file itself.
TARGET_OPTIONS: frozenset[str] = frozenset(
    {
        "RHOST",
        "RHOSTS",
        "RPORT",
        "SSL",
        "TARGETURI",
        "VHOST",
        "CHOST",
        "CPORT",
        "URIPATH",
        "TARGET",
        "PAYLOAD",
        "LHOST",
        "LPORT",
    }
)


class ModuleNotFound(LookupError):
    """Raised when a module cannot be resolved from the catalogue."""


@dataclass(frozen=True, slots=True)
class ModuleInfo:
    """Operator-facing view of one indexed module."""

    module_path: str
    module_type: str
    name: str
    description: str = ""
    authors: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    disclosure_date: str | None = None
    rank: str | None = None
    platforms: tuple[str, ...] = ()
    arch: tuple[str, ...] = ()
    targets: tuple[str, ...] = ()
    default_options: Mapping[str, str] = field(default_factory=dict)
    required_options: tuple[str, ...] = ()
    check_supported: bool = False
    sha256: str = ""
    relevance_score: float = 0.0

    @property
    def cves(self) -> tuple[str, ...]:
        return tuple(ref for ref in self.references if ref.upper().startswith("CVE-"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "module_path": self.module_path,
            "module_type": self.module_type,
            "name": self.name,
            "description": self.description,
            "authors": list(self.authors),
            "references": list(self.references),
            "disclosure_date": self.disclosure_date,
            "rank": self.rank,
            "platforms": list(self.platforms),
            "arch": list(self.arch),
            "targets": list(self.targets),
            "options": {
                "defaults": dict(self.default_options),
                "required": list(self.required_options),
            },
            "check_supported": self.check_supported,
            "sha256": self.sha256,
            "relevance_score": self.relevance_score,
        }


def module_info(
    module: ModuleMetadata | str,
    catalogue: ModuleCatalogue | None = None,
) -> ModuleInfo:
    """Build :class:`ModuleInfo` from indexed metadata.

    ``module`` may be a :class:`ModuleMetadata` or a module path/name.  A name
    is resolved through ``catalogue`` (exact path, suffix or substring).
    """
    if isinstance(module, str):
        if catalogue is None:
            raise ModuleNotFound(
                f"cannot resolve module {module!r} without a catalogue"
            )
        found = catalogue.find(module)
        if found is None:
            raise ModuleNotFound(f"no module matching {module!r} in the catalogue")
        module = found
    return ModuleInfo(
        module_path=module.module_path,
        module_type=module.module_type,
        name=module.name or module.module_path,
        description=module.description,
        authors=tuple(module.authors),
        references=tuple(module.references),
        disclosure_date=module.disclosure_date,
        rank=module.rank,
        platforms=tuple(module.platforms),
        arch=tuple(module.arch),
        targets=tuple(module.targets),
        default_options=dict(module.default_options),
        required_options=tuple(module.required_options),
        check_supported=module.check_supported,
        sha256=module.sha256,
        relevance_score=module.relevance_score,
    )


def validate_options(
    module: ModuleMetadata | ModuleInfo,
    options: Mapping[str, Any],
) -> list[str]:
    """Return option errors for ``options``; empty means valid.

    Errors are ``missing required option: NAME`` for declared required
    options without a value and ``unknown option: NAME`` for names the module
    neither declares nor inherits from a target mixin.
    """
    defaults = module.default_options
    required = module.required_options
    known = set(defaults) | set(required) | TARGET_OPTIONS
    errors: list[str] = []
    for name in required:
        value = options.get(name)
        if value is None or str(value).strip() == "":
            errors.append(f"missing required option: {name}")
    for name in sorted(options):
        if name not in known:
            errors.append(f"unknown option: {name}")
    return errors


def split_target(target: str) -> tuple[str, int | None]:
    """Split ``host``, ``host:port``, ``[v6]:port`` or ``scheme://host:port``."""
    text = target.strip()
    if not text:
        return "", None
    if "://" in text:
        parsed = urlsplit(text)
        try:
            port = parsed.port
        except ValueError:
            port = None
        return parsed.hostname or "", port
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        if rest.startswith(":") and rest[1:].isdigit():
            return host, int(rest[1:])
        return host, None
    if text.count(":") > 1:
        # Bare IPv6 address without a port.
        return text, None
    host, separator, port_text = text.rpartition(":")
    if separator and port_text.isdigit():
        return host, int(port_text)
    return text, None


def target_to_options(
    target: str,
    module: ModuleMetadata | ModuleInfo,
) -> dict[str, str]:
    """Map a KAMKATZ target onto the module's target options.

    Uses ``RHOST`` when the module declares it and not ``RHOSTS``, otherwise
    ``RHOSTS``; sets ``RPORT`` (and ``SSL`` for 443) when a port is present.
    """
    host, port = split_target(target)
    declared = set(module.default_options) | set(module.required_options)
    options: dict[str, str] = {}
    if host:
        if "RHOST" in declared and "RHOSTS" not in declared:
            options["RHOST"] = host
        else:
            options["RHOSTS"] = host
    if port is not None:
        options["RPORT"] = str(port)
        if port == 443:
            options["SSL"] = "true"
    return options


def options_to_target(options: Mapping[str, Any]) -> str | None:
    """Inverse of :func:`target_to_options`: build ``host[:port]`` from options."""
    host = options.get("RHOSTS") or options.get("RHOST")
    if not host:
        return None
    port = options.get("RPORT")
    text = str(host).strip()
    if port not in (None, ""):
        return f"{text}:{port}"
    return text


def option_names(module: ModuleMetadata | ModuleInfo) -> list[str]:
    """Every option name the module declares, sorted."""
    return sorted(set(module.default_options) | set(module.required_options))


def _looks_like_option(name: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", name))


def validate_option_names(options: Mapping[str, Any]) -> list[str]:
    """Reject option names that are not valid Metasploit identifiers."""
    return [f"invalid option name: {name}" for name in options if not _looks_like_option(name)]
