"""Deterministic, fail-closed secret redaction for reports, logs and evidence.

The :class:`Redactor` accumulates *values* (canaries supplied by tests or by
the operator) and masks them plus the common places secrets hide: URL
userinfo, authorization headers and sensitive query parameters.  It never
mutates its inputs and bounds the work it will do on any single input so a
hostile device cannot turn redaction into a regex denial of service.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from typing import Any
from urllib.parse import quote

__all__ = [
    "MAX_INPUT_CHARS",
    "REDACTED",
    "RedactionError",
    "Redactor",
]

REDACTED = "[REDACTED]"

#: Hard cap on a single string; larger inputs are rejected rather than leaked.
MAX_INPUT_CHARS = 262_144
#: Regexes run per chunk, keeping worst-case cost bounded and predictable.
MAX_CHUNK_CHARS = 8_192
MAX_SECRET_CHARS = 512
MAX_DEPTH = 8
MAX_ITEMS = 1_000

# All patterns are linear-time: bounded character classes, no nested quantifiers.
_USERINFO_RE = re.compile(
    r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]*://)(?P<userinfo>[^/@\s]+)@"
)
_HEADER_RE = re.compile(
    r"(?im)^(?P<name>(?:proxy-|www-)?authorization|www-authenticate|ws-security|wsse|"
    r"api[-_]?key|x-api-key|cookie|set-cookie|token)\s*:\s*(?P<value>[^\r\n]*)"
)
_INLINE_AUTH_RE = re.compile(
    r"(?i)\b(?P<name>authorization|proxy-authorization)\s+"
    r"(?P<scheme>basic|digest|bearer|ntlm|negotiate|wsse)\s+(?P<value>[^\s,;]+)"
)
_QUERY_RE = re.compile(
    r"(?i)(?P<prefix>[?&](?:access_token|refresh_token|api_key|apikey|passwd|password|"
    r"private_key|session|signature|secret|token|auth|cookie|key|pwd|sig)=)"
    r"(?P<value>[^&#\s]*)"
)
_WSSE_RE = re.compile(
    r"(?is)<(?P<tag>(?:wsse:|wsu:)?(?:password|passworddigest|nonce|secret|binarytoken))"
    r"(?P<attrs>[^>]*)>(?P<value>[^<]*)</(?P=tag)>"
)
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    re.DOTALL,
)
_BARE_BEARER_RE = re.compile(r"(?i)\b(?P<scheme>bearer)\s+(?P<value>[A-Za-z0-9._~+/=-]{8,})")
_QUOTED_SECRET_RE = re.compile(
    r"(?i)(?P<prefix>['\"](?:authorization|proxy-authorization|password|passwd|token|"
    r"api[-_]?key|secret|cookie|session)['\"]\s*:\s*)"
    r"(?P<quote>['\"])(?P<value>.*?)(?P=quote)"
)
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:pass(word|wd)?|secret|token|api[-_ ]?key|auth(orization)?|cookie|"
    r"credential|nonce|digest|session|private[-_ ]?key)"
)

#: argv flags whose following argument is a credential and must be masked whole.
_SENSITIVE_ARG_FLAGS: frozenset[str] = frozenset(
    {
        "--auth",
        "--authorization",
        "--api-key",
        "--apikey",
        "--key",
        "--pass",
        "--password",
        "--passwd",
        "--private-key",
        "--pwd",
        "--secret",
        "--token",
        "-u",
        "--user",
    }
)


class RedactionError(ValueError):
    """An input is too large or too deep to redact safely."""


class Redactor:
    """Accumulate secret values and mask them deterministically.

    Use :meth:`add_secret` to register a value that must never survive into
    output, then pass strings, mappings or URLs through :meth:`redact` (or its
    named aliases).  Registration only affects future redaction calls; inputs
    are copied, never modified in place.
    """

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        self._secrets: set[str] = set()
        self.add_secrets(secrets)

    def add_secret(self, value: str) -> None:
        """Register one secret value; blank and oversized values are ignored."""
        if not isinstance(value, str):
            raise TypeError("secret values must be strings")
        if not value.strip() or len(value) > MAX_SECRET_CHARS:
            return
        self._secrets.add(value)

    def add_secrets(self, values: Iterable[str]) -> None:
        """Register several secret values."""
        if isinstance(values, str):
            raise TypeError("pass an iterable of strings, not a single string")
        for value in values:
            self.add_secret(value)

    @property
    def secrets(self) -> tuple[str, ...]:
        """Registered secrets in a stable, longest-first order."""
        return tuple(sorted(self._secrets, key=lambda value: (-len(value), value)))

    def redact_text(self, text: str) -> str:
        """Return ``text`` with secrets and common secret locations masked."""
        if not isinstance(text, str):
            raise TypeError("text to redact must be a string")
        if len(text) > MAX_INPUT_CHARS:
            raise RedactionError(
                f"input exceeds {MAX_INPUT_CHARS} characters; refusing to redact it"
            )
        if not text:
            return text
        # PEM blocks are redacted before chunking so a key split across a
        # chunk boundary cannot survive half-masked.
        text = _PRIVATE_KEY_RE.sub(REDACTED, text)
        return "".join(
            self._redact_chunk(text[offset : offset + MAX_CHUNK_CHARS])
            for offset in range(0, len(text), MAX_CHUNK_CHARS)
        )

    # Convenient aliases used by callers that think in terms of URLs/strings.
    redact_string = redact_text
    redact_url = redact_text

    def redact_exception(self, exc: BaseException) -> str:
        """Render an exception (type, message and args) with secrets masked.

        Tracebacks are not included: they can echo locals, and callers that
        want a traceback should redact each frame's text themselves.
        """
        if not isinstance(exc, BaseException):
            raise TypeError("redact_exception expects an exception")
        args = ", ".join(repr(arg) for arg in exc.args)
        text = f"{type(exc).__name__}: {exc}"
        if args:
            text = f"{text} (args: {args})"
        return self.redact_text(text)

    def redact_debug(self, value: Any) -> Any:
        """Redact debug-style output: rendered objects, dicts and sequences.

        Arbitrary objects are reduced to their ``str`` form (which is what a
        debugger or ``repr`` dump would show) and then redacted like text.
        """
        return self.redact_value(value)

    def redact_argv(self, argv: Iterable[str]) -> tuple[str, ...]:
        """Redact a process argument vector, masking credentials by position.

        The value after a sensitive flag (``--password``, ``-u``, ...) is
        masked whole, ``--flag=value`` forms keep the flag, and every remaining
        argument is still passed through :meth:`redact_text`.
        """
        items = [str(item) for item in argv]
        result: list[str] = []
        mask_next = False
        for item in items:
            if mask_next:
                result.append(REDACTED)
                mask_next = False
                continue
            flag, separator, _inline = item.partition("=")
            if flag in _SENSITIVE_ARG_FLAGS and separator:
                result.append(f"{flag}={REDACTED}")
                continue
            result.append(self.redact_text(item))
            if flag in _SENSITIVE_ARG_FLAGS:
                mask_next = True
        return tuple(result)

    def redact_mapping(self, data: Mapping[Any, Any]) -> dict[Any, Any]:
        """Return a new mapping with sensitive keys and values masked."""
        if not isinstance(data, Mapping):
            raise TypeError("data to redact must be a mapping")
        if len(data) > MAX_ITEMS:
            raise RedactionError(f"mapping exceeds {MAX_ITEMS} entries; refusing to redact it")
        result: dict[Any, Any] = {}
        for key, value in data.items():
            safe_key = self._redact_key(key)
            if isinstance(key, str) and _SENSITIVE_KEY_RE.search(key):
                result[safe_key] = REDACTED
            else:
                result[safe_key] = self.redact_value(value, _depth=1)
        return result

    def redact_value(self, value: Any, *, _depth: int = 0) -> Any:
        """Recursively redact a JSON-like value without mutating it."""
        if _depth > MAX_DEPTH:
            raise RedactionError(f"input nesting exceeds {MAX_DEPTH} levels")
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, Mapping):
            return self.redact_mapping(value)
        if isinstance(value, list):
            if len(value) > MAX_ITEMS:
                raise RedactionError(f"sequence exceeds {MAX_ITEMS} entries")
            return [self.redact_value(item, _depth=_depth + 1) for item in value]
        if isinstance(value, tuple):
            if len(value) > MAX_ITEMS:
                raise RedactionError(f"sequence exceeds {MAX_ITEMS} entries")
            return tuple(self.redact_value(item, _depth=_depth + 1) for item in value)
        if isinstance(value, (set, frozenset)):
            if len(value) > MAX_ITEMS:
                raise RedactionError(f"sequence exceeds {MAX_ITEMS} entries")
            return tuple(
                sorted(
                    (self.redact_text(str(item)) for item in value),
                    key=lambda item: (not isinstance(item, str), str(item)),
                )
            )
        if value is None or isinstance(value, (bool, int, float)):
            return value
        return self.redact_text(str(value))

    # Primary generic entry point.
    redact = redact_value

    def _redact_key(self, key: Any) -> Any:
        if isinstance(key, str):
            return self.redact_text(key)
        return self.redact_value(key, _depth=1)

    def _redact_chunk(self, text: str) -> str:
        text = _PRIVATE_KEY_RE.sub(REDACTED, text)
        text = _USERINFO_RE.sub(lambda match: f"{match.group('scheme')}{REDACTED}@", text)
        text = _HEADER_RE.sub(lambda match: f"{match.group('name')}: {REDACTED}", text)
        text = _INLINE_AUTH_RE.sub(
            lambda match: f"{match.group('name')} {match.group('scheme')} {REDACTED}", text
        )
        text = _QUOTED_SECRET_RE.sub(
            lambda match: f"{match.group('prefix')}{match.group('quote')}{REDACTED}"
            f"{match.group('quote')}",
            text,
        )
        text = _BARE_BEARER_RE.sub(
            lambda match: f"{match.group('scheme')} {REDACTED}", text
        )
        text = _QUERY_RE.sub(lambda match: f"{match.group('prefix')}{REDACTED}", text)
        text = _WSSE_RE.sub(
            lambda match: (
                f"<{match.group('tag')}{match.group('attrs')}>{REDACTED}"
                f"</{match.group('tag')}>"
            ),
            text,
        )
        for secret in self.secrets:
            for form in _encoded_forms(secret):
                if form in text:
                    text = text.replace(form, REDACTED)
        return text


def _encoded_forms(secret: str) -> tuple[str, ...]:
    """Raw plus URL-encoded variants of a secret, longest first.

    ``urllib.parse.quote`` leaves ``-`` and ``.`` untouched, but some encoders
    emit ``%2D``/``%2E`` and others lowercase the hex; cover those forms too.
    """
    base = quote(secret, safe="")
    variants: set[str] = {secret, base}
    for item in (secret, base):
        variants.add(item)
        for char, code in (("-", "%2D"), (".", "%2E"), ("_", "%5F"), ("~", "%7E")):
            replaced = item.replace(char, code)
            variants.add(replaced)
            variants.add(replaced.lower())
        variants.add(item.lower())
    return tuple(sorted((form for form in variants if form), key=len, reverse=True))
