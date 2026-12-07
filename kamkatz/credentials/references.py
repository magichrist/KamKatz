"""Credential reference model and secret vault abstractions.

Nothing here resolves a hostname, opens a socket, or writes a secret to disk.
Secret *values* are never stored in the scope model - only references to them
are - and :class:`CredentialReference` deliberately has no field that can carry
a secret.

The concrete vaults degrade gracefully: when neither the :mod:`keyring` package
nor the macOS ``security`` tool is available, :class:`KeychainVault.get`
returns ``None`` and :meth:`KeychainVault.store` is a no-op rather than failing
the whole run.
"""

from __future__ import annotations

import abc
import contextlib
import hashlib
import shutil
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

_VAULT_TYPES = frozenset({"keychain", "vault", "ephemeral", "none"})


@dataclass(frozen=True, slots=True)
class CredentialReference:
    """A pointer to a secret, never the secret itself.

    ``type`` is one of ``keychain``, ``vault``, ``ephemeral`` or ``none``.
    ``last_used`` is updated by the caller after a successful retrieval so the
    operator can rotate or retire stale references.  ``redacted`` controls
    whether rendering the reference (e.g. in a report) masks the underlying
    secret - it is always ``True`` by default and there is no field that can
    hold the secret value, so it cannot be leaked through this model.
    """

    reference_id: str
    type: str
    scope_id: str
    label: str
    created_at: datetime
    last_used: datetime | None = None
    redacted: bool = True

    def __post_init__(self) -> None:
        if self.type not in _VAULT_TYPES:
            raise ValueError(f"unsupported credential type: {self.type!r}")
        if not self.reference_id.strip():
            raise ValueError("reference_id must be a non-empty string")
        if not self.scope_id.strip():
            raise ValueError("scope_id must be a non-empty string")


@dataclass(slots=True)
class EphemeralInput:
    """Secret input held in memory only, never persisted to disk.

    Use :meth:`read` to prompt once (via :mod:`getpass`, falling back to
    :func:`input`) and cache the value in memory.  :meth:`clear` wipes the
    cached value so it does not linger beyond the operation that needs it.
    """

    prompt: str = "Enter secret: "
    _value: str | None = field(default=None, init=False, repr=False)

    def read(self) -> str:
        """Prompt for and return the secret, caching it in memory."""
        if self._value is None:
            try:
                import getpass

                self._value = getpass.getpass(self.prompt)
            except (ImportError, EOFError):
                self._value = input(self.prompt)
        return self._value

    def value(self) -> str | None:
        """Return the cached secret, or ``None`` if it has not been read."""
        return self._value

    def clear(self) -> None:
        """Wipe the cached secret from memory."""
        self._value = None


class SecretVault(abc.ABC):
    """A store that holds and returns secret values by reference id."""

    @abc.abstractmethod
    def get(self, reference_id: str) -> str | None:
        """Return the secret for ``reference_id``, or ``None`` if unknown."""

    @abc.abstractmethod
    def store(self, reference_id: str, secret: str) -> None:
        """Persist ``secret`` under ``reference_id``."""


class KeychainVault(SecretVault):
    """OS keychain-backed vault with graceful degradation.

    Prefers the :mod:`keyring` package when installed, falls back to the macOS
    ``security`` command-line tool, and degrades gracefully (``get`` returns
    ``None``, ``store`` is a no-op) when neither is available.  All failures
    are swallowed so a missing or locked keychain never aborts an assessment.
    """

    SERVICE = "kamkatz"

    def __init__(self, service: str = SERVICE) -> None:
        self.service = service
        self._keyring: Any = self._load_keyring()
        self._has_security = shutil.which("security") is not None

    def _load_keyring(self) -> Any:
        try:
            import keyring  # type: ignore[import-not-found]
        except ImportError:
            return None
        return keyring

    def available(self) -> bool:
        """Return whether a backing keychain appears to be usable."""
        return self._keyring is not None or self._has_security

    def get(self, reference_id: str) -> str | None:
        """Return the secret for ``reference_id``, or ``None`` if unavailable."""
        if not self.available():
            return None
        if self._keyring is not None:
            try:
                return self._keyring.get_password(self.service, reference_id)
            except Exception:
                return None
        if self._has_security:
            try:
                result = subprocess.run(
                    [
                        "security",
                        "find-generic-password",
                        "-s",
                        self.service,
                        "-a",
                        reference_id,
                        "-w",
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=5,
                )
                if result.returncode == 0 and result.stdout.strip():
                    return result.stdout.strip()
            except (OSError, subprocess.SubprocessError):
                return None
        return None

    def store(self, reference_id: str, secret: str) -> None:
        """Persist ``secret`` under ``reference_id`` (no-op if unavailable)."""
        if not self.available():
            return
        if self._keyring is not None:
            with contextlib.suppress(Exception):
                self._keyring.set_password(self.service, reference_id, secret)
            return
        if self._has_security:
            try:
                subprocess.run(
                    [
                        "security",
                        "delete-generic-password",
                        "-s",
                        self.service,
                        "-a",
                        reference_id,
                    ],
                    capture_output=True,
                    check=False,
                    timeout=5,
                )
                subprocess.run(
                    [
                        "security",
                        "add-generic-password",
                        "-s",
                        self.service,
                        "-a",
                        reference_id,
                        "-w",
                        secret,
                    ],
                    capture_output=True,
                    check=False,
                    timeout=5,
                )
            except (OSError, subprocess.SubprocessError):
                pass


def redact_secret(value: str, *, hashed: bool = False) -> str:
    """Return a non-secret marker for a secret value.

    By default returns ``[REDACTED]``.  With ``hashed=True`` returns
    ``[REDACTED:<sha256-prefix>]`` so two calls with the same secret produce the
    same marker without ever revealing the secret itself.
    """
    if not isinstance(value, str):
        raise TypeError("secret must be a string")
    if not value:
        return "[REDACTED]"
    if hashed:
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
        return f"[REDACTED:{digest[:16]}]"
    return "[REDACTED]"
