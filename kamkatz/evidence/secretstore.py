"""OS-backed secret storage with graceful degradation.

Credentials discovered during an assessment must not be written into evidence
blobs, journals or reports.  Where the operating system offers a secret store
(macOS Keychain, and by extension any ``security``-compatible helper) this
module keeps them there; everywhere else it falls back to an in-memory store
that never touches disk and disappears with the process.

The fallback is deliberately explicit: :attr:`SecretStore.backend` reports
``"keychain"`` or ``"memory"`` so callers can warn the operator instead of
silently believing a secret was persisted securely.  Nothing here logs or
returns a secret except through :meth:`SecretStore.get`.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from typing import Protocol, runtime_checkable

__all__ = [
    "KeychainSecretStore",
    "MemorySecretStore",
    "SecretStore",
    "SecretStoreError",
    "SecretStoreUnavailable",
    "default_secret_store",
]


class SecretStoreError(RuntimeError):
    """A secret store operation failed."""


class SecretStoreUnavailable(SecretStoreError):
    """The requested OS-backed store is not available on this system."""


@runtime_checkable
class SecretStore(Protocol):
    """Minimal get/set/delete contract for credential storage."""

    backend: str

    @property
    def available(self) -> bool: ...

    def set(self, name: str, value: str) -> None: ...

    def get(self, name: str) -> str | None: ...

    def delete(self, name: str) -> bool: ...


def _require_name(name: str) -> str:
    text = str(name or "").strip()
    if not text:
        raise SecretStoreError("secret name must not be empty")
    return text


class MemorySecretStore:
    """Process-local fallback: secrets live in memory and vanish on exit."""

    backend = "memory"

    def __init__(self) -> None:
        self._values: dict[str, str] = {}

    @property
    def available(self) -> bool:
        return True

    def set(self, name: str, value: str) -> None:
        key = _require_name(name)
        if not isinstance(value, str):
            raise SecretStoreError("secret value must be a string")
        self._values[key] = value

    def get(self, name: str) -> str | None:
        return self._values.get(_require_name(name))

    def delete(self, name: str) -> bool:
        return self._values.pop(_require_name(name), None) is not None

    def __len__(self) -> int:
        return len(self._values)


class KeychainSecretStore:
    """macOS Keychain-backed store using the ``security`` command line tool.

    Commands are run as argv arrays (never through a shell) with a timeout, and
    the secret is passed on stdin rather than argv so it cannot appear in the
    process list.  Any failure degrades to :class:`SecretStoreUnavailable`
    rather than pretending the value was stored.
    """

    backend = "keychain"

    def __init__(
        self,
        *,
        service: str = "kamkatz",
        account: str | None = None,
        security_binary: str | None = None,
        timeout: float = 10.0,
    ) -> None:
        self._service = _require_name(service)
        self._account = account or os.environ.get("USER") or "kamkatz"
        self._binary = security_binary or shutil.which("security")
        self._timeout = timeout

    @property
    def available(self) -> bool:
        return bool(self._binary) and os.path.exists(self._binary)

    def _run(self, args: list[str], *, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        if not self.available:
            raise SecretStoreUnavailable(
                "macOS Keychain is not available (the 'security' tool was not found)"
            )
        try:
            return subprocess.run(
                [self._binary, *args],
                input=stdin,
                capture_output=True,
                text=True,
                timeout=self._timeout,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise SecretStoreUnavailable(f"cannot run the keychain tool: {exc}") from exc

    def set(self, name: str, value: str) -> None:
        key = _require_name(name)
        if not isinstance(value, str):
            raise SecretStoreError("secret value must be a string")
        # -w reads the password from stdin; it never appears in argv.
        completed = self._run(
            [
                "add-generic-password",
                "-U",
                "-s",
                self._service,
                "-a",
                f"{self._account}:{key}",
                "-w",
            ],
            stdin=value,
        )
        if completed.returncode != 0:
            raise SecretStoreUnavailable(
                f"keychain refused to store the secret (exit {completed.returncode}); no value was persisted"
            )

    def get(self, name: str) -> str | None:
        key = _require_name(name)
        completed = self._run(
            [
                "find-generic-password",
                "-s",
                self._service,
                "-a",
                f"{self._account}:{key}",
                "-w",
            ]
        )
        if completed.returncode != 0:
            return None
        return completed.stdout.rstrip("\n")

    def delete(self, name: str) -> bool:
        key = _require_name(name)
        completed = self._run(
            [
                "delete-generic-password",
                "-s",
                self._service,
                "-a",
                f"{self._account}:{key}",
            ]
        )
        return completed.returncode == 0


def default_secret_store() -> SecretStore:
    """Return the best available store: Keychain on macOS, memory elsewhere."""
    keychain = KeychainSecretStore()
    if keychain.available:
        return keychain
    return MemorySecretStore()
