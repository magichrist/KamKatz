"""Private JSON persistence shared by the storage modules.

Everything KAMKATZ persists about an engagement (asset history, accepted
risk, exported bundles) can contain customer identifiers, so files are written
``0600`` inside ``0700`` directories and replaced atomically.  A symlink at the
destination is never followed: the temporary file is renamed over the link.
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any


def secure_write_text(path: str | Path, text: str) -> Path:
    """Atomically write ``text`` to ``path`` as a ``0600`` file.

    Missing parent directories are created ``0700``; directories that already
    exist are never chmodded (they may be the operator's home or a shared
    workspace).  The write goes to a temporary file in the destination
    directory first, so a crash can never leave a truncated registry behind.
    """
    path = Path(path)
    _secure_parent(path.parent)
    descriptor, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temp = Path(temp_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        if os.name == "posix":
            os.chmod(temp, 0o600)
        os.replace(temp, path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
    return path


def write_private_json(path: str | Path, document: Any) -> Path:
    """Serialize ``document`` as indented JSON and write it privately."""
    return secure_write_text(path, json.dumps(document, indent=2, sort_keys=False) + "\n")


def read_json_document(path: str | Path) -> Any:
    """Read one JSON document, raising a path-qualified error when it is invalid."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise OSError(f"{path}: cannot read document: {exc}") from exc
    try:
        return json.loads(text)
    except ValueError as exc:
        raise ValueError(f"{path}: invalid JSON: {exc}") from exc


def _secure_parent(directory: Path) -> None:
    missing: list[Path] = []
    current = directory
    while not current.exists() and current != current.parent:
        missing.append(current)
        current = current.parent
    for item in reversed(missing):
        try:
            item.mkdir(mode=0o700)
        except FileExistsError:  # another process won the race; keep its mode
            continue
        if os.name == "posix":
            os.chmod(item, 0o700)
