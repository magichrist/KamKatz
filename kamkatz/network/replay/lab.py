"""Named, versioned lab-profile storage.

Profiles are the only route to raw-network replay: an arbitrary interface
string is never a substitute.  Every profile is validated strictly on save and
load, carries a canonical content hash and is persisted as ``0600`` JSON inside
a ``0700`` directory, atomically replaced.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from kamkatz.storage.io import read_json_document, write_private_json

from .models import LabProfile, ReplayProfileError, ReplayValidationError

__all__ = ["LabProfileStore"]

_LAB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class LabProfileStore:
    """File-backed registry of approved lab profiles under ``root``."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self._profiles_dir = self.root / "profiles"

    @property
    def profiles_dir(self) -> Path:
        """Directory holding one JSON document per profile."""
        return self._profiles_dir

    def path_for(self, lab_id: str) -> Path:
        """Resolve the document path for ``lab_id`` without allowing traversal."""
        if not isinstance(lab_id, str) or not _LAB_ID_RE.fullmatch(lab_id):
            raise ReplayProfileError(f"invalid lab id: {lab_id!r}")
        return self._profiles_dir / f"{lab_id}.json"

    def save(self, profile: LabProfile) -> Path:
        """Validate and atomically persist ``profile``; returns its path."""
        if not isinstance(profile, LabProfile):
            raise ReplayProfileError("only LabProfile values can be saved")
        return write_private_json(self.path_for(profile.lab_id), profile.to_dict())

    def load(self, lab_id: str) -> LabProfile:
        """Load one profile, rejecting missing or tampered documents."""
        path = self.path_for(lab_id)
        if not path.is_file():
            raise ReplayProfileError(f"unknown lab profile: {lab_id!r}")
        try:
            document = read_json_document(path)
        except (OSError, ValueError) as exc:
            raise ReplayProfileError(f"cannot read lab profile {path}: {exc}") from exc
        try:
            return LabProfile.from_dict(document)
        except (ReplayValidationError, ValueError) as exc:
            raise ReplayProfileError(f"invalid lab profile {path}: {exc}") from exc

    def list(self) -> list[LabProfile]:
        """Every stored profile, sorted by lab id."""
        if not self._profiles_dir.is_dir():
            return []
        profiles: list[LabProfile] = []
        for path in sorted(self._profiles_dir.glob("*.json")):
            try:
                document = json.loads(path.read_text(encoding="utf-8"))
                profiles.append(LabProfile.from_dict(document))
            except (OSError, ValueError) as exc:
                raise ReplayProfileError(f"invalid lab profile {path}: {exc}") from exc
        return profiles

    def exists(self, lab_id: str) -> bool:
        """Whether a profile document exists for ``lab_id``."""
        return self.path_for(lab_id).is_file()
