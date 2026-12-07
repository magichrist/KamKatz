"""Local JSON store for imported PoC artifacts.

One JSON document per artifact, named after the artifact id, in a directory the
operator controls, plus a combined ``artifacts.json`` manifest so other tools
(and the execution-preview command) can read the whole set in one file.

Loading skips corrupt or unsupported files instead of aborting a listing, and
nothing loaded from the store is ever executed.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .metadata import PoCArtifact, TrustStatus, build_manifest

_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9_.-]+")

DEFAULT_STORE_DIR = ".kamkatz-poc"
#: combined manifest written next to the per-artifact documents
MANIFEST_NAME = "artifacts.json"


class PoCStore:
    """Save, load and query :class:`PoCArtifact` records."""

    def __init__(self, directory: str | Path = DEFAULT_STORE_DIR) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)

    @property
    def manifest_path(self) -> Path:
        return self.directory / MANIFEST_NAME

    def _path(self, artifact_id: str) -> Path:
        safe = _SAFE_ID_RE.sub("_", artifact_id).strip("._") or "artifact"
        return self.directory / f"{safe}.json"

    # ------------------------------------------------------------------ writing
    def save(self, artifact: PoCArtifact) -> Path:
        path = self._path(artifact.artifact_id)
        path.write_text(
            json.dumps(artifact.to_dict(), indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )
        self.write_manifest()
        return path

    def save_many(self, artifacts: list[PoCArtifact]) -> list[Path]:
        paths = []
        for artifact in artifacts:
            path = self._path(artifact.artifact_id)
            path.write_text(
                json.dumps(artifact.to_dict(), indent=2, sort_keys=False) + "\n",
                encoding="utf-8",
            )
            paths.append(path)
        self.write_manifest()
        return paths

    def write_manifest(self, path: str | Path | None = None) -> Path:
        """Write the combined manifest of the per-artifact documents."""
        target = Path(path) if path is not None else self.manifest_path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(build_manifest(self._local_artifacts()), indent=2) + "\n",
            encoding="utf-8",
        )
        return target

    # ------------------------------------------------------------------ reading
    def _load_manifest(self) -> list[PoCArtifact]:
        path = self.manifest_path
        if not path.is_file():
            return []
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return []
        entries = data.get("artifacts") if isinstance(data, dict) else data
        if not isinstance(entries, list):
            return []
        artifacts: list[PoCArtifact] = []
        for entry in entries:
            try:
                artifacts.append(PoCArtifact.from_dict(entry))
            except (TypeError, ValueError):
                continue
        return artifacts

    def load(self, artifact_id: str) -> PoCArtifact | None:
        path = self._path(artifact_id)
        if path.is_file():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                return PoCArtifact.from_dict(data)
            except (OSError, ValueError, TypeError):
                return None
        for artifact in self._load_manifest():
            if artifact.artifact_id == artifact_id:
                return artifact
        return None

    def all(self) -> list[PoCArtifact]:
        seen: dict[str, PoCArtifact] = {
            artifact.artifact_id: artifact for artifact in self._local_artifacts()
        }
        for artifact in self._load_manifest():
            seen.setdefault(artifact.artifact_id, artifact)
        return list(seen.values())

    def _local_artifacts(self) -> list[PoCArtifact]:
        """Artifacts stored as one document each, ignoring the combined manifest."""
        artifacts: list[PoCArtifact] = []
        for path in sorted(self.directory.glob("*.json")):
            if path.name == MANIFEST_NAME:
                continue
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                artifacts.append(PoCArtifact.from_dict(data))
            except (OSError, ValueError, TypeError):
                continue
        return artifacts

    def list_by_status(self, status: TrustStatus | str) -> list[PoCArtifact]:
        wanted = status.value if isinstance(status, TrustStatus) else str(status)
        return [artifact for artifact in self.all() if artifact.trust.status.value == wanted]

    def search(
        self,
        *,
        cve: str = "",
        vendor: str = "",
        language: str = "",
        text: str = "",
    ) -> list[PoCArtifact]:
        """Case-insensitive substring search across the manifest fields."""
        needle_cve = cve.upper()
        needle_vendor = vendor.lower()
        needle_language = language.lower()
        needle_text = text.lower()
        results: list[PoCArtifact] = []
        for artifact in self.all():
            if needle_cve and not any(
                needle_cve in item.upper() for item in artifact.applicability.cves
            ):
                continue
            if needle_vendor and not any(
                needle_vendor in item.lower()
                for item in (*artifact.applicability.vendors, *artifact.applicability.brands)
            ):
                continue
            if needle_language and needle_language not in artifact.execution.language.lower():
                continue
            if needle_text:
                haystack = " ".join(
                    [
                        artifact.artifact_id,
                        artifact.source.uri,
                        artifact.file.path,
                        *artifact.applicability.cves,
                        *artifact.applicability.vendors,
                        *artifact.applicability.models,
                        *artifact.execution.side_effects,
                    ]
                ).lower()
                if needle_text not in haystack:
                    continue
            results.append(artifact)
        return results

    def remove(self, artifact_id: str) -> bool:
        path = self._path(artifact_id)
        if not path.is_file():
            return False
        path.unlink()
        self.write_manifest()
        return True
