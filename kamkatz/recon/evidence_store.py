"""Thread-safe, bounded in-memory evidence store for the recon subsystem.

The store is the single place observations are recorded during a pipeline run.
It is import-safe and network-free.  All access is guarded by a re-entrant lock
so stages running concurrently on different hosts cannot corrupt the store, and
memory is bounded by evicting the oldest observations once the cap is reached.
"""

from __future__ import annotations

import contextlib
import threading
from dataclasses import dataclass

from .models import Observation


@dataclass(slots=True)
class SkippedProbe:
    """A probe that was planned but not executed, with the reason why."""

    probe_id: str
    reason: str
    asset_id: str | None = None
    source_module: str | None = None


class EvidenceStore:
    """Accumulate :class:`~kamkatz.recon.models.Observation` records.

    Observations are indexed by observation id, by source probe and by asset.
    ``skipped_probes`` records probes that were planned but not executed, which
    lets reports explain *why* a surface was never touched (dry-run, out of
    scope, budget exhausted, stage short-circuited, ...).
    """

    def __init__(self, *, max_observations: int = 1_000_000) -> None:
        if max_observations < 1:
            raise ValueError("max_observations must be a positive integer")
        self._lock = threading.RLock()
        self._max_observations = max_observations
        self._by_id: dict[str, Observation] = {}
        self._by_asset: dict[str, list[str]] = {}
        self._by_probe: dict[str, list[str]] = {}
        self._order: list[str] = []  # insertion order; head is oldest
        self._skipped: list[SkippedProbe] = []

    # ------------------------------------------------------------------ writes

    def add(self, observation: Observation) -> None:
        """Record one observation, evicting the oldest when over capacity.

        Re-adding an observation with the same id is a no-op (observations are
        immutable once recorded).
        """
        with self._lock:
            if observation.observation_id in self._by_id:
                return
            oid = observation.observation_id
            self._by_id[oid] = observation
            self._order.append(oid)
            self._by_asset.setdefault(observation.asset_id, []).append(oid)
            self._by_probe.setdefault(observation.probe_id, []).append(oid)
            self._evict_locked()

    def record_skipped(
        self,
        probe_id: str,
        reason: str,
        *,
        asset_id: str | None = None,
        source_module: str | None = None,
    ) -> None:
        """Record one planned-but-skipped probe and why it was not run."""
        with self._lock:
            self._skipped.append(
                SkippedProbe(
                    probe_id=probe_id,
                    reason=reason,
                    asset_id=asset_id,
                    source_module=source_module,
                )
            )

    # ------------------------------------------------------------------ reads

    def get(self, observation_id: str) -> Observation | None:
        """Return the observation with ``observation_id``, or ``None``."""
        with self._lock:
            return self._by_id.get(observation_id)

    def get_by_probe(self, probe_id: str) -> list[Observation]:
        """Return every observation produced by ``probe_id``, oldest first."""
        with self._lock:
            return [self._by_id[oid] for oid in self._by_probe.get(probe_id, []) if oid in self._by_id]

    def all_for_asset(self, asset_id: str) -> list[Observation]:
        """Return every observation touching ``asset_id``, oldest first."""
        with self._lock:
            return [self._by_id[oid] for oid in self._by_asset.get(asset_id, []) if oid in self._by_id]

    def skipped_probes(self) -> list[SkippedProbe]:
        """Return a copy of the planned-but-skipped probe log."""
        with self._lock:
            return list(self._skipped)

    # ------------------------------------------------------------------ misc

    def __len__(self) -> int:
        with self._lock:
            return len(self._by_id)

    def assets(self) -> list[str]:
        """Return the ids of every asset that has at least one observation."""
        with self._lock:
            return list(self._by_asset.keys())

    def clear(self) -> None:
        """Drop every observation and skipped-probe record (tests only)."""
        with self._lock:
            self._by_id.clear()
            self._by_asset.clear()
            self._by_probe.clear()
            self._order.clear()
            self._skipped.clear()

    def _evict_locked(self) -> None:
        while len(self._order) > self._max_observations:
            oid = self._order.pop(0)
            observation = self._by_id.pop(oid, None)
            if observation is None:
                continue
            asset_ids = self._by_asset.get(observation.asset_id)
            if asset_ids is not None:
                with contextlib.suppress(ValueError):
                    asset_ids.remove(oid)
                if not asset_ids:
                    del self._by_asset[observation.asset_id]
            probe_ids = self._by_probe.get(observation.probe_id)
            if probe_ids is not None:
                with contextlib.suppress(ValueError):
                    probe_ids.remove(oid)
                if not probe_ids:
                    del self._by_probe[observation.probe_id]
