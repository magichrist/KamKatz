"""Code-only tests for the persisted capture job state machine."""

from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor

import pytest

from kamkatz.network.capture.jobs import (
    ACTIVE_STATUSES,
    TERMINAL_STATUSES,
    TRANSITIONS,
    CaptureJob,
    CaptureJobManager,
    can_transition,
)
from kamkatz.network.capture.models import (
    CaptureJobError,
    CaptureLimitError,
    CaptureStatus,
)

ALL_STATES = tuple(CaptureStatus)


def _path_to(state: CaptureStatus) -> list[CaptureStatus]:
    """Shortest legal transition path from PLANNED to ``state``."""
    start = CaptureStatus.PLANNED
    if state is start:
        return []
    queue: deque[tuple[CaptureStatus, list[CaptureStatus]]] = deque([(start, [])])
    seen = {start}
    while queue:
        current, path = queue.popleft()
        for nxt in sorted(TRANSITIONS[current], key=lambda item: item.value):
            if nxt in seen:
                continue
            if nxt is state:
                return [*path, nxt]
            seen.add(nxt)
            queue.append((nxt, [*path, nxt]))
    raise AssertionError(f"{state} is unreachable from PLANNED")


def _manager(tmp_path, *, max_concurrent: int = 500) -> CaptureJobManager:
    return CaptureJobManager(tmp_path / "jobs", max_concurrent=max_concurrent)


def _reach(manager: CaptureJobManager, capture_id: str, state: CaptureStatus) -> CaptureJob:
    job = manager.get(capture_id)
    for target in _path_to(state):
        job = manager.transition(capture_id, target)
    return job


def test_transition_table_covers_all_nine_states():
    assert set(TRANSITIONS) == set(ALL_STATES)
    for state in ALL_STATES:
        assert isinstance(TRANSITIONS[state], frozenset)
    assert {state for state in ALL_STATES if state.terminal} == TERMINAL_STATUSES
    assert set(ALL_STATES) == ACTIVE_STATUSES | TERMINAL_STATUSES


def test_every_legal_edge_is_accepted(tmp_path):
    manager = _manager(tmp_path)
    for current in ALL_STATES:
        for target in sorted(TRANSITIONS[current], key=lambda item: item.value):
            job = manager.create()
            _reach(manager, job.capture_id, current)
            updated = manager.transition(job.capture_id, target, note=f"{current}->{target}")
            assert updated.status is target
            assert updated.history[-1].status is target


def test_every_illegal_transition_is_rejected(tmp_path):
    manager = _manager(tmp_path)
    for current in ALL_STATES:
        for target in ALL_STATES:
            if target is current or can_transition(current, target):
                continue
            job = manager.create()
            _reach(manager, job.capture_id, current)
            with pytest.raises(CaptureJobError):
                manager.transition(job.capture_id, target)
            assert manager.get(job.capture_id).status is current


def test_same_state_transition_is_illegal(tmp_path):
    manager = _manager(tmp_path)
    job = manager.create()
    with pytest.raises(CaptureJobError):
        manager.transition(job.capture_id, CaptureStatus.PLANNED)


def test_crash_recovery_marks_running_and_stopping_interrupted(tmp_path):
    manager = _manager(tmp_path)
    running = manager.create()
    manager.transition(running.capture_id, CaptureStatus.PREFLIGHTED)
    manager.transition(running.capture_id, CaptureStatus.RUNNING)
    stopping = manager.create()
    manager.transition(stopping.capture_id, CaptureStatus.PREFLIGHTED)
    manager.transition(stopping.capture_id, CaptureStatus.RUNNING)
    manager.transition(stopping.capture_id, CaptureStatus.STOPPING)
    finished = manager.create()
    for status in (
        CaptureStatus.PREFLIGHTED,
        CaptureStatus.RUNNING,
        CaptureStatus.FINALIZING,
        CaptureStatus.COMPLETE,
    ):
        manager.transition(finished.capture_id, status)

    fresh = _manager(tmp_path)
    recovered = fresh.recover_incomplete()
    assert {job.capture_id for job in recovered} == {running.capture_id, stopping.capture_id}
    assert all(job.status is CaptureStatus.INTERRUPTED for job in recovered)
    assert fresh.get(finished.capture_id).status is CaptureStatus.COMPLETE
    assert fresh.recover_incomplete() == []


def test_max_concurrent_jobs_is_enforced(tmp_path):
    manager = _manager(tmp_path, max_concurrent=2)
    first = manager.create()
    manager.create()
    with pytest.raises(CaptureLimitError):
        manager.create()
    for status in (
        CaptureStatus.PREFLIGHTED,
        CaptureStatus.RUNNING,
        CaptureStatus.FINALIZING,
        CaptureStatus.COMPLETE,
    ):
        manager.transition(first.capture_id, status)
    manager.create()


def test_jobs_persist_across_manager_instances(tmp_path):
    manager = _manager(tmp_path)
    job = manager.create(backend="dumpcap", output_path="/tmp/x.pcapng")
    manager.transition(job.capture_id, CaptureStatus.PREFLIGHTED)
    reopened = _manager(tmp_path)
    loaded = reopened.get(job.capture_id)
    assert loaded.status is CaptureStatus.PREFLIGHTED
    assert loaded.backend == "dumpcap"
    assert [entry.status for entry in loaded.history] == [
        CaptureStatus.PLANNED,
        CaptureStatus.PREFLIGHTED,
    ]
    assert reopened.list() == [loaded]


def test_counters_update_and_unavailable_values(tmp_path):
    manager = _manager(tmp_path)
    job = manager.create()
    updated = manager.update_counters(
        job.capture_id,
        packet_count=10,
        byte_count=1000,
        dropped_packets=None,
        rotation_segments=("cap_00001.pcapng",),
    )
    assert updated.packet_count == 10
    assert updated.byte_count == 1000
    assert updated.dropped_packets is None
    assert updated.rotation_segments == ("cap_00001.pcapng",)
    with pytest.raises(CaptureJobError):
        manager.update_counters(job.capture_id, packet_count=-1)


def test_stop_semantics(tmp_path):
    manager = _manager(tmp_path)
    planned = manager.create()
    assert manager.stop(planned.capture_id).status is CaptureStatus.CANCELLED

    running = manager.create()
    manager.transition(running.capture_id, CaptureStatus.PREFLIGHTED)
    manager.transition(running.capture_id, CaptureStatus.RUNNING)
    stopped = manager.stop(running.capture_id)
    assert stopped.status is CaptureStatus.STOPPING
    assert manager.stop(running.capture_id).status is CaptureStatus.STOPPING
    manager.transition(running.capture_id, CaptureStatus.FINALIZING)
    manager.transition(running.capture_id, CaptureStatus.COMPLETE)
    with pytest.raises(CaptureJobError):
        manager.stop(running.capture_id)


def test_unknown_and_malformed_ids_are_rejected(tmp_path):
    manager = _manager(tmp_path)
    with pytest.raises(CaptureJobError):
        manager.get("does-not-exist")
    with pytest.raises(CaptureJobError):
        manager.get("../escape")
    with pytest.raises(CaptureJobError):
        manager.create(capture_id="bad/id")


def test_duplicate_capture_id_is_rejected(tmp_path):
    manager = _manager(tmp_path)
    job = manager.create(capture_id="cap-fixed")
    with pytest.raises(CaptureJobError):
        manager.create(capture_id="cap-fixed")
    assert manager.get(job.capture_id).capture_id == "cap-fixed"


def test_concurrent_creation_is_thread_safe(tmp_path):
    manager = _manager(tmp_path, max_concurrent=10)

    def create(_: int) -> str:
        return manager.create().capture_id

    with ThreadPoolExecutor(max_workers=4) as pool:
        ids = list(pool.map(create, range(4)))
    assert len(set(ids)) == 4
    assert len(manager.list()) == 4


def test_job_record_roundtrip():
    job = CaptureJob(capture_id="cap-1", status=CaptureStatus.RUNNING)
    assert CaptureJob.from_dict(job.to_dict()) == job
