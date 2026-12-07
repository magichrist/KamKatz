"""Code-only tests for replay models: modes, states, budgets, metrics, profiles."""

from __future__ import annotations

import pytest

from kamkatz.network.replay.models import (
    REPLAY_TRANSITIONS,
    InterfaceExpectation,
    LabProfile,
    ReplayBudgets,
    ReplayJob,
    ReplayJobError,
    ReplayMetrics,
    ReplayMode,
    ReplayState,
    ReplayValidationError,
    TopologyExpectation,
    can_transition,
)


def _profile(**overrides) -> LabProfile:
    values = {
        "lab_id": "lab-01",
        "owner": "ops",
        "interface_stable_id": "mac-001122334455",
        "expected_interface": InterfaceExpectation(
            name="en7", mac="00:11:22:33:44:55", addresses=("10.55.0.2",)
        ),
        "bridge_identity": "br-lab",
        "approved_targets": ("10.55.0.50",),
        "topology": TopologyExpectation(
            description="one isolated switch",
            permitted_directions=("egress",),
            expected_receiver_addresses=("10.55.0.50",),
        ),
        "egress_deny_required": True,
        "egress_deny_evidence": ("uplink port is firewalled",),
        "budgets": ReplayBudgets(max_duration_seconds=30, max_packets=100, max_rate_pps=10),
        "created_at": "2026-01-01T00:00:00Z",
        "approved_at": "2026-01-01T00:00:01Z",
    }
    values.update(overrides)
    return LabProfile(**values)


def _job(**overrides) -> ReplayJob:
    values = {
        "job_id": "replay-20260101T000000Z-abcdef12",
        "mode": ReplayMode.RAW_NETWORK,
        "source_capture_hash": "a" * 64,
        "state": ReplayState.READY_FOR_OPERATOR_CONFIRMATION,
        "profile_id": "lab-01",
        "params": {"capture_path": "capture.pcapng"},
        "operator": "alice",
    }
    values.update(overrides)
    return ReplayJob(**values)


def test_replay_state_values_are_exactly_the_blueprint_set():
    expected = {
        "preflight_rejected",
        "ready_for_operator_confirmation",
        "running",
        "stopped_by_operator",
        "stopped_by_budget",
        "stopped_by_topology_change",
        "transmission_complete_unverified",
        "receiver_observed",
        "application_accepted",
        "failed",
    }
    assert {state.value for state in ReplayState} == expected
    assert len(ReplayState) == 10


def test_replay_mode_matrix_only_raw_network_transmits():
    assert ReplayMode.RAW_NETWORK.transmits is True
    assert ReplayMode.OFFLINE.transmits is False
    assert ReplayMode.MEDIA.transmits is False
    assert ReplayMode.SEMANTIC.transmits is False


def test_state_transitions_never_claim_receiver_success_from_a_run():
    assert can_transition(ReplayState.RUNNING, ReplayState.TRANSMISSION_COMPLETE_UNVERIFIED)
    assert not can_transition(ReplayState.RUNNING, ReplayState.RECEIVER_OBSERVED)
    assert not can_transition(ReplayState.RUNNING, ReplayState.APPLICATION_ACCEPTED)
    assert can_transition(
        ReplayState.TRANSMISSION_COMPLETE_UNVERIFIED, ReplayState.RECEIVER_OBSERVED
    )
    assert can_transition(ReplayState.RECEIVER_OBSERVED, ReplayState.APPLICATION_ACCEPTED)
    assert not can_transition(ReplayState.FAILED, ReplayState.RUNNING)
    for state in ReplayState:
        assert REPLAY_TRANSITIONS[state] == REPLAY_TRANSITIONS[state]


def test_budgets_reject_non_positive_values_and_roundtrip():
    with pytest.raises(ReplayValidationError):
        ReplayBudgets(max_packets=0)
    with pytest.raises(ReplayValidationError):
        ReplayBudgets(max_rate_pps=0)
    with pytest.raises(ReplayValidationError):
        ReplayBudgets(max_duration_seconds=-1)
    budgets = ReplayBudgets(max_duration_seconds=5, max_packets=7, max_rate_pps=2)
    assert ReplayBudgets.from_dict(budgets.to_dict()) == budgets


def test_metrics_keep_each_measurement_separate():
    metrics = ReplayMetrics(attempted=10, transmitted=9)
    assert metrics.receiver_observed == 0
    assert metrics.application_accepted == 0
    with pytest.raises(ReplayValidationError):
        ReplayMetrics(transmitted=-1)
    assert ReplayMetrics.from_dict(metrics.to_dict()) == metrics


def test_job_roundtrip_and_immutable_params():
    job = _job()
    again = ReplayJob.from_dict(job.to_dict())
    assert again == job
    with pytest.raises(TypeError):
        job.params["capture_path"] = "other"  # type: ignore[index]


def test_job_rejects_invalid_ids_and_unknown_modes():
    with pytest.raises(ReplayJobError):
        _job(job_id="../escape")
    with pytest.raises(ValueError):
        _job(mode="telepathy")


def test_profile_hash_is_stable_and_content_derived():
    first = _profile()
    second = _profile()
    assert first.profile_hash == second.profile_hash
    assert len(first.profile_hash) == 64
    changed = _profile(owner="someone-else")
    assert changed.profile_hash != first.profile_hash
    assert LabProfile.from_dict(first.to_dict()).profile_hash == first.profile_hash


def test_profile_rejects_tampered_hash_and_unknown_fields():
    profile = _profile()
    document = profile.to_dict()
    document["profile_hash"] = "0" * 64
    with pytest.raises(ReplayValidationError):
        LabProfile.from_dict(document)
    document = profile.to_dict()
    document["isolated"] = True
    with pytest.raises(ReplayValidationError):
        LabProfile.from_dict(document)


def test_profile_requires_every_blueprint_field():
    document = _profile().to_dict()
    for required in (
        "lab_id",
        "owner",
        "interface_stable_id",
        "expected_interface",
        "bridge_identity",
        "approved_targets",
        "topology",
        "egress_deny_required",
        "egress_deny_evidence",
        "budgets",
        "created_at",
    ):
        broken = dict(document)
        del broken[required]
        with pytest.raises(ReplayValidationError):
            LabProfile.from_dict(broken)


def test_private_addresses_alone_are_not_isolation():
    with pytest.raises(ReplayValidationError):
        _profile(egress_deny_evidence=())
    profile = _profile()
    assert not hasattr(profile, "isolated")
    assert profile.egress_deny_required is True


def test_topology_requires_a_known_direction():
    with pytest.raises(ReplayValidationError):
        TopologyExpectation(description="x", permitted_directions=("sideways",))
    with pytest.raises(ReplayValidationError):
        TopologyExpectation(description="x", permitted_directions=())
    egress_only = TopologyExpectation(description="x", permitted_directions=("egress",))
    assert egress_only.permits_egress() is True
    ingress_only = TopologyExpectation(description="x", permitted_directions=("ingress",))
    assert ingress_only.permits_egress() is False


def test_receiver_identity_and_observation_point_are_paired():
    with pytest.raises(ReplayValidationError):
        _profile(receiver_identity="receiver-1", receiver_observation_point="")
    profile = _profile(receiver_identity="receiver-1", receiver_observation_point="mirror port 3")
    assert profile.receiver_identity == "receiver-1"
