"""Code-only tests for typed semantic replay against a simulator."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from kamkatz.app.audit import AuditLog
from kamkatz.credentials.references import SecretVault
from kamkatz.network.replay.models import ReplayValidationError
from kamkatz.network.replay.semantic import (
    FieldDisposition,
    SemanticField,
    SemanticReplayError,
    SemanticReplayService,
    SemanticRequest,
    SemanticTransaction,
    SimulatorConnector,
)
from kamkatz.scope import ScopePolicy, parse_scope


def _scope_data(**overrides) -> dict:
    data = {
        "schema_version": 1,
        "scope_id": "lab-01",
        "operator": "alice",
        "engagement": "Owned camera lab",
        "authorized": ["127.0.0.1"],
        "allow_special_use": True,
        "allowed_action_classes": ["safe-read-only"],
        "allowed_ports": [80],
        "allowed_protocols": ["onvif"],
        "approvals": [{"approver": "bob", "decision": "approved"}],
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
        "max_hosts": 4,
        "max_requests": 10,
        "rate_limit": 1.0,
        "concurrency": 1,
        "max_response_bytes": 65536,
        "max_duration_seconds": 30,
    }
    data.update(overrides)
    return data


def _scope_policy(**overrides) -> ScopePolicy:
    return ScopePolicy(parse_scope(_scope_data(**overrides)))


class _Vault(SecretVault):
    def __init__(self, values: dict[str, str]) -> None:
        self.values = values

    def get(self, reference_id: str) -> str | None:
        return self.values.get(reference_id)

    def store(self, reference_id: str, secret: str) -> None:
        self.values[reference_id] = secret


class _Session:
    def __init__(self, session_id: str, credential: str | None) -> None:
        self._session_id = session_id
        self.credential = credential
        self.requests: list[SemanticRequest] = []
        self.closed = False

    @property
    def session_id(self) -> str:
        return self._session_id

    def exchange(self, request: SemanticRequest):
        self.requests.append(request)
        return {"accepted": True, "fields": dict(request.fields)}

    def close(self) -> None:
        self.closed = True


class _Connector:
    def __init__(self, session_ids: tuple[str, ...] = ("s-1", "s-2", "s-3")) -> None:
        self.session_ids = session_ids
        self.sessions: list[_Session] = []

    def connect(self, target: str, port: int, *, credential: str | None = None) -> _Session:
        session = _Session(self.session_ids[len(self.sessions)], credential)
        self.sessions.append(session)
        return session


def _transaction(**overrides) -> SemanticTransaction:
    values = {
        "protocol": "onvif",
        "operation": "get-device-information",
        "request_type": "GetDeviceInformation",
        "response_type": "GetDeviceInformationResponse",
        "supported_versions": ("2.0",),
        "approved_fields": ("Manufacturer",),
        "fields": (
            SemanticField("Manufacturer", FieldDisposition.RETAINED, "Acme"),
            SemanticField("SessionID", FieldDisposition.REGENERATED),
        ),
    }
    values.update(overrides)
    return SemanticTransaction(**values)


def _counter_factory():
    state = {"value": 0}

    def factory() -> str:
        state["value"] += 1
        return f"{state['value']:04d}"

    return factory


def test_scope_is_required_before_any_replay():
    connector = _Connector()
    service = SemanticReplayService(connector=connector)
    with pytest.raises(SemanticReplayError, match="scope"):
        service.run(_transaction(), target="127.0.0.1", port=80)
    assert connector.sessions == []


def test_explicit_target_is_required():
    service = SemanticReplayService(scope=_scope_policy(), connector=_Connector())
    with pytest.raises(SemanticReplayError, match="target"):
        service.run(_transaction(), target="  ", port=80)


def test_out_of_scope_target_is_refused():
    service = SemanticReplayService(scope=_scope_policy(), connector=_Connector())
    with pytest.raises(SemanticReplayError, match="scope refused"):
        service.run(_transaction(), target="10.9.9.9", port=80)


def test_each_run_uses_a_fresh_session():
    connector = _Connector()
    service = SemanticReplayService(
        scope=_scope_policy(), connector=connector, id_factory=_counter_factory()
    )
    first = service.run(_transaction(), target="127.0.0.1", port=80)
    second = service.run(_transaction(), target="127.0.0.1", port=80)
    assert len(connector.sessions) == 2
    assert first.session_id != second.session_id
    assert all(session.closed for session in connector.sessions)
    first_value = {item.name: item.value for item in first.fields}["SessionID"]
    second_value = {item.name: item.value for item in second.fields}["SessionID"]
    assert first_value != second_value


def test_reused_session_id_is_rejected():
    connector = _Connector(session_ids=("same", "same"))
    service = SemanticReplayService(
        scope=_scope_policy(), connector=connector, id_factory=_counter_factory()
    )
    service.run(_transaction(), target="127.0.0.1", port=80)
    with pytest.raises(SemanticReplayError, match="fresh session"):
        service.run(_transaction(), target="127.0.0.1", port=80)


def test_stale_secrets_and_dynamic_fields_cannot_be_retained():
    with pytest.raises(ReplayValidationError):
        SemanticField("Authorization", FieldDisposition.RETAINED, "Basic abc")
    with pytest.raises(ReplayValidationError):
        SemanticField("SessionID", FieldDisposition.NORMALIZED, "old-session")
    with pytest.raises(ReplayValidationError):
        SemanticField("X-Nonce", FieldDisposition.RETAINED, "1234")
    # Regeneration is the only allowed disposition for sensitive names.
    regenerated = SemanticField("SessionID", FieldDisposition.REGENERATED, "stale-value")
    assert regenerated.value == "stale-value"


def test_regenerated_fields_replace_stale_values_and_are_recorded():
    service = SemanticReplayService(
        scope=_scope_policy(), connector=_Connector(), id_factory=_counter_factory()
    )
    outcome = service.run(_transaction(), target="127.0.0.1", port=80)
    assert outcome.regenerated_fields() == ("SessionID",)
    prepared = {item.name: item.value for item in outcome.fields}
    assert prepared["SessionID"] != "stale-value"
    assert prepared["SessionID"].startswith("sessionid-")
    assert prepared["Manufacturer"] == "Acme"
    document = outcome.to_dict()
    fields = {item["name"]: item for item in document["fields"]}
    assert fields["SessionID"]["disposition"] == "regenerated"
    assert fields["SessionID"]["value"].startswith("sessionid-")


def test_approved_field_allowlist_is_enforced():
    with pytest.raises(ReplayValidationError):
        _transaction(
            fields=(SemanticField("FirmwareVersion", FieldDisposition.RETAINED, "1.2.3"),)
        )


def test_credential_reference_is_resolved_in_memory_only():
    vault = _Vault({"cam-01": "s3cret-value"})
    connector = _Connector()
    service = SemanticReplayService(
        scope=_scope_policy(), vault=vault, connector=connector, id_factory=_counter_factory()
    )
    outcome = service.run(
        _transaction(),
        target="127.0.0.1",
        port=80,
        credential_reference="cam-01",
    )
    assert connector.sessions[0].credential == "s3cret-value"
    assert outcome.credential_reference == "cam-01"
    assert "s3cret-value" not in json.dumps(outcome.to_dict())
    with pytest.raises(SemanticReplayError, match="credential reference"):
        SemanticReplayService(
            scope=_scope_policy(), vault=_Vault({}), connector=_Connector()
        ).run(
            _transaction(), target="127.0.0.1", port=80, credential_reference="missing"
        )


def test_simulator_connector_runs_without_a_network():
    simulator = SimulatorConnector(id_factory=_counter_factory())
    service = SemanticReplayService(
        scope=_scope_policy(), connector=simulator, id_factory=_counter_factory()
    )
    outcome = service.run(_transaction(), target="127.0.0.1", port=80)
    assert outcome.accepted is True
    assert len(simulator.sessions) == 1
    session = simulator.sessions[0]
    assert session.closed is True
    assert session.requests[0].protocol == "onvif"
    assert session.requests[0].operation == "get-device-information"


def test_typed_request_can_never_carry_an_arbitrary_payload():
    assert set(SemanticRequest.__dataclass_fields__) == {
        "protocol",
        "operation",
        "version",
        "fields",
    }
    assert not hasattr(_transaction(), "payload")


def test_connector_is_required():
    service = SemanticReplayService(scope=_scope_policy())
    with pytest.raises(SemanticReplayError, match="connector"):
        service.run(_transaction(), target="127.0.0.1", port=80)


def _pinned_run():
    simulator = SimulatorConnector(id_factory=_counter_factory())
    service = SemanticReplayService(
        scope=_scope_policy(), connector=simulator, id_factory=_counter_factory()
    )
    return service.run(_transaction(), target="127.0.0.1", port=80)


def test_simulator_replay_is_deterministic_and_records_profile():
    first = _pinned_run()
    second = _pinned_run()
    assert first.to_dict() == second.to_dict()
    assert first.simulator_profile == "kamkatz-semantic-simulator"
    assert first.simulator_version == "1.0"
    assert "typed-transactions" in first.simulator_capabilities
    assert first.to_dict()["simulator"] == {
        "profile": first.simulator_profile,
        "version": first.simulator_version,
        "capabilities": list(first.simulator_capabilities),
    }


def test_semantic_replay_is_audited_as_passive():
    audit = AuditLog()
    service = SemanticReplayService(
        scope=_scope_policy(),
        connector=SimulatorConnector(id_factory=_counter_factory()),
        id_factory=_counter_factory(),
        audit=audit,
        operator="alice",
    )
    outcome = service.run(_transaction(), target="127.0.0.1", port=80)
    assert len(audit.events) == 1
    event = audit.events[0]
    assert event.action_class == "passive"
    assert event.operator == "alice"
    metadata = dict(event.metadata)
    assert metadata["parameters"]["transaction_id"] == outcome.transaction_id
    assert metadata["parameters"]["simulator"]["profile"] == outcome.simulator_profile
    assert audit.verify() is True


def test_refused_semantic_replay_is_audited_as_deny():
    audit = AuditLog()
    service = SemanticReplayService(scope=_scope_policy(), connector=_Connector(), audit=audit)
    with pytest.raises(SemanticReplayError):
        service.run(_transaction(), target="10.9.9.9", port=80)
    assert len(audit.events) == 1
    assert audit.events[0].decision == "deny"
