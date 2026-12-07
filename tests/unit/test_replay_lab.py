"""Code-only tests for lab-profile storage and environment fact parsing."""

from __future__ import annotations

import json
import os

import pytest

from kamkatz.network.replay.environment import (
    parse_ifconfig_addresses,
    parse_ifconfig_bridge_members,
    parse_ip_routes,
    parse_netstat_routes,
)
from kamkatz.network.replay.lab import LabProfileStore
from kamkatz.network.replay.models import (
    InterfaceExpectation,
    LabProfile,
    ReplayBudgets,
    ReplayProfileError,
    ReplayValidationError,
    TopologyExpectation,
    utc_now,
)


def _profile(lab_id: str = "lab-01", **overrides) -> LabProfile:
    values = {
        "lab_id": lab_id,
        "owner": "ops",
        "interface_stable_id": "mac-001122334455",
        "expected_interface": InterfaceExpectation(name="en7", addresses=("10.55.0.2",)),
        "bridge_identity": "br-lab",
        "approved_targets": ("10.55.0.50",),
        "topology": TopologyExpectation(description="switch", permitted_directions=("egress",)),
        "egress_deny_required": True,
        "egress_deny_evidence": ("no uplink on the lab switch",),
        "budgets": ReplayBudgets(),
        "created_at": utc_now(),
    }
    values.update(overrides)
    return LabProfile(**values)


def test_save_and_load_roundtrip(tmp_path):
    store = LabProfileStore(tmp_path)
    profile = _profile()
    store.save(profile)
    loaded = store.load("lab-01")
    assert loaded == profile
    assert loaded.profile_hash == profile.profile_hash
    assert [item.lab_id for item in store.list()] == ["lab-01"]
    assert store.exists("lab-01")
    assert not store.exists("lab-02")


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX-only")
def test_profiles_are_private(tmp_path):
    store = LabProfileStore(tmp_path)
    path = store.save(_profile())
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700


def test_missing_profile_is_an_explicit_error(tmp_path):
    with pytest.raises(ReplayProfileError):
        LabProfileStore(tmp_path).load("nope")


def test_tampered_document_is_rejected(tmp_path):
    store = LabProfileStore(tmp_path)
    path = store.save(_profile())
    document = json.loads(path.read_text())
    document["approved_targets"] = ["0.0.0.0/0"]
    path.write_text(json.dumps(document))
    with pytest.raises(ReplayProfileError):
        store.load("lab-01")


def test_invalid_lab_id_cannot_escape_the_store(tmp_path):
    store = LabProfileStore(tmp_path)
    with pytest.raises(ReplayProfileError):
        store.path_for("../etc/passwd")
    with pytest.raises(ReplayProfileError):
        store.load("../../x")


def test_missing_required_fields_rejected_on_load(tmp_path):
    store = LabProfileStore(tmp_path)
    path = store.save(_profile())
    document = json.loads(path.read_text())
    del document["owner"]
    path.write_text(json.dumps(document))
    with pytest.raises(ReplayProfileError):
        store.load("lab-01")


def test_rfc1918_addresses_do_not_replace_egress_evidence():
    # Private addressing is not isolation: a profile cannot omit the evidence.
    with pytest.raises(ReplayValidationError):
        _profile(egress_deny_required=True, egress_deny_evidence=())
    profile = _profile(
        expected_interface=InterfaceExpectation(addresses=("192.168.1.10", "172.16.0.5"))
    )
    assert profile.egress_deny_required is True
    assert profile.egress_deny_evidence


def test_list_returns_sorted_profiles(tmp_path):
    store = LabProfileStore(tmp_path)
    store.save(_profile("lab-b"))
    store.save(_profile("lab-a"))
    assert [item.lab_id for item in store.list()] == ["lab-a", "lab-b"]


# --- environment parsers (no system calls) ------------------------------------


def test_parse_netstat_routes():
    text = (
        "Routing tables\n"
        "Internet:\n"
        "Destination        Gateway            Flags        Netif Expire\n"
        "default            192.168.1.1        UGScg          en0\n"
        "10.55.0/24         link#4             UCS            en7\n"
    )
    entries = parse_netstat_routes(text)
    assert entries[0].is_default
    assert entries[0].gateway == "192.168.1.1"
    assert entries[0].interface == "en0"
    assert entries[1].destination == "10.55.0/24"
    assert entries[1].interface == "en7"


def test_parse_ip_routes():
    text = (
        "default via 192.168.1.1 dev en0 proto dhcp metric 100\n"
        "10.55.0.0/24 dev en7 scope link\n"
    )
    entries = parse_ip_routes(text)
    assert entries[0].is_default
    assert entries[0].gateway == "192.168.1.1"
    assert entries[0].interface == "en0"
    assert entries[1].interface == "en7"


def test_parse_ifconfig_addresses_and_bridges():
    block = (
        "en7: flags=8863<UP,BROADCAST> mtu 1500\n"
        "        inet 10.55.0.2 netmask 0xffffff00 broadcast 10.55.0.255\n"
        "        inet6 fe80::1%en7 prefixlen 64 scopeid 0x9\n"
        "        ether 00:11:22:33:44:55\n"
    )
    assert parse_ifconfig_addresses(block) == ("10.55.0.2", "fe80::1")
    bridges = parse_ifconfig_bridge_members(
        "bridge0: flags=8863<UP,BROADCAST>\n"
        "        member: en7 flags=3<LEARNING,DISCOVER>\n"
        "        member: en8 flags=3<LEARNING,DISCOVER>\n"
    )
    assert bridges == {"bridge0": ("en7", "en8")}
