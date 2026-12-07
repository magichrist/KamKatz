"""Code-only tests for typed operational profiles and their conservative defaults."""

from __future__ import annotations

from types import MappingProxyType

import pytest

from kamkatz.app import profiles
from kamkatz.app.profiles import (
    DEFAULT_SCAN_PROFILE,
    GENERAL_SCAN_PROFILES,
    PROFILES,
    Profile,
    ProfileName,
    ProfileSelectionError,
    ProfileValidationError,
    custom_profile,
    default_scan_profile,
    get_profile,
    is_explicit_only,
    scan_profile,
    validate_profile,
)
from kamkatz.scope.models import ActionClass

EXPECTED_NAMES = {
    "passive",
    "discover",
    "safe",
    "authenticated",
    "verify",
    "credentials",
    "firmware",
    "manual-intrusive",
    "custom",
}


def test_profile_enum_covers_full_catalog() -> None:
    assert {name.value for name in ProfileName} == EXPECTED_NAMES
    assert set(PROFILES) == set(ProfileName)


def test_action_class_is_reused_not_reimplemented() -> None:
    from kamkatz.scope import models as scope_models

    assert profiles.ActionClass is scope_models.ActionClass
    assert list(ActionClass) == list(scope_models.ActionClass)


@pytest.mark.parametrize("name", sorted(EXPECTED_NAMES - {"custom"}))
def test_every_profile_declares_only_known_action_classes(name: str) -> None:
    profile = PROFILES[ProfileName(name)]
    assert isinstance(profile.allowed_action_classes, frozenset)
    assert profile.allowed_action_classes <= set(ActionClass)
    assert isinstance(profile.description, str)


def test_default_scan_is_safe_and_conservative() -> None:
    assert DEFAULT_SCAN_PROFILE is ProfileName.SAFE
    profile = default_scan_profile()
    assert profile.name is ProfileName.SAFE
    assert profile.allowed_action_classes == frozenset(
        {ActionClass.PASSIVE, ActionClass.SAFE_READ_ONLY}
    )
    assert profile.use_credentials is False
    assert profile.credential_guessing is False
    assert profile.state_changes is False
    assert profile.external_lookups is False
    assert profile.module_execution is False
    assert profile.explicit_only is False


@pytest.mark.parametrize("name", sorted(GENERAL_SCAN_PROFILES))
def test_general_scan_profiles_forbid_dangerous_capabilities(name: ProfileName) -> None:
    profile = PROFILES[name]
    assert not profile.use_credentials
    assert not profile.credential_guessing
    assert not profile.state_changes
    assert not profile.external_lookups
    assert not profile.module_execution
    assert profile.allows(ActionClass.INTRUSIVE_STATE_CHANGE) is False
    assert profile.allows(ActionClass.AUTHENTICATED_READ_ONLY) is False
    assert profile.allows(ActionClass.EXTERNAL_NETWORK) is False
    assert scan_profile(name.value) is profile


@pytest.mark.parametrize("name", ["credentials", "manual-intrusive"])
def test_explicit_only_profiles_require_a_dedicated_workflow(name: str) -> None:
    assert is_explicit_only(name) is True
    with pytest.raises(ProfileSelectionError, match="explicit-only"):
        get_profile(name)
    with pytest.raises(ProfileSelectionError):
        scan_profile(name)
    profile = get_profile(name, explicit=True)
    assert profile.explicit_only is True
    assert profile.name.value == name


def test_manual_intrusive_is_the_only_module_execution_profile() -> None:
    executing = [name for name, profile in PROFILES.items() if profile.module_execution]
    assert executing == [ProfileName.MANUAL_INTRUSIVE]
    assert PROFILES[ProfileName.MANUAL_INTRUSIVE].state_changes is True


def test_authenticated_and_verify_stay_read_only() -> None:
    auth = get_profile("authenticated")
    assert auth.use_credentials is True
    assert auth.state_changes is False
    assert auth.module_execution is False
    assert auth.allows(ActionClass.AUTHENTICATED_READ_ONLY)

    verify = get_profile("verify")
    assert verify.use_credentials is False
    assert verify.state_changes is False
    assert verify.allows(ActionClass.SAFE_READ_ONLY)
    assert not verify.allows(ActionClass.INTRUSIVE_STATE_CHANGE)


def test_firmware_profile_is_offline() -> None:
    firmware = get_profile("firmware")
    assert firmware.allowed_action_classes == frozenset()
    assert firmware.network_activity is False


def test_unknown_and_custom_names_fail_with_clear_errors() -> None:
    with pytest.raises(ProfileSelectionError, match="unknown profile"):
        get_profile("yolo")
    with pytest.raises(ProfileSelectionError, match="declarative"):
        get_profile("custom", explicit=True)
    with pytest.raises(ProfileSelectionError, match="unknown profile"):
        is_explicit_only("yolo")


def test_custom_profile_is_explicit_only_and_validated() -> None:
    profile = custom_profile(
        allowed_action_classes=frozenset({ActionClass.SAFE_READ_ONLY}),
        description="operator-declared policy",
    )
    assert profile.name is ProfileName.CUSTOM
    assert profile.explicit_only is True
    assert validate_profile(profile) is profile
    with pytest.raises(ProfileSelectionError):
        scan_profile(ProfileName.CUSTOM)


def test_invalid_custom_declarations_are_rejected() -> None:
    with pytest.raises(ProfileValidationError, match="state changes"):
        custom_profile(state_changes=True)
    with pytest.raises(ProfileValidationError, match="external lookups"):
        custom_profile(external_lookups=True)
    with pytest.raises(ProfileValidationError, match="credential use"):
        custom_profile(
            allowed_action_classes=frozenset({ActionClass.AUTHENTICATED_READ_ONLY})
        )
    with pytest.raises(ProfileValidationError, match="credential guessing"):
        custom_profile(credential_guessing=True)


def test_profile_rejects_unknown_action_class_and_non_bool_flags() -> None:
    with pytest.raises(ProfileValidationError, match="unknown action class"):
        Profile(name=ProfileName.PASSIVE, allowed_action_classes=frozenset({"everything"}))
    bad = custom_profile()
    object.__setattr__(bad, "state_changes", 1)
    with pytest.raises(ProfileValidationError, match="must be a bool"):
        validate_profile(bad)


def test_allows_normalizes_strings_and_ignores_unknown_actions() -> None:
    profile = get_profile("safe")
    assert profile.allows("passive") is True
    assert profile.allows(ActionClass.SAFE_READ_ONLY) is True
    assert profile.allows("nonsense") is False


def test_profile_registry_is_read_only() -> None:
    assert isinstance(PROFILES, MappingProxyType)
    with pytest.raises(TypeError):
        PROFILES[ProfileName.SAFE] = get_profile("passive")  # type: ignore[index]
