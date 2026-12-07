"""Typed, conservative operational profiles shared by the CLI and TUI.

A profile is the single place where an operation declares what it is allowed
to do.  The defaults are deliberately narrow: a general scan is ``safe``
(read-only discovery) and can never guess credentials, run exploit/PoC
modules, reach external services or change device state.

The action vocabulary is *reused* from :mod:`kamkatz.scope.models`; this
module does not redefine :class:`~kamkatz.scope.models.ActionClass` or
:class:`~kamkatz.scope.models.CredentialRef`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType

from kamkatz.scope.models import ActionClass

__all__ = [
    "DEFAULT_SCAN_PROFILE",
    "EXPLICIT_ONLY_PROFILES",
    "GENERAL_SCAN_PROFILES",
    "PROFILES",
    "Profile",
    "ProfileError",
    "ProfileName",
    "ProfileSelectionError",
    "ProfileValidationError",
    "custom_profile",
    "default_scan_profile",
    "get_profile",
    "is_explicit_only",
    "list_profiles",
    "scan_profile",
    "validate_profile",
]


class ProfileError(ValueError):
    """Base error for an invalid profile or an illegal profile selection."""


class ProfileValidationError(ProfileError):
    """A profile declaration is internally inconsistent or unsafe."""


class ProfileSelectionError(ProfileError):
    """A requested profile may not be selected in the current context."""


class ProfileName(str, Enum):
    """Names of the operational profiles from the product specification."""

    PASSIVE = "passive"
    DISCOVER = "discover"
    SAFE = "safe"
    AUTHENTICATED = "authenticated"
    VERIFY = "verify"
    CREDENTIALS = "credentials"
    FIRMWARE = "firmware"
    MANUAL_INTRUSIVE = "manual-intrusive"
    CUSTOM = "custom"


#: Profiles a generic ``scan``/``discover`` invocation may use.
GENERAL_SCAN_PROFILES: frozenset[ProfileName] = frozenset(
    {ProfileName.PASSIVE, ProfileName.DISCOVER, ProfileName.SAFE}
)
#: Profiles that require a dedicated, explicitly named workflow.
EXPLICIT_ONLY_PROFILES: frozenset[ProfileName] = frozenset(
    {ProfileName.CREDENTIALS, ProfileName.MANUAL_INTRUSIVE, ProfileName.CUSTOM}
)
#: The profile used when the operator does not pass ``--profile``.
DEFAULT_SCAN_PROFILE: ProfileName = ProfileName.SAFE


@dataclass(frozen=True, slots=True, kw_only=True)
class Profile:
    """An immutable description of what an operation is permitted to do.

    ``use_credentials`` means operator-supplied :class:`CredentialRef` values
    may be consumed for read-only work.  It never means credential guessing:
    ``credential_guessing`` is rejected for every profile, including custom
    ones, because dictionary attacks are out of scope.
    """

    name: ProfileName
    allowed_action_classes: frozenset[ActionClass]
    use_credentials: bool = False
    credential_guessing: bool = False
    state_changes: bool = False
    external_lookups: bool = False
    module_execution: bool = False
    explicit_only: bool = False
    description: str = ""

    def __post_init__(self) -> None:
        # Coerce plain strings once so direct construction is safe too.
        try:
            name = ProfileName(self.name)
        except ValueError as exc:
            raise ProfileValidationError(f"unknown profile name: {self.name!r}") from exc
        try:
            actions = frozenset(ActionClass(a) for a in self.allowed_action_classes)
        except ValueError as exc:
            raise ProfileValidationError(f"unknown action class in profile {name.value!r}") from exc
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "allowed_action_classes", actions)
        validate_profile(self)

    def allows(self, action: ActionClass | str) -> bool:
        """Return whether this profile permits ``action``."""
        try:
            normalized = ActionClass(action)
        except ValueError:
            return False
        return normalized in self.allowed_action_classes

    @property
    def network_activity(self) -> bool:
        """Whether this profile permits any network action at all."""
        return bool(self.allowed_action_classes)


def validate_profile(profile: Profile) -> Profile:
    """Fail closed when a profile declaration grants more than it admits to.

    Returns the profile unchanged on success so it can be used in expressions.
    """
    if not isinstance(profile, Profile):
        raise ProfileValidationError("profile must be a Profile instance")
    flags = {
        "use_credentials": profile.use_credentials,
        "credential_guessing": profile.credential_guessing,
        "state_changes": profile.state_changes,
        "external_lookups": profile.external_lookups,
        "module_execution": profile.module_execution,
        "explicit_only": profile.explicit_only,
    }
    for flag, value in flags.items():
        if not isinstance(value, bool):
            raise ProfileValidationError(f"profile {flag} must be a bool")
    if not isinstance(profile.description, str):
        raise ProfileValidationError("profile description must be a string")

    actions = profile.allowed_action_classes
    if not isinstance(actions, frozenset):
        raise ProfileValidationError("allowed_action_classes must be a frozenset")
    if any(not isinstance(action, ActionClass) for action in actions):
        raise ProfileValidationError("allowed_action_classes must contain ActionClass values")

    name = profile.name
    if ActionClass.AUTHENTICATED_READ_ONLY in actions and not profile.use_credentials:
        raise ProfileValidationError(
            f"profile {name.value!r} allows authenticated actions but declares no credential use"
        )
    if ActionClass.INTRUSIVE_STATE_CHANGE in actions and not profile.state_changes:
        raise ProfileValidationError(
            f"profile {name.value!r} allows intrusive actions but declares no state changes"
        )
    if ActionClass.EXTERNAL_NETWORK in actions and not profile.external_lookups:
        raise ProfileValidationError(
            f"profile {name.value!r} allows external actions but declares no external lookups"
        )
    if profile.state_changes and ActionClass.INTRUSIVE_STATE_CHANGE not in actions:
        raise ProfileValidationError(
            f"profile {name.value!r} declares state changes without an intrusive action class"
        )
    if profile.external_lookups and ActionClass.EXTERNAL_NETWORK not in actions:
        raise ProfileValidationError(
            f"profile {name.value!r} declares external lookups without the external action class"
        )
    if profile.credential_guessing:
        raise ProfileValidationError(
            "credential guessing / dictionary attacks are never permitted by a profile"
        )
    dangerous = {
        "state changes": profile.state_changes,
        "external lookups": profile.external_lookups,
        "module execution": profile.module_execution,
    }
    for label, enabled in dangerous.items():
        if enabled and name not in EXPLICIT_ONLY_PROFILES:
            raise ProfileValidationError(
                f"profile {name.value!r} may not enable {label}; only explicit-only profiles can"
            )
    if profile.module_execution and not profile.explicit_only:
        raise ProfileValidationError("module execution requires an explicit-only profile")
    if name in GENERAL_SCAN_PROFILES and any(
        (
            profile.use_credentials,
            profile.credential_guessing,
            profile.state_changes,
            profile.external_lookups,
            profile.module_execution,
        )
    ):
        raise ProfileValidationError(
            f"general scan profile {name.value!r} must stay credential-free and read-only"
        )
    return profile


def _profile(**kwargs: object) -> Profile:
    """Build a built-in profile (validated by :meth:`Profile.__post_init__`)."""
    return Profile(**kwargs)  # type: ignore[arg-type]


PROFILES: Mapping[ProfileName, Profile] = MappingProxyType(
    {
        ProfileName.PASSIVE: _profile(
            name=ProfileName.PASSIVE,
            allowed_action_classes=frozenset({ActionClass.PASSIVE}),
            description="Parse supplied traffic/assets only; no active probes.",
        ),
        ProfileName.DISCOVER: _profile(
            name=ProfileName.DISCOVER,
            allowed_action_classes=frozenset(
                {ActionClass.PASSIVE, ActionClass.SAFE_READ_ONLY}
            ),
            description="Bounded discovery probes; no authentication attempts.",
        ),
        ProfileName.SAFE: _profile(
            name=ProfileName.SAFE,
            allowed_action_classes=frozenset(
                {ActionClass.PASSIVE, ActionClass.SAFE_READ_ONLY}
            ),
            description="Camera-aware read-only probes; the general scan default.",
        ),
        ProfileName.AUTHENTICATED: _profile(
            name=ProfileName.AUTHENTICATED,
            allowed_action_classes=frozenset(
                {
                    ActionClass.PASSIVE,
                    ActionClass.SAFE_READ_ONLY,
                    ActionClass.AUTHENTICATED_READ_ONLY,
                }
            ),
            use_credentials=True,
            description="Read-only inspection using operator-supplied credentials.",
        ),
        ProfileName.VERIFY: _profile(
            name=ProfileName.VERIFY,
            allowed_action_classes=frozenset(
                {ActionClass.PASSIVE, ActionClass.SAFE_READ_ONLY}
            ),
            description="Selected non-destructive vulnerability checks; no state changes.",
        ),
        ProfileName.CREDENTIALS: _profile(
            name=ProfileName.CREDENTIALS,
            allowed_action_classes=frozenset(
                {
                    ActionClass.PASSIVE,
                    ActionClass.SAFE_READ_ONLY,
                    ActionClass.AUTHENTICATED_READ_ONLY,
                }
            ),
            use_credentials=True,
            explicit_only=True,
            description=(
                "Explicit low-volume credential validation with a strict request "
                "budget and lockout guards; never a dictionary attack."
            ),
        ),
        ProfileName.FIRMWARE: _profile(
            name=ProfileName.FIRMWARE,
            allowed_action_classes=frozenset(),
            description="Offline analysis of an operator-supplied firmware artifact.",
        ),
        ProfileName.MANUAL_INTRUSIVE: _profile(
            name=ProfileName.MANUAL_INTRUSIVE,
            allowed_action_classes=frozenset(
                {
                    ActionClass.PASSIVE,
                    ActionClass.SAFE_READ_ONLY,
                    ActionClass.AUTHENTICATED_READ_ONLY,
                    ActionClass.INTRUSIVE_STATE_CHANGE,
                }
            ),
            use_credentials=True,
            state_changes=True,
            module_execution=True,
            explicit_only=True,
            description=(
                "Individually approved, scope-bound state-affecting test; never "
                "part of a batch or generic scan."
            ),
        ),
        ProfileName.CUSTOM: _profile(
            name=ProfileName.CUSTOM,
            allowed_action_classes=frozenset(),
            explicit_only=True,
            description=(
                "Locked template: declare an explicit policy with custom_profile()."
            ),
        ),
    }
)


def _coerce_name(name: ProfileName | str) -> ProfileName:
    try:
        return ProfileName(name)
    except ValueError as exc:
        raise ProfileSelectionError(f"unknown profile: {name!r}") from exc


def get_profile(name: ProfileName | str, *, explicit: bool = False) -> Profile:
    """Look up a built-in profile.

    ``credentials``, ``manual-intrusive`` and ``custom`` are never returned
    implicitly: pass ``explicit=True`` from a dedicated, named workflow.
    """
    profile_name = _coerce_name(name)
    if profile_name is ProfileName.CUSTOM:
        raise ProfileSelectionError(
            "custom is a declarative profile; define it with custom_profile()"
        )
    profile = PROFILES[profile_name]
    if profile_name in EXPLICIT_ONLY_PROFILES and not explicit:
        raise ProfileSelectionError(
            f"profile {profile_name.value!r} is explicit-only; select it from a dedicated "
            "credential or intrusive workflow"
        )
    return profile


def default_scan_profile() -> Profile:
    """Return the conservative default used by a generic scan."""
    return PROFILES[DEFAULT_SCAN_PROFILE]


def scan_profile(name: ProfileName | str | None = None) -> Profile:
    """Resolve a profile for a generic scan, never allowing explicit-only ones."""
    if name is None:
        return default_scan_profile()
    profile = get_profile(name)
    if profile.name not in GENERAL_SCAN_PROFILES:
        raise ProfileSelectionError(
            f"profile {profile.name.value!r} is not a general scan profile; "
            "use a dedicated command instead"
        )
    return profile


def is_explicit_only(name: ProfileName | str) -> bool:
    """Return whether ``name`` requires a dedicated explicit workflow."""
    return _coerce_name(name) in EXPLICIT_ONLY_PROFILES


def custom_profile(
    *,
    allowed_action_classes: frozenset[ActionClass] = frozenset(),
    use_credentials: bool = False,
    credential_guessing: bool = False,
    state_changes: bool = False,
    external_lookups: bool = False,
    module_execution: bool = False,
    description: str = "",
) -> Profile:
    """Declare a validated custom profile.

    Every field is opt-in and the result is always explicit-only; a generic
    scan cannot reach it.  Callers are responsible for attaching operator
    approval outside this pure data object.
    """
    return Profile(
        name=ProfileName.CUSTOM,
        allowed_action_classes=frozenset(allowed_action_classes),
        use_credentials=use_credentials,
        credential_guessing=credential_guessing,
        state_changes=state_changes,
        external_lookups=external_lookups,
        module_execution=module_execution,
        explicit_only=True,
        description=description,
    )


def list_profiles() -> tuple[ProfileName, ...]:
    """Return all profile names in a stable order."""
    return tuple(ProfileName)
