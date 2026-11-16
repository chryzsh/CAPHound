"""Decide, from an attacker's point of view, whether a user is covered by an
enforced MFA policy.

BloodHound answers "which policies exclude this user?" well, but not "is this
user covered by NO enforced MFA policy at all?", because that is a check across
all policies at once. CAPHound computes it at export time, per app scope.

A policy covers a user for a scope when all of these hold:

- It is enforced and requires MFA: state on and requires_mfa (the same test
  queries/01 uses, so user actions, auth contexts and risk-only policies, which
  set requires_mfa false, never cover a normal sign-in).
- Its app targeting covers the scope (see SCOPES).
- It includes the user: all users, directly, through a group (transitive), or
  through a directory role (including roles held via role-assignable groups).
- It does not exclude the user by any of those means.
- Its conditions are not ones an attacker can avoid (see _condition_bypass).

Guests: policy.py records a GuestsOrExternalUsers clause as the special value
`<side>_users:GuestsOrExternalUsers`. A member user is neither included nor
excluded by such a clause. A guest (userType other than Member) is included by a
GuestsOrExternalUsers include and excluded by a GuestsOrExternalUsers exclude.
The GuestOrExternalUserTypes bitmask is not modelled; the clause applies to every
guest. This is conservative: it tends to leave guests uncovered.
"""
from dataclasses import dataclass

# Microsoft Azure Management (the app behind the portal, ARM and az cli). A
# policy that misses this app leaves a high-value sign-in without MFA.
AZURE_MGMT_APP_ID = "797f4846-ba00-4fd7-ba43-dac1f8f63013"


@dataclass(frozen=True)
class Scope:
    key: str       # short, stable id used in the node id
    name: str      # human label
    app_id: str | None  # the app this scope checks, or None for "all apps"


# The scopes CAPHound reports, defined in one place. "all" asks whether any app
# at all is reachable without MFA. The named scopes ask about one high-value
# resource. Keep this list small; add a well-known app id here to report it.
SCOPES = (
    Scope("all", "All apps", None),
    Scope("azure", "Azure management", AZURE_MGMT_APP_ID),
)

GUEST_INCLUDE = "include_users:GuestsOrExternalUsers"
GUEST_EXCLUDE = "exclude_users:GuestsOrExternalUsers"
ALL_TRUSTED_EXCLUDE = "exclude_locations:AllTrusted"
INCLUDE_ALL_LOCATIONS = "include_locations:All"


def _lower(values) -> set:
    return {str(v).lower() for v in values}


def _includes_user(refs, user) -> bool:
    if refs.include_all_users:
        return True
    if user.object_id in _lower(refs.include_users):
        return True
    if _lower(refs.include_groups) & user.groups:
        return True
    if _lower(refs.include_roles) & user.roles:
        return True
    if user.is_guest and GUEST_INCLUDE in refs.special_values:
        return True
    return False


def _excludes_user(refs, user):
    """Why the policy excludes the user, or None. The reason names the means."""
    if user.object_id in _lower(refs.exclude_users):
        return "excluded as a named user"
    if _lower(refs.exclude_groups) & user.groups:
        return "excluded through group membership"
    if _lower(refs.exclude_roles) & user.roles:
        return "excluded through a directory role"
    if user.is_guest and GUEST_EXCLUDE in refs.special_values:
        return "excluded as a guest or external user"
    return None


def _location_bypass(refs, owned_location_ids, owned_trusted):
    """How an attacker avoids the location condition, or None.

    A policy scoped to specific locations is avoided by signing in from
    elsewhere. A policy on all locations that excludes some is avoided only when
    the attacker owns an excluded location, or owns a trusted location and the
    policy excludes all trusted locations.
    """
    includes_all = INCLUDE_ALL_LOCATIONS in refs.special_values
    has_specific_include = bool(refs.include_locations) or any(
        sv.startswith("include_locations:") and sv != INCLUDE_ALL_LOCATIONS
        for sv in refs.special_values)
    if has_specific_include and not includes_all:
        return "only applies from specific locations"
    if _lower(refs.exclude_locations) & owned_location_ids:
        return "attacker owns an excluded named location"
    if ALL_TRUSTED_EXCLUDE in refs.special_values and owned_trusted:
        return "all trusted locations excluded and attacker owns a trusted location"
    return None


def _condition_bypass(refs, owned_location_ids, owned_trusted):
    """How an attacker avoids the policy's conditions, or None.

    Device platform and client app conditions are spoofable, so any such
    condition is treated as avoidable, including an all-platforms or
    all-client-apps policy that only excludes some of them (policy.py records
    both the specific and the all-with-exclusion case in these lists). A device
    filter is treated as an avoidable include filter: policy.py does not keep the
    filter mode, and an include filter is the common case, so we cannot assume it
    catches the attacker's device. These choices can leave a policy that really
    covers marked as avoidable, which over-reports rather than hides a gap.
    """
    if refs.platforms:
        return "limited by device platform (spoofable)"
    if refs.client_types:
        return "limited by client app (spoofable)"
    if refs.has_device_filter:
        return "limited by a device filter (avoidable)"
    return _location_bypass(refs, owned_location_ids, owned_trusted)


def _scope_covered(refs, scope) -> bool:
    """True if the policy's app targeting covers the scope."""
    excluded_apps = _lower(refs.exclude_apps)
    has_app_exclusion = bool(refs.exclude_apps) or any(
        sv.startswith("exclude_apps:") for sv in refs.special_values)
    if scope.app_id is None:  # all apps: one excluded app is a way in without MFA
        return refs.include_all_apps and not has_app_exclusion
    app = scope.app_id.lower()
    if app in excluded_apps:
        return False
    if refs.include_all_apps:
        return True
    return app in _lower(refs.include_apps)


def policy_covers(refs, user, scope, owned_location_ids, owned_trusted):
    """(covered, reason). reason is set only when the policy targets the scope
    and includes the user but still fails, so reasons name the near-miss policies
    an attacker had to get around."""
    if refs.state != "on" or not refs.requires_mfa:
        return False, None
    if not _scope_covered(refs, scope):
        return False, None
    if not _includes_user(refs, user):
        return False, None
    excluded = _excludes_user(refs, user)
    if excluded:
        return False, excluded
    bypass = _condition_bypass(refs, owned_location_ids, owned_trusted)
    if bypass:
        return False, bypass
    return True, None


def uncovered_scopes(user, named_refs, owned_location_ids, owned_trusted, scopes=SCOPES):
    """Map each scope the user is NOT covered for to a reason string.

    named_refs is a list of (policy name, PolicyRefs). A scope is left out of the
    result when some policy covers the user for it.
    """
    owned_location_ids = _lower(owned_location_ids or ())
    result = {}
    for scope in scopes:
        reasons, covered = [], False
        for name, refs in named_refs:
            ok, why = policy_covers(refs, user, scope, owned_location_ids, owned_trusted)
            if ok:
                covered = True
                break
            if why:
                reasons.append(f"{name}: {why}")
        if not covered:
            if reasons:
                result[scope] = "avoided every enforced MFA policy (" + "; ".join(reasons) + ")"
            else:
                result[scope] = "no enforced MFA policy includes the user for this scope"
    return result
