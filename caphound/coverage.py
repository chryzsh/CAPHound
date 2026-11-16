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

from caphound.client_apps import uncovered_client_groups

# Microsoft Azure Management (the app behind the portal, ARM and az cli). A
# policy that misses this app leaves a high-value sign-in without MFA.
AZURE_MGMT_APP_ID = "797f4846-ba00-4fd7-ba43-dac1f8f63013"


@dataclass(frozen=True)
class Scope:
    key: str       # short, stable id used in the node id
    name: str      # human label
    app_id: str | None  # the app this scope checks, or None for "all apps"


# The scopes CAPHound reports, defined in one place. "any" asks whether at least
# one app is reachable without MFA (named "Any app" because one excluded app is
# enough; it does not mean every app is open). The named scopes ask about one
# high-value resource. Keep this list small; add a well-known app id here to
# report it.
SCOPES = (
    Scope("any", "Any app", None),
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


def _platform_bypass(refs):
    """How an attacker avoids the device platform condition, or None.

    A device platform is asserted by the client, so it is spoofable. Include
    All with no exclusion covers every platform and cannot be avoided. Include
    All with an exclusion is avoided by claiming the excluded platform. A
    specific platform include is avoided by claiming a platform not in the list.
    """
    include = {str(p).lower() for p in refs.platforms}
    exclude = {str(p).lower() for p in refs.platforms_exclude}
    if not include and not exclude:
        return None
    covers_all = not include or include == {"all"}
    if covers_all and not exclude:
        return None
    if covers_all and exclude:
        return "all platforms except some, attacker claims an excluded platform"
    return "limited to specific device platforms (spoofable)"


def _client_bypass(refs):
    """How an attacker avoids the client app types condition, or None.

    Every sign-in falls in one of four client app groups: browser, mobile apps
    and desktop clients, Exchange ActiveSync, and other (legacy) clients. An
    unset condition, one set to all client apps, or a list that covers all four
    groups catches every sign-in and cannot be avoided. Otherwise the attacker
    signs in with a client app type from a group the policy leaves out, either
    because the include list misses it or because the policy excludes it.
    """
    missing = uncovered_client_groups(refs.client_types, refs.client_types_exclude)
    if not missing:
        return None
    return "limited to specific client app types (spoofable), not covered: " + ", ".join(missing)


def _device_filter_bypass(refs):
    """How an attacker avoids the device filter condition, or None."""
    if not refs.has_device_filter:
        return None
    if refs.device_filter_mode == "exclude":
        # Applies to all devices except those the filter matches. Avoidable only
        # if the attacker can present a matching device, which is often possible
        # (a filter on a spoofable attribute), so it is reported as avoidable.
        return "limited by an exclude-mode device filter (avoidable if the attacker presents a matching device)"
    return "limited by an include-mode device filter (attacker uses a non-matching device)"


def _condition_bypass(refs, owned_location_ids, owned_trusted):
    """How an attacker avoids the policy's conditions, or None.

    Device platform, client app and device filter conditions are read from the
    attacker's point of view. These choices can mark a policy that really covers
    as avoidable, which over-reports a gap rather than hiding one.
    """
    return (_platform_bypass(refs)
            or _client_bypass(refs)
            or _device_filter_bypass(refs)
            or _location_bypass(refs, owned_location_ids, owned_trusted))


def _excluded_app_ids(refs) -> list:
    ids = sorted(_lower(refs.exclude_apps))
    ids += [sv.split(":", 1)[1] for sv in refs.special_values if sv.startswith("exclude_apps:")]
    return ids


def _scope_block(refs, scope):
    """How the policy's app targeting relates to the scope: (covers, reason).

    covers is True when the policy's app scope covers this scope. For the any-app
    scope, a blanket all-apps policy that excludes some apps does not cover (one
    excluded app is a way in without MFA) and the reason names the excluded apps.
    For a named scope, the policy must target that app and not exclude it.
    """
    excluded_apps = _lower(refs.exclude_apps)
    if scope.app_id is None:  # any app
        if not refs.include_all_apps:
            return False, None  # not a blanket policy, irrelevant to the any-app scope
        excluded = _excluded_app_ids(refs)
        if excluded:
            return False, "excludes app(s) " + ", ".join(excluded)
        return True, None
    app = scope.app_id.lower()
    if app in excluded_apps:
        return False, None
    if refs.include_all_apps:
        return True, None
    return app in _lower(refs.include_apps), None


def _covers_but_for_app_exclusions(refs, user, owned_location_ids, owned_trusted):
    """True if the policy would cover the user for the any-app scope were its app
    exclusions ignored: it is enforced, requires MFA, targets all apps, includes
    the user, does not exclude the user and has no avoidable condition. Its only
    gap for the any-app scope is the apps it excludes."""
    if refs.state != "on" or not refs.requires_mfa:
        return False
    if not refs.include_all_apps:
        return False
    if not _includes_user(refs, user):
        return False
    if _excludes_user(refs, user):
        return False
    if _condition_bypass(refs, owned_location_ids, owned_trusted):
        return False
    return True


def any_app_gap(user, named_refs, owned_location_ids, owned_trusted):
    """Classify why the user is uncovered for the any-app scope.

    Returns (gap, excluded_app_ids). gap is "excluded_apps" when some enforced MFA
    policy would cover the user for every app if its app exclusions were ignored:
    the user is included, not excluded and faces no avoidable condition, so the
    only way in without MFA is an app that policy excludes. excluded_app_ids then
    lists those apps (the way in). gap is "all_apps" otherwise: no enforced MFA
    policy covers a normal sign-in to every app, so the user has no second factor
    on any app, not just an excluded one. With one baseline MFA policy, the common
    case, the excluded apps are exactly the apps reachable without MFA.

    Call this only for a user already uncovered for the any-app scope.
    """
    owned_location_ids = _lower(owned_location_ids or ())
    excluded = set()
    for _name, refs in named_refs:
        if _covers_but_for_app_exclusions(refs, user, owned_location_ids, owned_trusted):
            excluded.update(_excluded_app_ids(refs))
    if excluded:
        return "excluded_apps", sorted(excluded)
    return "all_apps", []


def policy_covers(refs, user, scope, owned_location_ids, owned_trusted):
    """(covered, reason). reason is set only when the policy is a near-miss for
    the scope: it includes the user and its app scope is relevant, but it still
    fails to cover. Reasons name the policies an attacker had to get around."""
    if refs.state != "on" or not refs.requires_mfa:
        return False, None
    if not _includes_user(refs, user):
        return False, None
    covers_scope, app_reason = _scope_block(refs, scope)
    excluded = _excludes_user(refs, user)
    if excluded:
        # A near-miss only if the policy's app scope would otherwise cover.
        return False, (excluded if covers_scope else None)
    bypass = _condition_bypass(refs, owned_location_ids, owned_trusted)
    if bypass:
        return False, (bypass if covers_scope else None)
    if covers_scope:
        return True, None
    return False, app_reason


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
