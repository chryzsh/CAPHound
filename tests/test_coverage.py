import json

import pytest
from roadtools.roadlib.metadef import database as rdb
from sqlalchemy.orm import sessionmaker

from caphound.coverage import AZURE_MGMT_APP_ID, SCOPES, uncovered_scopes
from caphound.loader import UserInfo, load_tenant
from caphound.opengraph import build_graph
from caphound.policy import parse_policy

ANY_APP, AZURE = SCOPES  # ("any app", "azure management")

TENANT = "22222222-2222-2222-2222-222222222222"
SCOPE_ANY = f"CAMFASCOPE-ANY@{TENANT.upper()}"
SCOPE_AZURE = f"CAMFASCOPE-AZURE@{TENANT.upper()}"
EXCH_ADMIN = "29232cdf-9323-42fd-ade2-1d097af3e4de"
GRP_MFA_EXCLUSION = "a0000000-0000-0000-0000-000000000001"
GRP_CONTRACTORS = "a0000000-0000-0000-0000-000000000002"
GRP_ROLE_HOLDERS = "a0000000-0000-0000-0000-000000000003"
U_ALICE = "b0000000-0000-0000-0000-000000000001"
U_DAVE = "b0000000-0000-0000-0000-000000000002"
U_ERIN = "b0000000-0000-0000-0000-000000000003"
U_FRANK = "b0000000-0000-0000-0000-000000000004"
U_BREAKGLASS = "b0000000-0000-0000-0000-000000000005"
U_DISABLED = "b0000000-0000-0000-0000-000000000006"
LOC_HQ = "c0000000-0000-0000-0000-000000000001"
LOC_HOTEL = "c0000000-0000-0000-0000-000000000002"


# --- unit tests on the coverage logic (PolicyRefs + UserInfo, no database) ---

def _user(oid="b0000000-0000-0000-0000-0000000000ff", enabled=True, guest=False, groups=(), roles=()):
    return UserInfo(oid.lower(), oid, enabled, guest,
                    frozenset(g.lower() for g in groups), frozenset(r.lower() for r in roles))


def _mfa(conditions, state="Enabled", controls=None):
    return parse_policy({"State": state, "Conditions": conditions,
                         "Controls": controls or [{"Control": ["Mfa"]}]})


def _all_users_all_apps(extra=None):
    cond = {"Applications": {"Include": [{"Applications": ["All"]}]},
            "Users": {"Include": [{"Users": ["All"]}]}}
    if extra:
        cond.update(extra)
    return cond


def _uncovered(user, refs, owned=(), owned_trusted=False, name="Contoso MFA"):
    return uncovered_scopes(user, [(name, refs)], owned, owned_trusted)


def test_blanket_policy_covers_a_normal_user():
    refs = _mfa(_all_users_all_apps())
    assert _uncovered(_user(), refs) == {}


def test_direct_user_exclusion_leaves_user_uncovered():
    refs = _mfa(_all_users_all_apps({"Users": {"Include": [{"Users": ["All"]}],
                                               "Exclude": [{"Users": [U_BREAKGLASS]}]}}))
    result = _uncovered(_user(oid=U_BREAKGLASS), refs)
    assert set(result) == {ANY_APP, AZURE}
    assert "named user" in result[ANY_APP]
    # Another user is still covered by the same policy.
    assert _uncovered(_user(oid=U_ALICE), refs) == {}


def test_group_exclusion_leaves_member_uncovered():
    refs = _mfa(_all_users_all_apps({"Users": {"Include": [{"Users": ["All"]}],
                                               "Exclude": [{"Groups": [GRP_MFA_EXCLUSION]}]}}))
    member = _user(oid=U_DAVE, groups=[GRP_MFA_EXCLUSION])
    assert set(_uncovered(member, refs)) == {ANY_APP, AZURE}
    assert "group membership" in _uncovered(member, refs)[ANY_APP]
    assert _uncovered(_user(oid=U_ALICE), refs) == {}


def test_role_exclusion_leaves_role_holder_uncovered():
    refs = _mfa(_all_users_all_apps({"Users": {"Include": [{"Users": ["All"]}],
                                               "Exclude": [{"Roles": [EXCH_ADMIN]}]}}))
    holder = _user(oid=U_FRANK, roles=[EXCH_ADMIN])
    assert set(_uncovered(holder, refs)) == {ANY_APP, AZURE}
    assert "directory role" in _uncovered(holder, refs)[ANY_APP]


def test_location_include_only_is_avoidable():
    refs = _mfa(_all_users_all_apps({"Locations": {"Include": [{"Locations": [LOC_HQ]}]}}))
    result = _uncovered(_user(), refs)
    assert set(result) == {ANY_APP, AZURE}
    assert "specific locations" in result[ANY_APP]


def test_all_trusted_exclusion_covers_without_owned_trusted_location():
    refs = _mfa(_all_users_all_apps({"Locations": {"Include": [{"Locations": ["All"]}],
                                                   "Exclude": [{"Locations": ["AllTrusted"]}]}}))
    assert _uncovered(_user(), refs) == {}
    # With a trusted location the attacker owns, the exclusion is avoidable.
    result = _uncovered(_user(), refs, owned_trusted=True)
    assert set(result) == {ANY_APP, AZURE}
    assert "trusted location" in result[ANY_APP]


def test_named_location_exclusion_is_avoidable_only_when_owned():
    refs = _mfa(_all_users_all_apps({"Locations": {"Include": [{"Locations": ["All"]}],
                                                   "Exclude": [{"Locations": [LOC_HQ]}]}}))
    assert _uncovered(_user(), refs) == {}
    result = _uncovered(_user(), refs, owned=[LOC_HQ])
    assert set(result) == {ANY_APP, AZURE}
    assert "excluded named location" in result[ANY_APP]


def test_platform_limited_policy_is_avoidable():
    refs = _mfa(_all_users_all_apps({"Platforms": {"Include": [{"Platforms": ["Android"]}]}}))
    result = _uncovered(_user(), refs)
    assert set(result) == {ANY_APP, AZURE}
    assert "device platform" in result[ANY_APP]


def test_client_app_limited_policy_is_avoidable():
    refs = _mfa(_all_users_all_apps({"ClientTypes": {"Include": [{"ClientTypes": ["Browser"]}]}}))
    assert "client app" in _uncovered(_user(), refs)[ANY_APP]


def test_all_platforms_no_exclusion_covers():
    # Include All platforms with no exclusion catches every platform, not avoidable.
    refs = _mfa(_all_users_all_apps({"Platforms": {"Include": [{"Platforms": ["All"]}]}}))
    assert _uncovered(_user(), refs) == {}


def test_all_platforms_with_exclusion_is_avoidable():
    refs = _mfa(_all_users_all_apps({"Platforms": {"Include": [{"Platforms": ["All"]}],
                                                   "Exclude": [{"Platforms": ["Windows"]}]}}))
    result = _uncovered(_user(), refs)
    assert set(result) == {ANY_APP, AZURE}
    assert "excluded platform" in result[ANY_APP]


def test_all_client_apps_covers():
    # "all" client app types catches every sign-in, not avoidable.
    refs = _mfa(_all_users_all_apps({"ClientTypes": {"Include": [{"ClientTypes": ["all"]}]}}))
    assert _uncovered(_user(), refs) == {}


def test_include_mode_device_filter_is_avoidable():
    refs = _mfa(_all_users_all_apps(
        {"Devices": {"Filter": {"Mode": "include", "Rule": "device.trustType -eq \"ServerAD\""}}}))
    result = _uncovered(_user(), refs)
    assert set(result) == {ANY_APP, AZURE}
    assert "include-mode device filter" in result[ANY_APP]


def test_exclude_mode_device_filter_is_avoidable_with_reason():
    refs = _mfa(_all_users_all_apps(
        {"Devices": {"Filter": {"Mode": "exclude", "Rule": "device.isCompliant -eq True"}}}))
    result = _uncovered(_user(), refs)
    assert set(result) == {ANY_APP, AZURE}
    assert "exclude-mode device filter" in result[ANY_APP]


def test_any_app_reason_names_excluded_app():
    refs = _mfa({"Applications": {"Include": [{"Applications": ["All"]}],
                                  "Exclude": [{"Applications": [LOC_HOTEL]}]},
                 "Users": {"Include": [{"Users": ["All"]}]}})
    result = _uncovered(_user(), refs)
    assert set(result) == {ANY_APP}
    assert LOC_HOTEL.lower() in result[ANY_APP]
    assert "excludes app" in result[ANY_APP]


def test_report_only_and_off_policies_never_cover():
    for state in ("Reporting", "EnabledForReportingButNotEnforced", "Disabled"):
        refs = _mfa(_all_users_all_apps(), state=state)
        assert set(_uncovered(_user(), refs)) == {ANY_APP, AZURE}
        assert "no enforced MFA policy" in _uncovered(_user(), refs)[ANY_APP]


def test_specific_app_policy_covers_that_app_scope_only():
    refs = _mfa({"Applications": {"Include": [{"Applications": [AZURE_MGMT_APP_ID]}]},
                 "Users": {"Include": [{"Users": ["All"]}]}})
    result = _uncovered(_user(), refs)
    # Covers Azure management, so only the All apps scope is left uncovered.
    assert set(result) == {ANY_APP}
    assert "no enforced MFA policy" in result[ANY_APP]


def test_all_apps_scope_uncovered_when_policy_excludes_an_app():
    refs = _mfa({"Applications": {"Include": [{"Applications": ["All"]}],
                                  "Exclude": [{"Applications": [LOC_HOTEL]}]},
                 "Users": {"Include": [{"Users": ["All"]}]}})
    result = _uncovered(_user(), refs)
    # One excluded app means a way in without MFA for the All apps scope, but
    # Azure management is still covered.
    assert set(result) == {ANY_APP}


def test_guest_handling_follows_special_values():
    excludes_guests = _mfa(_all_users_all_apps(
        {"Users": {"Include": [{"Users": ["All"]}],
                   "Exclude": [{"GuestsOrExternalUsers": {"GuestOrExternalUserTypes": 2}}]}}))
    assert set(_uncovered(_user(guest=True), excludes_guests)) == {ANY_APP, AZURE}
    assert _uncovered(_user(guest=False), excludes_guests) == {}

    guests_only = _mfa({"Applications": {"Include": [{"Applications": ["All"]}]},
                        "Users": {"Include": [{"GuestsOrExternalUsers": {"GuestOrExternalUserTypes": 2}}]}})
    assert _uncovered(_user(guest=True), guests_only) == {}
    assert set(_uncovered(_user(guest=False), guests_only)) == {ANY_APP, AZURE}


# --- integration test through the loader and graph builder ---

def build_mfa_db(directory) -> str:
    """A Contoso roadrecon database for MFA coverage: a nested exclusion group, a
    role held through a role-assignable group, and a disabled account."""
    path = directory / "roadrecon.db"
    session = sessionmaker(bind=rdb.init(True, dburl=f"sqlite:///{path}"))()
    session.add(rdb.TenantDetail(objectId=TENANT, displayName="Contoso"))
    alice = rdb.User(objectId=U_ALICE, userPrincipalName="alice@contoso.com", accountEnabled=True)
    dave = rdb.User(objectId=U_DAVE, userPrincipalName="dave@contoso.com", accountEnabled=True)
    erin = rdb.User(objectId=U_ERIN, userPrincipalName="erin@contoso.com", accountEnabled=True)
    frank = rdb.User(objectId=U_FRANK, userPrincipalName="frank@contoso.com", accountEnabled=True)
    breakglass = rdb.User(objectId=U_BREAKGLASS, userPrincipalName="breakglass@contoso.com", accountEnabled=True)
    disabled = rdb.User(objectId=U_DISABLED, userPrincipalName="olduser@contoso.com", accountEnabled=False)
    session.add_all([alice, dave, erin, frank, breakglass, disabled])

    contractors = rdb.Group(objectId=GRP_CONTRACTORS, displayName="Contoso contractors")
    contractors.memberUsers = [erin]
    exclusion = rdb.Group(objectId=GRP_MFA_EXCLUSION, displayName="Contoso MFA exclusions")
    exclusion.memberUsers = [dave]
    exclusion.memberGroups = [contractors]  # erin is a member through nesting
    role_holders = rdb.Group(objectId=GRP_ROLE_HOLDERS, displayName="Contoso Exchange ops",
                             isAssignableToRole=True)
    role_holders.memberUsers = [frank]
    session.add_all([contractors, exclusion, role_holders])

    exch = rdb.DirectoryRole(objectId="dirrole-exch", roleTemplateId=EXCH_ADMIN,
                             displayName="Exchange Administrator")
    exch.memberGroups = [role_holders]  # frank holds the role through the group
    session.add(exch)

    session.add_all([
        rdb.Policy(objectId="loc-hq", policyIdentifier=LOC_HQ, displayName="Contoso HQ", policyType=6,
                   policyDetail=[json.dumps({"Categories": ["trusted"]})]),
        rdb.Policy(objectId="pol-mfa", displayName="Contoso require MFA", policyType=18,
                   policyDetail=[json.dumps({
                       "State": "Enabled",
                       "Conditions": {
                           "Applications": {"Include": [{"Applications": ["All"]}]},
                           "Users": {"Include": [{"Users": ["All"]}],
                                     "Exclude": [{"Users": [U_BREAKGLASS]},
                                                 {"Groups": [GRP_MFA_EXCLUSION]},
                                                 {"Roles": [EXCH_ADMIN]}]}},
                       "Controls": [{"Control": ["Mfa"]}]})]),
    ])
    session.commit()
    session.close()
    return str(path)


@pytest.fixture
def mfa_db(tmp_path):
    return build_mfa_db(tmp_path)


def _nomfa(graph):
    users_by_id = {}
    for e in graph["graph"]["edges"]:
        if e["kind"] == "CANoMFA":
            users_by_id.setdefault(e["start"]["value"], set()).add(e["end"]["value"])
    return users_by_id


def test_loader_expands_nested_groups_and_roles(mfa_db):
    users = {u.object_id: u for u in load_tenant(mfa_db).users}
    assert users[U_DAVE].groups == {GRP_MFA_EXCLUSION}
    # erin is in contractors, which is nested in the exclusion group.
    assert users[U_ERIN].groups == {GRP_CONTRACTORS, GRP_MFA_EXCLUSION}
    # frank holds the Exchange Administrator role through a role-assignable group.
    assert users[U_FRANK].roles == {EXCH_ADMIN}
    assert users[U_DISABLED].enabled is False


def test_canomfa_edges_cover_every_exclusion_path(mfa_db):
    g = build_graph(load_tenant(mfa_db))
    nomfa = _nomfa(g)
    both = {SCOPE_ANY, SCOPE_AZURE}
    # Direct user, group member, nested group member and role holder are all uncovered.
    assert nomfa[U_BREAKGLASS.upper()] == both
    assert nomfa[U_DAVE.upper()] == both
    assert nomfa[U_ERIN.upper()] == both
    assert nomfa[U_FRANK.upper()] == both
    # alice is covered, and the disabled account gets no edge.
    assert U_ALICE.upper() not in nomfa
    assert U_DISABLED.upper() not in nomfa


def test_scope_nodes_are_emitted(mfa_db):
    nodes = {n["id"]: n for n in build_graph(load_tenant(mfa_db))["graph"]["nodes"]}
    assert nodes[SCOPE_ANY]["kinds"] == ["CAMFAScope", "CAPHound"]
    assert nodes[SCOPE_ANY]["properties"]["scope"] == "any"
    assert nodes[SCOPE_AZURE]["properties"]["scope"] == AZURE_MGMT_APP_ID
    assert nodes[SCOPE_AZURE]["properties"]["tenantid"] == TENANT.upper()


def test_owned_location_sets_property_and_warns(mfa_db, capsys):
    g = build_graph(load_tenant(mfa_db), owned_locations=["Contoso HQ", "No Such Place"])
    loc = next(n for n in g["graph"]["nodes"] if n["id"] == LOC_HQ.upper())
    assert loc["properties"]["owned"] is True
    err = capsys.readouterr().err
    assert "No Such Place" in err and "no named location" in err


def test_owned_location_matches_by_id(mfa_db):
    g = build_graph(load_tenant(mfa_db), owned_locations=[LOC_HQ])
    loc = next(n for n in g["graph"]["nodes"] if n["id"] == LOC_HQ.upper())
    assert loc["properties"]["owned"] is True
