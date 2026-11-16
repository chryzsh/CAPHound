import json

import pytest
from roadtools.roadlib.metadef import database as rdb
from sqlalchemy.orm import sessionmaker

from caphound.coverage import AZURE_MGMT_APP_ID, SCOPES, any_app_gap, uncovered_scopes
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
APP_FABRIKAM = "d0000000-0000-0000-0000-000000000001"
APP_NORTHWIND = "d0000000-0000-0000-0000-000000000002"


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


def _platforms(include, exclude=None):
    # roadrecon's shape: DevicePlatforms.<side>[].DevicePlatforms.
    cond = {"Include": [{"DevicePlatforms": include}]}
    if exclude:
        cond["Exclude"] = [{"DevicePlatforms": exclude}]
    return _mfa(_all_users_all_apps({"DevicePlatforms": cond}))


def test_platform_limited_policy_is_avoidable():
    refs = _platforms(["Android", "iOS"])
    result = _uncovered(_user(), refs)
    assert set(result) == {ANY_APP, AZURE}
    assert "device platform" in result[ANY_APP]


# roadrecon stores Entra's internal client type names, not the Graph names.
LEGACY_CLIENTS = ["OtherLegacy", "LegacySmtp", "LegacyPop", "LegacyImap", "LegacyMapi", "LegacyOffice"]
EAS_CLIENTS = ["EasSupported", "EasUnsupported"]
ALL_CLIENTS = ["Browser", "Native"] + EAS_CLIENTS + LEGACY_CLIENTS


def _client_types(include, exclude=None):
    cond = {"Include": [{"ClientTypes": include}]}
    if exclude:
        cond["Exclude"] = [{"ClientTypes": exclude}]
    return _mfa(_all_users_all_apps({"ClientTypes": cond}))


def test_client_app_limited_policy_is_avoidable():
    result = _uncovered(_user(), _client_types(["Browser"]))
    assert set(result) == {ANY_APP, AZURE}
    assert "client app" in result[ANY_APP]


def test_full_client_app_list_covers():
    # All four client app groups by their roadrecon names catch every sign-in.
    assert _uncovered(_user(), _client_types(ALL_CLIENTS)) == {}


def test_partial_client_app_list_is_avoidable():
    # No Exchange ActiveSync, so a sign-in as an EAS client gets past the policy.
    result = _uncovered(_user(), _client_types(["Browser", "Native"] + LEGACY_CLIENTS))
    assert set(result) == {ANY_APP, AZURE}
    assert "not covered: exchangeActiveSync" in result[ANY_APP]
    # Legacy clients only: browser and modern clients get past the policy.
    result = _uncovered(_user(), _client_types(EAS_CLIENTS + LEGACY_CLIENTS))
    assert "not covered: browser, mobileAppsAndDesktopClients" in result[ANY_APP]


def test_client_app_group_with_missing_names_is_avoidable():
    # "other" holds six legacy names. LegacySmtp alone leaves IMAP, POP and the rest.
    result = _uncovered(_user(), _client_types(["Browser", "Native"] + EAS_CLIENTS + ["LegacySmtp"]))
    assert "not covered: other" in result[ANY_APP]


def test_client_app_exclusion_is_avoidable():
    result = _uncovered(_user(), _client_types(ALL_CLIENTS, exclude=["Native"]))
    assert set(result) == {ANY_APP, AZURE}
    assert "not covered: mobileAppsAndDesktopClients" in result[ANY_APP]
    # An exclusion with no include list means all client apps except the excluded.
    only_exclude = _mfa(_all_users_all_apps({"ClientTypes": {"Exclude": [{"ClientTypes": EAS_CLIENTS}]}}))
    assert "not covered: exchangeActiveSync" in _uncovered(_user(), only_exclude)[ANY_APP]


def test_client_app_names_match_without_case():
    assert _uncovered(_user(), _client_types([c.lower() for c in ALL_CLIENTS])) == {}


def test_all_platforms_no_exclusion_covers():
    # Include All platforms with no exclusion catches every platform, not avoidable.
    assert _uncovered(_user(), _platforms(["All"])) == {}


def test_all_platforms_with_exclusion_is_avoidable():
    result = _uncovered(_user(), _platforms(["All"], exclude=["Android", "iOS"]))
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


def test_device_rule_in_exclude_block_is_exclude_mode():
    # roadrecon's shape for "all devices except those matching the rule".
    refs = _mfa(_all_users_all_apps({"Devices": {
        "Include": [{"DeviceRule": "All"}],
        "Exclude": [{"DeviceRule": "device.displayName -startsWith \"FABRIKAM-KIOSK\""}]}}))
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


# --- the any-app gap split: excluded_apps vs all_apps ---

def _any_gap(user, refs, owned=(), owned_trusted=False, name="Contoso baseline MFA"):
    return any_app_gap(user, [(name, refs)], owned, owned_trusted)


def test_any_app_gap_is_excluded_apps_when_a_blanket_policy_excludes_an_app():
    # The user is covered for every app but one the baseline policy excludes, so
    # the only way in without MFA is that excluded app.
    refs = _mfa({"Applications": {"Include": [{"Applications": ["All"]}],
                                  "Exclude": [{"Applications": [APP_FABRIKAM]}]},
                 "Users": {"Include": [{"Users": ["All"]}]}})
    assert set(_uncovered(_user(), refs)) == {ANY_APP}  # uncovered for any app
    gap, apps = _any_gap(_user(), refs)
    assert gap == "excluded_apps"
    assert apps == [APP_FABRIKAM.lower()]


def test_any_app_gap_lists_every_excluded_app_across_covering_policies():
    refs = _mfa({"Applications": {"Include": [{"Applications": ["All"]}],
                                  "Exclude": [{"Applications": [APP_FABRIKAM, APP_NORTHWIND]}]},
                 "Users": {"Include": [{"Users": ["All"]}]}})
    gap, apps = _any_gap(_user(), refs)
    assert gap == "excluded_apps"
    assert apps == sorted([APP_FABRIKAM.lower(), APP_NORTHWIND.lower()])


def test_any_app_gap_is_all_apps_when_no_enforced_policy_covers():
    # A report-only policy never covers, so the user has no second factor on any
    # app, not just an excluded one.
    refs = _mfa(_all_users_all_apps({"Applications": {"Include": [{"Applications": ["All"]}],
                                                      "Exclude": [{"Applications": [APP_FABRIKAM]}]}}),
                state="Reporting")
    gap, apps = _any_gap(_user(), refs)
    assert gap == "all_apps"
    assert apps == []


def test_any_app_gap_is_all_apps_for_a_user_excluded_by_group():
    # The blanket policy would cover every app, but it excludes the user through a
    # group, so no app is behind MFA for them: an all_apps gap, not excluded_apps.
    refs = _mfa({"Applications": {"Include": [{"Applications": ["All"]}],
                                  "Exclude": [{"Applications": [APP_FABRIKAM]}]},
                 "Users": {"Include": [{"Users": ["All"]}],
                           "Exclude": [{"Groups": [GRP_MFA_EXCLUSION]}]}})
    member = _user(oid=U_DAVE, groups=[GRP_MFA_EXCLUSION])
    gap, apps = _any_gap(member, refs)
    assert gap == "all_apps"
    assert apps == []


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


def _canomfa_props(graph, scope_id):
    return {e["start"]["value"]: e.get("properties", {})
            for e in graph["graph"]["edges"]
            if e["kind"] == "CANoMFA" and e["end"]["value"] == scope_id}


def test_any_app_canomfa_edges_carry_gap_all_apps(mfa_db):
    # Every exclusion in this tenant is by user, group or role, not by app, so the
    # any-app gap is all_apps and there is no excluded_apps list.
    g = build_graph(load_tenant(mfa_db))
    props = _canomfa_props(g, SCOPE_ANY)
    for uid in (U_BREAKGLASS, U_DAVE, U_ERIN, U_FRANK):
        assert props[uid.upper()]["gap"] == "all_apps"
        assert "excluded_apps" not in props[uid.upper()]
    # The azure-management scope edge gets no gap property.
    assert "gap" not in _canomfa_props(g, SCOPE_AZURE)[U_BREAKGLASS.upper()]


def build_excluded_app_db(directory) -> str:
    """A tenant whose single baseline MFA policy covers every app but one, so its
    users reach only the excluded app without MFA."""
    path = directory / "roadrecon.db"
    session = sessionmaker(bind=rdb.init(True, dburl=f"sqlite:///{path}"))()
    session.add(rdb.TenantDetail(objectId=TENANT, displayName="Contoso"))
    session.add(rdb.User(objectId=U_ALICE, userPrincipalName="alice@contoso.com", accountEnabled=True))
    session.add(rdb.ServicePrincipal(objectId="sp-fabrikam", appId=APP_FABRIKAM, displayName="Fabrikam HR"))
    session.add(rdb.Policy(objectId="pol-mfa", displayName="Contoso baseline MFA", policyType=18,
                           policyDetail=[json.dumps({
                               "State": "Enabled",
                               "Conditions": {
                                   "Applications": {"Include": [{"Applications": ["All"]}],
                                                    "Exclude": [{"Applications": [APP_FABRIKAM]}]},
                                   "Users": {"Include": [{"Users": ["All"]}]}},
                               "Controls": [{"Control": ["Mfa"]}]})]))
    session.commit()
    session.close()
    return str(path)


@pytest.fixture
def excluded_app_db(tmp_path):
    return build_excluded_app_db(tmp_path)


def test_any_app_canomfa_edge_names_the_excluded_app(excluded_app_db):
    g = build_graph(load_tenant(excluded_app_db))
    props = _canomfa_props(g, SCOPE_ANY)[U_ALICE.upper()]
    assert props["gap"] == "excluded_apps"
    assert props["excluded_apps"] == ["Fabrikam HR"]
    # Azure management is not excluded, so alice is covered for it: no edge.
    assert U_ALICE.upper() not in _canomfa_props(g, SCOPE_AZURE)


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
