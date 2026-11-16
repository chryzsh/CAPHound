import re

from caphound.loader import TenantData, load_tenant
from caphound.opengraph import EDGE_KINDS, _resolved, build_graph, count_unresolved_principals
from tests.conftest import (AUTH_STRENGTH_ID, CA_ADMIN_TEMPLATE, CA_WRITER_NO_READ_SP, CA_WRITER_SP,
                            DELEGATED_CLIENT_SP, DELETED_GROUP, GA_TEMPLATE, GRP_EXCLUDE_MFA, KNP_NETWORK_ID,
                            LOC_ONPREM_POLICY_ID, SP_APP_ID, SP_OBJECT_ID, TENANT,
                            UNKNOWN_APP_ID, USER_BREAKGLASS, WORKLOAD_SP)

KIND = re.compile(r"^[A-Za-z0-9_]+$")


def _graph(db, egress=None):
    return build_graph(load_tenant(db), egress)


def _edges(g, kind):
    return [e for e in g["graph"]["edges"] if e["kind"] == kind]


def _ends(g, kind, start):
    return {e["end"]["value"] for e in _edges(g, kind) if e["start"]["value"] == start}


def test_metadata_and_nodes(roadrecon_db):
    g = _graph(roadrecon_db)
    assert "metadata" not in g
    kinds = {n["id"]: n["kinds"] for n in g["graph"]["nodes"]}
    assert kinds["POL-1"] == ["CAPolicy", "CAPHound"]
    assert kinds[KNP_NETWORK_ID.upper()] == ["CANamedLocation", "CAPHound"]


def test_only_caphound_nodes_get_the_caphound_kind(roadrecon_db):
    # BloodHound adds metadata.source_kind to both ends of every edge, and merges
    # the kind of an edge endpoint into the node it matches. So the CAPHound kind
    # must reach BloodHound only through the kinds list of CAPHound's own nodes.
    own_kinds = {"CAPolicy", "CANamedLocation", "CAMFAScope"}
    g = _graph(roadrecon_db, [("S-1-5-21-1-2-3-1001", "203.0.113.5")])
    assert set(g) == {"graph"}
    own_ids = set()
    for n in g["graph"]["nodes"]:
        assert n["kinds"][0] in own_kinds and n["kinds"][1:] == ["CAPHound"]
        own_ids.add(n["id"])
    foreign = set()
    for e in g["graph"]["edges"]:
        for end in (e["start"], e["end"]):
            if end["kind"] in own_kinds:
                assert end["value"] in own_ids
            else:
                assert end["value"] not in own_ids
                foreign.add(end["kind"])
    # AzureHound and SharpHound nodes are edge endpoints only, never nodes in the file.
    assert foreign == {"AZUser", "AZGroup", "AZRole", "AZServicePrincipal", "Computer"}


def test_edge_kinds_lists_every_edge_kind_the_export_writes(roadrecon_db):
    # caphound clear deletes EDGE_KINDS, so a new edge kind must be added there.
    g = _graph(roadrecon_db, [("S-1-5-21-1-2-3-1001", "203.0.113.5")])
    written = {e["kind"] for e in g["graph"]["edges"]}
    assert written <= set(EDGE_KINDS) and len(written) >= 7
    assert len(EDGE_KINDS) == len(set(EDGE_KINDS)) == 9 and all(k.startswith("CA") for k in EDGE_KINDS)


def test_principal_edges(roadrecon_db):
    g = _graph(roadrecon_db)
    grp = [e for e in _edges(g, "CAExcludedFrom") if e["start"]["value"] == GRP_EXCLUDE_MFA.upper()]
    assert grp and grp[0]["start"]["kind"] == "AZGroup" and grp[0]["end"]["value"] == "POL-1"
    assert _ends(g, "CAExcludedFrom", USER_BREAKGLASS.upper()) == {"POL-1"}
    role_id = f"{GA_TEMPLATE}@{TENANT}".upper()
    assert _ends(g, "CAIncludedIn", role_id) == {"POL-1", "POL-4"}
    assert _ends(g, "CAIncludedIn", WORKLOAD_SP.upper()) == {"POL-3"}


def test_missing_principal_gets_no_edge(roadrecon_db):
    g = _graph(roadrecon_db)
    starts = {e["start"].get("value") for e in g["graph"]["edges"]}
    assert DELETED_GROUP.upper() not in starts
    pol1 = next(n for n in g["graph"]["nodes"] if n["id"] == "POL-1")["properties"]
    assert pol1["unresolved_groups"] == [DELETED_GROUP]
    assert pol1["unresolved_users"] == [] and pol1["unresolved_roles"] == []
    assert pol1["unresolved_sps"] == []
    assert count_unresolved_principals(g) == 1


def test_missing_object_type_in_roadrecon_is_trusted():
    tenant = TenantData("t", [], [], {}, {}, {"users": set(), "groups": {"a"}})
    assert _resolved(tenant, "users", "X") is True
    assert _resolved(tenant, "groups", "A") is True
    assert _resolved(tenant, "groups", "b") is False


def test_app_edges_use_sp_object_id(roadrecon_db):
    g = _graph(roadrecon_db)
    assert _ends(g, "CAAppIncludedIn", SP_OBJECT_ID.upper()) == {"POL-2"}
    pol2 = next(n for n in g["graph"]["nodes"] if n["id"] == "POL-2")
    assert pol2["properties"]["unresolved_apps"] == [UNKNOWN_APP_ID]
    assert pol2["properties"]["state"] == "report-only"
    assert pol2["properties"]["grant_controls"] == ["Mfa"]


def test_app_id_lookup_ignores_case():
    from caphound.loader import RawPolicy
    detail = {"Conditions": {"Applications": {"Include": [{"Applications": [SP_APP_ID.upper()]}]}}}
    tenant = TenantData(TENANT, [RawPolicy("p", "p", detail)], [], {SP_APP_ID: SP_OBJECT_ID})
    g = build_graph(tenant)
    assert _ends(g, "CAAppIncludedIn", SP_OBJECT_ID.upper()) == {"P"}
    assert g["graph"]["nodes"][0]["properties"]["unresolved_apps"] == []


def test_auth_strength_and_requires_mfa(roadrecon_db):
    nodes = {n["id"]: n["properties"] for n in _graph(roadrecon_db)["graph"]["nodes"]}
    assert nodes["POL-4"]["auth_strength_ids"] == [AUTH_STRENGTH_ID]
    assert nodes["POL-4"]["auth_strength_names"] == ["Contoso FIDO2 only"]
    assert nodes["POL-4"]["requires_mfa"] is True
    assert nodes["POL-4"]["state"] == "report-only"
    assert nodes["POL-1"]["requires_mfa"] is True
    assert nodes["POL-3"]["requires_mfa"] is False


def test_location_edges(roadrecon_db):
    g = _graph(roadrecon_db)
    assert _ends(g, "CALocationExcludedFrom", LOC_ONPREM_POLICY_ID.upper()) == {"POL-1"}
    assert _ends(g, "CALocationExcludedFrom", KNP_NETWORK_ID.upper()) == {"POL-1"}


def test_egress_edges(roadrecon_db):
    g = _graph(roadrecon_db, [("S-1-5-21-1-2-3-1001", "203.0.113.5"),
                              ("srv01.corp.local", "198.51.100.7"),
                              ("srv02.corp.local", "192.0.2.8")])
    edges = _edges(g, "CAEgressesFrom")
    assert len(edges) == 2
    by_end = {e["end"]["value"]: e["start"] for e in edges}
    assert by_end[LOC_ONPREM_POLICY_ID.upper()] == {
        "match_by": "id", "value": "S-1-5-21-1-2-3-1001", "kind": "Computer"}
    assert by_end[KNP_NETWORK_ID.upper()] == {
        "match_by": "property", "kind": "Computer",
        "property_matchers": [{"key": "name", "operator": "equals", "value": "SRV01.CORP.LOCAL"}]}


def test_ipv4_mapped_egress_matches_ipv4_range(roadrecon_db):
    g = _graph(roadrecon_db, [("srv01.corp.local", "::ffff:203.0.113.5")])
    assert [e["end"]["value"] for e in _edges(g, "CAEgressesFrom")] == [LOC_ONPREM_POLICY_ID.upper()]


def test_ipv6_egress_matches_only_ipv6_ranges(capsys):
    from caphound.loader import Location
    tenant = TenantData(TENANT, [], [Location("loc-v4", "Contoso office", True, ["203.0.113.0/28"], []),
                                     Location("loc-v6", "Contoso office IPv6", True, ["2001:db8::/32", "bad-range"], [])],
                        {})
    g = build_graph(tenant, [("srv01.corp.local", "2001:db8::5"), ("srv02.corp.local", "203.0.113.5"),
                             ("srv03.corp.local", "2001:dc8::5")])
    ends = {e["start"]["property_matchers"][0]["value"]: e["end"]["value"] for e in _edges(g, "CAEgressesFrom")}
    assert ends == {"SRV01.CORP.LOCAL": "LOC-V6", "SRV02.CORP.LOCAL": "LOC-V4"}
    assert "skipping bad range 'bad-range'" in capsys.readouterr().err


def test_ca_modify_edges_from_roles(roadrecon_db):
    g = _graph(roadrecon_db)
    policies = {"POL-1", "POL-2", "POL-3", "POL-4"}
    by_start = {}
    for e in _edges(g, "CACanModify"):
        by_start.setdefault(e["start"]["value"], []).append(e)
    ga = f"{GA_TEMPLATE}@{TENANT}".upper()
    ca_admin = f"{CA_ADMIN_TEMPLATE}@{TENANT}".upper()
    assert {e["end"]["value"] for e in by_start[ga]} == policies
    assert {e["end"]["value"] for e in by_start[ca_admin]} == policies
    assert all(e["start"]["kind"] == "AZRole" and e["end"]["kind"] == "CAPolicy" for e in by_start[ga])
    assert by_start[ga][0]["properties"] == {"via": "Global Administrator"}
    assert by_start[ca_admin][0]["properties"] == {"via": "Conditional Access Administrator"}
    # Security Administrator is not in roadrecon, so it gets no edge and no stub node.
    assert f"194AE4CB-B126-40B2-BD5B-6091B380977D@{TENANT}".upper() not in by_start


def test_ca_modify_edges_from_graph_app_permission(roadrecon_db):
    g = _graph(roadrecon_db)
    edges = [e for e in _edges(g, "CACanModify") if e["start"]["kind"] == "AZServicePrincipal"]
    starts = {e["start"]["value"]: e["properties"] for e in edges}
    # Policy.Read.All alone, delegated grants, user assignments and deleted
    # service principals give no edge.
    assert set(starts) == {CA_WRITER_SP.upper(), CA_WRITER_NO_READ_SP.upper()}
    assert DELEGATED_CLIENT_SP.upper() not in starts
    assert starts[CA_WRITER_SP.upper()] == {"via": "Policy.ReadWrite.ConditionalAccess", "has_policy_read": True}
    assert starts[CA_WRITER_NO_READ_SP.upper()]["has_policy_read"] is False
    assert len(edges) == 2 * 4


def test_ca_modify_needs_roadrecon_objects():
    from caphound.loader import RawPolicy
    tenant = TenantData("t", [RawPolicy("p", "p", {})], [], {}, {}, {},
                        {"sp-1": ["Policy.ReadWrite.ConditionalAccess"]})
    assert _edges(build_graph(tenant), "CACanModify") == []


def test_odd_policy_shape_skips_only_that_policy(capsys):
    from caphound.loader import RawPolicy
    good = {"State": "Enabled", "Controls": [{"Control": ["Mfa"]}]}
    tenant = TenantData(TENANT, [RawPolicy("bad-1", "Contoso odd controls", {"Controls": ["Mfa"]}),
                                 RawPolicy("bad-2", "Contoso odd users", {"Conditions": {"Users": {"Include": ["All"]}}}),
                                 RawPolicy("good", "Contoso MFA", good)],
                        [], {}, {}, {"roles": {GA_TEMPLATE}})
    g = build_graph(tenant)
    assert [n["id"] for n in g["graph"]["nodes"]] == ["GOOD"]
    # No CACanModify edge to a policy that has no node.
    assert {e["end"]["value"] for e in _edges(g, "CACanModify")} == {"GOOD"}
    err = capsys.readouterr().err
    assert err.count("policy left out") == 2 and "Contoso odd controls" in err


def test_output_is_valid_opengraph(roadrecon_db):
    g = _graph(roadrecon_db, [("srv01.corp.local", "198.51.100.7")])
    for n in g["graph"]["nodes"]:
        assert 1 <= len(n["kinds"]) <= 3 and all(KIND.match(k) for k in n["kinds"])
        for v in n["properties"].values():
            assert not isinstance(v, dict)
            if isinstance(v, list):
                assert len({type(x) for x in v}) <= 1
    for e in g["graph"]["edges"]:
        assert KIND.match(e["kind"])
        for v in e.get("properties", {}).values():
            assert isinstance(v, (str, bool, int))
