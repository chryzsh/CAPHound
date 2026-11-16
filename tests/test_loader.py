import json

from roadtools.roadlib.metadef import database as rdb

from caphound.loader import load_tenant
from tests.conftest import (add_rows, AUTH_STRENGTH_ID, CA_ADMIN_TEMPLATE, CA_WRITER_NO_READ_SP, CA_WRITER_SP,
                            DELETED_WRITER_SP, GA_TEMPLATE, KNP_NETWORK_ID, LOC_ONPREM_POLICY_ID,
                            POLICY_READER_SP, SP_APP_ID, SP_OBJECT_ID, TENANT, WORKLOAD_APP_ID, WORKLOAD_SP)


def test_load_tenant_reads_policies_locations_and_sps(roadrecon_db):
    t = load_tenant(roadrecon_db)
    assert t.tenant_id == TENANT
    assert sorted(p.name for p in t.policies) == [
        "Block workload identity outside trusted", "MFA for synced admins",
        "Phishing-resistant MFA for admins", "Require MFA for admins"]
    assert all(isinstance(p.detail, dict) for p in t.policies)
    locs = {l.id: l for l in t.locations}
    assert locs[LOC_ONPREM_POLICY_ID].ip_ranges == ["203.0.113.0/28"]
    assert locs[LOC_ONPREM_POLICY_ID].trusted is True
    assert locs[KNP_NETWORK_ID].name == "HQ egress"
    assert locs[KNP_NETWORK_ID].ip_ranges == ["198.51.100.0/24"]
    assert t.sp_object_id_by_app_id[SP_APP_ID] == SP_OBJECT_ID
    assert t.sp_object_id_by_app_id[WORKLOAD_APP_ID] == WORKLOAD_SP
    assert t.auth_strength_names[AUTH_STRENGTH_ID] == "Contoso FIDO2 only"
    assert t.auth_strength_names["00000000-0000-0000-0000-000000000004"] == "Phishing-resistant MFA"
    assert t.known_ids["roles"] == {GA_TEMPLATE, CA_ADMIN_TEMPLATE}
    assert len(t.known_ids["groups"]) == 2 and len(t.known_ids["users"]) == 1


def test_load_tenant_reads_graph_app_permissions(roadrecon_db):
    perms = load_tenant(roadrecon_db).graph_app_permissions
    # Only service principals, only the CA-related permissions, and assignments
    # to deleted service principals still show up here (opengraph filters them).
    assert perms == {
        CA_WRITER_SP: ["Policy.Read.All", "Policy.ReadWrite.ConditionalAccess"],
        CA_WRITER_NO_READ_SP: ["Policy.ReadWrite.ConditionalAccess"],
        POLICY_READER_SP: ["Policy.Read.All"],
        DELETED_WRITER_SP: ["Policy.ReadWrite.ConditionalAccess"],
    }


def test_unreadable_policies_are_reported(roadrecon_db, capsys):
    add_rows(roadrecon_db, [
        rdb.Policy(objectId="pol-empty", displayName="Contoso empty detail", policyType=18, policyDetail=[]),
        rdb.Policy(objectId="pol-bad", displayName="Contoso bad detail", policyType=18, policyDetail=["{not json"]),
        rdb.Policy(objectId="pol-list", displayName="Contoso list detail", policyType=18, policyDetail=["[]"]),
        rdb.Policy(objectId="pol-two", displayName="Contoso two details", policyType=18,
                   policyDetail=[json.dumps({"State": "Enabled"}), json.dumps({"State": "Disabled"})]),
    ])
    t = load_tenant(roadrecon_db)
    names = [p.name for p in t.policies]
    assert len(names) == 5 and "Contoso two details" in names
    assert next(p for p in t.policies if p.name == "Contoso two details").detail == {"State": "Enabled"}
    err = capsys.readouterr().err
    assert "3 policies left out" in err
    for name in ("Contoso empty detail", "Contoso bad detail", "Contoso list detail"):
        assert name in err
    assert "Contoso two details: 2 detail documents" in err


def test_bundled_network_does_not_change_location_trust(roadrecon_db):
    # A bundled KnownNetworkPolicies entry can reuse a named location's ID without
    # the trusted category. The named location keeps its own trust.
    loc_id = "30000000-0000-0000-0000-0000000000c1"
    add_rows(roadrecon_db, [
        rdb.Policy(objectId="40000000-0000-0000-0000-0000000000c1", policyIdentifier=loc_id,
                   displayName="Contoso office", policyType=6,
                   policyDetail=[json.dumps({"Categories": ["trusted"]})]),
        rdb.Policy(objectId="40000000-0000-0000-0000-0000000000c2", displayName="Contoso known networks",
                   policyType=6, policyDetail=[json.dumps({"KnownNetworkPolicies": {
                       "NetworkId": loc_id, "NetworkName": "Contoso office", "CidrIpRanges": ["192.0.2.0/24"]}})]),
    ])
    locs = [l for l in load_tenant(roadrecon_db).locations if l.id == loc_id]
    assert sorted((l.name, l.trusted) for l in locs) == [("Contoso office", False), ("Contoso office", True)]
