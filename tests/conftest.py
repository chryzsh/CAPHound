import base64
import json
import zlib

import pytest
from roadtools.roadlib.metadef import database as rdb
from sqlalchemy.orm import sessionmaker

TENANT = "11111111-1111-1111-1111-111111111111"
GA_TEMPLATE = "62e90394-69f5-4237-9190-012177145e10"
GRP_EXCLUDE_MFA = "aaaaaaaa-0000-0000-0000-000000000001"
GRP_SYNCED_ADMINS = "aaaaaaaa-0000-0000-0000-000000000002"
USER_BREAKGLASS = "bbbbbbbb-0000-0000-0000-000000000001"
SP_OBJECT_ID = "cccccccc-0000-0000-0000-000000000001"
SP_APP_ID = "dddddddd-0000-0000-0000-000000000001"
UNKNOWN_APP_ID = "dddddddd-0000-0000-0000-00000000ffff"
WORKLOAD_SP = "cccccccc-0000-0000-0000-000000000002"
WORKLOAD_APP_ID = "dddddddd-0000-0000-0000-000000000002"
LOC_ONPREM_POLICY_ID = "eeeeeeee-0000-0000-0000-000000000001"
LOC_ONPREM_OBJECT_ID = "eeeeeeee-0000-0000-0000-0000000000aa"
LOC_LEGACY_OBJECT_ID = "eeeeeeee-0000-0000-0000-0000000000bb"
KNP_NETWORK_ID = "ffffffff-0000-0000-0000-000000000001"
AUTH_STRENGTH_ID = "99999999-0000-0000-0000-000000000001"
DELETED_GROUP = "aaaaaaaa-0000-0000-0000-0000000000dd"
CA_ADMIN_TEMPLATE = "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9"
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
GRAPH_SP = "cccccccc-0000-0000-0000-0000000000a0"
ROLE_CA_RW = "01c0a623-fc9b-48e9-b794-0756f8e8f067"
ROLE_POLICY_READ = "246dd0d5-5bd0-4def-940b-0421030a5b68"
ROLE_USER_RW = "741f803b-c850-494e-b5df-cde7c675a1ca"
CA_WRITER_SP = "cccccccc-0000-0000-0000-0000000000b1"
CA_WRITER_NO_READ_SP = "cccccccc-0000-0000-0000-0000000000b2"
POLICY_READER_SP = "cccccccc-0000-0000-0000-0000000000b3"
DELETED_WRITER_SP = "cccccccc-0000-0000-0000-0000000000bd"
DELEGATED_CLIENT_SP = "cccccccc-0000-0000-0000-0000000000b4"


def _compress(cidrs):
    c = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return base64.b64encode(c.compress(",".join(cidrs).encode()) + c.flush()).decode()


def ca_policy(object_id, name, detail):
    return rdb.Policy(objectId=object_id, displayName=name, policyType=18,
                      policyDetail=[json.dumps(detail)])


def _policies():
    return [
    ca_policy("pol-1", "Require MFA for admins", {
        "State": "Enabled",
        "Conditions": {
            "Applications": {"Include": [{"Applications": ["All"]}]},
            "Users": {
                "Include": [{"Roles": [GA_TEMPLATE]}],
                "Exclude": [{"Groups": [GRP_EXCLUDE_MFA, DELETED_GROUP]}, {"Users": [USER_BREAKGLASS]}],
            },
            "Locations": {
                "Include": [{"Locations": ["All"]}],
                "Exclude": [{"Locations": [LOC_ONPREM_POLICY_ID, KNP_NETWORK_ID]}],
            },
        },
        "Controls": [{"Control": ["Mfa"]}],
    }),
    ca_policy("pol-2", "MFA for synced admins", {
        "State": "EnabledForReportingButNotEnforced",
        "Conditions": {
            "Applications": {
                "Include": [{"Applications": [SP_APP_ID]}],
                "Exclude": [{"Applications": [UNKNOWN_APP_ID]}],
            },
            "Users": {"Include": [{"Groups": [GRP_SYNCED_ADMINS]}]},
            "ClientTypes": {"Include": [{"ClientTypes": ["Browser"]}]},
        },
        "Controls": [{"Control": ["Mfa"]}],
        "SessionControls": ["SignInFrequency"],
    }),
    ca_policy("pol-3", "Block workload identity outside trusted", {
        "State": "Enabled",
        "Conditions": {
            "Applications": {"Include": [{"Applications": ["All"]}]},
            "ServicePrincipals": {"Include": [{"ServicePrincipals": [WORKLOAD_SP]}]},
            "Locations": {
                "Include": [{"Locations": ["All"]}],
                "Exclude": [{"Locations": ["AllTrusted"]}],
            },
        },
        "Controls": [{"Control": ["Block"]}],
    }),
    ca_policy("pol-4", "Phishing-resistant MFA for admins", {
        "State": "Reporting",
        "Conditions": {
            "Applications": {"Include": [{"Applications": ["All"]}]},
            "Users": {"Include": [{"Roles": [GA_TEMPLATE]}]},
        },
        "Controls": [{"AuthStrengthIds": [AUTH_STRENGTH_ID]}],
    }),
    ]


def _locations():
    return [
    rdb.Policy(objectId=LOC_ONPREM_OBJECT_ID, policyIdentifier=LOC_ONPREM_POLICY_ID,
               displayName="On-prem servers", policyType=6,
               policyDetail=[json.dumps({"Categories": ["trusted"],
                                         "CompressedCidrIpRanges": _compress(["203.0.113.0/28"])})]),
    rdb.Policy(objectId=LOC_LEGACY_OBJECT_ID, displayName="Legacy networks", policyType=6,
               policyDetail=[json.dumps({"KnownNetworkPolicies": {
                   "NetworkId": KNP_NETWORK_ID, "NetworkName": "HQ egress",
                   "Categories": ["trusted"],
                   "CidrIpRanges": [{"CidrIpAddress": "198.51.100.0/24"}]}})]),
    rdb.Policy(objectId=AUTH_STRENGTH_ID, displayName="Contoso FIDO2 only", policyType=44,
               policyDetail=[json.dumps({"allowedCombinations": ["Fido2"]})]),
    ]


def _graph_permissions():
    app_roles = [{"id": ROLE_CA_RW, "value": "Policy.ReadWrite.ConditionalAccess", "isEnabled": True},
                 {"id": ROLE_POLICY_READ, "value": "Policy.Read.All", "isEnabled": True},
                 {"id": ROLE_USER_RW, "value": "User.ReadWrite.All", "isEnabled": True}]
    sps = [rdb.ServicePrincipal(objectId=GRAPH_SP, appId=GRAPH_APP_ID, displayName="Microsoft Graph",
                                appRoles=app_roles)]
    for oid, name in ((CA_WRITER_SP, "Contoso CA automation"), (CA_WRITER_NO_READ_SP, "Fabrikam CA tool"),
                      (POLICY_READER_SP, "Contoso policy reader"), (DELEGATED_CLIENT_SP, "Contoso CA portal")):
        sps.append(rdb.ServicePrincipal(objectId=oid, appId=oid.replace("cccccccc", "dddddddd"),
                                        displayName=name))

    def assign(n, principal, role, ptype="ServicePrincipal"):
        return rdb.AppRoleAssignment(objectId=f"ara-{n}", id=role, principalId=principal,
                                     principalType=ptype, resourceId=GRAPH_SP)
    return sps + [
        assign(1, CA_WRITER_SP, ROLE_CA_RW), assign(2, CA_WRITER_SP, ROLE_POLICY_READ),
        assign(3, CA_WRITER_NO_READ_SP, ROLE_CA_RW), assign(4, CA_WRITER_NO_READ_SP, ROLE_USER_RW),
        assign(5, POLICY_READER_SP, ROLE_POLICY_READ), assign(6, DELETED_WRITER_SP, ROLE_CA_RW),
        assign(7, USER_BREAKGLASS, ROLE_CA_RW, "User"),
        rdb.OAuth2PermissionGrant(objectId="grant-1", clientId=DELEGATED_CLIENT_SP, consentType="AllPrincipals",
                                  resourceId=GRAPH_SP, scope="Policy.Read.All Policy.ReadWrite.ConditionalAccess"),
    ]


def build_db(directory, with_tenant=True) -> str:
    """Write the synthetic roadrecon database to directory and return its path."""
    path = directory / "roadrecon.db"
    engine = rdb.init(True, dburl=f"sqlite:///{path}")
    session = sessionmaker(bind=engine)()
    if with_tenant:
        session.add(rdb.TenantDetail(objectId=TENANT, displayName="Contoso"))
    session.add(rdb.ServicePrincipal(objectId=SP_OBJECT_ID, appId=SP_APP_ID, displayName="Azure Portal"))
    session.add(rdb.ServicePrincipal(objectId=WORKLOAD_SP, appId=WORKLOAD_APP_ID,
                                     displayName="Contoso sync app"))
    session.add(rdb.User(objectId=USER_BREAKGLASS, displayName="Break glass"))
    session.add_all([rdb.Group(objectId=GRP_EXCLUDE_MFA, displayName="Contoso MFA exclusions"),
                     rdb.Group(objectId=GRP_SYNCED_ADMINS, displayName="Synced admins")])
    session.add(rdb.RoleDefinition(objectId=GA_TEMPLATE, templateId=GA_TEMPLATE,
                                   displayName="Global Administrator"))
    session.add(rdb.DirectoryRole(objectId="dirrole-ca-admin", roleTemplateId=CA_ADMIN_TEMPLATE,
                                  displayName="Conditional Access Administrator"))
    session.add_all(_graph_permissions())
    session.add_all(_policies() + _locations())
    session.commit()
    session.close()
    return str(path)


def add_rows(db_path, rows) -> None:
    """Add extra rows to a database that build_db wrote."""
    session = sessionmaker(bind=rdb.init(False, dburl=f"sqlite:///{db_path}"))()
    session.add_all(rows)
    session.commit()
    session.close()


@pytest.fixture
def roadrecon_db(tmp_path):
    return build_db(tmp_path)
