"""The only module that talks to CAPSlock and roadtools.

Keep it that way, so the exporter can move into CAPSlock later.
"""
import sys
from dataclasses import dataclass, field

from CAPSlock.db import get_session, load_capolicies, parse_policy_details
from CAPSlock.query import describe_named_locations
from roadtools.roadlib.metadef.database import (AppRoleAssignment, DirectoryRole, Group, Policy,
                                                RoleDefinition, ServicePrincipal, TenantDetail, User)

AUTH_STRENGTH_POLICY_TYPE = 44
# Built-in authentication strengths. roadrecon stores only custom ones.
BUILTIN_AUTH_STRENGTHS = {
    "00000000-0000-0000-0000-000000000002": "Multifactor authentication",
    "00000000-0000-0000-0000-000000000003": "Passwordless MFA",
    "00000000-0000-0000-0000-000000000004": "Phishing-resistant MFA",
}
MS_GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
# Graph application permissions that matter for writing CA policies. The
# write calls list Policy.ReadWrite.ConditionalAccess plus Policy.Read.All
# (or Application.Read.All) as the permissions to hold.
GRAPH_CA_PERMISSIONS = ("Policy.ReadWrite.ConditionalAccess", "Policy.Read.All", "Application.Read.All")


@dataclass
class RawPolicy:
    id: str
    name: str
    detail: dict


@dataclass
class Location:
    id: str
    name: str
    trusted: bool
    ip_ranges: list
    countries: list


@dataclass
class TenantData:
    tenant_id: str
    policies: list
    locations: list
    sp_object_id_by_app_id: dict  # keys are lowercase app IDs
    auth_strength_names: dict = field(default_factory=dict)
    # Lowercase IDs of the users, groups, role templates and service principals
    # in roadrecon, keyed like the PolicyRefs sets: users, groups, roles, sps.
    known_ids: dict = field(default_factory=dict)
    # Service principal object ID -> the GRAPH_CA_PERMISSIONS it holds as
    # Microsoft Graph application permissions (app role assignments).
    graph_app_permissions: dict = field(default_factory=dict)


def _locations(session) -> list:
    out = []
    for rec in describe_named_locations(session):
        if rec["id"]:
            out.append(Location(rec["id"], rec["name"] or rec["id"], bool(rec["is_trusted"]),
                                list(rec["ip_ranges"]), list(rec["countries"])))
        for knp in rec["knp_entries"]:
            out.append(Location(knp["id"], knp["name"], bool(knp["is_trusted"]),
                                list(knp["ip_ranges"]), []))
    return out


def _ids(session, *columns) -> set:
    return {str(v).lower() for col in columns for (v,) in session.query(col).all() if v}


def _known_ids(session) -> dict:
    return {
        "users": _ids(session, User.objectId),
        "groups": _ids(session, Group.objectId),
        "roles": _ids(session, RoleDefinition.templateId, DirectoryRole.roleTemplateId),
        "sps": _ids(session, ServicePrincipal.objectId),
    }


def _graph_app_permissions(session) -> dict:
    graph = session.query(ServicePrincipal.objectId, ServicePrincipal.appRoles) \
        .filter(ServicePrincipal.appId == MS_GRAPH_APP_ID).first()
    if not graph:
        return {}
    graph_id, app_roles = graph
    wanted = {r["id"]: r["value"] for r in app_roles or []
              if isinstance(r, dict) and r.get("value") in GRAPH_CA_PERMISSIONS}
    out = {}
    for principal, role_id in session.query(AppRoleAssignment.principalId, AppRoleAssignment.id) \
            .filter(AppRoleAssignment.resourceId == graph_id,
                    AppRoleAssignment.principalType == "ServicePrincipal").all():
        if principal and role_id in wanted:
            out.setdefault(principal, set()).add(wanted[role_id])
    return {sp: sorted(perms) for sp, perms in out.items()}


def load_tenant(db_path: str) -> TenantData:
    session = get_session(db_path)
    try:
        tenant = session.query(TenantDetail.objectId).first()
        policies = []
        skipped = []
        for pol in load_capolicies(session):
            name = pol.displayName or pol.objectId
            details = [d for d in parse_policy_details(pol) if isinstance(d, dict)]
            if not details:
                skipped.append(name)
                continue
            # A policy row normally holds one detail document.
            if len(details) > 1:
                print(f"[!] {name}: {len(details)} detail documents, only the first is exported",
                      file=sys.stderr)
            policies.append(RawPolicy(pol.objectId, name, details[0]))
        if skipped:
            print(f"[!] {len(skipped)} policies left out, no readable policy detail: "
                  f"{', '.join(skipped)}", file=sys.stderr)
        sps = {str(app_id).lower(): oid for oid, app_id in
               session.query(ServicePrincipal.objectId, ServicePrincipal.appId).all()
               if app_id and oid}
        strengths = dict(BUILTIN_AUTH_STRENGTHS)
        strengths.update({oid: name or oid for oid, name in
                          session.query(Policy.objectId, Policy.displayName)
                          .filter(Policy.policyType == AUTH_STRENGTH_POLICY_TYPE).all()})
        return TenantData(tenant[0] if tenant else "", policies, _locations(session), sps,
                          strengths, _known_ids(session), _graph_app_permissions(session))
    finally:
        session.close()
