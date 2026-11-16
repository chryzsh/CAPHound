"""The only module that reads the roadrecon database.

The policy and named location parsing follows CAPSlock
(https://github.com/rbnroot/CAPSlock) by Lee Robinson, GPL-3.0-or-later.
"""
import base64
import json
import os
import sys
import zlib
from dataclasses import dataclass, field

from roadtools.roadlib.metadef import database
from roadtools.roadlib.metadef.database import (AppRoleAssignment, DirectoryRole, Group, Policy,
                                                RoleDefinition, ServicePrincipal, TenantDetail, User)
from sqlalchemy.orm import sessionmaker

CA_POLICY_TYPE = 18
NAMED_LOCATION_POLICY_TYPE = 6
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
class UserInfo:
    """A roadrecon user with the group and role memberships MFA coverage needs.

    object_id, groups and roles are lowercase. groups is the user's transitive
    group membership (direct plus nested). roles is the set of directory role
    template IDs the user holds, directly or through a group assigned to a role.
    """
    object_id: str
    upn: str
    enabled: bool
    is_guest: bool
    groups: frozenset = frozenset()
    roles: frozenset = frozenset()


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
    # UserInfo for every user in roadrecon, with transitive group and role
    # membership. Used to decide MFA coverage.
    users: list = field(default_factory=list)
    # Lowercase app ID -> service principal display name. Used to label the apps
    # an excluded-apps MFA gap leaves reachable without MFA.
    app_display_names: dict = field(default_factory=dict)


def get_session(db_path: str):
    engine = database.init(False, dburl=f"sqlite:///{os.path.abspath(db_path)}")
    return sessionmaker(bind=engine)()


def _parse_details(row) -> list:
    """Each policyDetail entry of a Policy row, parsed from JSON. Unparseable entries are skipped."""
    out = []
    for raw in row.policyDetail or []:
        try:
            out.append(json.loads(raw))
        except (TypeError, ValueError):
            pass
    return out


def _is_trusted(categories) -> bool:
    return "trusted" in [str(c).lower() for c in categories or []]


def _decompress_cidrs(compressed: str) -> list:
    """roadrecon stores IP ranges as base64 of raw deflate of a comma-separated list."""
    try:
        raw = zlib.decompress(base64.b64decode(compressed), -zlib.MAX_WBITS)
    except (ValueError, zlib.error):
        return []
    return [c for c in raw.decode().split(",") if c]


def _knp_ip_ranges(knp: dict) -> list:
    out = []
    for cidr in knp.get("CidrIpRanges") or []:
        if isinstance(cidr, dict) and cidr.get("CidrIpAddress"):
            out.append(cidr["CidrIpAddress"])
        elif isinstance(cidr, str):
            out.append(cidr)
    return out


def _locations(session) -> list:
    """Named locations, plus the bundled KnownNetworkPolicies networks inside them.

    The ID is the one CA policies reference: policyIdentifier, with objectId as a fallback.
    """
    out = []
    rows = session.query(Policy).filter(Policy.policyType == NAMED_LOCATION_POLICY_TYPE).all()
    for row in sorted(rows, key=lambda r: (r.displayName or "").lower()):
        loc_id = row.policyIdentifier or row.objectId
        trusted = False
        ip_ranges, countries, networks = [], [], []
        for detail in _parse_details(row):
            if not isinstance(detail, dict):
                continue
            trusted = trusted or _is_trusted(detail.get("Categories"))
            if detail.get("CompressedCidrIpRanges"):
                ip_ranges = _decompress_cidrs(detail["CompressedCidrIpRanges"])
            if detail.get("CountryIsoCodes"):
                countries = list(detail["CountryIsoCodes"])
            knp = detail.get("KnownNetworkPolicies")
            if isinstance(knp, dict) and knp.get("NetworkId") and knp.get("NetworkName"):
                knp_trusted = _is_trusted(knp.get("Categories") or detail.get("Categories"))
                networks.append(Location(knp["NetworkId"], knp["NetworkName"].strip(), knp_trusted,
                                         _knp_ip_ranges(knp), []))
        if loc_id:
            out.append(Location(loc_id, row.displayName or loc_id, trusted, ip_ranges, countries))
        out.extend(networks)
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


def _users(session) -> list:
    """Every user with transitive group membership and the role templates they hold.

    Group membership follows Group.memberUsers and nests through Group.memberGroups
    (a group that is a member of another group). Role membership follows
    DirectoryRole.memberUsers and memberGroups, so a user in a group assigned to a
    role holds that role, including role-assignable groups.
    """
    # child group ID -> parent group IDs (groups the child is a member of).
    parents = {}
    direct_user_groups = {}  # user ID -> group IDs it is a direct member of
    for group in session.query(Group).all():
        gid = str(group.objectId).lower()
        for member in group.memberUsers:
            direct_user_groups.setdefault(str(member.objectId).lower(), set()).add(gid)
        for child in group.memberGroups:
            parents.setdefault(str(child.objectId).lower(), set()).add(gid)

    def all_groups(seed: set) -> frozenset:
        seen, stack = set(seed), list(seed)
        while stack:
            for parent in parents.get(stack.pop(), ()):  # walk up the nesting
                if parent not in seen:
                    seen.add(parent)
                    stack.append(parent)
        return frozenset(seen)

    # role template ID -> (direct user IDs, member group IDs).
    role_users, role_groups = {}, {}
    for role in session.query(DirectoryRole).all():
        template = role.roleTemplateId
        if not template:
            continue
        template = str(template).lower()
        role_users.setdefault(template, set()).update(str(u.objectId).lower() for u in role.memberUsers)
        role_groups.setdefault(template, set()).update(str(g.objectId).lower() for g in role.memberGroups)

    out = []
    for user in session.query(User).all():
        uid = str(user.objectId).lower()
        groups = all_groups(direct_user_groups.get(uid, set()))
        roles = {t for t, users in role_users.items() if uid in users}
        roles |= {t for t, grps in role_groups.items() if grps & groups}
        enabled = user.accountEnabled is None or bool(user.accountEnabled)
        is_guest = str(user.userType or "Member").lower() != "member"
        out.append(UserInfo(uid, user.userPrincipalName or uid, enabled, is_guest,
                            groups, frozenset(roles)))
    return out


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
        for pol in session.query(Policy).filter(Policy.policyType == CA_POLICY_TYPE).all():
            name = pol.displayName or pol.objectId
            details = [d for d in _parse_details(pol) if isinstance(d, dict)]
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
        sp_rows = session.query(ServicePrincipal.objectId, ServicePrincipal.appId,
                                ServicePrincipal.displayName).all()
        sps = {str(app_id).lower(): oid for oid, app_id, _ in sp_rows if app_id and oid}
        app_names = {str(app_id).lower(): name for oid, app_id, name in sp_rows if app_id and name}
        strengths = dict(BUILTIN_AUTH_STRENGTHS)
        strengths.update({oid: name or oid for oid, name in
                          session.query(Policy.objectId, Policy.displayName)
                          .filter(Policy.policyType == AUTH_STRENGTH_POLICY_TYPE).all()})
        return TenantData(tenant[0] if tenant else "", policies, _locations(session), sps,
                          strengths, _known_ids(session), _graph_app_permissions(session),
                          _users(session), app_names)
    finally:
        session.close()
