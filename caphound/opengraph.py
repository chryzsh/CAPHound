"""Build a BloodHound OpenGraph document from tenant data."""
import ipaddress
import sys

from caphound.coverage import SCOPES, any_app_gap, uncovered_scopes
from caphound.policy import parse_policy

TAG = "CAPHound"
PRINCIPALS = (("users", "AZUser"), ("groups", "AZGroup"), ("roles", "AZRole"),
              ("sps", "AZServicePrincipal"))
EDGE = {
    ("include", "principal"): "CAIncludedIn", ("exclude", "principal"): "CAExcludedFrom",
    ("include", "app"): "CAAppIncludedIn", ("exclude", "app"): "CAAppExcludedFrom",
    ("include", "location"): "CALocationIncludedIn", ("exclude", "location"): "CALocationExcludedFrom",
}
# Every edge kind CAPHound writes. caphound clear deletes these kinds.
EDGE_KINDS = (*EDGE.values(), "CAEgressesFrom", "CACanModify", "CANoMFA")
# Built-in roles that can create, update and delete CA policies, by template ID.
# Source: the Entra built-in roles reference, which lists
# microsoft.directory/conditionalAccessPolicies/create, basic/update and delete
# (or allProperties/allTasks) only for these three.
CA_WRITER_ROLES = {
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": "Conditional Access Administrator",
    "194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
    "62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
}
CA_WRITE_PERMISSION = "Policy.ReadWrite.ConditionalAccess"
CA_READ_PERMISSIONS = ("Policy.Read.All", "Application.Read.All")


def _by_id(value: str, kind: str) -> dict:
    return {"match_by": "id", "value": value, "kind": kind}


def _edge(kind: str, start: dict, end: dict, properties: dict | None = None) -> dict:
    edge = {"kind": kind, "start": start, "end": end}
    if properties:
        edge["properties"] = properties
    return edge


def _computer(computer: str) -> dict:
    if computer.upper().startswith("S-1-"):
        return _by_id(computer.upper(), "Computer")
    return {"match_by": "property", "kind": "Computer",
            "property_matchers": [{"key": "name", "operator": "equals", "value": computer.upper()}]}


def _resolved(tenant, attr: str, oid: str) -> bool:
    """True if roadrecon has the object. An edge to a missing object makes
    BloodHound create an empty stub node, so the caller skips it.
    If roadrecon holds no objects of this type at all, trust the reference."""
    known = (tenant.known_ids or {}).get(attr)
    return not known or oid.lower() in known


def _policy_graph(policy, tenant, location_ids):
    refs = parse_policy(policy.detail)
    pid = policy.id.upper()
    end = _by_id(pid, "CAPolicy")
    edges, unresolved_apps, unresolved_locs = [], [], []
    unresolved = {attr: [] for attr, _ in PRINCIPALS}
    for side in ("include", "exclude"):
        for attr, kind in PRINCIPALS:
            for oid in sorted(getattr(refs, f"{side}_{attr}")):
                if not _resolved(tenant, attr, oid):
                    unresolved[attr].append(oid)
                    continue
                value = f"{oid}@{tenant.tenant_id}" if attr == "roles" else oid
                edges.append(_edge(EDGE[side, "principal"], _by_id(value.upper(), kind), end))
        for app_id in sorted(getattr(refs, f"{side}_apps")):
            sp = tenant.sp_object_id_by_app_id.get(app_id.lower())
            if sp:
                edges.append(_edge(EDGE[side, "app"], _by_id(sp.upper(), "AZServicePrincipal"), end))
            else:
                unresolved_apps.append(app_id)
        for loc in sorted(getattr(refs, f"{side}_locations")):
            if loc.upper() in location_ids:
                edges.append(_edge(EDGE[side, "location"], _by_id(loc.upper(), "CANamedLocation"), end))
            else:
                unresolved_locs.append(loc)
    node = {"id": pid, "kinds": ["CAPolicy", TAG], "properties": {
        "name": policy.name, "state": refs.state, "tenantid": tenant.tenant_id.upper(),
        "grant_controls": refs.grant_controls, "session_controls": refs.session_controls,
        "include_all_users": refs.include_all_users, "include_all_apps": refs.include_all_apps,
        "special_values": refs.special_values, "platforms": refs.platforms,
        "client_types": refs.client_types, "client_types_exclude": refs.client_types_exclude,
        "platforms_exclude": refs.platforms_exclude,
        "device_filter_mode": refs.device_filter_mode, "requires_mfa": refs.requires_mfa,
        "user_actions": refs.user_actions, "auth_contexts": refs.auth_contexts,
        "signin_risks": refs.signin_risks, "user_risks": refs.user_risks,
        "has_device_filter": refs.has_device_filter,
        "auth_strength_ids": refs.auth_strength_ids,
        "auth_strength_names": [tenant.auth_strength_names.get(i, i) for i in refs.auth_strength_ids],
        "unresolved_apps": unresolved_apps,
        "unresolved_locations": unresolved_locs,
        **{f"unresolved_{attr}": ids for attr, ids in unresolved.items()},
    }}
    return node, edges


def _networks(location):
    nets = []
    for cidr in location.ip_ranges:
        try:
            nets.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            print(f"[!] {location.name}: skipping bad range {cidr!r}", file=sys.stderr)
    return nets


def _egress_edges(tenant, egress):
    nets = {loc.id.upper(): _networks(loc) for loc in tenant.locations}
    edges = []
    for computer, ip in egress:
        addr = ipaddress.ip_address(ip)
        # ::ffff:203.0.113.10 is the IPv4 address 203.0.113.10.
        addr = getattr(addr, "ipv4_mapped", None) or addr
        for loc_id, ranges in nets.items():
            if any(addr.version == n.version and addr in n for n in ranges):
                edges.append(_edge("CAEgressesFrom", _computer(computer), _by_id(loc_id, "CANamedLocation")))
    return edges


def _modify_edges(tenant, policy_ids):
    """CACanModify edges from every principal that can rewrite CA policies to
    every policy. Unlike policy references, these are not trusted when
    roadrecon has no roles or service principals: only objects roadrecon
    holds get an edge, so BloodHound creates no stub nodes."""
    known = tenant.known_ids or {}
    writers = []
    for template, name in CA_WRITER_ROLES.items():
        if template in known.get("roles", set()):
            writers.append((_by_id(f"{template}@{tenant.tenant_id}".upper(), "AZRole"), {"via": name}))
    for sp, perms in sorted(tenant.graph_app_permissions.items()):
        if CA_WRITE_PERMISSION in perms and sp.lower() in known.get("sps", set()):
            writers.append((_by_id(sp.upper(), "AZServicePrincipal"), {
                "via": CA_WRITE_PERMISSION,
                "has_policy_read": any(p in perms for p in CA_READ_PERMISSIONS)}))
    return [_edge("CACanModify", start, _by_id(pid, "CAPolicy"), dict(props))
            for start, props in writers for pid in policy_ids]


def _resolve_owned(tenant, tokens):
    """Match --owned-location tokens (a named location name or ID) to location IDs.

    Returns (owned location IDs lowercase, owned_trusted). owned_trusted is true
    when any owned location is trusted. Warns on a token that matches nothing."""
    by_id = {loc.id.lower(): loc for loc in tenant.locations}
    by_name = {}
    for loc in tenant.locations:
        by_name.setdefault(loc.name.lower(), loc)
    owned = set()
    for token in tokens or []:
        key = token.strip().lower()
        loc = by_id.get(key) or by_name.get(key)
        if loc:
            owned.add(loc.id.lower())
        else:
            print(f"[!] --owned-location {token!r}: no named location with that name or ID",
                  file=sys.stderr)
    owned_trusted = any(loc.trusted for loc in tenant.locations if loc.id.lower() in owned)
    return owned, owned_trusted


def _app_label(tenant, app_id):
    """The app's service principal display name, or the ID when roadrecon has no
    name for it (a well-known app id or a deleted object)."""
    return tenant.app_display_names.get(app_id.lower(), app_id)


def _mfa_coverage(tenant, owned_ids, owned_trusted):
    """Scope nodes and the CANoMFA edges from enabled, uncovered users to them.

    Disabled accounts (accountEnabled false in roadrecon) get no edge: they are
    not a sign-in an attacker can use. A user with no accountEnabled value counts
    as enabled."""
    named_refs = []
    for policy in tenant.policies:
        try:
            named_refs.append((policy.name, parse_policy(policy.detail)))
        except (AttributeError, TypeError, ValueError):
            continue  # a malformed policy is already reported when its node is built
    # The scope key is not a globally unique id, so the node id carries the
    # tenant id the way AZRole node ids do, to keep two tenants from colliding.
    suffix = tenant.tenant_id.upper()
    scope_node_id = {scope.key: f"CAMFASCOPE-{scope.key.upper()}@{suffix}" for scope in SCOPES}
    nodes = [{"id": scope_node_id[scope.key], "kinds": ["CAMFAScope", TAG], "properties": {
        "name": f"No enforced MFA: {scope.name}", "scope": scope.app_id or "any",
        "tenantid": suffix}} for scope in SCOPES]
    edges = []
    for user in tenant.users:
        if not user.enabled:
            continue
        for scope, reason in uncovered_scopes(user, named_refs, owned_ids, owned_trusted).items():
            props = {"reason": reason}
            if scope.app_id is None:  # the any-app scope: split the kind of gap
                gap, app_ids = any_app_gap(user, named_refs, owned_ids, owned_trusted)
                props["gap"] = gap
                if app_ids:
                    props["excluded_apps"] = [_app_label(tenant, a) for a in app_ids]
            edges.append(_edge("CANoMFA", _by_id(user.object_id.upper(), "AZUser"),
                               _by_id(scope_node_id[scope.key], "CAMFAScope"), props))
    return nodes, edges


def count_unresolved_principals(graph: dict) -> int:
    return sum(len(n["properties"].get(f"unresolved_{attr}", []))
               for n in graph["graph"]["nodes"] for attr, _ in PRINCIPALS)


def build_graph(tenant, egress=None, owned_locations=None) -> dict:
    owned_ids, owned_trusted = _resolve_owned(tenant, owned_locations)
    nodes = [{"id": loc.id.upper(), "kinds": ["CANamedLocation", TAG], "properties": {
        "name": loc.name, "trusted": loc.trusted, "ip_ranges": loc.ip_ranges,
        "countries": loc.countries, "owned": loc.id.lower() in owned_ids,
        "tenantid": tenant.tenant_id.upper()}}
        for loc in tenant.locations]
    location_ids = {n["id"] for n in nodes}
    edges, policy_ids = [], []
    for policy in tenant.policies:
        try:
            node, policy_edges = _policy_graph(policy, tenant, location_ids)
        except (AttributeError, TypeError, ValueError) as err:
            # One policy with an unexpected shape must not stop the others.
            print(f"[!] {policy.name}: unexpected policy format, policy left out "
                  f"({type(err).__name__}: {err})", file=sys.stderr)
            continue
        nodes.append(node)
        edges += policy_edges
        policy_ids.append(node["id"])
    edges += _modify_edges(tenant, policy_ids)
    edges += _egress_edges(tenant, egress or [])
    if tenant.users:
        mfa_nodes, mfa_edges = _mfa_coverage(tenant, owned_ids, owned_trusted)
        nodes += mfa_nodes
        edges += mfa_edges
    # No metadata.source_kind: BloodHound adds the source kind to both ends of
    # every edge, which would tag the existing AzureHound and SharpHound nodes.
    # CAPHound's own nodes carry the CAPHound kind in their kinds list instead.
    return {"graph": {"nodes": nodes, "edges": edges}}
