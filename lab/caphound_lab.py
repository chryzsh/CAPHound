#!/usr/bin/env python3
"""Plant a small Conditional Access demo setup in a lab Entra tenant, or remove it.

The setup gives the CAPHound queries in ../queries small, readable results.
See lab/README.md for what each object demonstrates.

Auth: a Microsoft Graph delegated access token for a Global Administrator,
read from a roadtx token file (--token-file) or the GRAPH_TOKEN env var.

Safety: every policy excludes the signed-in admin and each --exclude-user by
user ID, plus the break-glass group that holds them. Grant controls are plain
mfa, block or compliantDevice; no authentication strengths. setup only ever
creates policies in report-only. 'check' reads them back, and 'enable'
switches on one policy at a time. 'dry-run' makes GET calls only and prints
the policy bodies that setup would send.
"""
import argparse
import base64
import json
import os
import secrets
import string
import sys
import time

import requests

GRAPH = "https://graph.microsoft.com/v1.0"
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
AZURE_MGMT_APP_ID = "797f4846-ba00-4fd7-ba43-dac1f8f63013"

ROLE = {
    "Global Administrator": "62e90394-69f5-4237-9190-012177145e10",
    "Security Administrator": "194ae4cb-b126-40b2-bd5b-6091b380977d",
    "Conditional Access Administrator": "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9",
    "User Administrator": "fe930be7-5e62-47db-91af-98c3a49a38b1",
    "Helpdesk Administrator": "729827e3-9c14-49f7-bb1b-9608f156bbb8",
    "Exchange Administrator": "29232cdf-9323-42fd-ade2-1d097af3e4de",
    "Directory Synchronization Accounts": "d29b2b05-8046-44ba-8758-1e26182fcf32",
    "Privileged Authentication Administrator": "7be44c8a-adaf-4e2a-84d6-ab2649e08a13",
}

REQUIRED_SCOPES = {
    "Policy.ReadWrite.ConditionalAccess", "Policy.Read.All", "Application.ReadWrite.All",
    "AppRoleAssignment.ReadWrite.All", "Group.ReadWrite.All", "User.ReadWrite.All",
    "RoleManagement.ReadWrite.Directory",
}

REPORT_ONLY = "enabledForReportingButNotEnforced"


def names(prefix):
    """All display names in one place so setup and teardown agree."""
    return {
        "users": {
            # key: (mailNickname, displayName, purpose)
            "alice": (f"{prefix}alice", "Demo Alice", "member of nested exclusion group (05, 09)"),
            "bob": (f"{prefix}bob", "Demo Bob", "owner of grp-mfa-exclusion (02, 08) and of app-legacy-portal (19)"),
            "carol": (f"{prefix}carol", "Demo Carol", "Helpdesk Administrator (09)"),
            "erin": (f"{prefix}erin", "Demo Erin", "owner of the CA automation app (15-17), member of grp-it-admins (03)"),
            "frank": (f"{prefix}frank", "Demo Frank", "Exchange Administrator, role only in a report-only policy (07); owner of grp-it-admins (03)"),
        },
        "groups": {
            "breakglass": "grp-break-glass",
            "exclusion": "grp-mfa-exclusion",
            "contractors": "grp-contractors",
            "itadmins": "grp-it-admins",
        },
        "apps": {
            "legacy": "app-legacy-portal",
            "ca_automation": "app-ca-automation",
        },
        "location": "LOC Office HQ",
        "policy_prefix": "CA0",
    }


def policies(ids, admin_roles):
    """Desired policies. target is the final state; enable runs one policy at a time.

    Every policy excludes the break-glass group and each GA in ids["excluded_users"]
    by user ID. Grant controls are plain built-in controls only (no authentication
    strengths); check_policy_body() enforces that.
    """
    bg = ids["group:breakglass"]
    ex = ids["group:exclusion"]
    ga = list(ids["excluded_users"])
    sync_role = ROLE["Directory Synchronization Accounts"]
    mfa = {"operator": "OR", "builtInControls": ["mfa"]}
    return [
        {
            "displayName": "CA001 Require MFA for all users",
            "target": "enabled",
            "conditions": {
                "users": {"includeUsers": ["All"], "excludeUsers": ga, "excludeGroups": [bg, ex],
                          "excludeRoles": [sync_role]},
                "applications": {"includeApplications": ["All"], "excludeApplications": [ids["app:legacy:appId"]]},
                "clientAppTypes": ["all"],
            },
            "grantControls": mfa,
        },
        {
            "displayName": "CA002 Require MFA outside trusted network",
            "target": "enabled",
            "conditions": {
                "users": {"includeUsers": ["All"], "excludeUsers": ga, "excludeGroups": [bg, ex],
                          "excludeRoles": [sync_role]},
                "applications": {"includeApplications": ["All"]},
                "locations": {"includeLocations": ["All"], "excludeLocations": [ids["location"]]},
                "clientAppTypes": ["all"],
            },
            "grantControls": mfa,
        },
        {
            "displayName": "CA010 Block legacy authentication",
            "target": "enabled",
            "conditions": {
                "users": {"includeUsers": ["All"], "excludeUsers": ga, "excludeGroups": [bg, ex],
                          "excludeRoles": [sync_role]},
                "applications": {"includeApplications": ["All"]},
                "clientAppTypes": ["exchangeActiveSync", "other"],
            },
            "grantControls": {"operator": "OR", "builtInControls": ["block"]},
        },
        {
            "displayName": "CA020 Require MFA for admins",
            "target": "enabled",
            "conditions": {
                "users": {"includeRoles": admin_roles, "includeGroups": [ids["group:itadmins"]],
                          "excludeUsers": ga, "excludeGroups": [bg]},
                "applications": {"includeApplications": ["All"]},
                "clientAppTypes": ["all"],
            },
            "grantControls": mfa,
        },
        {
            "displayName": "CA021 Require MFA for Exchange admins",
            "target": REPORT_ONLY,
            "conditions": {
                "users": {"includeRoles": [ROLE["Exchange Administrator"]], "excludeUsers": ga,
                          "excludeGroups": [bg]},
                "applications": {"includeApplications": ["All"]},
                "clientAppTypes": ["all"],
            },
            "grantControls": mfa,
        },
        {
            "displayName": "CA030 Require compliant device for admins",
            "target": REPORT_ONLY,
            "conditions": {
                "users": {"includeRoles": admin_roles, "excludeUsers": ga, "excludeGroups": [bg]},
                "applications": {"includeApplications": ["All"]},
                "clientAppTypes": ["all"],
            },
            "grantControls": {"operator": "OR", "builtInControls": ["compliantDevice"]},
        },
        {
            "displayName": "CA040 Require MFA for Azure management",
            "target": "enabled",
            "conditions": {
                "users": {"includeUsers": ["All"], "excludeUsers": ga, "excludeGroups": [bg, ex],
                          "excludeRoles": [sync_role]},
                "applications": {"includeApplications": [AZURE_MGMT_APP_ID]},
                "clientAppTypes": ["all"],
            },
            "grantControls": mfa,
        },
    ]


ALLOWED_GRANTS = {"mfa", "block", "compliantDevice"}


def check_policy_body(pol, ga_ids, bg_id):
    """Return a list of problems: missing GA/break-glass exclusions, auth strengths, other grants."""
    problems = []
    def strengths(o):
        if isinstance(o, dict):
            for k, v in o.items():
                if "@odata" in k:
                    continue
                if "authenticationstrength" in k.lower() and v not in (None, [], {}):
                    yield k
                yield from strengths(v)
        elif isinstance(o, list):
            for v in o:
                yield from strengths(v)
    if list(strengths(pol)):
        problems.append("contains an authentication strength")
    grants = set((pol.get("grantControls") or {}).get("builtInControls") or [])
    if grants - ALLOWED_GRANTS:
        problems.append(f"grant controls outside {sorted(ALLOWED_GRANTS)}: {sorted(grants - ALLOWED_GRANTS)}")
    users = pol["conditions"]["users"]
    for gid in ga_ids:
        if gid not in (users.get("excludeUsers") or []):
            problems.append(f"does not exclude user {gid}")
    if bg_id not in (users.get("excludeGroups") or []):
        problems.append("does not exclude the break-glass group")
    return problems


class Graph:
    def __init__(self, token):
        self.s = requests.Session()
        self.s.headers.update({"Authorization": f"Bearer {token}", "Content-Type": "application/json"})

    def call(self, method, path, body=None, ok=(200, 201, 204), retry_on=(), tries=8):
        url = path if path.startswith("http") else GRAPH + path
        for attempt in range(tries):
            r = self.s.request(method, url, json=body)
            if r.status_code == 429 or r.status_code >= 500 or (r.status_code in retry_on and attempt < tries - 1):
                time.sleep(min(2 ** attempt, 20))
                continue
            return r
        return r

    def get(self, path):
        r = self.call("GET", path)
        if r.status_code == 404:
            return None
        check(r)
        return r.json()

    def find_one(self, collection, display_name):
        q = display_name.replace("'", "''")
        res = self.get(f"{collection}?$filter=displayName eq '{q}'")
        vals = res.get("value", []) if res else []
        if len(vals) > 1:
            sys.exit(f"more than one object named {display_name!r} in {collection}; fix by hand")
        return vals[0] if vals else None


def check(r):
    if r.status_code >= 400:
        sys.exit(f"{r.request.method} {r.url} -> {r.status_code}: {r.text[:500]}")


def jwt_claims(token):
    part = token.split(".")[1]
    part += "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part))


def load_token(path):
    if os.environ.get("GRAPH_TOKEN"):
        return os.environ["GRAPH_TOKEN"]
    if path and os.path.exists(path):
        with open(path) as f:
            return json.load(f)["accessToken"]
    sys.exit("no token: set GRAPH_TOKEN or pass --token-file (roadtx .roadtools_auth format)")


def random_password():
    alphabet = string.ascii_letters + string.digits + "!#%+-_"
    return "Lab-" + "".join(secrets.choice(alphabet) for _ in range(28))


class Manifest:
    def __init__(self, path):
        self.path = path
        self.data = {}
        if os.path.exists(path):
            with open(path) as f:
                self.data = json.load(f)

    def put(self, key, value):
        self.data[key] = value
        self.save()

    def pop(self, key):
        self.data.pop(key, None)
        self.save()

    def save(self):
        with open(self.path, "w") as f:
            json.dump(self.data, f, indent=2, sort_keys=True)


def log(msg):
    print(msg, flush=True)


def add_ref(g, path, object_id):
    """Add a member or owner reference; already-present is fine."""
    body = {"@odata.id": f"{GRAPH}/directoryObjects/{object_id}"}
    for attempt in range(8):
        r = g.call("POST", path, body)
        if r.status_code in (200, 204):
            return True
        if r.status_code == 400 and "already exist" in r.text:
            return False
        if r.status_code not in (400, 404):
            break
        time.sleep(min(2 ** attempt, 20))  # new object not replicated yet
    check(r)


def ensure_user(g, m, key, nick, display, domain):
    upn = f"{nick}@{domain}"
    u = g.get(f"/users/{upn}")
    if not u:
        r = g.call("POST", "/users", {
            "accountEnabled": True, "displayName": display, "mailNickname": nick.replace(".", ""),
            "userPrincipalName": upn,
            "passwordProfile": {"forceChangePasswordNextSignIn": True, "password": random_password()},
        })
        check(r)
        u = r.json()
        log(f"  created user {upn}")
    else:
        log(f"  user {upn} exists")
    m.put(f"user:{key}", {"id": u["id"], "name": upn})
    return u["id"]


def ensure_group(g, m, key, name):
    grp = g.find_one("/groups", name)
    if not grp:
        r = g.call("POST", "/groups", {
            "displayName": name, "mailEnabled": False, "securityEnabled": True,
            "mailNickname": name.replace("-", ""),
            "description": "CAPHound lab demo object",
        })
        check(r)
        grp = r.json()
        log(f"  created group {name}")
    else:
        log(f"  group {name} exists")
    m.put(f"group:{key}", {"id": grp["id"], "name": name})
    return grp["id"]


def ensure_role(g, m, key, principal_id, role_name):
    role_id = ROLE[role_name]
    res = g.get(f"/roleManagement/directory/roleAssignments?$filter=principalId eq '{principal_id}' "
                f"and roleDefinitionId eq '{role_id}'")
    if res and res.get("value"):
        ra = res["value"][0]
        log(f"  role {role_name} already assigned")
    else:
        r = g.call("POST", "/roleManagement/directory/roleAssignments",
                   {"principalId": principal_id, "roleDefinitionId": role_id, "directoryScopeId": "/"},
                   retry_on=(400, 404))
        check(r)
        ra = r.json()
        log(f"  assigned {role_name}")
    m.put(f"role:{key}", {"id": ra["id"], "name": role_name})


def ensure_app(g, m, key, name, owner_id=None, required_access=None):
    app = g.find_one("/applications", name)
    if not app:
        body = {"displayName": name, "signInAudience": "AzureADMyOrg"}
        if required_access:
            body["requiredResourceAccess"] = required_access
        r = g.call("POST", "/applications", body)
        check(r)
        app = r.json()
        log(f"  created app {name}")
    else:
        log(f"  app {name} exists")
    res = g.get(f"/servicePrincipals?$filter=appId eq '{app['appId']}'")
    sp = res["value"][0] if res and res.get("value") else None
    if not sp:
        r = g.call("POST", "/servicePrincipals", {"appId": app["appId"]}, retry_on=(400, 404))
        check(r)
        sp = r.json()
        log(f"  created service principal for {name}")
    m.put(f"app:{key}", {"id": app["id"], "appId": app["appId"], "spId": sp["id"], "name": name})
    if owner_id:
        add_ref(g, f"/applications/{app['id']}/owners/$ref", owner_id)
        add_ref(g, f"/servicePrincipals/{sp['id']}/owners/$ref", owner_id)
    return app, sp


def ensure_location(g, m, name, cidr):
    loc = g.find_one("/identity/conditionalAccess/namedLocations", name)
    body = {
        "@odata.type": "#microsoft.graph.ipNamedLocation", "displayName": name, "isTrusted": True,
        "ipRanges": [{"@odata.type": "#microsoft.graph.iPv4CidrRange", "cidrAddress": cidr}],
    }
    if not loc:
        r = g.call("POST", "/identity/conditionalAccess/namedLocations", body)
        check(r)
        loc = r.json()
        log(f"  created named location {name} ({cidr})")
    else:
        check(g.call("PATCH", f"/identity/conditionalAccess/namedLocations/{loc['id']}", body))
        log(f"  named location {name} exists, updated")
    m.put("location", {"id": loc["id"], "name": name})
    return loc["id"]


def policy_body(pol):
    return {k: v for k, v in pol.items() if k != "target"}


def ensure_policy(g, m, pol, ga_ids, bg_id):
    """Create a policy in report-only, or update an existing one without changing its state."""
    problems = check_policy_body(policy_body(pol), ga_ids, bg_id)
    if problems:
        sys.exit(f"refusing to write {pol['displayName']}: {problems}")
    body = policy_body(pol)
    existing = g.find_one("/identity/conditionalAccess/policies", pol["displayName"])
    if existing:
        check(g.call("PATCH", f"/identity/conditionalAccess/policies/{existing['id']}", body))
        pid = existing["id"]
        log(f"  updated policy {pol['displayName']} (state left at {existing['state']})")
    else:
        body["state"] = REPORT_ONLY
        r = g.call("POST", "/identity/conditionalAccess/policies", body, retry_on=(400,))
        check(r)
        pid = r.json()["id"]
        log(f"  created policy {pol['displayName']} (report-only)")
    m.put(f"policy:{pol['displayName']}", {"id": pid, "name": pol["displayName"]})
    return pid


ADMIN_ROLES = [ROLE[r] for r in ("Global Administrator", "Security Administrator",
                                  "Conditional Access Administrator", "User Administrator",
                                  "Helpdesk Administrator")]


def resolve_excluded_users(g, me, upns):
    """The signed-in admin plus each --exclude-user, as {id: upn}. GET only."""
    out = {me["id"]: me["userPrincipalName"]}
    for upn in upns:
        u = g.get(f"/users/{upn}?$select=id,userPrincipalName")
        if not u:
            sys.exit(f"--exclude-user {upn} not found")
        out[u["id"]] = u["userPrincipalName"]
    return out


def ensure_legacy_chain(g, m, n, bob_id):
    """app-legacy-portal, owned by demo.bob, with its service principal holding Privileged
    Authentication Administrator. That role can reset any user's password, Global
    Administrators included, so demo.bob gets a path to tier zero (query 19)."""
    legacy, sp = ensure_app(g, m, "legacy", n["apps"]["legacy"], owner_id=bob_id)
    ensure_role(g, m, "legacy", sp["id"], "Privileged Authentication Administrator")
    return legacy


def setup(g, args, m, me, domain):
    """Create or update everything. Policies are only ever created in report-only."""
    n = names(args.prefix)
    ga = resolve_excluded_users(g, me, args.exclude_user)
    ids = {"excluded_users": list(ga)}

    log("break-glass group")
    bg = ensure_group(g, m, "breakglass", n["groups"]["breakglass"])
    ids["group:breakglass"] = bg
    for oid in ga:
        add_ref(g, f"/groups/{bg}/members/$ref", oid)

    log("users")
    uid = {k: ensure_user(g, m, k, nick, disp, domain) for k, (nick, disp, _) in n["users"].items()}

    log("groups")
    ex = ensure_group(g, m, "exclusion", n["groups"]["exclusion"])
    con = ensure_group(g, m, "contractors", n["groups"]["contractors"])
    ids["group:exclusion"] = ex
    add_ref(g, f"/groups/{con}/members/$ref", uid["alice"])
    add_ref(g, f"/groups/{ex}/members/$ref", con)
    add_ref(g, f"/groups/{ex}/owners/$ref", uid["bob"])
    ita = ensure_group(g, m, "itadmins", n["groups"]["itadmins"])
    ids["group:itadmins"] = ita
    add_ref(g, f"/groups/{ita}/members/$ref", uid["erin"])
    add_ref(g, f"/groups/{ita}/owners/$ref", uid["frank"])
    if args.synced_user:
        su = g.get(f"/users/{args.synced_user}")
        if su:
            add_ref(g, f"/groups/{ex}/members/$ref", su["id"])
            m.put("synced_member", {"id": su["id"], "name": args.synced_user})
            log(f"  added synced user {args.synced_user} to {n['groups']['exclusion']}")
        else:
            log(f"  WARNING synced user {args.synced_user} not in Entra yet; run the AD script and a sync, then rerun")

    log("roles")
    ensure_role(g, m, "carol", uid["carol"], "Helpdesk Administrator")
    ensure_role(g, m, "frank", uid["frank"], "Exchange Administrator")

    log("apps")
    legacy = ensure_legacy_chain(g, m, n, uid["bob"])
    ids["app:legacy:appId"] = legacy["appId"]
    graph_sp = g.get(f"/servicePrincipals(appId='{GRAPH_APP_ID}')")
    roles_by_value = {r["value"]: r["id"] for r in graph_sp["appRoles"]}
    wanted = [roles_by_value["Policy.ReadWrite.ConditionalAccess"], roles_by_value["Policy.Read.All"]]
    rra = [{"resourceAppId": GRAPH_APP_ID, "resourceAccess": [{"id": i, "type": "Role"} for i in wanted]}]
    _, ca_sp = ensure_app(g, m, "ca_automation", n["apps"]["ca_automation"], owner_id=uid["erin"],
                          required_access=rra)
    have = g.get(f"/servicePrincipals/{ca_sp['id']}/appRoleAssignments")
    have_ids = {a["appRoleId"] for a in have.get("value", [])}
    for role_id in wanted:
        if role_id in have_ids:
            continue
        r = g.call("POST", f"/servicePrincipals/{graph_sp['id']}/appRoleAssignedTo",
                   {"principalId": ca_sp["id"], "resourceId": graph_sp["id"], "appRoleId": role_id},
                   retry_on=(400, 404))
        check(r)
        log(f"  granted Graph app role {role_id} (admin consent)")

    log("named location")
    ids["location"] = ensure_location(g, m, n["location"], args.trusted_cidr)

    log("policies (report-only)")
    for p in policies(ids, ADMIN_ROLES):
        ensure_policy(g, m, p, list(ga), bg)
    log("done. Run 'check', then 'enable --policy <name>' one policy at a time.")


def check_mode(g, args, me):
    """Read back every policy and the break-glass group. Exit 1 on any problem. GET only."""
    n = names(args.prefix)
    ga = resolve_excluded_users(g, me, args.exclude_user)
    bg = g.find_one("/groups", n["groups"]["breakglass"])
    if not bg:
        sys.exit("break-glass group missing")
    members = {o["id"] for o in g.get(f"/groups/{bg['id']}/members?$select=id").get("value", [])}
    bad = 0
    for oid, upn in ga.items():
        ok = oid in members
        bad += not ok
        log(f"break-glass member {upn}: {'ok' if ok else 'MISSING'}")
    for name in POLICY_NAMES:
        p = g.find_one("/identity/conditionalAccess/policies", name)
        if not p:
            log(f"{name}: missing")
            bad += 1
            continue
        problems = check_policy_body(p, list(ga), bg["id"])
        bad += bool(problems)
        log(f"{name}: state={p['state']} grants={p['grantControls']} "
            f"{'ok' if not problems else 'PROBLEMS ' + '; '.join(problems)}")
    if bad:
        sys.exit(f"{bad} problem(s)")
    log("all checks passed")


def set_state(g, args, me, state):
    """Set one policy's state, after re-checking its exclusions."""
    if not args.policy:
        sys.exit("--policy is required")
    if state == "enabled" and TARGETS.get(args.policy) != "enabled":
        sys.exit(f"{args.policy} is meant to stay report-only")
    n = names(args.prefix)
    ga = resolve_excluded_users(g, me, args.exclude_user)
    bg = g.find_one("/groups", n["groups"]["breakglass"])
    p = g.find_one("/identity/conditionalAccess/policies", args.policy)
    if not p or not bg:
        sys.exit("policy or break-glass group missing")
    problems = check_policy_body(p, list(ga), bg["id"])
    if problems and state == "enabled":
        sys.exit(f"not enabling {args.policy}: {problems}")
    check(g.call("PATCH", f"/identity/conditionalAccess/policies/{p['id']}", {"state": state}))
    log(f"{args.policy}: {p['state']} -> {state}")


def dry_run(g, args, me, domain):
    """Print the policy bodies setup would send. GET calls only; unknown IDs become placeholders."""
    n = names(args.prefix)
    ga = resolve_excluded_users(g, me, args.exclude_user)

    unreadable = []

    def existing(collection, name, field="id"):
        q = name.replace("'", "''")
        r = g.call("GET", f"{collection}?$filter=displayName eq '{q}'")
        if r.status_code == 403:
            unreadable.append(collection)
            return f"<new id: {name}; token cannot read {collection}>"
        check(r)
        vals = r.json().get("value", [])
        return vals[0][field] if vals else f"<new id: {name}>"

    ids = {
        "excluded_users": list(ga),
        "group:breakglass": existing("/groups", n["groups"]["breakglass"]),
        "group:exclusion": existing("/groups", n["groups"]["exclusion"]),
        "group:itadmins": existing("/groups", n["groups"]["itadmins"]),
        "app:legacy:appId": existing("/applications", n["apps"]["legacy"], "appId"),
        "location": existing("/identity/conditionalAccess/namedLocations", n["location"]),
    }
    out = []
    for p in policies(ids, ADMIN_ROLES):
        body = policy_body(p)
        body["state"] = REPORT_ONLY
        problems = check_policy_body(body, list(ga), ids["group:breakglass"])
        out.append({"create_state": REPORT_ONLY, "target_state": p["target"], "checks": problems or "ok",
                    "body": body})
    result = {
        "excluded_users": ga,
        "ids": {k: v for k, v in ids.items() if k != "excluded_users"},
        "role_names": {v: k for k, v in ROLE.items()},
        "app_names": {AZURE_MGMT_APP_ID: "Windows Azure Service Management API"},
        "token_scopes": sorted(set(jwt_claims(g.s.headers["Authorization"].split()[1]).get("scp", "").split())),
        "token_missing_scopes_for_setup": sorted(REQUIRED_SCOPES - set(
            jwt_claims(g.s.headers["Authorization"].split()[1]).get("scp", "").split())),
        "unreadable_collections": sorted(set(unreadable)),
        "policies": out,
        "other_objects": {
            "users": {f"{nick}@{domain}": purpose for nick, _, purpose in n["users"].values()},
            "groups": n["groups"],
            "apps": n["apps"],
            "named_location": {"name": n["location"], "cidr": args.trusted_cidr, "trusted": True},
            "role_assignments": {f"{n['users']['carol'][0]}": "Helpdesk Administrator",
                                 f"{n['users']['frank'][0]}": "Exchange Administrator",
                                 n["apps"]["legacy"]: "Privileged Authentication Administrator"},
            "app_owners": {n["apps"]["legacy"]: n["users"]["bob"][0],
                           n["apps"]["ca_automation"]: n["users"]["erin"][0]},
            "app_permissions": {n["apps"]["ca_automation"]: ["Policy.ReadWrite.ConditionalAccess (application)",
                                                            "Policy.Read.All (application)"]},
            "synced_user_to_exclusion_group": args.synced_user,
        },
    }
    text = json.dumps(result, indent=2)
    if args.out:
        with open(args.out, "w") as f:
            f.write(text + "\n")
        log(f"wrote {args.out}")
    else:
        print(text)


def teardown(g, args, m):
    n = names(args.prefix)
    deleted = []

    def delete(path, key, label):
        r = g.call("DELETE", path)
        if r.status_code in (204, 404):
            log(f"  deleted {label}" if r.status_code == 204 else f"  {label} already gone")
            m.pop(key)
            if r.status_code == 204:
                deleted.append(path.rsplit("/", 1)[-1])
        else:
            check(r)

    def lookup(key, collection, name):
        if key in m.data:
            return m.data[key]["id"]
        obj = g.find_one(collection, name)
        return obj["id"] if obj else None

    log("policies")
    pol_names = [k.split(":", 1)[1] for k in list(m.data) if k.startswith("policy:")]
    for name in pol_names + [p for p in POLICY_NAMES if p not in pol_names]:
        pid = lookup(f"policy:{name}", "/identity/conditionalAccess/policies", name)
        if pid:
            delete(f"/identity/conditionalAccess/policies/{pid}", f"policy:{name}", name)
    log("named location")
    lid = lookup("location", "/identity/conditionalAccess/namedLocations", n["location"])
    if lid:
        delete(f"/identity/conditionalAccess/namedLocations/{lid}", "location", n["location"])
    log("apps")
    for key, name in n["apps"].items():
        aid = lookup(f"app:{key}", "/applications", name)
        if aid:
            delete(f"/applications/{aid}", f"app:{key}", name)
    log("role assignments (removed with the users, listed for the record)")
    for key in [k for k in list(m.data) if k.startswith("role:")]:
        delete(f"/roleManagement/directory/roleAssignments/{m.data[key]['id']}", key, m.data[key]["name"])
    log("users")
    for key, (nick, _, _) in n["users"].items():
        upn = f"{nick}@{args.domain}" if args.domain else None
        oid = m.data.get(f"user:{key}", {}).get("id")
        if not oid and upn:
            u = g.get(f"/users/{upn}")
            oid = u["id"] if u else None
        if oid:
            delete(f"/users/{oid}", f"user:{key}", nick)
    log("groups")
    for key, name in n["groups"].items():
        gid = lookup(f"group:{key}", "/groups", name)
        if gid:
            delete(f"/groups/{gid}", f"group:{key}", name)
    m.pop("synced_member")
    if args.purge:
        log("purge from deleted items")
        for oid in deleted:
            r = g.call("DELETE", f"/directory/deletedItems/{oid}")
            if r.status_code in (204, 404):
                log(f"  purged {oid}")


_PLACEHOLDER_IDS = {"excluded_users": [], "group:breakglass": "", "group:exclusion": "", "group:itadmins": "",
                    "app:legacy:appId": "", "location": ""}
TARGETS = {p["displayName"]: p["target"] for p in policies(_PLACEHOLDER_IDS, [])}
POLICY_NAMES = list(TARGETS)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["dry-run", "setup", "check", "enable", "disable", "teardown"])
    ap.add_argument("--tenant", required=True, help="tenant domain or ID; the token must belong to it")
    ap.add_argument("--admin-upn", required=True, help="UPN of the signed-in admin; must match the token")
    ap.add_argument("--token-file", default=".roadtools_auth", help="roadtx token file (ignored if GRAPH_TOKEN is set)")
    ap.add_argument("--domain", help="UPN suffix for demo users (default: the tenant's initial domain)")
    ap.add_argument("--prefix", default="demo.", help="demo user name prefix (default: demo.)")
    ap.add_argument("--trusted-cidr", default="203.0.113.0/24", help="IP range for the trusted named location")
    ap.add_argument("--exclude-user", action="append", default=[], metavar="UPN",
                    help="another admin to exclude by user ID from every policy and add to the break-glass "
                         "group (repeat). The signed-in admin is always excluded.")
    ap.add_argument("--synced-user", help="UPN of the AD-synced user to put in the MFA exclusion group (query 10)")
    ap.add_argument("--policy", help="enable/disable: the policy display name")
    ap.add_argument("--out", help="dry-run: write the JSON here instead of stdout")
    ap.add_argument("--manifest", default="caphound-lab-manifest.json", help="where to record created object IDs")
    ap.add_argument("--purge", action="store_true", help="teardown: also remove deleted objects from the recycle bin")
    args = ap.parse_args()

    token = load_token(args.token_file)
    claims = jwt_claims(token)
    if claims.get("aud") not in ("https://graph.microsoft.com", GRAPH_APP_ID):
        sys.exit(f"token audience is {claims.get('aud')}, need Microsoft Graph")
    scopes = set(claims.get("scp", "").split())
    missing = REQUIRED_SCOPES - scopes
    if missing and args.mode not in ("dry-run", "check"):
        if "Directory.AccessAsUser.All" not in scopes:
            sys.exit(f"token lacks scopes: {sorted(missing)}")
        log(f"warning: token lacks {sorted(missing)}; some calls may fail")

    g = Graph(token)
    org = g.get("/organization")["value"][0]
    domains = [d["name"].lower() for d in org["verifiedDomains"]]
    if args.tenant.lower() not in domains and args.tenant.lower() != org["id"]:
        sys.exit(f"token tenant {org['id']} does not match --tenant {args.tenant}")
    me = g.get("/me")
    if me["userPrincipalName"].lower() != args.admin_upn.lower():
        sys.exit(f"token user {me['userPrincipalName']} does not match --admin-upn {args.admin_upn}")
    if not args.domain:
        args.domain = next(d["name"] for d in org["verifiedDomains"] if d.get("isInitial"))

    if args.mode == "dry-run":
        dry_run(g, args, me, args.domain)
        return
    if args.mode == "check":
        check_mode(g, args, me)
        return
    if args.mode in ("enable", "disable"):
        set_state(g, args, me, "enabled" if args.mode == "enable" else REPORT_ONLY)
        return
    m = Manifest(args.manifest)
    if args.mode == "setup":
        setup(g, args, m, me, args.domain)
    else:
        teardown(g, args, m)
    log(f"manifest: {os.path.abspath(args.manifest)}")


if __name__ == "__main__":
    main()
