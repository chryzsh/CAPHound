"""caphound export --db roadrecon.db [--egress hosts.csv] -o caphound.json
caphound icons --url http://bloodhound:8080 --token-id ID --token-key KEY
caphound queries -o caphound-queries.zip"""
import argparse
import json
import os
import sys
import urllib.error

from sqlalchemy.exc import DatabaseError

from caphound.loader import load_tenant
from caphound.egress import load_egress
from caphound.icons import COLOR, Client, apply_icons
from caphound.opengraph import build_graph, count_unresolved_principals
from caphound.queries import QUERY_DIR, build_bundle


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="caphound")
    sub = parser.add_subparsers(dest="command", required=True)
    exp = sub.add_parser("export", help="Write CA policies as BloodHound OpenGraph JSON")
    exp.add_argument("--db", default="roadrecon.db", help="roadrecon database (default: roadrecon.db)")
    exp.add_argument("--egress", help="CSV with header computer,ip for computers you control")
    exp.add_argument("--owned-location", action="append", metavar="NAME_OR_ID", dest="owned_location",
                     help="named location the attacker controls (name or ID); repeatable. Used when "
                          "deciding MFA coverage: a policy that excludes an owned location is avoidable.")
    exp.add_argument("-o", "--output", default="caphound.json", help="output file (default: caphound.json)")
    ico = sub.add_parser("icons", help="Set BloodHound CE icons for the CAPHound node kinds")
    ico.add_argument("--url", required=True, help="BloodHound base URL, for example http://127.0.0.1:8080")
    ico.add_argument("--token-id", default=os.environ.get("BH_TOKEN_ID"), help="API token ID (or BH_TOKEN_ID)")
    ico.add_argument("--token-key", default=os.environ.get("BH_TOKEN_KEY"), help="API token key (or BH_TOKEN_KEY)")
    ico.add_argument("--jwt", default=os.environ.get("BH_JWT"), help="session JWT instead of an API token (or BH_JWT)")
    ico.add_argument("--color", default=COLOR, help=f"icon color (default: {COLOR})")
    qry = sub.add_parser("queries", help="Bundle the .cypher queries as a BloodHound CE saved-query import ZIP")
    qry.add_argument("--dir", default=QUERY_DIR, help="folder with .cypher files (default: the repo queries/ folder)")
    qry.add_argument("-o", "--output", default="caphound-queries.zip",
                     help="output ZIP (default: caphound-queries.zip)")
    args = parser.parse_args(argv)

    run = {"icons": _icons, "queries": _queries, "export": _export}[args.command]
    try:
        return run(args)
    except urllib.error.URLError as err:
        print(f"[!] cannot reach {args.url}: {err.reason}", file=sys.stderr)
    except DatabaseError as err:
        print(f"[!] cannot read {args.db} as a roadrecon database: {err.orig}", file=sys.stderr)
    except OSError as err:
        print(f"[!] {err}", file=sys.stderr)
    return 1


def _export(args) -> int:
    if not os.path.isfile(args.db):
        print(f"[!] database not found: {args.db}", file=sys.stderr)
        return 1
    tenant = load_tenant(args.db)
    if not tenant.tenant_id:
        # AZRole node IDs are <template ID>@<tenant ID>, so they need the tenant ID.
        print(f"[!] no tenant ID in {args.db} (the TenantDetails table is empty). "
              "Run roadrecon gather again.", file=sys.stderr)
        return 1
    try:
        egress = load_egress(args.egress) if args.egress else []
    except ValueError as err:
        print(f"[!] {err}", file=sys.stderr)
        return 1
    graph = build_graph(tenant, egress, args.owned_location)
    unresolved = count_unresolved_principals(graph)
    if unresolved:
        print(f"[!] {unresolved} policy references to users, groups, roles or service principals "
              "not found in roadrecon (deleted objects?). No edges written for them; see the "
              "unresolved_* properties on CAPolicy nodes.", file=sys.stderr)
    policies = sum("CAPolicy" in n["kinds"] for n in graph["graph"]["nodes"])
    with open(args.output, "w") as fh:
        json.dump(graph, fh, indent=2)
    print(f"[+] {len(graph['graph']['nodes'])} nodes, {len(graph['graph']['edges'])} edges "
          f"from {policies} policies -> {args.output}")
    modify = [e for e in graph["graph"]["edges"] if e["kind"] == "CACanModify"]
    if modify:
        writers = {e["start"]["value"] for e in modify}
        print(f"[+] {len(modify)} CACanModify edges from {len(writers)} roles and service principals")
    nomfa = [e for e in graph["graph"]["edges"] if e["kind"] == "CANoMFA"]
    if nomfa:
        users = {e["start"]["value"] for e in nomfa}
        print(f"[+] {len(nomfa)} CANoMFA edges: {len(users)} users reach some scope without enforced MFA")
    return 0


def _icons(args) -> int:
    if not args.jwt and not (args.token_id and args.token_key):
        print("[!] give --token-id and --token-key, or --jwt", file=sys.stderr)
        return 1
    try:
        client = Client(args.url, args.token_id, args.token_key, args.jwt)
    except ValueError as err:
        print(f"[!] {err}", file=sys.stderr)
        return 1
    return 1 if apply_icons(client, color=args.color) else 0


def _queries(args) -> int:
    if not os.path.isdir(args.dir):
        print(f"[!] query folder not found: {args.dir}", file=sys.stderr)
        return 1
    count = build_bundle(args.dir, args.output)
    print(f"[+] {count} queries -> {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
