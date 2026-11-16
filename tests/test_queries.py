import json
import re
import zipfile
from pathlib import Path

from caphound.loader import load_tenant
from caphound.cli import main
from caphound.opengraph import EDGE, build_graph
from caphound.queries import QUERY_DIR, parse_query

# Kinds the exporter can write. CACanModify, CAEgressesFrom and CANoMFA are not in EDGE.
CA_KINDS = set(EDGE.values()) | {"CACanModify", "CAEgressesFrom", "CANoMFA",
                                 "CAPolicy", "CANamedLocation", "CAMFAScope"}
# Properties that BloodHound or AzureHound set, not CAPHound.
BLOODHOUND_PROPERTIES = {"system_tags", "tenantid", "templateid", "isassignabletorole"}

# Entra role template IDs for roles that can add group members. Copied from BloodHound
# packages/go/analysis/azure/post.go (AddMemberAllGroupsTargetRoles and
# AddMemberGroupNotRoleAssignableTargetRoles) at commit 4c2330396d2b.
ADD_MEMBER_ROLES_ANY_GROUP = [
    "62e90394-69f5-4237-9190-012177145e10",  # Global Administrator
    "e8611ab8-c189-46e8-94e1-60213ab1f814",  # Privileged Role Administrator
]
ADD_MEMBER_ROLES_NOT_ROLE_ASSIGNABLE = [
    "fdd7a751-b60b-444a-984c-02652fe8fa1c",  # Groups Administrator
    "9360feb5-f418-4baa-8175-e2a00bac4301",  # Directory Writers
    "45d8d3c5-c802-45c6-b32a-1d70b5e1e86e",  # Identity Governance Administrator
    "fe930be7-5e62-47db-91af-98c3a49a38b1",  # User Administrator
    "3a2c62db-5318-420d-8d74-23affee5d9d5",  # Intune Administrator
    "b5a8dcf3-09d5-43a9-a639-8e29ef291470",  # Knowledge Administrator
    "744ec460-397e-42ad-a462-8b3f9747a02c",  # Knowledge Manager
]


def test_parse_query_keeps_comment_header_in_query(tmp_path):
    # The query keeps the comment header so the docs show in the Cypher editor;
    # the description still holds the joined comment. BloodHound CE's parser
    # accepts leading // comment lines.
    f = tmp_path / "07-contoso-gaps.cypher"
    text = "// First line.\n// Second line.\nMATCH (n:CAPolicy)\nRETURN n\n"
    f.write_text(text)
    assert parse_query(str(f)) == {
        "name": "CAPHound 07 contoso gaps",
        "query": "// First line.\n// Second line.\nMATCH (n:CAPolicy)\nRETURN n",
        "description": "First line. Second line.",
    }


def test_bundle_has_one_json_per_query(tmp_path, capsys):
    out = tmp_path / "q.zip"
    assert main(["queries", "-o", str(out)]) == 0
    with zipfile.ZipFile(out) as zf:
        names = zf.namelist()
        saved = [json.loads(zf.read(n)) for n in names]
    cypher = sorted(p.name for p in Path(QUERY_DIR).glob("*.cypher"))
    assert names == [c.replace(".cypher", ".json") for c in cypher]
    for q in saved:
        assert set(q) == {"name", "query", "description"}
        # The query keeps its comment header: every .cypher starts with //.
        assert q["query"].startswith("//")
        assert "RETURN" in q["query"].upper()
        assert q["name"].startswith("CAPHound ")
    assert f"{len(cypher)} queries" in capsys.readouterr().out


def test_missing_query_dir_fails(tmp_path, capsys):
    assert main(["queries", "--dir", str(tmp_path / "nope"), "-o", str(tmp_path / "q.zip")]) == 1
    assert "not found" in capsys.readouterr().err


def _query_bodies():
    # The saved query keeps its // comment header, but these checks are about the
    # executable Cypher, so strip comment lines before scanning for kinds etc.
    for path in sorted(Path(QUERY_DIR).glob("*.cypher")):
        body = parse_query(str(path))["query"]
        code = "\n".join(ln for ln in body.splitlines() if not ln.lstrip().startswith("//"))
        yield path.name, code


def test_queries_name_only_kinds_the_exporter_writes():
    # A typo in a kind is a runtime error in BloodHound ("unable to map kinds").
    seen = set()
    for name, body in _query_bodies():
        kinds = set(re.findall(r"\bCA[A-Z][A-Za-z]*\b", body))
        assert kinds, f"{name} names no CA kind"
        assert kinds <= CA_KINDS, f"{name}: unknown kinds {sorted(kinds - CA_KINDS)}"
        seen |= kinds
    assert {"CAPolicy", "CAExcludedFrom", "CACanModify", "CAEgressesFrom",
            "CANoMFA", "CAMFAScope"} <= seen


def test_queries_filter_only_on_exported_properties(roadrecon_db):
    graph = build_graph(load_tenant(roadrecon_db), [("srv01.corp.local", "198.51.100.7")])
    exported = {key for node in graph["graph"]["nodes"] for key in node["properties"]}
    assert {"state", "requires_mfa", "special_values", "trusted"} <= exported
    for name, body in _query_bodies():
        used = set(re.findall(r"\b[a-z]\w*\.([a-z_]+)\b", body))
        for inline in re.findall(r"\{([^}]*)\}", body):
            used |= set(re.findall(r"(\w+)\s*:", inline))
        unknown = used - exported - BLOODHOUND_PROPERTIES
        assert not unknown, f"{name}: properties not exported: {sorted(unknown)}"


def test_group_control_queries_use_the_bloodhound_role_lists():
    # Queries 02 and 03 add PIM eligible role holders. Both must carry the same two role lists,
    # and only the second list may depend on the group not being role-assignable.
    bodies = dict(_query_bodies())
    for name in ("02-control-of-excluded-groups.cypher", "03-control-of-included-groups.cypher"):
        body = bodies[name]
        assert "AZRoleEligible" in body, name
        lists = [re.findall(r"'([0-9a-f-]{36})'", m) for m in re.findall(r"templateid IN \[([^\]]*)\]", body)]
        assert lists == [ADD_MEMBER_ROLES_ANY_GROUP, ADD_MEMBER_ROLES_NOT_ROLE_ASSIGNABLE], name
        any_group, not_role_assignable = body.split("OR (")[1:]
        assert "isassignabletorole" not in any_group, name
        assert "coalesce(g.isassignabletorole, false) = false" in not_role_assignable, name
        assert body.count("x.tenantid = g.tenantid") == 2, name
        assert "NOT coalesce(c.system_tags, '') CONTAINS 'admin_tier_0'" in body, name


def test_queries_01_and_12_split_principals_and_locations():
    # Query 01 lists the excluded principals and query 12 every excluded named location, so the
    # two do not overlap. An explicit location exclusion skips the policy whether the location
    # is trusted or not, so query 12 must not filter on the trusted property.
    bodies = dict(_query_bodies())
    q01 = bodies["01-exclusions-from-enforced-mfa.cypher"]
    q12 = bodies["12-location-exclusions.cypher"]
    assert re.findall(r"\bCA[A-Z][A-Za-z]*\b", q01) == ["CAPolicy", "CAExcludedFrom"]
    assert re.findall(r"\bCA[A-Z][A-Za-z]*\b", q12) == ["CAPolicy", "CALocationExcludedFrom"]
    assert "trusted" not in q12
    for body in (q01, q12):
        assert "pol.state = 'on' AND pol.requires_mfa = true" in body


def test_no_query_uses_union():
    # BloodHound CE rejects UNION ("oC_Union rule is not supported").
    for name, body in _query_bodies():
        assert not re.search(r"\bUNION\b", body, re.IGNORECASE), name


def test_kind_check_catches_a_typo():
    assert not set(re.findall(r"\bCA[A-Z][A-Za-z]*\b", "MATCH (x)-[:CAExcludedFrm]->(p:CAPolicy)")) <= CA_KINDS
