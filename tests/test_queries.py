import json
import re
import zipfile
from pathlib import Path

from caphound.capslock_adapter import load_tenant
from caphound.cli import main
from caphound.opengraph import EDGE, build_graph
from caphound.queries import QUERY_DIR, parse_query

# Kinds the exporter can write. CACanModify and CAEgressesFrom are not in EDGE.
CA_KINDS = set(EDGE.values()) | {"CACanModify", "CAEgressesFrom", "CAPolicy", "CANamedLocation"}
# Properties that BloodHound sets itself.
BLOODHOUND_PROPERTIES = {"system_tags"}


def test_parse_query_splits_comment_header(tmp_path):
    f = tmp_path / "07-contoso-gaps.cypher"
    f.write_text("// First line.\n// Second line.\nMATCH (n:CAPolicy)\nRETURN n\n")
    assert parse_query(str(f)) == {
        "name": "CAPHound 07 contoso gaps",
        "query": "MATCH (n:CAPolicy)\nRETURN n",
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
        assert q["query"] and not q["query"].startswith("//")
        assert q["name"].startswith("CAPHound ")
    assert f"{len(cypher)} queries" in capsys.readouterr().out


def test_missing_query_dir_fails(tmp_path, capsys):
    assert main(["queries", "--dir", str(tmp_path / "nope"), "-o", str(tmp_path / "q.zip")]) == 1
    assert "not found" in capsys.readouterr().err


def _query_bodies():
    for path in sorted(Path(QUERY_DIR).glob("*.cypher")):
        yield path.name, parse_query(str(path))["query"]


def test_queries_name_only_kinds_the_exporter_writes():
    # A typo in a kind is a runtime error in BloodHound ("unable to map kinds").
    seen = set()
    for name, body in _query_bodies():
        kinds = set(re.findall(r"\bCA[A-Z][A-Za-z]*\b", body))
        assert kinds, f"{name} names no CA kind"
        assert kinds <= CA_KINDS, f"{name}: unknown kinds {sorted(kinds - CA_KINDS)}"
        seen |= kinds
    assert {"CAPolicy", "CAExcludedFrom", "CACanModify", "CAEgressesFrom"} <= seen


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


def test_kind_check_catches_a_typo():
    assert not set(re.findall(r"\bCA[A-Z][A-Za-z]*\b", "MATCH (x)-[:CAExcludedFrm]->(p:CAPolicy)")) <= CA_KINDS
