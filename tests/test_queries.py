import json
import zipfile
from pathlib import Path

from caphound.cli import main
from caphound.queries import QUERY_DIR, parse_query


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
