import json

from caphound.cli import main
from tests.conftest import build_db


def test_export_with_egress(roadrecon_db, tmp_path, capsys):
    egress = tmp_path / "egress.csv"
    egress.write_text("computer,ip\nsrv01.corp.local,203.0.113.5\nsrv02.corp.local,not-an-ip\n,192.0.2.4\n")
    out = tmp_path / "out.json"
    assert main(["export", "--db", roadrecon_db, "--egress", str(egress), "-o", str(out)]) == 0
    g = json.loads(out.read_text())
    assert [e["kind"] for e in g["graph"]["edges"]].count("CAEgressesFrom") == 1
    err = capsys.readouterr().err
    assert err.count("[!]") == 3
    assert "1 policy references" in err
    assert "not-an-ip" in err


def test_missing_db_fails_cleanly(tmp_path, capsys):
    assert main(["export", "--db", str(tmp_path / "nope.db"), "-o", str(tmp_path / "o.json")]) == 1
    assert "not found" in capsys.readouterr().err


def test_egress_with_bom_is_read(roadrecon_db, tmp_path, capsys):
    egress = tmp_path / "egress.csv"
    egress.write_text("computer,ip\nsrv01.corp.local,203.0.113.5\n", encoding="utf-8-sig")
    out = tmp_path / "out.json"
    assert main(["export", "--db", roadrecon_db, "--egress", str(egress), "-o", str(out)]) == 0
    g = json.loads(out.read_text())
    assert [e["kind"] for e in g["graph"]["edges"]].count("CAEgressesFrom") == 1
    assert "row skipped" not in capsys.readouterr().err


def test_egress_with_bad_header_fails_cleanly(roadrecon_db, tmp_path, capsys):
    egress = tmp_path / "egress.csv"
    egress.write_text("host,address\nsrv01.corp.local,203.0.113.5\n")
    out = tmp_path / "out.json"
    assert main(["export", "--db", roadrecon_db, "--egress", str(egress), "-o", str(out)]) == 1
    assert "header must be computer,ip" in capsys.readouterr().err
    assert not out.exists()


def test_db_without_tenant_id_fails_cleanly(tmp_path, capsys):
    db = build_db(tmp_path, with_tenant=False)
    out = tmp_path / "out.json"
    assert main(["export", "--db", db, "-o", str(out)]) == 1
    assert "no tenant ID" in capsys.readouterr().err
    assert not out.exists()


def test_file_that_is_not_a_database_fails_cleanly(tmp_path, capsys):
    empty = tmp_path / "empty.db"
    empty.write_bytes(b"")
    text = tmp_path / "text.db"
    text.write_text("this is not a database")
    for db in (empty, text):
        assert main(["export", "--db", str(db), "-o", str(tmp_path / "o.json")]) == 1
        err = capsys.readouterr().err
        assert err.count("\n") == 1 and "cannot read" in err and "SELECT" not in err


def test_missing_egress_file_fails_cleanly(roadrecon_db, tmp_path, capsys):
    out = tmp_path / "out.json"
    assert main(["export", "--db", roadrecon_db, "--egress", str(tmp_path / "nope.csv"), "-o", str(out)]) == 1
    err = capsys.readouterr().err
    assert "nope.csv" in err and "Traceback" not in err
