import json

import caphound.cli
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


class FakeBloodHound:
    """Answers the datapipe status calls in order and records every request."""

    def __init__(self, clear_status, analyses):
        self.clear_status, self.analyses, self.calls = clear_status, list(analyses), []

    def request(self, method, path, payload=None):
        self.calls.append((method, path, payload))
        if path == "/api/v2/datapipe/status":
            state, done = self.analyses.pop(0) if len(self.analyses) > 1 else self.analyses[0]
            return 200, {"data": {"status": state, "last_complete_analysis_at": done}}
        return self.clear_status, None if self.clear_status == 204 else {"errors": [{"message": "forbidden"}]}


def _run_clear(monkeypatch, fake, *extra):
    monkeypatch.setattr(caphound.cli, "Client", lambda *args: fake)
    monkeypatch.setattr(caphound.cli.time, "sleep", lambda seconds: None)
    return main(["clear", "--url", "http://127.0.0.1:8080", "--token-id", "tid", "--token-key", "key", *extra])


def test_clear_deletes_only_the_caphound_edge_kinds(monkeypatch, capsys):
    fake = FakeBloodHound(204, [("idle", "T1"), ("purging", "T1"), ("analyzing", "T1"), ("analyzing", "T2"),
                                ("idle", "T2")])
    assert _run_clear(monkeypatch, fake) == 0
    posts = [(path, payload) for method, path, payload in fake.calls if method == "POST"]
    assert posts == [("/api/v2/clear-database", {"deleteRelationships": [
        "CAIncludedIn", "CAExcludedFrom", "CAAppIncludedIn", "CAAppExcludedFrom", "CALocationIncludedIn",
        "CALocationExcludedFrom", "CAEgressesFrom", "CACanModify", "CANoMFA"]})]
    # It waits until the datapipe is idle again with a newer analysis.
    assert fake.calls[0][1] == "/api/v2/datapipe/status" and len(fake.calls) == 6
    assert "analysis finished at T2" in capsys.readouterr().out


def test_clear_reports_a_refused_request(monkeypatch, capsys):
    fake = FakeBloodHound(403, [("idle", "T1")])
    assert _run_clear(monkeypatch, fake) == 1
    assert "HTTP 403" in capsys.readouterr().err
    assert len(fake.calls) == 2


def test_clear_stops_waiting_after_the_timeout(monkeypatch, capsys):
    fake = FakeBloodHound(204, [("idle", "T1")])
    assert _run_clear(monkeypatch, fake, "--timeout", "0") == 1
    assert "did not finish" in capsys.readouterr().err


def test_clear_needs_credentials(capsys, monkeypatch):
    for var in ("BH_TOKEN_ID", "BH_TOKEN_KEY", "BH_JWT"):
        monkeypatch.delenv(var, raising=False)
    assert main(["clear", "--url", "http://127.0.0.1:8080"]) == 1
    assert "--token-id" in capsys.readouterr().err
