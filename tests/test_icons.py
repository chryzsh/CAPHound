import base64
import datetime
import hashlib
import hmac

from caphound.cli import main
from caphound.icons import ICONS, apply_icons, icon_config, sign


class FakeClient:
    """Answers 404 to PUT for kinds BloodHound has never seen."""

    def __init__(self, existing):
        self.existing = set(existing)
        self.calls = []

    def request(self, method, path, payload=None):
        self.calls.append((method, path, payload))
        if method == "PUT":
            kind = path.rsplit("/", 1)[-1]
            return (200, {"data": {}}) if kind in self.existing else (404, {"errors": []})
        return 201, {"data": []}


def test_existing_kinds_are_updated_and_new_kinds_created():
    client = FakeClient(existing={"CAPolicy", "CAPHound"})
    assert apply_icons(client) == 0
    methods = [(m, p) for m, p, _ in client.calls]
    assert ("PUT", "/api/v2/custom-nodes/CAPolicy") in methods
    assert ("POST", "/api/v2/custom-nodes") in methods
    post = next(p for m, _, p in client.calls if m == "POST")
    assert post == {"custom_types": {"CANamedLocation": icon_config(ICONS["CANamedLocation"])}}
    put = next(p for m, path, p in client.calls if path.endswith("/CAPolicy"))
    assert put == {"config": {"icon": {"type": "font-awesome", "name": "shield-halved", "color": "#0B4F94"}}}


def test_failure_is_counted():
    class Denied(FakeClient):
        def request(self, method, path, payload=None):
            return 403, {"errors": [{"message": "forbidden"}]}
    assert apply_icons(Denied(existing=[])) == len(ICONS)


def test_sign_matches_bloodhound_hmac_scheme():
    now = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc)
    headers = sign("PUT", "/api/v2/custom-nodes/CAPolicy", b"{}", "tid", "key", now)
    d = hmac.new(b"key", b"PUT/api/v2/custom-nodes/CAPolicy", hashlib.sha256).digest()
    d = hmac.new(d, b"2026-01-02T03", hashlib.sha256).digest()
    d = hmac.new(d, b"{}", hashlib.sha256).digest()
    assert headers == {"Authorization": "bhesignature tid", "RequestDate": now.isoformat("T"),
                       "Signature": base64.b64encode(d).decode()}


def test_icons_needs_credentials(capsys, monkeypatch):
    for var in ("BH_TOKEN_ID", "BH_TOKEN_KEY", "BH_JWT"):
        monkeypatch.delenv(var, raising=False)
    assert main(["icons", "--url", "http://127.0.0.1:8080"]) == 1
    assert "--token-id" in capsys.readouterr().err


def test_unreachable_server_fails_cleanly(capsys, monkeypatch):
    import urllib.error
    import urllib.request

    def refuse(*args, **kwargs):
        raise urllib.error.URLError("connection refused")
    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    assert main(["icons", "--url", "http://127.0.0.1:8080", "--token-id", "tid", "--token-key", "key"]) == 1
    err = capsys.readouterr().err
    assert "cannot reach http://127.0.0.1:8080" in err and "key" not in err.replace("token-key", "")
