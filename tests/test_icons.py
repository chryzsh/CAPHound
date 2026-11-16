import base64
import datetime
import hashlib
import hmac

from caphound.cli import main
import pytest

from caphound.icons import ICONS, Client, apply_icons, icon_config, sign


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


def test_camfascope_uses_a_renderable_icon():
    # BloodHound CE resolves a custom-node icon by name with Font Awesome
    # findIconDefinition; "user-shield" does not resolve in its icon set and
    # renders blank. CAMFAScope uses "lock", the name BloodHound's own AZKeyVault
    # kind uses, so it is known to render.
    assert ICONS["CAMFAScope"] == "lock"
    assert ICONS["CAMFAScope"] != "user-shield"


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


def test_only_http_and_https_urls_are_accepted(capsys):
    for url in ("file:///etc/hosts", "ftp://bloodhound.contoso.com", "bloodhound.contoso.com:8080"):
        with pytest.raises(ValueError):
            Client(url, jwt="token")
    assert main(["icons", "--url", "file:///etc/hosts", "--jwt", "token"]) == 1
    assert "http:// or https://" in capsys.readouterr().err


def test_jwt_over_plain_http_gives_a_warning(capsys):
    Client("http://bloodhound.contoso.com:8080", jwt="token")
    err = capsys.readouterr().err
    assert "plain HTTP" in err and "token" not in err.replace("API token", "")
    for url, creds in (("http://127.0.0.1:8080", {"jwt": "token"}), ("http://localhost:8080", {"jwt": "token"}),
                       ("http://[::1]:8080", {"jwt": "token"}), ("https://bloodhound.contoso.com", {"jwt": "token"}),
                       ("http://bloodhound.contoso.com:8080", {"token_id": "tid", "token_key": "key"})):
        Client(url, **creds)
        assert capsys.readouterr().err == ""
