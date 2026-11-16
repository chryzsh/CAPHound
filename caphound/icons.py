"""Set BloodHound CE display icons for the CAPHound node kinds.

BloodHound CE accepts only Font Awesome icon names for custom node kinds.
"""
import base64
import datetime
import hashlib
import hmac
import ipaddress
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

COLOR = "#0B4F94"
# BloodHound CE resolves a custom-node icon by name at render time with Font
# Awesome findIconDefinition({prefix: "fas", iconName}); a name it cannot resolve
# yields no icon. "user-shield" does not resolve in BloodHound CE's icon set, so
# CAMFAScope used "lock", the name BloodHound's own AZKeyVault kind uses, which is
# known to render. The POST/PUT to /api/v2/custom-nodes does not validate the
# name, so a bad one still reports success.
ICONS = {
    "CAPolicy": "shield-halved",
    "CANamedLocation": "location-dot",
    "CAMFAScope": "lock",
    "CAPHound": "shield-dog",
}


def icon_config(name: str, color: str = COLOR) -> dict:
    return {"icon": {"type": "font-awesome", "name": name, "color": color}}


def sign(method: str, path: str, body: bytes, token_id: str, token_key: str, now=None) -> dict:
    """Headers for BloodHound API token (HMAC) authentication."""
    stamp = (now or datetime.datetime.now().astimezone()).isoformat("T")
    digest = hmac.new(token_key.encode(), f"{method}{path}".encode(), hashlib.sha256).digest()
    digest = hmac.new(digest, stamp[:13].encode(), hashlib.sha256).digest()
    digest = hmac.new(digest, body or b"", hashlib.sha256).digest()
    return {"Authorization": f"bhesignature {token_id}", "RequestDate": stamp,
            "Signature": base64.b64encode(digest).decode()}


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Client:
    def __init__(self, url: str, token_id=None, token_key=None, jwt=None):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"the URL must start with http:// or https://: {url}")
        if jwt and parts.scheme == "http" and not _is_loopback(parts.hostname):
            print(f"[!] the JWT goes to {parts.hostname} over plain HTTP, where anyone on the "
                  "network path can read it. Use https or an API token.", file=sys.stderr)
        self.url = url.rstrip("/")
        self.token_id, self.token_key, self.jwt = token_id, token_key, jwt

    def request(self, method: str, path: str, payload=None):
        """Return (status, parsed JSON body or None)."""
        body = json.dumps(payload).encode() if payload is not None else b""
        headers = {"Content-Type": "application/json"}
        if self.jwt:
            headers["Authorization"] = f"Bearer {self.jwt}"
        else:
            headers.update(sign(method, path, body, self.token_id, self.token_key))
        req = urllib.request.Request(self.url + path, data=body or None, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as err:
            status, raw = err.code, err.read()
        try:
            return status, json.loads(raw) if raw else None
        except ValueError:
            return status, None


def apply_icons(client, icons=None, color: str = COLOR) -> int:
    """Update each kind's icon, or create the entry when BloodHound has none.

    BloodHound creates a default entry (white question mark) for a new node kind
    on first upload, and POST answers 409 for a kind that already has one. So try
    PUT first and fall back to POST on 404. Return the number of failures.
    """
    failures = 0
    for kind, name in (icons or ICONS).items():
        config = icon_config(name, color)
        status, body = client.request("PUT", f"/api/v2/custom-nodes/{kind}", {"config": config})
        action = "updated"
        if status == 404:
            status, body = client.request("POST", "/api/v2/custom-nodes", {"custom_types": {kind: config}})
            action = "created"
        if status in (200, 201):
            print(f"[+] {kind}: {action} icon {name} {color}")
        else:
            failures += 1
            print(f"[!] {kind}: HTTP {status} {json.dumps(body)[:300]}", file=sys.stderr)
    return failures
