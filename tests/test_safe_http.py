"""Rules for outbound requests (theory.safe_http).

Two local servers stand in for "a feed" and "somewhere else". They are on
loopback, which the rules refuse, so tests that need a completed request
pass allow_private/allow_http; tests of the refusals do not.
"""

from __future__ import annotations

import ast
import http.server
import socket
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from theory import safe_http
from theory.http_client import HttpClient, HttpError
from theory.safe_http import BlockedRequest, is_loopback_url, is_public_address, urlopen

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(autouse=True)
def no_proxy(monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)


class _Server:
    def __init__(self, routes=None):
        self.seen: list[dict[str, str]] = []
        routes = routes or {}
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.seen.append({k.lower(): v for k, v in self.headers.items()})
                target = routes.get(self.path)
                self.send_response(302 if target else 200)
                if target:
                    self.send_header("Location", target)
                self.end_headers()
                if not target:
                    self.wfile.write(b'{"ok": true}')

            def log_message(self, *args):
                pass

        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.http.server_port}"
        threading.Thread(target=self.http.serve_forever, args=(0.01,), daemon=True).start()

    def close(self):
        self.http.shutdown()
        self.http.server_close()


@pytest.fixture
def elsewhere():
    server = _Server()
    yield server
    server.close()


@pytest.fixture
def feed(elsewhere):
    server = _Server({
        "/away": f"{elsewhere.url}/",
        "/same": "/final",
        "/file": "file:///etc/passwd",
        "/loop": "/loop",
    })
    yield server
    server.close()


def _resolve_to(monkeypatch, *addresses):
    def fake(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in addresses]
    monkeypatch.setattr(safe_http.socket, "getaddrinfo", fake)


@pytest.mark.parametrize("url", [
    "https://127.0.0.1/", "https://localhost/", "https://LOCALHOST./", "https://x.localhost/",
    "https://10.0.0.5/", "https://192.168.1.1/", "https://169.254.169.254/latest/meta-data/",
    "https://100.64.0.1/", "https://0.0.0.0/", "https://[::1]/", "https://[fe80::1]/",
    "https://[::ffff:127.0.0.1]/", "https://[64:ff9b::7f00:1]/",
    # other spellings of 127.0.0.1 that the system resolver accepts
    "https://127.1/", "https://2130706433/", "https://0x7f000001/",
])
def test_non_public_destinations_are_refused(url):
    with pytest.raises(BlockedRequest):
        urlopen(url, timeout=1)


@pytest.mark.parametrize("url", ["http://example.com/", "file:///etc/passwd", "ftp://example.com/x", "data:,x"])
def test_only_https_by_default(url):
    with pytest.raises(BlockedRequest):
        urlopen(url, timeout=1)


@pytest.mark.parametrize("addresses", [("127.0.0.1",), ("169.254.169.254",), ("8.8.8.8", "10.0.0.1")])
def test_name_resolving_inward_is_refused(monkeypatch, addresses):
    _resolve_to(monkeypatch, *addresses)
    with pytest.raises(BlockedRequest):
        urlopen("https://feed.example/", timeout=1)


def test_connects_to_the_address_it_checked(monkeypatch):
    """DNS rebinding: a second lookup must never happen."""
    lookups, dialled = [], []

    def fake_resolve(host, port, *args, **kwargs):
        lookups.append(host)
        address = "8.8.8.8" if len(lookups) == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port))]

    class FakeSocket:
        def __init__(self, *args): pass
        def settimeout(self, value): pass
        def close(self): pass
        def connect(self, sockaddr):
            dialled.append(sockaddr)
            raise ConnectionRefusedError("test")

    monkeypatch.setattr(safe_http.socket, "getaddrinfo", fake_resolve)
    monkeypatch.setattr(safe_http.socket, "socket", FakeSocket)
    with pytest.raises(urllib.error.URLError):
        urlopen("https://feed.example/", timeout=1)
    assert lookups == ["feed.example"]
    assert dialled == [("8.8.8.8", 443)]


def test_redirect_inward_is_refused(monkeypatch, feed, elsewhere):
    """The first hop is allowed, the redirect target is not."""
    original = safe_http._check_url

    def first_hop_only(url, **rules):
        if url.startswith(feed.url):
            return
        original(url, **rules)

    monkeypatch.setattr(safe_http, "_check_url", first_hop_only)
    monkeypatch.setattr(safe_http, "_public_create_connection", socket.create_connection)
    with pytest.raises(BlockedRequest):
        urlopen(f"{feed.url}/away", timeout=2, allow_http=True)
    assert elsewhere.seen == []


def test_cross_origin_redirect_drops_credentials(feed, elsewhere):
    req = urllib.request.Request(f"{feed.url}/away", headers={
        "X-OTX-API-KEY": "secret", "Authorization": "Bearer secret", "Cookie": "s=secret",
        "User-Agent": "theory-test",
    })
    with urlopen(req, timeout=2, allow_http=True, allow_private=True) as resp:
        assert resp.read() == b'{"ok": true}'
    assert feed.seen[0]["x-otx-api-key"] == "secret"
    assert "secret" not in str(elsewhere.seen[0])
    assert elsewhere.seen[0]["user-agent"] == "theory-test"


def test_same_origin_redirect_keeps_headers(feed):
    req = urllib.request.Request(f"{feed.url}/same", headers={"X-Key": "k"})
    with urlopen(req, timeout=2, allow_http=True, allow_private=True):
        pass
    assert feed.seen[1]["x-key"] == "k"


@pytest.mark.parametrize("path", ["/file", "/loop"])
def test_bad_redirects_fail(feed, path):
    with pytest.raises(urllib.error.URLError):
        urlopen(f"{feed.url}{path}", timeout=2, allow_http=True, allow_private=True)


def test_http_client_does_not_retry_a_refusal():
    slept = []
    client = HttpClient(attempts=3, sleep=slept.append)
    with pytest.raises(HttpError, match="refused"):
        client.get_json("https://169.254.169.254/latest")
    assert slept == []


def test_address_and_loopback_helpers():
    assert is_public_address("8.8.8.8") and is_public_address("2606:4700:4700::1111")
    assert not is_public_address("224.0.0.1") and not is_public_address("example.com")
    assert is_loopback_url("http://localhost:11434") and is_loopback_url("http://[::1]:1")
    assert not is_loopback_url("http://localhost.evil.example") and not is_loopback_url("http://10.0.0.1")


def test_nothing_else_opens_connections():
    """A new collector must not bring back the unguarded urlopen."""
    offenders = []
    for package in ("theory", "collectors", "processors", "reporters", "mappers", "server"):
        for path in (ROOT / package).rglob("*.py"):
            if path.name == "safe_http.py":
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.ImportFrom) and node.module == "urllib.request":
                    bad = {a.name for a in node.names} - {"Request"}
                elif isinstance(node, ast.Attribute) and node.attr in {"urlopen", "build_opener", "urlretrieve"}:
                    bad = {node.attr} if not (isinstance(node.value, ast.Name) and node.value.id == "safe_http") else set()
                elif isinstance(node, ast.Import):
                    bad = {a.name for a in node.names} & {"requests", "httpx", "aiohttp", "http.client"}
                else:
                    continue
                if bad:
                    offenders.append(f"{path.relative_to(ROOT)}:{node.lineno} {sorted(bad)}")
    assert offenders == []
