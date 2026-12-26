"""One public address, reached through a tunnel that ends on this machine."""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

import server.app as app_module  # noqa: E402
from server import auth, public  # noqa: E402
from server.cli_serve import cmd_serve  # noqa: E402
from theory import accounts as accounts_module  # noqa: E402

PASSWORD = "correct horse battery"
SITE = "https://theory.example.com"


def through_cloudflare(address="203.0.113.7", sent=None):
    chain = f"{sent}, {address}" if sent else address
    return {"CF-Connecting-IP": address, "X-Forwarded-For": chain, "X-Forwarded-Proto": "https"}


@pytest.fixture(autouse=True)
def setup(monkeypatch, tmp_path):
    monkeypatch.setattr(accounts_module, "_N", 2**4)
    monkeypatch.setattr(auth, "throttle", accounts_module.Throttle())
    monkeypatch.setattr(app_module, "OUTPUT_DIR", tmp_path / "dossiers")
    monkeypatch.setattr(app_module, "ALLOWED_HOSTS", list(app_module.ALLOWED_HOSTS))
    monkeypatch.setattr(public, "host", None)


@pytest.fixture
def ada():
    accounts_module.Accounts().add("ada", "admin", PASSWORD, by="test")


@pytest.fixture
def started(monkeypatch):
    """Start `theory serve`, with a stand-in for uvicorn that notes how it was called."""
    import uvicorn

    calls = []
    monkeypatch.setattr(uvicorn, "run", lambda *args, **options: calls.append(options))

    def start(*argv):
        cmd_serve(["--no-open", *argv])
        return calls[-1]
    start.calls = calls
    return start


@pytest.fixture
def visit(ada, started, monkeypatch):
    """A browser at the public address. cloudflared itself connects over plain HTTP."""
    started("--public-url", SITE)
    # The host check copies its list when the app is assembled, as it is at a real start.
    for middleware in app_module.app.user_middleware:
        if "allowed_hosts" in middleware.kwargs:
            monkeypatch.setitem(middleware.kwargs, "allowed_hosts", app_module.ALLOWED_HOSTS)
    monkeypatch.setattr(app_module.app, "middleware_stack", None)
    client = TestClient(app_module.app, base_url="http://127.0.0.1:8088")

    def request(method, path, headers=None, host="theory.example.com", **options):
        return client.request(method, path, headers={"Host": host, **(headers or through_cloudflare())}, **options)
    return request


def sign_in(visit, password=PASSWORD, headers=None, origin=SITE, **options):
    return visit("POST", "/api/login", json={"name": "ada", "password": password},
                 headers={"Origin": origin, **(headers or through_cloudflare())}, **options)


# ── Starting ─────────────────────────────────────────────────────────────────

def test_it_still_listens_only_on_this_machine(ada, started, capsys):
    options = started("--public-url", SITE)
    assert (options["host"], options["proxy_headers"]) == ("127.0.0.1", False)
    assert "https://theory.example.com/" in capsys.readouterr().out


@pytest.mark.parametrize("argv", [
    ["--public-url", "http://theory.example.com"],
    ["--public-url", "https://*.example.com"],
    ["--public-url", "https://theory.example.com/path"],
    ["--public-url", "https://theory.example.com:8443"],
    ["--public-url", "https://user@theory.example.com"],
    ["--public-url", "https://203.0.113.7"],
    ["--public-url", "https://localhost"],
    ["--public-url", "theory.example.com"],
    ["--public-url", SITE, "--host", "0.0.0.0", "--expose-api-keys"],
    ["--public-url", SITE, "--reload"],
])
def test_unsafe_or_vague_addresses_are_refused(ada, started, argv):
    with pytest.raises(SystemExit) as stopped:
        started(*argv)
    assert stopped.value.code == 1 and not started.calls


def test_it_will_not_start_without_accounts(started, capsys):
    with pytest.raises(SystemExit):
        started("--public-url", SITE)
    assert "Turn on sign-in" in capsys.readouterr().out and not started.calls


# ── Who gets in ──────────────────────────────────────────────────────────────

def test_sign_in_works_with_a_cookie_kept_to_https(visit):
    answer = sign_in(visit)
    assert answer.status_code == 200
    cookie = answer.headers["set-cookie"]
    assert "; Secure" in cookie and "HttpOnly" in cookie and "SameSite=strict" in cookie
    token = cookie.split(";")[0]
    answer = visit("GET", "/api/history", headers={**through_cloudflare(), "Cookie": token})
    assert answer.status_code == 200 and answer.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("origin", [
    "http://theory.example.com", "https://example.com", "https://theory.example.com.attacker.test", "null",
])
def test_other_sites_are_still_refused(visit, origin):
    assert sign_in(visit, origin=origin).status_code == 403


@pytest.mark.parametrize("host", ["example.com", "a.theory.example.com", "attacker.test"])
def test_other_names_are_still_refused(visit, host):
    assert visit("GET", "/", host=host).status_code == 400


def test_nothing_changes_without_the_option(ada):
    answer = TestClient(app_module.app, base_url="http://127.0.0.1:8088").get("/", headers={"Host": "theory.example.com"})
    assert answer.status_code == 400


def test_the_link_token_never_works_from_outside(visit):
    accounts_module.Accounts().path.unlink()          # the accounts file is lost while running
    token = {"X-Theory-Token": auth.SESSION_TOKEN}
    assert visit("GET", "/api/settings", headers={**through_cloudflare(), **token}).status_code == 401
    assert visit("GET", "/api/settings", headers=token, host="127.0.0.1").status_code == 200


# ── Guessing passwords ───────────────────────────────────────────────────────

def test_the_limit_is_per_visitor(visit):
    for _ in range(5):
        assert sign_in(visit, "wrong").status_code == 401
    assert sign_in(visit).status_code == 429
    assert sign_in(visit, headers=through_cloudflare("198.51.100.9")).status_code == 200


@pytest.mark.parametrize("forged", [
    lambda i: through_cloudflare(sent=f"10.0.0.{i}"),                                    # kept, before the real one
    lambda i: {**through_cloudflare(), "CF-Connecting-IP": f"10.0.0.{i}"},               # disagrees
    lambda i: {"X-Forwarded-For": f"10.0.0.{i}"},                                        # not from Cloudflare
    lambda i: {"CF-Connecting-IP": f"not-an-address-{i}", "X-Forwarded-For": "x"},
    lambda i: through_cloudflare(f"2001:db8:1:2::{i}"),                                  # one home, many addresses
])
def test_a_forged_header_does_not_dodge_the_limit(visit, forged):
    answers = [sign_in(visit, "wrong", headers=forged(i)).status_code for i in range(1, 8)]
    assert answers[:5] == [401] * 5 and answers[5:] == [429] * 2


def test_local_requests_ignore_forwarding_headers(visit):
    for i in range(5):
        sign_in(visit, "wrong", headers=through_cloudflare(f"10.0.0.{i}"), origin="http://127.0.0.1:8088", host="127.0.0.1:8088")
    assert sign_in(visit, headers=through_cloudflare("10.0.0.9"), origin="http://127.0.0.1:8088",
                   host="127.0.0.1:8088").status_code == 429
