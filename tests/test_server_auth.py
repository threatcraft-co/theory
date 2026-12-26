"""Sign-in and roles over HTTP."""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

import server.app as app_module  # noqa: E402
from server import auth  # noqa: E402
from theory import accounts as accounts_module  # noqa: E402

PASSWORD = "correct horse battery"
OTHER = "another long passphrase"
BASE = "http://127.0.0.1:8088"
JSON = {"Content-Type": "application/json"}


@pytest.fixture(autouse=True)
def setup(monkeypatch, tmp_path):
    monkeypatch.setattr(accounts_module, "_N", 2**4)
    monkeypatch.setattr(auth, "throttle", accounts_module.Throttle())
    monkeypatch.setattr(app_module, "ENV_FILE", tmp_path / ".env")
    monkeypatch.setattr(app_module, "OUTPUT_DIR", tmp_path / "dossiers")
    monkeypatch.setattr(app_module, "run_pipeline", lambda *a, **k: None)


@pytest.fixture
def people():
    store = accounts_module.Accounts()
    for name, role in (("ada", "admin"), ("ana", "analyst"), ("vic", "viewer")):
        store.add(name, role, PASSWORD, by="test")
    return store


def browser(name=None, password=PASSWORD):
    client = TestClient(app_module.app, base_url=BASE)
    if name:
        assert client.post("/api/login", json={"name": name, "password": password}).status_code == 200
    return client


# ── Which mode ───────────────────────────────────────────────────────────────

def test_without_accounts_the_link_still_works():
    client = browser()
    assert client.get("/api/session").json() == {"sign_in": False, "user": None}
    client.headers["X-Theory-Token"] = auth.SESSION_TOKEN
    assert client.get("/api/session").json()["user"]["role"] == "admin"
    assert client.get("/api/settings").status_code == 200
    # The first account cannot be made over the web.
    body = {"name": "x", "role": "admin", "password": PASSWORD}
    assert client.post("/api/users", json=body).status_code == 409
    assert client.post("/api/login", json={"name": "x", "password": "y"}).status_code == 409


def test_adding_an_account_retires_the_link(people):
    client = browser()
    client.headers["X-Theory-Token"] = auth.SESSION_TOKEN
    assert client.get("/api/settings").status_code == 401
    assert client.get(f"/api/history?token={auth.SESSION_TOKEN}").status_code == 401
    assert client.get("/api/session").json() == {"sign_in": True, "user": None}


# ── Roles ────────────────────────────────────────────────────────────────────

def test_every_api_route_has_a_permission():
    routes = {
        (method, route.path) for route in [*app_module.app.routes, *auth.router.routes]
        if getattr(route, "path", "").startswith("/api")
        for method in route.methods
    }
    assert routes == set(auth.PERMISSIONS)


@pytest.mark.parametrize("name, statuses", [
    ("vic", {"read": 200, "run": 403, "manage": 403}),
    ("ana", {"read": 200, "run": 200, "manage": 403}),
    ("ada", {"read": 200, "run": 200, "manage": 200}),
])
def test_each_role_reaches_only_its_own_routes(people, name, statuses):
    client = browser(name)
    assert client.get("/api/history").status_code == statuses["read"]
    assert client.post("/api/dossier", json={"actor": "APT28"}).status_code == statuses["run"]
    for path in ("/api/settings", "/api/users", "/api/audit"):
        assert client.get(path).status_code == statuses["manage"]
    assert client.put("/api/settings/OLLAMA_MODEL", json={"value": "m"}).status_code == statuses["manage"]


def test_someone_cannot_raise_their_own_role(people):
    client = browser("vic")
    assert client.patch("/api/users/vic", json={"role": "admin"}).status_code == 403
    assert people.check_password("vic", PASSWORD).role == "viewer"


def test_admin_changes_people(people):
    admin, viewer = browser("ada"), browser("vic")
    assert admin.post("/api/users", json={"name": "new", "role": "viewer", "password": PASSWORD}).status_code == 201
    assert admin.patch("/api/users/vic", json={"role": "analyst"}).status_code == 200
    assert viewer.get("/api/session").json()["user"]["role"] == "analyst"
    assert admin.patch("/api/users/vic", json={"active": False}).status_code == 200
    assert viewer.get("/api/history").status_code == 401
    assert admin.patch("/api/users/ada", json={"active": False}).status_code == 400
    for body in ({}, {"active": "no"}, {"role": "root"}, {"nickname": "x"}, {"role": "viewer", "active": True}, []):
        assert admin.patch("/api/users/vic", json=body).status_code == 400
    assert "password" not in admin.get("/api/users").text


def test_nobody_can_turn_off_their_own_account(people):
    people.set_role("ana", "admin", by="test")          # so ada is not the last admin
    admin = browser("ada")
    for name in ("ada", "ADA", "%20ada"):
        answer = admin.patch(f"/api/users/{name}", json={"active": False})
        assert answer.status_code == 400 and "your own account" in answer.json()["detail"]
    assert admin.get("/api/session").json()["user"]["name"] == "ada"
    assert browser("ana").patch("/api/users/ada", json={"active": False}).status_code == 200


def test_an_admin_can_rename_anyone_and_stay_signed_in(people):
    admin, analyst = browser("ada"), browser("ana")
    assert analyst.patch("/api/users/ana", json={"name": "boss"}).status_code == 403
    assert admin.patch("/api/users/ada", json={"name": "vic"}).status_code == 400
    assert admin.patch("/api/users/ada", json={"name": "ada.l"}).status_code == 200
    assert admin.get("/api/session").json()["user"]["name"] == "ada.l"
    listed = {u["name"]: u["last_sign_in"] for u in admin.get("/api/users").json()["users"]}
    assert listed["ada.l"] and listed["ana"] and listed["vic"] is None


# ── Sessions ─────────────────────────────────────────────────────────────────

def test_the_cookie_is_locked_down(people):
    response = TestClient(app_module.app, base_url=BASE).post(
        "/api/login", json={"name": "ada", "password": PASSWORD})
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "secure" not in cookie
    secure = TestClient(app_module.app, base_url="https://127.0.0.1:8088").post(
        "/api/login", json={"name": "ada", "password": PASSWORD})
    assert "secure" in secure.headers["set-cookie"].lower()


def test_signing_in_always_makes_a_new_session(people):
    client = browser()
    client.cookies.set(auth.COOKIE, "chosen-by-an-attacker")
    client.post("/api/login", json={"name": "ada", "password": PASSWORD})
    assert people.session("chosen-by-an-attacker") is None


def test_sign_out_ends_the_session_on_the_server(people):
    client = browser("ada")
    token = client.cookies[auth.COOKIE]
    assert client.post("/api/logout", json={}).status_code == 200
    assert people.session(token) is None
    assert client.get("/api/history").status_code == 401


def test_changing_a_password_signs_out_other_devices(people):
    here, elsewhere = browser("vic"), browser("vic")
    assert here.post("/api/password", json={"current": "wrong", "new": OTHER}).status_code == 403
    assert here.post("/api/password", json={"current": PASSWORD, "new": "short"}).status_code == 400
    assert here.post("/api/password", json={"current": PASSWORD, "new": OTHER}).status_code == 200
    assert here.get("/api/history").status_code == 200
    assert elsewhere.get("/api/history").status_code == 401


# ── Attacks ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("origin", [
    "https://evil.example", "http://127.0.0.1:9999", "http://localhost:8088", "https://127.0.0.1:8088", "null",
])
def test_other_sites_cannot_use_the_session(people, origin):
    client = browser("ada")
    assert client.patch("/api/users/vic", json={"role": "admin"}, headers={"Origin": origin}).status_code == 403
    assert client.post("/api/login", json={"name": "ada", "password": PASSWORD},
                       headers={"Origin": origin}).status_code == 403


def test_a_plain_form_cannot_sign_in(people):
    response = browser().post("/api/login", data={"name": "ada", "password": PASSWORD})
    assert response.status_code == 415


def test_wrong_name_and_wrong_password_look_the_same(people):
    client = browser()
    a = client.post("/api/login", json={"name": "ada", "password": "wrong password here"})
    b = client.post("/api/login", json={"name": "nobody", "password": "wrong password here"})
    assert (a.status_code, a.json()) == (b.status_code, b.json()) == (401, {"detail": "Wrong name or password."})


def test_guessing_is_slowed_even_with_the_right_password(people):
    client = browser()
    for _ in range(5):
        client.post("/api/login", json={"name": "ada", "password": "wrong password here"})
    response = client.post("/api/login", json={"name": "ada", "password": PASSWORD})
    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0


@pytest.mark.parametrize("body", ["[]", "{", '{"name": 1, "password": 2}', '{"name": "ada"}', "null"])
def test_malformed_sign_in_is_refused(people, body):
    assert browser().post("/api/login", content=body, headers=JSON).status_code == 400


# ── Record ───────────────────────────────────────────────────────────────────

def test_actions_are_recorded_without_secrets(people):
    client = browser("ada")
    client.put("/api/settings/OTX_API_KEY", json={"value": "supersecretvalue"})
    client.post("/api/dossier", json={"actor": "APT28"})
    browser().post("/api/login", json={"name": "typed-my-password-here", "password": "x"})
    text = client.get("/api/audit").text
    for expected in ("signed in", "OTX_API_KEY", "dossier started", "APT28", "sign-in failed"):
        assert expected in text
    assert "supersecretvalue" not in text and "typed-my-password-here" not in text


def test_every_brand_drawing_the_page_uses_is_served():
    """A missing drawing leaves an empty space, and nothing else notices."""
    import re

    from server.app import STATIC_DIR

    page = (STATIC_DIR / "index.html").read_text()
    used = set(re.findall(r'href="/static/brand\.svg#([a-z-]+)"', page))
    drawn = set(re.findall(r'<symbol id="([a-z-]+)"', (STATIC_DIR / "brand.svg").read_text()))
    assert used == drawn == {"theory", "sign-in", "tagline"}


def test_every_font_the_page_uses_is_served_with_its_licence():
    import re

    from server.app import STATIC_DIR

    fonts = re.findall(r'url\("/static/(fonts/[^"]+)"\)', (STATIC_DIR / "index.html").read_text())
    assert len(fonts) == 2
    for font in fonts:
        assert (STATIC_DIR / font).is_file()
        family = re.sub(r"(-medium)?\.woff2$", "", font)
        assert (STATIC_DIR / f"{family}-LICENSE.txt").is_file()


def test_the_page_never_builds_html_from_text():
    """Names and descriptions come from feeds. They must only go in as text."""
    from server.app import STATIC_DIR

    page = (STATIC_DIR / "index.html").read_text()
    for unsafe in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert unsafe not in page


def test_sources_name_the_keys_they_use():
    sources = {s["id"]: s for s in app_module._load_sources()}
    assert sources["mitre"]["keys"] == []
    assert (sources["otx"]["keys"], sources["otx"]["key_required"]) == (["OTX_API_KEY"], True)
    assert sources["sigma"]["keys"] == ["GITHUB_TOKEN"]
    assert sources["vendor"]["keys"] == ["ANTHROPIC_API_KEY", "OPENAI_API_KEY"]
