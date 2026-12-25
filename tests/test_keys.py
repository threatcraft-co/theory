"""API keys: lookup order, the keychain, and moving keys out of .env."""

from __future__ import annotations

import io
import os
import stat

import pytest

from theory import keys, keys_cli

SECRET = "s3cret$HOME-value"


class FakeKeychain:
    """Stands in for the operating system's store."""

    priority = 5

    def __init__(self):
        self.items: dict[tuple[str, str], str] = {}
        self.broken = False

    def _check(self):
        if self.broken:
            raise RuntimeError(f"locked while handling {SECRET}")

    def get_password(self, service, name):
        self._check()
        return self.items.get((service, name))

    def set_password(self, service, name, value):
        self._check()
        self.items[service, name] = value

    def delete_password(self, service, name):
        self._check()
        del self.items[service, name]


@pytest.fixture
def keychain(monkeypatch):
    fake = FakeKeychain()
    monkeypatch.setattr(keys, "_backend", lambda: fake)
    return fake


@pytest.fixture
def env_file(tmp_path):
    path = tmp_path / ".env"                      # hermetic_env makes this the working directory
    path.write_text(f"# OTX, free\nOTX_API_KEY={SECRET}\n\nTHEORY_LLM=local\nexport NVD_API_KEY='abc'\n")
    return path


# ── Lookup ───────────────────────────────────────────────────────────────────

def test_order_is_environment_then_keychain_then_file(keychain, env_file, monkeypatch):
    assert keys.get("OTX_API_KEY") == SECRET      # and "$HOME" is not expanded
    keys.store("OTX_API_KEY", "from-keychain")
    assert keys.get("OTX_API_KEY") == "from-keychain"
    monkeypatch.setenv("OTX_API_KEY", "from-environment")
    assert keys.get("OTX_API_KEY") == "from-environment"


def test_a_locked_keychain_falls_back_and_leaks_nothing(keychain, env_file, caplog):
    keychain.broken = True
    assert keys.get("NVD_API_KEY") == "abc"
    assert "Could not read NVD_API_KEY" in caplog.text
    assert SECRET not in caplog.text


@pytest.mark.parametrize("name, expected", [
    ("OTX_API_KEY", True), ("FEED_COOKIE_SOME_BLOG", True), ("GITHUB_TOKEN", True),
    ("OLLAMA_HOST", False), ("THEORY_LLM", False), ("THEORY_LLM_PROVIDER", False),
])
def test_which_names_are_keys(name, expected):
    assert keys.is_secret(name) is expected


def test_settings_reach_the_environment_but_keys_do_not(env_file, monkeypatch):
    monkeypatch.delenv("THEORY_DISABLE_DOTENV")
    monkeypatch.setattr(keys, "env_files", lambda: [env_file])
    monkeypatch.setenv("THEORY_LLM", "")          # registered, so it is restored afterwards
    monkeypatch.delenv("THEORY_LLM")
    keys.load_settings()
    assert os.environ["THEORY_LLM"] == "local"
    assert "OTX_API_KEY" not in os.environ


def test_no_module_reads_a_key_past_theory_keys():
    from pathlib import Path
    import re

    root = Path(keys.__file__).parents[1]
    direct = re.compile(r"""(?:environ(?:\.get\(|\[)|getenv\()\s*f?["'][A-Z_]*(?:_API_KEY|_TOKEN|FEED_COOKIE)""")
    found = [
        str(path.relative_to(root))
        for folder in ("collectors", "mappers", "processors", "reporters", "server", "theory")
        for path in (root / folder).rglob("*.py") if direct.search(path.read_text(encoding="utf-8"))
    ]
    assert found == []


# ── Keychain ─────────────────────────────────────────────────────────────────

def test_only_operating_system_stores_are_used(monkeypatch):
    import keyring.backend

    class Plaintext(FakeKeychain):
        priority = 99

    class System(FakeKeychain):
        pass

    Plaintext.__module__ = "keyrings.alt.file"
    System.__module__ = "keyring.backends.macOS"
    monkeypatch.delenv("THEORY_KEYCHAIN")
    monkeypatch.setattr(keyring.backend, "get_all_keyring", lambda: [Plaintext(), System()])
    assert keys.keychain_name() == "macOS Keychain"
    monkeypatch.setattr(keyring.backend, "get_all_keyring", lambda: [Plaintext()])
    assert not keys.keychain_available()
    monkeypatch.setattr(keyring.backend, "get_all_keyring", lambda: [System()])
    monkeypatch.setenv("THEORY_KEYCHAIN", "off")
    assert not keys.keychain_available()


def test_store_list_and_delete(keychain):
    keys.store("OTX_API_KEY", "a")
    keys.store("FEED_COOKIE_BLOG", "b")
    assert keys.stored() == ["FEED_COOKIE_BLOG", "OTX_API_KEY"]
    assert keys.delete("FEED_COOKIE_BLOG")
    assert not keys.delete("FEED_COOKIE_BLOG")
    assert keys.stored() == ["OTX_API_KEY"]


@pytest.mark.parametrize("name, value", [("OLLAMA_HOST", "x"), ("OTX_API_KEY", "  ")])
def test_store_refuses_settings_and_empty_values(keychain, name, value):
    with pytest.raises(keys.KeychainError):
        keys.store(name, value)


def test_store_notices_a_keychain_that_did_not_save(keychain, monkeypatch):
    monkeypatch.setattr(keychain, "set_password", lambda *a: None)
    with pytest.raises(keys.KeychainError, match="read back"):
        keys.store("OTX_API_KEY", "a")


# ── Commands ─────────────────────────────────────────────────────────────────

def test_import_moves_keys_and_keeps_the_rest(keychain, env_file, capsys):
    assert keys_cli.main(["import"]) == 0
    assert keys.keychain_get("OTX_API_KEY") == SECRET
    assert keys.keychain_get("NVD_API_KEY") == "abc"
    assert env_file.read_text() == "# OTX, free\n\nTHEORY_LLM=local\n"
    if os.name == "posix":
        assert stat.S_IMODE(env_file.stat().st_mode) == 0o600
    assert SECRET not in capsys.readouterr().out


def test_import_leaves_the_file_alone_when_saving_fails(keychain, env_file, capsys):
    before = env_file.read_bytes()
    keychain.broken = True
    assert keys_cli.main(["import"]) == 2
    assert env_file.read_bytes() == before
    assert SECRET not in "".join(capsys.readouterr())


def test_import_never_replaces_a_different_stored_key(keychain, env_file, capsys):
    keys.store("OTX_API_KEY", "newer")
    assert keys_cli.main(["import"]) == 0
    assert keys.keychain_get("OTX_API_KEY") == "newer"
    assert "OTX_API_KEY" in env_file.read_text()
    assert "Skipped OTX_API_KEY" in capsys.readouterr().out


def test_set_reads_from_a_pipe_and_list_hides_values(keychain, env_file, monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("piped-value\n"))
    assert keys_cli.main(["set", "otx_api_key"]) == 0
    assert keys.keychain_get("OTX_API_KEY") == "piped-value"
    assert keys_cli.main([]) == 0
    out = capsys.readouterr().out
    assert "keychain (also in: .env file)" in out
    assert "piped-value" not in out and SECRET not in out


def test_without_a_keychain_nothing_is_changed(env_file, capsys):
    before = env_file.read_bytes()
    assert keys_cli.main(["import"]) == 2
    assert keys_cli.main(["set", "OTX_API_KEY"]) == 2
    assert env_file.read_bytes() == before


@pytest.mark.parametrize("content, expected", [
    (b"\xef\xbb\xbfOTX_API_KEY=a\r\nB=1\r\n", b"B=1\r\n"),
    (b"OTX_API_KEY_OLD=a\n#OTX_API_KEY=b\n OTX_API_KEY = c", b"OTX_API_KEY_OLD=a\n#OTX_API_KEY=b\n"),
])
def test_dropping_a_line_changes_nothing_else(tmp_path, content, expected):
    path = tmp_path / "file"
    path.write_bytes(content)
    keys.drop_from_env_file(path, {"OTX_API_KEY"})
    assert path.read_bytes() == expected


# ── Settings page ────────────────────────────────────────────────────────────

@pytest.fixture
def client(tmp_path, monkeypatch):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    import server.app as app_module

    monkeypatch.setattr(app_module, "ENV_FILE", tmp_path / ".env")
    return TestClient(app_module.app, base_url="http://127.0.0.1:8088",
                      headers={"X-Theory-Token": app_module.SESSION_TOKEN})


def _listed(client):
    return {k["name"]: k["stored"] for k in client.get("/api/settings").json()["keys"]}


def test_page_saves_keys_to_the_keychain_and_settings_to_the_file(client, keychain, env_file):
    assert client.put("/api/settings/OTX_API_KEY", json={"value": "new"}).json()["stored"] == "keychain"
    assert client.put("/api/settings/OLLAMA_MODEL", json={"value": "m"}).json()["stored"] == "file"
    assert keys.keychain_get("OTX_API_KEY") == "new"
    text = env_file.read_text()
    assert "OTX_API_KEY" not in text and "OLLAMA_MODEL=m" in text and "# OTX, free" in text
    assert _listed(client)["OTX_API_KEY"] == "keychain"


def test_page_reports_a_refused_key_and_does_not_write_it_to_the_file(client, keychain, tmp_path):
    keychain.broken = True
    response = client.put("/api/settings/OTX_API_KEY", json={"value": SECRET})
    assert response.status_code == 503
    assert SECRET not in response.text
    assert not (tmp_path / ".env").exists()


def test_page_deletes_every_stored_copy(client, keychain, env_file):
    keys.store("OTX_API_KEY", "a")
    client.headers["Content-Type"] = "application/json"
    assert client.delete("/api/settings/OTX_API_KEY").status_code == 200
    assert keys.get("OTX_API_KEY") == ""
    assert client.delete("/api/settings/OTX_API_KEY").status_code == 404
