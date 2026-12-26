"""Accounts, sessions, roles, and the attacks sign-in has to stand up to."""

from __future__ import annotations

import io
import os
import sqlite3
import stat
import threading

import pytest

from theory import accounts as module
from theory import users_cli
from theory.accounts import AccountError, Accounts, Throttle, allows

PASSWORD = "correct horse battery"
OTHER = "another long passphrase"


@pytest.fixture(autouse=True)
def cheap_hashing(monkeypatch):
    monkeypatch.setattr(module, "_N", 2**4)      # the real cost would add minutes


@pytest.fixture
def clock(monkeypatch):
    class Clock:
        now = 1_000_000.0

        def time(self):
            return self.now

        monotonic = time

    fake = Clock()
    monkeypatch.setattr(module, "time", fake)
    return fake


@pytest.fixture
def store():
    accounts = Accounts()
    accounts.add("Ada", "admin", PASSWORD, by="test")
    return accounts


# ── Passwords and storage ────────────────────────────────────────────────────

def test_real_hashing_cost_is_not_lowered():
    import inspect
    assert "_N, _R, _P = 2**17, 8, 1" in inspect.getsource(module)


def test_password_check(store):
    assert store.check_password("ADA ", PASSWORD).name == "ada"
    assert store.check_password("ada", PASSWORD + "x") is None
    assert store.check_password("nobody", PASSWORD) is None


def test_the_file_holds_no_password_or_token(store):
    token = store.start_session(store.users()[0])
    content = b"".join(p.read_bytes() for p in store.path.parent.glob("theory.db*"))
    assert PASSWORD.encode() not in content
    assert token.encode() not in content
    if os.name == "posix":
        assert stat.S_IMODE(store.path.stat().st_mode) == 0o600


@pytest.mark.parametrize("password", ["short", "x" * 300, "aaaaaaaaaaaaaaaaaaaa", "ada-lovelace-1815-x"])
def test_weak_passwords_are_refused(password):
    with pytest.raises(AccountError):
        Accounts().add("ada-lovelace", "admin", password, by="test")


@pytest.mark.parametrize("name", ["", "a b", "../x", "<b>", "x" * 65, "a\nb"])
def test_bad_names_are_refused(name):
    with pytest.raises(AccountError):
        Accounts().add(name, "admin", PASSWORD, by="test")


def test_unknown_names_cost_as_much_as_known_ones(store, monkeypatch):
    calls = []
    real = module._scrypt
    monkeypatch.setattr(module, "_scrypt", lambda *a: calls.append(a[2:]) or real(*a))
    store.check_password("ada", "wrong password here")
    store.check_password("nobody", "wrong password here")
    assert calls[0] == calls[1]


def test_a_newer_database_is_refused_not_altered(store):
    with sqlite3.connect(store.path) as db:
        db.execute("PRAGMA user_version = 99")
    with pytest.raises(AccountError, match="newer version"):
        store.users()


def test_two_people_adding_at_once_both_succeed(store):
    errors = []

    def add(i):
        try:
            Accounts().add(f"user{i}", "viewer", PASSWORD, by="test")
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=add, args=(i,)) for i in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors
    assert len(store.users()) == 9


# ── Roles ────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("role, allowed", [
    ("viewer", {"read"}), ("analyst", {"read", "run"}), ("admin", {"read", "run", "manage"}), ("made-up", set()),
])
def test_what_each_role_allows(role, allowed):
    assert {p for p in ("read", "run", "manage") if allows(role, p)} == allowed


def test_the_first_account_must_be_an_admin():
    with pytest.raises(AccountError, match="first account"):
        Accounts().add("ada", "viewer", PASSWORD, by="test")
    assert not Accounts().enabled()


def test_the_last_admin_cannot_be_removed(store):
    store.add("bob", "admin", PASSWORD, by="test")
    store.set_active("bob", False, by="test")          # a disabled admin does not count
    for change in (lambda: store.set_role("ada", "viewer", by="test"),
                   lambda: store.set_active("ada", False, by="test")):
        with pytest.raises(AccountError, match="only active admin"):
            change()
    store.set_active("bob", True, by="test")
    store.set_role("ada", "viewer", by="test")


# ── Sessions ─────────────────────────────────────────────────────────────────

def test_sessions_end_when_idle_and_after_a_day(store, clock):
    user = store.users()[0]
    token = store.start_session(user)
    clock.now += module.IDLE_SECONDS - 1
    assert store.session(token)
    clock.now += module.IDLE_SECONDS + 1
    assert store.session(token) is None

    token = store.start_session(user)
    for _ in range(3):
        clock.now += module.IDLE_SECONDS - 60
        assert store.session(token)
    clock.now += module.IDLE_SECONDS - 60              # in use, but over a day old
    assert store.session(token) is None


def test_disabling_or_a_new_password_ends_sessions(store):
    store.add("bob", "analyst", PASSWORD, by="test")
    bob = store.check_password("bob", PASSWORD)
    token = store.start_session(bob)
    store.set_password("bob", OTHER, by="test")
    assert store.session(token) is None
    token = store.start_session(bob)
    store.set_active("bob", False, by="test")
    assert store.session(token) is None
    assert store.check_password("bob", OTHER) is None


def test_a_new_role_applies_to_open_sessions(store):
    store.add("bob", "admin", PASSWORD, by="test")
    token = store.start_session(store.check_password("bob", PASSWORD))
    store.set_role("bob", "viewer", by="test")
    assert store.session(token).role == "viewer"


# ── Guessing ─────────────────────────────────────────────────────────────────

def test_repeated_guesses_wait_longer_each_time(clock):
    throttle = Throttle()
    for _ in range(Throttle.FREE["pair"]):
        assert throttle.wait("1.1.1.1", "ada") == 0
        throttle.failed("1.1.1.1", "ada")
    first = throttle.wait("1.1.1.1", "ADA ")
    assert first > 0
    assert throttle.wait("2.2.2.2", "ada") == 0        # the real person is not locked out
    clock.now += first
    assert throttle.wait("1.1.1.1", "ada") == 0
    throttle.failed("1.1.1.1", "ada")
    assert throttle.wait("1.1.1.1", "ada") > first


def test_one_password_against_many_names_is_limited(clock):
    throttle = Throttle()
    for i in range(Throttle.FREE["address"]):
        throttle.failed("1.1.1.1", f"user{i}")
        throttle.failed("1.1.1.1", "mallory")
        throttle.succeeded("1.1.1.1", "mallory")       # a good account does not reset it
    assert throttle.wait("1.1.1.1", "someone-new") > 0


# ── Command line ─────────────────────────────────────────────────────────────

def test_users_command(monkeypatch, capsys):
    def run(*argv, typed=PASSWORD):
        monkeypatch.setattr("sys.stdin", io.StringIO(typed + "\n"))
        return users_cli.main(list(argv))

    assert run("add", "ada", "--role", "admin") == 0
    assert "Sign-in is now on" in capsys.readouterr().out
    assert run("add", "bob") == 0
    assert run("role", "bob", "analyst") == 0
    assert run("disable", "ada") == 2
    assert run("disable", "bob") == 0
    capsys.readouterr()
    assert run() == 0
    out = capsys.readouterr().out
    assert "ada  admin" in out and "bob  analyst  disabled" in out
    assert run("password", "nobody") == 2
    assert run("rename", "bob", "bobby") == 0
    assert "bob now signs in as bobby" in capsys.readouterr().out
    assert run("rename", "bob", "robert") == 2


# ── Changing a name ──────────────────────────────────────────────────────────

def test_renaming_keeps_everything_but_the_name(store):
    token = store.start_session(store.users()[0])
    old = store.users()[0].name
    renamed = store.rename(old, "New.Name", by="test")
    assert renamed.name == "new.name"
    assert store.session(token) == renamed                     # still signed in, same account
    assert store.check_password("new.name", PASSWORD) == renamed
    assert store.check_password(old, PASSWORD) is None
    assert store.last_sign_ins().keys() == {"new.name"}
    log = {e["action"]: e for e in store.audit()}
    assert log["account renamed"]["target"] == f"{old} to new.name"
    assert (log["signed in"]["actor"], log["signed in"]["now"]) == (old, "new.name")


def test_a_former_name_stays_with_its_owner(store):
    """Otherwise the audit log would pin one person's actions on another."""
    old = store.users()[0].name
    store.add("second", "viewer", PASSWORD, by="test")
    store.rename(old, "renamed", by="test")
    for take in (lambda: store.add(old, "viewer", PASSWORD, by="test"),
                 lambda: store.rename("second", old, by="test"),
                 lambda: store.rename("second", "renamed", by="test"),
                 lambda: store.rename("renamed", "renamed", by="test"),
                 lambda: store.rename("renamed", "no spaces", by="test"),
                 lambda: store.rename("nobody", "someone", by="test")):
        with pytest.raises(AccountError):
            take()
    assert store.rename("renamed", old, by="test").name == old      # changing back is fine
    assert {e["now"] for e in store.audit() if e["actor"] == old} <= {None}


def test_an_existing_database_gains_renaming(store):
    """The file made by the first version with accounts, which people already have."""
    with sqlite3.connect(store.path) as db:
        db.execute("DROP TABLE old_names")
        db.execute("PRAGMA user_version = 1")
    before = store.users()
    assert store.users() == before
    assert store.rename(before[0].name, "renamed", by="test").role == before[0].role
