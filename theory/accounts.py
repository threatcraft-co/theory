"""
theory.accounts
---------------
People who can sign in, what each may do, and a record of what they did.

Everything is in one SQLite file. Passwords are stored as scrypt hashes and
session tokens as SHA-256 hashes, so a copy of the file signs nobody in.

With no accounts, `theory serve` works as it always has: whoever opens the
link it prints has full access. Adding the first account turns sign-in on.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from theory.paths import output_dir

__all__ = ["ROLES", "AccountError", "Accounts", "User", "allows"]

# Each role adds to the one before it.
ROLES: dict[str, frozenset[str]] = {
    "viewer":  frozenset({"read"}),
    "analyst": frozenset({"read", "run"}),
    "admin":   frozenset({"read", "run", "manage"}),
}

# NIST SP 800-63B asks for 15 where the password is the only factor. Length
# is what matters: there are no rules about digits or symbols.
MIN_PASSWORD, MAX_PASSWORD = 15, 256

IDLE_SECONDS = 8 * 3600        # signed out after a working day without use
LIFETIME_SECONDS = 24 * 3600   # and once a day regardless

# scrypt cost: about 128 MB and a tenth of a second for each check.
_N, _R, _P = 2**17, 8, 1
_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_AUDIT_ROWS = 100_000

_SCHEMA = """
CREATE TABLE users (
    id         INTEGER PRIMARY KEY,
    name       TEXT NOT NULL UNIQUE,
    role       TEXT NOT NULL,
    password   TEXT NOT NULL,
    active     INTEGER NOT NULL DEFAULT 1,
    created_at REAL NOT NULL
);
CREATE TABLE sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at REAL NOT NULL,
    used_at    REAL NOT NULL
);
CREATE TABLE audit (
    id     INTEGER PRIMARY KEY,
    at     REAL NOT NULL,
    actor  TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT ''
);
"""
# Names an account used before. The audit log keeps the name each thing was
# done under, so nobody else may ever take one, or the log would mislead.
_OLD_NAMES = """
CREATE TABLE old_names (
    name    TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE
)
"""
_VERSION = 2

# One password check at a time: each needs 128 MB, so a burst of sign-in
# attempts must queue instead of exhausting memory.
_hashing = threading.Lock()


class AccountError(Exception):
    """The change was refused. The message is for the user."""


@dataclass(frozen=True)
class User:
    id: int
    name: str
    role: str
    active: bool
    created_at: float


def allows(role: str, permission: str) -> bool:
    return permission in ROLES.get(role, frozenset())


class Accounts:
    def __init__(self, path: Path | None = None):
        self.path = path or output_dir() / "theory.db"

    # ── Storage ──────────────────────────────────────────────────────────

    @contextmanager
    def _open(self) -> Iterator[sqlite3.Connection]:
        """One transaction: committed together, or not at all."""
        if not self.path.exists():
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Created empty first, so it is never readable by others.
            os.close(os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600))
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys = ON")
            # Taken up front, so a check and the change based on it cannot
            # be split by another process.
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                for statement in _SCHEMA.split(";"):
                    db.execute(statement)
            if version < 2:
                db.execute(_OLD_NAMES)
                db.execute(f"PRAGMA user_version = {_VERSION}")
            elif version > _VERSION:
                raise AccountError(f"{self.path} was made by a newer version of THEORY.")
            yield db
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    # ── People ───────────────────────────────────────────────────────────

    def enabled(self) -> bool:
        """Is sign-in on? True once any account exists, even a disabled one."""
        if not self.path.exists():
            return False
        with self._open() as db:
            return db.execute("SELECT 1 FROM users LIMIT 1").fetchone() is not None

    def users(self) -> list[User]:
        if not self.path.exists():
            return []
        with self._open() as db:
            return [_user(row) for row in db.execute("SELECT * FROM users ORDER BY name")]

    def last_sign_ins(self) -> dict[str, float]:
        """When each person last signed in, by current name. Read from the audit log."""
        if not self.path.exists():
            return {}
        with self._open() as db:
            return dict(db.execute(
                "SELECT COALESCE(users.name, actor), MAX(at) FROM audit "
                "LEFT JOIN old_names ON old_names.name = actor LEFT JOIN users ON users.id = user_id "
                "WHERE action = 'signed in' GROUP BY 1").fetchall())

    def add(self, name: str, role: str, password: str, *, by: str) -> User:
        name = _clean_name(name)
        _check_role(role)
        _check_password(password, name)
        hashed = _hash(password)
        with self._open() as db:
            first = db.execute("SELECT 1 FROM users LIMIT 1").fetchone() is None
            if first and role != "admin":
                raise AccountError("The first account must be an admin, or nobody could manage the rest.")
            _check_unused(db, name)
            try:
                db.execute(
                    "INSERT INTO users (name, role, password, created_at) VALUES (?, ?, ?, ?)",
                    (name, role, hashed, time.time()),
                )
            except sqlite3.IntegrityError:
                raise AccountError(f"There is already an account called {name}.") from None
            _record(db, by, "account added", f"{name} ({role})")
            return _find(db, name)

    def rename(self, name: str, new: str, *, by: str) -> User:
        """Change a name. The person stays signed in, and keeps role and password."""
        new = _clean_name(new)
        with self._open() as db:
            user = _find(db, name)
            if new == user.name:
                raise AccountError(f"The name is already {new}.")
            _check_unused(db, new, but_by=user)
            try:
                db.execute("UPDATE users SET name = ? WHERE id = ?", (new, user.id))
            except sqlite3.IntegrityError:
                raise AccountError(f"There is already an account called {new}.") from None
            db.execute("DELETE FROM old_names WHERE name = ?", (new,))      # changing back
            db.execute("INSERT INTO old_names VALUES (?, ?)", (user.name, user.id))
            _record(db, by, "account renamed", f"{user.name} to {new}")
            return _find(db, new)

    def set_role(self, name: str, role: str, *, by: str) -> None:
        _check_role(role)
        with self._open() as db:
            user = _find(db, name)
            if role != "admin":
                _keep_an_admin(db, user)
            db.execute("UPDATE users SET role = ? WHERE id = ?", (role, user.id))
            _record(db, by, "role changed", f"{user.name}: {user.role} to {role}")

    def set_active(self, name: str, active: bool, *, by: str) -> None:
        with self._open() as db:
            user = _find(db, name)
            if not active:
                _keep_an_admin(db, user)
                _sign_out_everywhere(db, user)
            db.execute("UPDATE users SET active = ? WHERE id = ?", (int(active), user.id))
            _record(db, by, "account enabled" if active else "account disabled", user.name)

    def set_password(self, name: str, password: str, *, by: str) -> None:
        name = _clean_name(name)
        _check_password(password, name)
        hashed = _hash(password)
        with self._open() as db:
            user = _find(db, name)
            db.execute("UPDATE users SET password = ? WHERE id = ?", (hashed, user.id))
            _sign_out_everywhere(db, user)
            _record(db, by, "password changed", user.name)

    # ── Signing in ───────────────────────────────────────────────────────

    def check_password(self, name: str, password: str) -> User | None:
        """The account, if the name and password are right and it is active."""
        with self._open() as db:
            row = db.execute(
                "SELECT * FROM users WHERE name = ?", (name.strip().lower(),)).fetchone()
        # Unknown and disabled accounts cost the same time as real ones, so
        # the delay does not reveal which names exist.
        right = _verify(password[:MAX_PASSWORD + 1], row["password"] if row else _decoy())
        return _user(row) if row and right and row["active"] else None

    def start_session(self, user: User) -> str:
        """A new session token. Only its hash is stored."""
        token = secrets.token_urlsafe(32)
        now = time.time()
        with self._open() as db:
            db.execute("DELETE FROM sessions WHERE used_at < ? OR created_at < ?",
                       (now - IDLE_SECONDS, now - LIFETIME_SECONDS))
            db.execute("INSERT INTO sessions VALUES (?, ?, ?, ?)", (_digest(token), user.id, now, now))
            _record(db, user.name, "signed in")
        return token

    def session(self, token: str) -> User | None:
        """Who this session belongs to, checked against the database each time.

        So a disabled account or a changed role takes effect at once.
        """
        if not token or not self.path.exists():
            return None
        now = time.time()
        with self._open() as db:
            row = db.execute(
                "SELECT users.*, sessions.used_at FROM sessions JOIN users ON users.id = user_id "
                "WHERE token_hash = ? AND active = 1 AND sessions.used_at > ? AND sessions.created_at > ?",
                (_digest(token), now - IDLE_SECONDS, now - LIFETIME_SECONDS),
            ).fetchone()
            if row is None:
                return None
            if now - row["used_at"] > 60:      # not on every request
                db.execute("UPDATE sessions SET used_at = ? WHERE token_hash = ?", (now, _digest(token)))
            return _user(row)

    def end_session(self, token: str, user: User) -> None:
        with self._open() as db:
            db.execute("DELETE FROM sessions WHERE token_hash = ?", (_digest(token),))
            _record(db, user.name, "signed out")

    # ── Record ───────────────────────────────────────────────────────────

    def record(self, actor: str, action: str, target: str = "") -> None:
        with self._open() as db:
            _record(db, actor, action, target)

    def audit(self, limit: int = 200) -> list[dict]:
        """Newest first. `now` is the current name of someone renamed since, or None."""
        if not self.path.exists():
            return []
        with self._open() as db:
            rows = db.execute(
                "SELECT at, actor, action, target, users.name AS now FROM audit "
                "LEFT JOIN old_names ON old_names.name = actor LEFT JOIN users ON users.id = user_id "
                "ORDER BY audit.id DESC LIMIT ?", (limit,))
            return [dict(row) for row in rows]


def _user(row: sqlite3.Row) -> User:
    return User(row["id"], row["name"], row["role"], bool(row["active"]), row["created_at"])


def _find(db: sqlite3.Connection, name: str) -> User:
    row = db.execute("SELECT * FROM users WHERE name = ?", (name.strip().lower(),)).fetchone()
    if row is None:
        raise AccountError(f"There is no account called {name}.")
    return _user(row)


def _check_unused(db: sqlite3.Connection, name: str, but_by: User | None = None) -> None:
    row = db.execute("SELECT user_id FROM old_names WHERE name = ?", (name,)).fetchone()
    if row and (but_by is None or row["user_id"] != but_by.id):
        raise AccountError(f"{name} was someone else's name before, and the audit log still uses it. Choose another.")


def _keep_an_admin(db: sqlite3.Connection, user: User) -> None:
    others = db.execute(
        "SELECT 1 FROM users WHERE role = 'admin' AND active = 1 AND id != ? LIMIT 1", (user.id,)).fetchone()
    if user.role == "admin" and user.active and others is None:
        raise AccountError(f"{user.name} is the only active admin. Make someone else an admin first.")


def _sign_out_everywhere(db: sqlite3.Connection, user: User) -> None:
    db.execute("DELETE FROM sessions WHERE user_id = ?", (user.id,))


def _record(db: sqlite3.Connection, actor: str, action: str, target: str = "") -> None:
    db.execute("INSERT INTO audit (at, actor, action, target) VALUES (?, ?, ?, ?)",
               (time.time(), actor, action, target[:200]))
    db.execute("DELETE FROM audit WHERE id <= (SELECT MAX(id) FROM audit) - ?", (_AUDIT_ROWS,))


def _clean_name(name: str) -> str:
    name = name.strip().lower()
    if not _NAME.fullmatch(name):
        raise AccountError("Names use letters, digits, dots, dashes and underscores, up to 64 characters.")
    return name


def _check_role(role: str) -> None:
    if role not in ROLES:
        raise AccountError(f"The role must be one of: {', '.join(ROLES)}.")


def _check_password(password: str, name: str) -> None:
    if len(password) < MIN_PASSWORD:
        raise AccountError(f"The password must be at least {MIN_PASSWORD} characters. A few random words work well.")
    if len(password) > MAX_PASSWORD:
        raise AccountError(f"The password must be at most {MAX_PASSWORD} characters.")
    if len(set(password)) < 5 or (len(name) > 3 and name in password.lower()):
        raise AccountError("That password is too easy to guess.")


# ── Hashing ──────────────────────────────────────────────────────────────

def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    with _hashing:
        return hashlib.scrypt(
            password.encode("utf-8", "surrogatepass"), salt=salt, n=n, r=r, p=p,
            maxmem=256 * n * r, dklen=32,
        )


def _hash(password: str) -> str:
    salt = secrets.token_bytes(16)
    return f"scrypt${_N}${_R}${_P}${salt.hex()}${_scrypt(password, salt, _N, _R, _P).hex()}"


def _verify(password: str, stored: str) -> bool:
    _, n, r, p, salt, expected = stored.split("$")
    actual = _scrypt(password, bytes.fromhex(salt), int(n), int(r), int(p))
    return hmac.compare_digest(actual, bytes.fromhex(expected))


def _decoy() -> str:
    return f"scrypt${_N}${_R}${_P}${'00' * 16}${'00' * 32}"


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


# ── Guessing ─────────────────────────────────────────────────────────────

class Throttle:
    """Slows down repeated wrong passwords.

    Counted per address and name together, so guessing at someone's account
    does not lock that person out from their own desk. A second, higher
    limit per address covers one password tried against many names.
    """

    FREE = {"pair": 5, "address": 30}
    MAX_WAIT = 15 * 60
    _MAX_ENTRIES = 10_000

    def __init__(self) -> None:
        self._failures: dict[tuple, tuple[int, float]] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _keys(address: str, name: str) -> tuple[tuple, tuple]:
        return ("pair", address, name.strip().lower()[:64]), ("address", address)

    def wait(self, address: str, name: str) -> int:
        """Seconds until another attempt is allowed. 0 means now."""
        now = time.monotonic()
        with self._lock:
            waits = [0.0]
            for key in self._keys(address, name):
                count, last = self._failures.get(key, (0, 0.0))
                over = count - self.FREE[key[0]]
                if over >= 0:
                    waits.append(last + min(30 * 2 ** min(over, 10), self.MAX_WAIT) - now)
        return max(0, int(max(waits) + 0.999))

    def failed(self, address: str, name: str) -> None:
        now = time.monotonic()
        with self._lock:
            if len(self._failures) >= self._MAX_ENTRIES:
                self._failures = {
                    k: v for k, v in self._failures.items() if now - v[1] < self.MAX_WAIT}
            for key in self._keys(address, name):
                count, last = self._failures.get(key, (0, now))
                if now - last > 2 * self.MAX_WAIT:
                    count = 0
                self._failures[key] = (count + 1, now)

    def succeeded(self, address: str, name: str) -> None:
        pair, everyone = self._keys(address, name)
        with self._lock:
            self._failures.pop(pair, None)
            # Take back this attempt only: one good account must not clear
            # the wrong guesses made at others from the same address.
            count, last = self._failures.get(everyone, (0, 0.0))
            if count:
                self._failures[everyone] = (count - 1, last)
