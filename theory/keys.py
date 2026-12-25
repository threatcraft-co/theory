"""
theory.keys
-----------
API keys: where they are kept, and the only way to read one.

A key is looked up in this order:

    1. the process environment   set on purpose for this run, so it wins
    2. the system keychain       macOS Keychain, Windows Credential Manager,
                                 or the desktop keyring on Linux
    3. a .env file               the fallback where there is no keychain

What the keychain protects against: a key in a file that ends up in a
backup, a synced folder, a commit, or another user's hands. It does not stop
a program already running as you: anything run by the same Python can ask the
keychain for the same entry.

Ordinary settings, such as THEORY_LLM or OLLAMA_HOST, stay in .env.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from dotenv import dotenv_values

logger = logging.getLogger(__name__)

__all__ = [
    "KNOWN", "KeychainError", "delete", "drop_from_env_file", "env_files", "get", "is_secret",
    "keychain_available", "keychain_get", "keychain_name", "load_settings", "read_env_file", "store", "stored",
]

SERVICE = "THEORY"

# Offered by `theory keys list`. Feed cookies are named after the feed.
KNOWN = (
    "OTX_API_KEY", "ABUSECH_API_KEY", "GREYNOISE_API_KEY", "ABUSEIPDB_API_KEY", "URLSCAN_API_KEY",
    "VULDB_API_KEY", "NVD_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY",
)
_SECRET_RE = re.compile(r"[A-Z][A-Z0-9_]*_(?:API_KEY|TOKEN|SECRET|PASSWORD)|FEED_COOKIE_[A-Z0-9_]+")

# Keychains cannot be listed, so the names (never the values) are kept in
# one extra entry.
_INDEX = "names"

# Only real operating system stores. keyring can also be configured with
# plaintext or third-party backends, and those must not be used unannounced.
_BACKENDS = {
    "keyring.backends.macOS": "macOS Keychain",
    "keyring.backends.Windows": "Windows Credential Manager",
    "keyring.backends.SecretService": "desktop keyring (Secret Service)",
    "keyring.backends.libsecret": "desktop keyring (libsecret)",
    "keyring.backends.kwallet": "KWallet",
}


class KeychainError(Exception):
    """The keychain is missing, locked or refused. The message is for the user."""


def is_secret(name: str) -> bool:
    return _SECRET_RE.fullmatch(name) is not None


def get(name: str, default: str = "") -> str:
    """A key or setting, from the first place that has it."""
    value = os.environ.get(name, "").strip()
    if value:
        return value
    if is_secret(name):
        try:
            value = keychain_get(name)
        except KeychainError as exc:
            logger.warning("Could not read %s from the keychain: %s", name, exc)
        if value:
            return value
    for path in env_files():
        value = (read_env_file(path).get(name) or "").strip()
        if value:
            return value
    return default


# ── Keychain ─────────────────────────────────────────────────────────────────

def _backend() -> Any | None:
    """The operating system's store, or None. THEORY_KEYCHAIN=off disables it."""
    if os.environ.get("THEORY_KEYCHAIN", "").strip().lower() == "off":
        return None
    try:
        import keyring.backend

        found = [b for b in keyring.backend.get_all_keyring() if type(b).__module__ in _BACKENDS]
        return max(found, key=lambda b: b.priority, default=None)
    except Exception as exc:              # a broken desktop session must not stop a run
        logger.debug("No usable keychain: %s", exc)
        return None


def keychain_available() -> bool:
    return _backend() is not None


def keychain_name() -> str:
    backend = _backend()
    return _BACKENDS.get(type(backend).__module__, "system keychain") if backend else ""


def keychain_get(name: str) -> str:
    backend = _backend()
    if backend is None:
        return ""
    return (_call(backend.get_password, SERVICE, name) or "").strip()


def store(name: str, value: str) -> None:
    """Save a key, and read it back before saying it worked."""
    if not is_secret(name):
        raise KeychainError(f"{name} is a setting, not a key. Put it in .env")
    value = value.strip()
    if not value:
        raise KeychainError("The key is empty.")
    backend = _backend()
    if backend is None:
        raise KeychainError("There is no system keychain here.")
    _call(backend.set_password, SERVICE, name, value)
    if _call(backend.get_password, SERVICE, name) != value:
        raise KeychainError(f"{name} did not read back correctly.")
    _write_index(backend, set(_index(backend)) | {name})


def delete(name: str) -> bool:
    """Remove a key. False if the keychain did not have it."""
    backend = _backend()
    if backend is None or _call(backend.get_password, SERVICE, name) is None:
        return False
    _call(backend.delete_password, SERVICE, name)
    _write_index(backend, set(_index(backend)) - {name})
    return True


def stored() -> list[str]:
    """Names of the keys THEORY put in the keychain."""
    backend = _backend()
    if backend is None:
        return []
    names = set(_index(backend)) | set(KNOWN)
    return sorted(n for n in names if _call(backend.get_password, SERVICE, n))


def _index(backend: Any) -> list[str]:
    try:
        names = json.loads(_call(backend.get_password, SERVICE, _INDEX) or "[]")
    except ValueError:
        return []
    return [n for n in names if isinstance(n, str) and is_secret(n)] if isinstance(names, list) else []


def _write_index(backend: Any, names: set[str]) -> None:
    extra = sorted(names - set(KNOWN))    # the known ones are always looked for
    if extra != _index(backend):
        _call(backend.set_password, SERVICE, _INDEX, json.dumps(extra))


def _call(function: Any, *args: str) -> Any:
    try:
        return function(*args)
    except Exception as exc:              # each backend raises its own types
        # Never include the arguments: one of them is the key.
        raise KeychainError(f"{type(exc).__name__} from the {SERVICE} keychain entry") from None


# ── .env ─────────────────────────────────────────────────────────────────────

def env_files() -> list[Path]:
    """The .env files THEORY reads: its own first, then the working directory."""
    found: list[Path] = []
    if not os.environ.get("THEORY_DISABLE_DOTENV"):
        own = next((p / ".env" for p in Path(__file__).resolve().parents if (p / ".env").is_file()), None)
        if own:
            found.append(own)
    local = Path(".env").resolve()
    if local.is_file() and local not in found:
        found.append(local)
    return found


def load_settings() -> None:
    """Put the settings from .env into the environment, but not the keys.

    A key in the environment is passed on to every program THEORY starts.
    """
    if os.environ.get("THEORY_DISABLE_DOTENV"):
        return
    for path in env_files()[:1]:
        for name, value in read_env_file(path, interpolate=True).items():
            if value is not None and not is_secret(name):
                os.environ.setdefault(name, value)


def read_env_file(path: Path, *, interpolate: bool = False) -> dict[str, str | None]:
    # Not interpolated for keys: a "$" in a key is part of the key.
    try:
        return dict(dotenv_values(path, interpolate=interpolate, encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError) as exc:
        logger.warning("Could not read %s: %s", path, type(exc).__name__)
        return {}


def drop_from_env_file(path: Path, names: set[str]) -> None:
    """Remove the lines that set `names`. Everything else stays as it was."""
    if not path.is_file() or not names:
        return
    # A link is followed, so that the real file is the one cleaned.
    path = path.resolve()
    pattern = re.compile(r"\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")
    lines = path.read_bytes().decode("utf-8").splitlines(keepends=True)
    kept = [
        line for line in lines
        if not ((match := pattern.match(line.lstrip("\ufeff"))) and match.group(1) in names)
    ]
    if kept == lines:
        return
    # Written beside the original and swapped in, so a crash cannot lose it.
    # mkstemp creates the file readable by its owner only.
    handle, scratch = tempfile.mkstemp(dir=path.parent, prefix=".env-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as out:
            out.writelines(kept)
        os.replace(scratch, path)
    except BaseException:
        Path(scratch).unlink(missing_ok=True)
        raise
