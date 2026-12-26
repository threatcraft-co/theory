"""
theory.keys_cli
---------------
    theory keys                 where each key is kept
    theory keys set NAME        save a key (asks for it, never on the command line)
    theory keys delete NAME
    theory keys import          move keys from .env into the keychain
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from collections.abc import Collection

from theory import keys


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="theory keys", description="Keep API keys in the system keychain.")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("list", help="show where each key is kept (never the key)")
    setting = commands.add_parser("set", help="save a key; you are asked for it, or it is read from a pipe")
    setting.add_argument("name", metavar="NAME", help="for example OTX_API_KEY")
    removing = commands.add_parser("delete", help="remove a key from the keychain")
    removing.add_argument("name", metavar="NAME")
    commands.add_parser("import", help="move keys from .env into the keychain")
    args = parser.parse_args(argv)

    try:
        if args.command == "set":
            return _set(args.name.strip().upper())
        if args.command == "delete":
            return _delete(args.name.strip().upper())
        if args.command == "import":
            return _import()
        return _list()
    except keys.KeychainError as exc:
        return _fail(str(exc))


def _list() -> int:
    in_keychain = keys.stored()
    in_files = keys_in_files()
    print(f"\nKeychain: {keys.keychain_name() or 'none found, so keys are read from .env'}\n")
    names = sorted({*keys.KNOWN, *in_keychain, *in_files})
    width = max(map(len, names))
    for name in names:
        places = places_of(name, in_keychain, in_files)
        note = f"{places[0]} (also in: {', '.join(places[1:])})" if len(places) > 1 else "".join(places)
        print(f"  {name:<{width}}  {note or '-'}")
    if in_files and keys.keychain_available():
        print("\nMove the ones in .env to the keychain with: theory keys import")
    print()
    return 0


def places_of(name: str, in_keychain: Collection[str], in_files: Collection[str]) -> list[str]:
    """Everywhere a key is kept. The first place is the one used."""
    places = []
    if os.environ.get(name, "").strip():
        places.append("environment")
    if name in in_keychain:
        places.append("keychain")
    if name in in_files:
        places.append(".env file")
    return places


def _set(name: str) -> int:
    if not keys.is_secret(name):
        return _fail(f"{name} is not a key THEORY uses. Settings belong in .env")
    if not keys.keychain_available():
        return _fail("There is no system keychain here. Put the key in .env instead.")
    value = getpass.getpass(f"{name}: ") if sys.stdin.isatty() else sys.stdin.readline()
    keys.store(name, value)
    print(f"Saved {name} in the {keys.keychain_name()}.")
    if name in keys_in_files():
        print("An older copy is still in .env. The keychain is used first. "
              "Remove that line when you are ready.")
    return 0


def _delete(name: str) -> int:
    if not keys.delete(name):
        return _fail(f"{name} is not in the keychain.")
    print(f"Deleted {name} from the {keys.keychain_name()}.")
    return 0


def _import() -> int:
    if not keys.keychain_available():
        return _fail("There is no system keychain here, so .env was left as it is.")
    already = set(keys.stored())
    moved: list[str] = []
    for path in keys.env_files():
        values = {n: v.strip() for n, v in keys.read_env_file(path).items() if v and v.strip() and keys.is_secret(n)}
        done: set[str] = set()
        for name, value in values.items():
            if name in already and keys.keychain_get(name) != value:
                print(f"  Skipped {name}: the keychain has a different value. {path} was not changed for it.")
                continue
            keys.store(name, value)       # reads the key back, or raises
            already.add(name)
            done.add(name)
            # One at a time: if a later key fails, this one is already moved.
            keys.drop_from_env_file(path, {name})
            print(f"  Moved {name}")
        moved += sorted(done)
    if not moved:
        print("No keys to move.")
        return 0
    print(f"\n{len(moved)} moved to the {keys.keychain_name()} and removed from .env.")
    print("Backups and synced copies of the old .env still hold them. Replace any key that may have leaked.")
    return 0


def keys_in_files() -> set[str]:
    return {
        name for path in keys.env_files()
        for name, value in keys.read_env_file(path).items() if value and value.strip() and keys.is_secret(name)
    }


def _fail(message: str) -> int:
    print(f"\n[theory] {message}\n", file=sys.stderr)
    return 2
