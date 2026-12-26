"""
theory.users_cli
----------------
    theory users                     who can sign in
    theory users add priya --role analyst
    theory users rename priya priya.nair
    theory users role priya admin
    theory users password priya
    theory users disable priya       and `enable`

The first account must be an admin, and adding it turns sign-in on.
"""

from __future__ import annotations

import argparse
import getpass
import sys

from theory.accounts import ROLES, AccountError, Accounts

_BY = "command line"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="theory users", description="Manage who can sign in to `theory serve`.")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("list", help="show every account")
    adding = commands.add_parser("add", help="add an account; you are asked for its password")
    adding.add_argument("name", help="the name they will sign in with, for example: priya")
    adding.add_argument("--role", choices=list(ROLES), default="viewer", help="default: viewer")
    renaming = commands.add_parser("rename", help="change the name someone signs in with")
    renaming.add_argument("name", help="the name now")
    renaming.add_argument("new_name", help="the new name")
    role = commands.add_parser("role", help="change what someone may do")
    role.add_argument("name")
    role.add_argument("role", choices=list(ROLES))
    for command, text in (
        ("password", "set a new password, and sign them out everywhere"),
        ("disable", "stop an account from signing in, and sign it out"),
        ("enable", "let a disabled account sign in again"),
    ):
        commands.add_parser(command, help=text).add_argument("name")
    args = parser.parse_args(argv)

    accounts = Accounts()
    try:
        if args.command == "add":
            first = not accounts.enabled()
            user = accounts.add(args.name, args.role, _ask_password(), by=_BY)
            print(f"Added {user.name} as {user.role}.")
            if first:
                print("Sign-in is now on. The link printed by `theory serve` no longer gives access by itself.")
        elif args.command == "rename":
            user = accounts.rename(args.name, args.new_name, by=_BY)
            print(f"{args.name} now signs in as {user.name}. The password is the same.")
        elif args.command == "role":
            accounts.set_role(args.name, args.role, by=_BY)
            print(f"{args.name} is now {args.role}.")
        elif args.command == "password":
            accounts.set_password(args.name, _ask_password(), by=_BY)
            print(f"Changed the password for {args.name}, and signed them out everywhere.")
        elif args.command in {"disable", "enable"}:
            accounts.set_active(args.name, args.command == "enable", by=_BY)
            print(f"{args.name} is {args.command}d.")
        else:
            _list(accounts)
    except AccountError as exc:
        print(f"\n[theory] {exc}\n", file=sys.stderr)
        return 2
    return 0


def _list(accounts: Accounts) -> None:
    users = accounts.users()
    if not users:
        print("\nNo accounts, so sign-in is off. To turn it on, add yourself, with your own name in place of priya:"
              "\n\n  theory users add priya --role admin\n")
        return
    width = max(len(u.name) for u in users)
    print()
    for user in users:
        print(f"  {user.name:<{width}}  {user.role:<8} {'' if user.active else 'disabled'}".rstrip())
    print()


def _ask_password() -> str:
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\r\n")
    password = getpass.getpass("Password: ")
    if getpass.getpass("Again: ") != password:
        raise AccountError("The two passwords are different.")
    return password
