"""
theory serve — local web UI.

Called from _cli.main() when the first argument is "serve".
Uses argparse to stay consistent with the rest of the CLI.
"""

from __future__ import annotations

import argparse
import sys


def cmd_serve(argv: list[str]) -> None:
    """Entry point for `theory serve [options]`."""

    p = argparse.ArgumentParser(
        prog="theory serve",
        description="Start the THEORY web UI on localhost.",
    )
    p.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind address (default: 127.0.0.1). Non-loopback addresses "
             "require --expose-api-keys.",
    )
    p.add_argument(
        "--expose-api-keys",
        action="store_true",
        help=(
            "Permit binding to a non-loopback address. The settings API can "
            "read key names and change your API keys, so this exposes them "
            "to anyone who can reach the port. Almost never what you want."
        ),
    )
    p.add_argument(
        "--public-url",
        metavar="URL",
        help=(
            "The one HTTPS address people reach this through, such as "
            "https://theory.example.com on a Cloudflare Tunnel. THEORY keeps "
            "listening only on this machine. Needs sign-in to be on."
        ),
    )
    p.add_argument(
        "--port",
        type=int,
        default=8088,
        help="Port to listen on (default: 8088).",
    )
    p.add_argument(
        "--no-open",
        action="store_true",
        help="Don't auto-open the browser.",
    )
    p.add_argument(
        "--reload",
        action="store_true",
        help="Auto-reload on code changes (dev only).",
    )

    args = p.parse_args(argv)

    # Refuse to expose the settings API by accident.
    if args.host not in {"127.0.0.1", "localhost", "::1"} and not args.expose_api_keys:
        print(
            f"\n  Refusing to bind to {args.host}.\n\n"
            "  theory serve exposes a settings API that can read which API keys\n"
            "  are configured and change them. On a non-loopback address\n"
            "  that is reachable by anyone who can reach the port.\n\n"
            "  Use the default (127.0.0.1), or pass --expose-api-keys if you\n"
            "  genuinely intend this.\n"
        )
        sys.exit(1)

    if args.public_url:
        _check_public(args)

    # Dependency check
    try:
        import uvicorn
    except ImportError:
        print(
            "\n  theory serve requires extra dependencies.\n"
            "  Install them with:\n\n"
            '    pip install -e ".[serve]"\n'
        )
        sys.exit(1)

    from server.auth import SESSION_TOKEN, accounts

    url = f"http://{args.host}:{args.port}/"
    print("\n  THEORY web UI")
    if accounts().enabled():
        print(f"  {url}")
        if args.public_url:
            from server import app, public

            public.allow(args.public_url, app.ALLOWED_HOSTS)
            print(f"  https://{args.public_url}/  (through your tunnel)")
        print("\n  Sign in with your account. Manage accounts with: theory users\n")
    else:
        # The page reads this token from the URL fragment and echoes it in
        # X-Theory-Token. Fragments are never sent to a server, so it stays
        # out of Referer headers and proxy logs.
        url += f"#token={SESSION_TOKEN}"
        print(f"  {url}")
        print("\n  This link gives full access until you stop the server. The API refuses")
        print("  requests without it, so a web page you visit cannot drive this server.")
        print("  To have people sign in instead: theory users add NAME --role admin\n")

    if not args.no_open and not args.reload:
        import threading
        import time
        import webbrowser

        def _open():
            time.sleep(1.2)
            webbrowser.open(url)

        threading.Thread(target=_open, daemon=True).start()

    uvicorn.run(
        "server.app:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level="info",
        access_log=False,
        # server/public.py decides what to believe about who is asking. By default
        # uvicorn believes X-Forwarded-For from any program on this machine.
        proxy_headers=False,
    )


def _check_public(args: argparse.Namespace) -> None:
    """Refuse a public address that would not be safe. Leaves the bare host name in args."""
    from server.public import parse
    from theory.accounts import Accounts

    problem = None
    try:
        args.public_url = parse(args.public_url)
    except ValueError as exc:
        problem = str(exc)
    if problem is None and args.host not in {"127.0.0.1", "localhost", "::1"}:
        problem = "--public-url works only while THEORY listens on this machine. Leave out --host."
    if problem is None and args.reload:
        problem = "--public-url cannot be used with --reload."
    if problem is None and not Accounts().enabled():
        problem = (
            "Turn on sign-in before giving THEORY a public address. Add yourself, with your\n"
            "  own name in place of priya:\n\n    theory users add priya --role admin"
        )
    if problem:
        print(f"\n  {problem}\n")
        sys.exit(1)
