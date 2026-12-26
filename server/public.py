"""
One public HTTPS address in front of a THEORY that listens only on this machine.

Meant for Cloudflare Tunnel: Cloudflare takes the HTTPS connection, and cloudflared,
on this machine, passes each request on over plain HTTP. THEORY then has to be told
the address, that the visitor used HTTPS, and who the visitor is.

Off unless `theory serve --public-url` names the address.
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from starlette.datastructures import Headers

_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = re.compile(rf"(?:{_LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?")

# The one public host name, once allow() has been called.
host: str | None = None


def parse(url: str) -> str:
    """The host name in an address like https://theory.example.com. Nothing else is accepted."""
    parts = urlsplit(url.strip().lower())
    name = parts.netloc
    if parts.scheme != "https" or parts.path not in {"", "/"} or parts.query or parts.fragment \
            or len(name) > 253 or not _HOST.fullmatch(name):
        raise ValueError("Give one full HTTPS address and nothing after it, for example https://theory.example.com")
    return name


def allow(name: str, allowed_hosts: list[str]) -> None:
    """Accept requests for this name. Call before the server starts."""
    global host
    host = name
    allowed_hosts.append(name)


def visitor(headers: Headers) -> str:
    """Who is behind a request that came through Cloudflare, for limiting password guesses.

    Cloudflare sets CF-Connecting-IP, and puts the same address last in
    X-Forwarded-For after anything the visitor sent. If the two are missing or
    disagree, all such visitors share one limit, so a forged header gains nothing.
    """
    named = headers.getlist("cf-connecting-ip")
    last = ",".join(headers.getlist("x-forwarded-for")).split(",")[-1]
    try:
        address = ipaddress.ip_address(named[0].strip()) if len(named) == 1 else None
        if address is None or address != ipaddress.ip_address(last.strip()):
            return "unknown visitor"
    except ValueError:
        return "unknown visitor"
    # One person usually has a whole /64 of IPv6 addresses to pick from.
    return str(address) if address.version == 4 else str(ipaddress.ip_network((address, 64), strict=False))


class PublicAddress:
    """Corrects the scheme and the visitor for requests to the public address."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if host is not None and scope["type"] == "http":
            headers = Headers(scope=scope)
            if is_public(headers):
                scope = {**scope, "scheme": "https", "client": (visitor(headers), 0)}
        await self.app(scope, receive, send)


def is_public(headers: Headers) -> bool:
    return host is not None and headers.get("host", "").lower().split(":")[0] == host
