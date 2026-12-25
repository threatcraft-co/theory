"""
theory.safe_http
----------------
The only place THEORY opens an outbound connection.

A URL THEORY fetches is not always one THEORY chose. Feed addresses can be
edited, sitemaps list further URLs, and any server can answer with a
redirect. Python's urlopen follows all of them, to any address, and repeats
every request header at the new destination. That gives a hostile or
compromised feed two things it should not have: a way to make this machine
request internal services and cloud metadata, and a way to be sent the API
key that was meant for someone else.

`urlopen` here is a drop-in replacement with four rules:

  * https only, on every hop, unless the caller allows http.
  * No connection to a private, loopback, link-local or otherwise
    non-public address, unless the caller allows it. The check is made on
    the address actually being connected to, so a hostname that resolves
    differently a moment later (DNS rebinding) does not get past it.
  * A redirect to a different origin carries no credentials. Only the
    headers in _SAFE_CROSS_ORIGIN survive.
  * Only http and https exist. There is no file:, ftp: or data: handler.

Behind an HTTP(S) proxy the proxy makes the connection and resolves the
name, so the address rule can only be applied to literal addresses and
localhost names; anything stricter has to be enforced by the proxy.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

__all__ = ["BlockedRequest", "is_loopback_url", "is_public_address", "urlopen"]

_SAFE_CROSS_ORIGIN = frozenset({"user-agent", "accept", "accept-language"})

# IPv6 ranges that embed an IPv4 address the packet will really be sent to.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


class BlockedRequest(urllib.error.URLError):
    """Refused by policy. Never retry: the answer cannot change."""


def is_public_address(value: str) -> bool:
    """True when `value` is an IP address on the public internet."""
    try:
        addr = ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address):
        embedded = addr.ipv4_mapped or addr.sixtofour
        if embedded is None and addr in _NAT64:
            embedded = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
        if embedded is not None:
            return is_public_address(str(embedded))
    return addr.is_global and not addr.is_multicast and not addr.is_reserved


def is_loopback_url(url: str) -> bool:
    """True when the URL names this machine."""
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _check_url(url: str, *, allow_http: bool, allow_private: bool) -> None:
    """The checks that need no DNS. Applied to every hop."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower().rstrip(".")
    except ValueError as exc:
        raise BlockedRequest(f"refusing malformed URL: {exc}") from exc

    scheme = parts.scheme.lower()
    if scheme != "https" and not (allow_http and scheme == "http"):
        raise BlockedRequest(f"refusing non-https URL ({scheme or 'no scheme'}) for {host}")
    if not host:
        raise BlockedRequest("refusing URL with no host")
    if allow_private:
        return
    if is_loopback_url(url):
        raise BlockedRequest(f"refusing to connect to this machine ({host})")
    try:
        # inet_aton also accepts the short, octal and hex spellings that the
        # system resolver would accept (127.1, 0x7f000001, 2130706433).
        literal = host if ":" in host else socket.inet_ntoa(socket.inet_aton(host))
    except OSError:
        return  # a name; checked again when it is resolved
    if not is_public_address(literal):
        raise BlockedRequest(f"refusing to connect to non-public address {host}")


def _public_create_connection(address, timeout=None, source_address=None, **_):
    """socket.create_connection, restricted to public addresses.

    Connects to the address it checked. Checking a name and then letting the
    socket layer resolve it again would leave a gap between the two answers.
    """
    host, port = address
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    blocked = [info[4][0] for info in infos if not is_public_address(info[4][0])]
    if blocked or not infos:
        # One bad answer condemns the name: a mixed reply is what an attack
        # looks like, and no legitimate feed publishes one.
        raise BlockedRequest(f"{host} resolves to non-public address {', '.join(blocked) or '(none)'}")

    last: OSError | None = None
    for family, kind, proto, _canon, sockaddr in infos:
        sock = socket.socket(family, kind, proto)
        try:
            if timeout is not None and timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last = exc
            sock.close()
    assert last is not None
    raise last


def _guarded(connection_class, proxied: bool):
    """A connection factory that applies the address rule, unless a proxy
    is making the real connection."""
    if proxied:
        return connection_class

    def build(host, **kwargs):
        conn = connection_class(host, **kwargs)
        conn._create_connection = _public_create_connection
        return conn

    return build


def _is_proxied(req: urllib.request.Request) -> bool:
    return bool(getattr(req, "_tunnel_host", None)) or req.has_proxy()


class _HTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_guarded(http.client.HTTPConnection, _is_proxied(req)), req)


class _HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(
            _guarded(http.client.HTTPSConnection, _is_proxied(req)), req, context=self._context,
        )


class _Policy(urllib.request.BaseHandler):
    """Checks every request before it is opened, redirects included."""

    handler_order = 100

    def __init__(self, *, allow_http: bool, allow_private: bool) -> None:
        self._rules = {"allow_http": allow_http, "allow_private": allow_private}

    def http_request(self, req):
        _check_url(req.full_url, **self._rules)
        return req

    https_request = http_request


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    return scheme, (parts.hostname or "").lower(), parts.port or {"http": 80, "https": 443}.get(scheme)


class _Redirects(urllib.request.HTTPRedirectHandler):
    max_redirections = 5

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and _origin(req.full_url) != _origin(new.full_url):
            new.headers = {k: v for k, v in new.headers.items() if k.lower() in _SAFE_CROSS_ORIGIN}
        return new


def urlopen(
    req: urllib.request.Request | str,
    timeout: float | None = None,
    *,
    allow_http: bool = False,
    allow_private: bool = False,
) -> Any:
    """Open a URL under the rules in the module docstring.

    `allow_private` is for destinations the user configured on purpose, such
    as a model running on this machine. Never pass it for a URL that came
    from a feed.
    """
    opener = urllib.request.OpenerDirector()
    handlers: list[urllib.request.BaseHandler] = [
        _Policy(allow_http=allow_http, allow_private=allow_private),
        urllib.request.ProxyHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        _Redirects(),
        urllib.request.HTTPErrorProcessor(),
        # Unregistered schemes otherwise return None instead of failing.
        urllib.request.UnknownHandler(),
    ]
    if allow_private:
        handlers += [urllib.request.HTTPHandler(), urllib.request.HTTPSHandler()]
    else:
        handlers += [_HTTPHandler(), _HTTPSHandler()]
    for handler in handlers:
        opener.add_handler(handler)

    _check_url(
        req if isinstance(req, str) else req.full_url,
        allow_http=allow_http, allow_private=allow_private,
    )
    try:
        return opener.open(req) if timeout is None else opener.open(req, timeout=timeout)
    except urllib.error.URLError as exc:
        # urllib wraps errors raised while connecting. Unwrap ours, so callers
        # can tell a refusal from a network failure.
        if isinstance(exc.reason, BlockedRequest):
            raise exc.reason from None
        raise
