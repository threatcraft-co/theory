"""
Who is asking, and may they?

Two modes, decided on every request:

  * No accounts: the link printed by `theory serve` carries a secret token,
    and whoever holds it has full access. This is one person on one machine.
  * Accounts exist: only a signed-in session counts, and the token from the
    link stops working.

Routes are refused unless PERMISSIONS lists them, so a new route that nobody
thought about is closed, not open.
"""

from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import BaseHTTPMiddleware

from theory.accounts import LIFETIME_SECONDS, ROLES, AccountError, Accounts, Throttle, User, allows

# Regenerated per process. The page reads it from the URL fragment and sends
# it back in X-Theory-Token. Fragments are never sent to a server, so it does
# not leak through Referer headers or proxy logs.
SESSION_TOKEN = secrets.token_urlsafe(32)

COOKIE = "theory_session"
LOCAL_USER = User(0, "local", "admin", True, 0.0)

PUBLIC = "public"
PERMISSIONS: dict[tuple[str, str], str] = {
    ("GET", "/api/session"): PUBLIC,
    ("POST", "/api/login"): PUBLIC,
    ("POST", "/api/logout"): "read",
    ("POST", "/api/password"): "read",
    ("GET", "/api/sources"): "read",
    ("GET", "/api/formats"): "read",
    ("GET", "/api/pipeline-steps"): "read",
    ("GET", "/api/history"): "read",
    ("GET", "/api/history/{name}"): "read",
    ("GET", "/api/history/{name}/{filename}"): "read",
    ("GET", "/api/dossier/{job_id}"): "read",
    ("GET", "/api/dossier/{job_id}/progress"): "read",
    ("POST", "/api/dossier"): "run",
    ("GET", "/api/settings"): "manage",
    ("PUT", "/api/settings/{key}"): "manage",
    ("DELETE", "/api/settings/{key}"): "manage",
    ("GET", "/api/users"): "manage",
    ("POST", "/api/users"): "manage",
    ("PATCH", "/api/users/{name}"): "manage",
    ("GET", "/api/audit"): "manage",
}
_PUBLIC_REQUESTS = {key for key, needs in PERMISSIONS.items() if needs == PUBLIC}

throttle = Throttle()


def accounts() -> Accounts:
    return Accounts()


class ApiGuard(BaseHTTPMiddleware):
    """Origin, content type and identity checks for every /api/ request."""

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if not path.startswith("/api/"):
            return await call_next(request)

        origin = request.headers.get("origin")
        if origin is not None and not _same_origin(origin, request):
            return JSONResponse({"detail": "cross-origin request refused"}, status_code=403)

        sign_in, user = await run_in_threadpool(_identify, request)
        request.state.sign_in, request.state.user = sign_in, user
        if user is None and (request.method, path) not in _PUBLIC_REQUESTS:
            detail = "sign in first" if sign_in else (
                "missing or invalid session token — open the URL printed by `theory serve`")
            return JSONResponse({"detail": detail}, status_code=401)

        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            media_type = (request.headers.get("content-type") or "").split(";")[0].strip()
            if media_type != "application/json":
                return JSONResponse({"detail": "expected application/json"}, status_code=415)

        return await call_next(request)


def _identify(request: Request) -> tuple[bool, User | None]:
    store = accounts()
    if store.enabled():
        return True, store.session(request.cookies.get(COOKIE, ""))
    # The query parameter is for EventSource, which cannot set headers.
    token = request.headers.get("x-theory-token") or request.query_params.get("token", "")
    return False, LOCAL_USER if secrets.compare_digest(token.encode(), SESSION_TOKEN.encode()) else None


def _same_origin(origin: str, request: Request) -> bool:
    """Exactly this server. Another port on this machine is another site."""
    try:
        parts = urlsplit(origin)
    except ValueError:
        return False
    return parts.scheme == request.url.scheme and parts.netloc.lower() == request.headers.get("host", "").lower()


async def authorize(request: Request) -> None:
    """Runs before every route, once the router knows which one it is."""
    if not request.url.path.startswith("/api/"):
        return
    route = getattr(request.scope.get("route"), "path", "")
    needs = PERMISSIONS.get((request.method, route))
    if needs == PUBLIC:
        return
    user: User | None = getattr(request.state, "user", None)
    if needs is None or user is None or not allows(user.role, needs):
        raise HTTPException(status_code=403, detail="Your role does not allow this.")


async def record(request: Request, action: str, target: str = "") -> None:
    """Add to the audit log, where there are accounts to tell apart."""
    if request.state.sign_in:
        await run_in_threadpool(accounts().record, request.state.user.name, action, target)


async def json_body(request: Request) -> dict[str, Any]:
    try:
        body = await request.json()
    except ValueError:
        body = None
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="expected a JSON object")
    return body


# ── Routes ───────────────────────────────────────────────────────────────────

router = APIRouter(prefix="/api")


def _text(body: dict[str, Any], name: str) -> str:
    value = body.get(name)
    if not isinstance(value, str) or not value:
        raise HTTPException(status_code=400, detail=f"{name} is required")
    return value


def _described(user: User) -> dict[str, Any]:
    return {"name": user.name, "role": user.role, "permissions": sorted(ROLES.get(user.role, ()))}


def _set_cookie(request: Request, response: Response, token: str) -> None:
    response.set_cookie(
        COOKIE, token, max_age=LIFETIME_SECONDS, path="/", httponly=True, samesite="strict",
        secure=request.url.scheme == "https",
    )


async def _checked_password(request: Request, name: str, password: str) -> User | None:
    """Check a password, unless this caller has guessed wrong too often."""
    address = request.client.host if request.client else ""
    wait = throttle.wait(address, name)
    if wait:
        raise HTTPException(
            status_code=429, detail=f"Too many wrong passwords. Try again in {wait} seconds.",
            headers={"Retry-After": str(wait)},
        )
    # Counted before the check, so parallel guesses cannot slip past the limit.
    throttle.failed(address, name)
    user = await run_in_threadpool(accounts().check_password, name, password)
    if user is not None:
        throttle.succeeded(address, name)
    return user


@router.get("/session")
async def get_session(request: Request):
    user = request.state.user
    return {"sign_in": request.state.sign_in, "user": _described(user) if user else None}


@router.post("/login")
async def login(request: Request, response: Response):
    if not request.state.sign_in:
        raise HTTPException(status_code=409, detail="Sign-in is off. Turn it on in a terminal, for example: theory users add priya --role admin")
    body = await json_body(request)
    name, password = _text(body, "name"), _text(body, "password")
    user = await _checked_password(request, name, password)
    if user is None:
        # The name typed is not recorded: people type passwords there by mistake.
        await run_in_threadpool(accounts().record, "unknown", "sign-in failed")
        raise HTTPException(status_code=401, detail="Wrong name or password.")
    _set_cookie(request, response, await run_in_threadpool(accounts().start_session, user))
    return {"user": _described(user)}


@router.post("/logout")
async def logout(request: Request, response: Response):
    if request.state.sign_in:
        token = request.cookies.get(COOKIE, "")
        await run_in_threadpool(accounts().end_session, token, request.state.user)
        response.delete_cookie(COOKIE, path="/", httponly=True, samesite="strict")
    return {"signed_out": True}


@router.post("/password")
async def change_password(request: Request, response: Response):
    if not request.state.sign_in:
        raise HTTPException(status_code=409, detail="Sign-in is off.")
    body = await json_body(request)
    user: User = request.state.user
    if await _checked_password(request, user.name, _text(body, "current")) is None:
        raise HTTPException(status_code=403, detail="The current password is wrong.")
    await _change(accounts().set_password, user.name, _text(body, "new"), by=user.name)
    # Every session ended, this one included. Keep this browser signed in.
    _set_cookie(request, response, await run_in_threadpool(accounts().start_session, user))
    return {"changed": True}


@router.get("/users")
async def list_users():
    users = await run_in_threadpool(accounts().users)
    seen = await run_in_threadpool(accounts().last_sign_ins)
    return {
        "roles": {role: sorted(permissions) for role, permissions in ROLES.items()},
        "users": [
            {"name": u.name, "role": u.role, "active": u.active, "last_sign_in": seen.get(u.name)}
            for u in users
        ],
    }


@router.post("/users", status_code=201)
async def add_user(request: Request):
    if not request.state.sign_in:
        # Otherwise the caller would lock itself out halfway through.
        raise HTTPException(status_code=409, detail="Add the first account in a terminal, for example: theory users add priya --role admin")
    body = await json_body(request)
    user = await _change(
        accounts().add, _text(body, "name"), _text(body, "role"), _text(body, "password"),
        by=request.state.user.name,
    )
    return {"name": user.name, "role": user.role, "active": user.active}


@router.patch("/users/{name}")
async def change_user(name: str, request: Request):
    body = await json_body(request)
    store, by = accounts(), request.state.user.name
    if set(body) - {"role", "active", "password", "name"} or len(body) != 1:
        raise HTTPException(status_code=400, detail="send one of: name, role, active, password")
    if "role" in body:
        await _change(store.set_role, name, _text(body, "role"), by=by)
    elif "name" in body:
        await _change(store.rename, name, _text(body, "name"), by=by)
    elif "password" in body:
        await _change(store.set_password, name, _text(body, "password"), by=by)
    elif body["active"] is False and name.strip().lower() == by:
        raise HTTPException(status_code=400, detail="You cannot turn off your own account while signed in to it.")
    elif isinstance(body["active"], bool):
        await _change(store.set_active, name, body["active"], by=by)
    else:
        raise HTTPException(status_code=400, detail="active must be true or false")
    return {"changed": name}


@router.get("/audit")
async def get_audit():
    return {"entries": await run_in_threadpool(accounts().audit)}


async def _change(function: Any, *args: Any, **options: Any) -> Any:
    try:
        return await run_in_threadpool(lambda: function(*args, **options))
    except AccountError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
