"""
THEORY Web UI — FastAPI backend.

Wraps the same pipeline functions the CLI uses. Binds to localhost.

Security model
--------------
"Localhost only" is not by itself a security boundary for a browser-facing
service. Any page the user visits can issue requests to 127.0.0.1, and can
re-point its own hostname there (DNS rebinding) to get same-origin access.
This server can change the user's API keys and rewrite .env, so
three controls apply to every /api/ route:

  * TrustedHostMiddleware pins the Host header to loopback names, which is
    what actually defeats rebinding.
  * A per-process session token, handed to the SPA in the launch URL
    fragment, must be echoed in X-Theory-Token.
  * Mutating requests must be application/json, so a cross-site form post
    (a CORS "simple request", no preflight) cannot reach them.

Without these, a visited web page could enumerate key names, overwrite
THEORY_LLM_PROVIDER and OLLAMA_HOST to redirect every subsequent synthesis
prompt to an attacker, and start pipeline runs.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sse_starlette.sse import EventSourceResponse
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .pipeline import run_pipeline

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

SERVER_DIR = Path(__file__).resolve().parent
STATIC_DIR = SERVER_DIR / "static"
PROJECT_ROOT = SERVER_DIR.parent
CONFIG_DIR = PROJECT_ROOT / "config"
from theory import keys
from theory.paths import config_file as _config_file, output_dir as _output_dir

# The same directory the CLI writes to (THEORY_HOME, checkout, or user data dir).
OUTPUT_DIR = _output_dir() / "dossiers"

FEEDS_YAML = _config_file("feeds.yaml")
ENV_FILE = PROJECT_ROOT / ".env"

# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="THEORY",
    description="Local threat-intelligence dossier generator",
    # The bundled docs page loads its scripts from a public CDN. THEORY's pages
    # load nothing from anywhere else, so the page and schema are off.
    docs_url=None,
    openapi_url=None,
    redoc_url=None,
)

# ---------------------------------------------------------------------------
# Access control
# ---------------------------------------------------------------------------

# Regenerated per process. The SPA reads it from the URL fragment at load
# and sends it back in X-Theory-Token; fragments are never sent to a server,
# so it does not leak through Referer or proxy logs.
SESSION_TOKEN = secrets.token_urlsafe(32)

# TrustedHostMiddleware strips the port before comparing, so bare
# hostnames cover every port. (Its wildcard syntax is only for *.domain.)
ALLOWED_HOSTS = ["127.0.0.1", "localhost", "::1", "testserver"]

# Defeats DNS rebinding: an attacker-controlled hostname resolving to
# 127.0.0.1 still sends its own name in Host, and is rejected here.
app.add_middleware(TrustedHostMiddleware, allowed_hosts=ALLOWED_HOSTS)


class _ApiGuard(BaseHTTPMiddleware):
    """Token, origin and content-type checks for /api/ routes."""

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        if not path.startswith("/api/"):
            return await call_next(request)

        origin = request.headers.get("origin")
        if origin is not None and not _is_local_origin(origin):
            return JSONResponse({"detail": "cross-origin request refused"}, status_code=403)

        # Accept the token from X-Theory-Token header (normal fetches) or
        # from a ?token= query parameter (EventSource — it cannot set headers).
        # The query-param path is safe here: TrustedHostMiddleware already
        # pins us to loopback, and the token is per-process and short-lived.
        token = request.headers.get("x-theory-token", "")
        if not token:
            token = request.query_params.get("token", "")
        if not secrets.compare_digest(token, SESSION_TOKEN):
            return JSONResponse(
                {"detail": "missing or invalid session token — open the URL "
                           "printed by `theory serve`"},
                status_code=401,
            )

        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            media_type = (request.headers.get("content-type") or "").split(";")[0].strip()
            if media_type != "application/json":
                return JSONResponse(
                    {"detail": "expected application/json"}, status_code=415,
                )

        return await call_next(request)


def _page_csp(html: str) -> str:
    """Policy for the app page: only the script it shipped with may run.

    The script is allowed by hash rather than 'unsafe-inline', so markup
    injected through feed data cannot execute even if escaping is missed.
    """
    scripts = _SCRIPT_RE.findall(html)
    hashes = " ".join(
        "'sha256-" + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode() + "'"
        for s in scripts
    )
    return (
        "default-src 'none'; connect-src 'self'; img-src 'self' data:; font-src 'self'; "
        f"style-src 'self' 'unsafe-inline'; script-src 'self' {hashes}; "
        "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )


class _SecurityHeaders(BaseHTTPMiddleware):
    """Headers for every response, including errors and downloads."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault(
            "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'",
        )
        return response


_SCRIPT_RE = re.compile(r"<script>(.*?)</script>", re.DOTALL)


def _is_local_origin(origin: str) -> bool:
    from urllib.parse import urlsplit
    try:
        host = (urlsplit(origin).hostname or "").lower()
    except ValueError:
        return False
    return host in {"127.0.0.1", "localhost", "::1"}


app.add_middleware(_ApiGuard)

# Added last, so it is outermost and also covers refusals from the guards above.
app.add_middleware(_SecurityHeaders)

# ---------------------------------------------------------------------------
# In-memory job registry
#
# This is fine for a single-user localhost tool. Jobs are keyed by UUID and
# hold a queue of SSE events. Completed jobs stay in memory until the server
# restarts (they don't need persistence — the output files are on disk).
# ---------------------------------------------------------------------------

jobs: dict[str, dict[str, Any]] = {}

# Strong references to in-flight pipeline tasks (see create_dossier).
_BACKGROUND_TASKS: set[asyncio.Task] = set()

# Completed jobs stay queryable but must not grow without bound in a
# long-running server.
_MAX_RETAINED_JOBS = 100


def _evict_finished_jobs() -> None:
    finished = [j for j in jobs.values() if j.get("status") != "running"]
    if len(finished) <= _MAX_RETAINED_JOBS:
        return
    finished.sort(key=lambda j: j.get("created", ""))
    for job in finished[: len(finished) - _MAX_RETAINED_JOBS]:
        jobs.pop(job["id"], None)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _read_env() -> dict[str, str]:
    """Parse .env into an ordered dict. Handles quoting and comments."""
    env: dict[str, str] = {}
    if not ENV_FILE.is_file():
        return env
    for line in ENV_FILE.read_text().splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            continue
        key, _, val = stripped.partition("=")
        key = key.strip()
        val = val.strip()
        # Strip surrounding quotes
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        env[key] = val
    return env


_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")


def _validate_env_value(value: str) -> str:
    """Reject values that would corrupt .env or smuggle in extra keys.

    A newline in a value let a single setting write arbitrary additional
    KEY=VALUE lines — enough to point OLLAMA_HOST at an attacker and
    receive every subsequent synthesis prompt.
    """
    text = str(value)
    if any(ch in text for ch in ("\n", "\r", "\0")):
        raise HTTPException(
            status_code=400,
            detail="value may not contain newlines or null bytes",
        )
    if len(text) > 4096:
        raise HTTPException(status_code=400, detail="value too long")
    return text


def _write_env(env: dict[str, str], *, preserve_from: Path | None = None) -> None:
    """Write .env, preserving comments and key order where possible.

    The previous version rebuilt the file from the parsed dict, silently
    deleting every comment and blank line in a file whose whole purpose is
    documenting which key is which. It also wrote with default permissions,
    leaving API keys world-readable on a multi-user host.
    """
    source = preserve_from if preserve_from is not None else ENV_FILE
    remaining = dict(env)
    lines: list[str] = []

    if source.is_file():
        for raw in source.read_text().splitlines():
            stripped = raw.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                lines.append(raw)          # comment or blank — keep verbatim
                continue
            key = stripped.partition("=")[0].strip()
            if key in remaining:
                lines.append(_env_line(key, remaining.pop(key)))
            # key absent from env -> deleted, so drop the line

    for key, value in remaining.items():   # newly added keys
        lines.append(_env_line(key, value))

    ENV_FILE.write_text("\n".join(lines).rstrip("\n") + "\n")
    try:
        ENV_FILE.chmod(0o600)
    except OSError:
        pass                                # best effort (e.g. Windows)


def _env_line(key: str, value: str) -> str:
    if value and (" " in value or "#" in value or "'" in value or '"' in value):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'{key}="{escaped}"'
    return f"{key}={value}"


_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _safe_output_path(*parts: str) -> Path:
    """Resolve a path under OUTPUT_DIR, refusing anything that escapes it.

    The previous guard was `str(resolved).startswith(str(OUTPUT_DIR))`,
    which is a prefix test on strings rather than on path components: it
    accepts a sibling directory whose name merely starts with the same
    characters (output/dossiers_exfil passes a check for output/dossiers).
    One of the two history endpoints had no guard at all.
    """
    for part in parts:
        if not part or not _SAFE_NAME_RE.match(part) or part in {".", ".."}:
            raise HTTPException(status_code=400, detail="invalid path component")

    root = OUTPUT_DIR.resolve()
    candidate = root.joinpath(*parts).resolve()
    if not candidate.is_relative_to(root):
        raise HTTPException(status_code=403, detail="Forbidden")
    return candidate


def _mask(value: str) -> str:
    """Mask an API key for display: show first 4 and last 4 chars."""
    if len(value) <= 8:
        return "\u2022" * len(value)
    return value[:4] + "\u2022" * (len(value) - 8) + value[-4:]


def _load_sources() -> list[dict[str, Any]]:
    """Source list, read from the single registry in theory.sources.

    This was a hand-maintained copy of _cli.py's tables, with a comment
    saying to keep it in sync by hand. It had drifted: nvd, circl_misp,
    personal, shodan_internetdb and urlscan_io were all missing, so they
    could not be selected from the web UI at all.
    """
    from theory.sources import SOURCES

    label_overrides = {
        "mitre": "MITRE ATT&CK", "cisa": "CISA Advisories", "cisa_kev": "CISA KEV",
        "misp_galaxy": "MISP Galaxy", "otx": "AlienVault OTX", "circl_misp": "CIRCL MISP",
        "nvd": "NIST NVD", "vuldb": "VulDB", "sigma": "Sigma Rules", "yara": "YARA Rules",
        "threatfox": "ThreatFox", "malware_bazaar": "MalwareBazaar", "urlhaus": "URLhaus",
        "greynoise": "GreyNoise", "abuseipdb": "AbuseIPDB",
        "shodan_internetdb": "Shodan InternetDB", "urlscan_io": "urlscan.io",
        "vendor": "Vendor Intel (LLM)", "malpedia": "Malpedia",
        "personal": "Personal Research",
    }

    sources: list[dict[str, Any]] = [
        {
            "id":          spec.key,
            "name":        label_overrides.get(spec.key, spec.key.replace("_", " ").title()),
            "type":        "enrichment" if spec.kind == "enricher" else "collector",
            "kind":        spec.kind,
            "description": spec.description,
            "auth":        spec.auth,
            "cache":       spec.cache,
            "default":     spec.default,
            "enabled":     spec.default,
        }
        for spec in SOURCES
    ]

    # RSS feeds from the vendor feed registry
    if FEEDS_YAML.is_file():
        try:
            feeds_config = yaml.safe_load(FEEDS_YAML.read_text()) or {}
            feeds = feeds_config.get("feeds", [])
            if isinstance(feeds, list):
                for feed in feeds:
                    sources.append({
                        "id": f"rss_{feed.get('id', feed.get('name', '').lower().replace(' ', '_'))}",
                        "name": feed.get("name", "Unknown Feed"),
                        "enabled": feed.get("enabled", True),
                        "type": "feed",
                        "url": feed.get("url", ""),
                    })
        except Exception as exc:
            logger.warning("Could not read the vendor feed registry: %s", exc)

    return sources


def _list_dossiers() -> list[dict[str, Any]]:
    """Group the files in output/dossiers/ by actor slug, newest first.

    This used to list only sub-DIRECTORIES of output/dossiers/. Every
    reporter writes flat files there (apt28.md, apt28.json, apt28.html,
    apt28_iocs.csv ...), so the directory scan always found nothing and
    the History page was permanently empty.
    """
    if not OUTPUT_DIR.is_dir():
        return []

    # Suffixes a reporter appends to the actor slug, longest first so
    # "_coverage_gap" is stripped before "_gap" would be.
    known_suffixes = (
        "_sigma_skeletons", "_coverage_gap", "_playbook", "_exec", "_iocs",
    )
    known_extensions = (
        ".previous.json", ".navigator.json", ".stix.json",
        ".json", ".md", ".html", ".csv", ".yml", ".yaml", ".txt",
    )

    def slug_of(path: Path) -> str:
        name = path.name
        for ext in known_extensions:
            if name.endswith(ext):
                name = name[: -len(ext)]
                break
        else:
            name = path.stem
        for suffix in known_suffixes:
            if name.endswith(suffix):
                name = name[: -len(suffix)]
                break
        return name

    grouped: dict[str, list[Path]] = {}
    for entry in OUTPUT_DIR.iterdir():
        if entry.is_dir():
            # Tolerate the old per-actor directory layout too.
            files = [f for f in entry.iterdir() if f.is_file()]
            if files:
                grouped.setdefault(entry.name, []).extend(files)
        elif entry.is_file():
            grouped.setdefault(slug_of(entry), []).append(entry)

    results: list[dict[str, Any]] = []
    for slug, files in grouped.items():
        if not slug or not files:
            continue
        newest = max(f.stat().st_mtime for f in files)
        results.append({
            "name":       slug,
            "created":    datetime.fromtimestamp(newest, tz=timezone.utc).isoformat(),
            "file_count": len(files),
            "files":      sorted(f.name for f in files),
            "total_size": sum(f.stat().st_size for f in files),
        })

    results.sort(key=lambda r: r["created"], reverse=True)
    return results


def _format_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f} {unit}" if unit != "B" else f"{n} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


# ---------------------------------------------------------------------------
# SSE streaming
# ---------------------------------------------------------------------------

async def _sse_generator(job_id: str):
    """Yield SSE events as the pipeline runs."""
    timeout = 300  # 5 minute hard timeout
    started = asyncio.get_event_loop().time()

    while True:
        if asyncio.get_event_loop().time() - started > timeout:
            yield {"event": "error", "data": json.dumps({"message": "Timeout"})}
            return

        job = jobs.get(job_id)
        if job is None:
            yield {"event": "error", "data": json.dumps({"message": "Job not found"})}
            return

        queue: list[dict] = job.get("event_queue", [])
        while queue:
            evt = queue.pop(0)
            yield {"event": evt["event"], "data": json.dumps(evt["data"])}
            if evt["event"] in ("complete", "error"):
                return

        await asyncio.sleep(0.15)


def _enqueue(job_id: str, event: str, data: dict[str, Any]) -> None:
    """Thread-safe event push. Called from the pipeline thread."""
    job = jobs.get(job_id)
    if job is not None:
        job.setdefault("event_queue", []).append({"event": event, "data": data})


# ---------------------------------------------------------------------------
# Async pipeline launcher
# ---------------------------------------------------------------------------

async def _launch_pipeline(job_id: str, actor: str, options: dict[str, Any]) -> None:
    """Run the pipeline in a thread and push SSE events."""
    try:
        await asyncio.to_thread(
            run_pipeline,
            actor,
            options,
            callback=lambda evt, data: _enqueue(job_id, evt, data),
        )
        jobs[job_id]["status"] = "complete"
    except Exception as exc:
        jobs[job_id]["status"] = "error"
        jobs[job_id]["error"] = str(exc)


# ---------------------------------------------------------------------------
# API: Sources & output formats
# ---------------------------------------------------------------------------

@app.get("/api/sources")
async def get_sources():
    """Available intelligence sources (collectors + RSS feeds)."""
    return {"sources": _load_sources()}


@app.get("/api/formats")
async def get_output_formats():
    """Available output formats. Matches the CLI's --output flag values."""
    return {
        "formats": [
            {"id": "markdown",   "label": "Markdown",            "ext": ".md"},
            {"id": "stix",       "label": "STIX 2.1",            "ext": ".json"},
            {"id": "csv",        "label": "CSV",                  "ext": ".csv"},
            {"id": "json",       "label": "JSON",                 "ext": ".json"},
            {"id": "navigator",  "label": "ATT&CK Navigator",    "ext": ".json"},
            {"id": "executive",  "label": "Executive Summary",    "ext": ".md"},
            {"id": "sigma",      "label": "Sigma Gap Analysis",   "ext": ".md"},
            {"id": "playbook",   "label": "Playbook",             "ext": ".md"},
            {"id": "html",       "label": "HTML Report",          "ext": ".html"},
            {"id": "all",        "label": "All Formats",          "ext": ""},
        ]
    }


@app.get("/api/pipeline-steps")
async def get_pipeline_steps():
    """Return the pipeline step(s) for the UI to pre-render."""
    return {
        "steps": [
            {"id": "pipeline", "description": "Running pipeline", "index": 1},
        ]
    }


# ---------------------------------------------------------------------------
# API: Dossier generation
# ---------------------------------------------------------------------------

@app.post("/api/dossier")
async def create_dossier(request: Request):
    """
    Start a dossier generation job.

    Request body:
        {
            "actor": "APT28",
            "sources": ["otx", "misp", "cisa_kev"],   // optional, defaults to all
            "formats": ["html", "stix"],               // optional, defaults to ["all"]
        }

    Returns:
        { "job_id": "..." }

    Subscribe to /api/dossier/{job_id}/progress for SSE events.
    """
    body = await request.json()
    actor = body.get("actor", "").strip()
    if not actor:
        raise HTTPException(status_code=400, detail="actor is required")

    job_id = uuid.uuid4().hex[:12]
    jobs[job_id] = {
        "id": job_id,
        "actor": actor,
        "options": body,
        "status": "running",
        "created": datetime.now(timezone.utc).isoformat(),
        "event_queue": [],
    }

    # Keep a reference: asyncio only holds a weak one, so a task with no
    # live reference can be garbage-collected mid-run.
    task = asyncio.create_task(_launch_pipeline(job_id, actor, body))
    _BACKGROUND_TASKS.add(task)
    task.add_done_callback(_BACKGROUND_TASKS.discard)

    _evict_finished_jobs()
    return {"job_id": job_id}


@app.get("/api/dossier/{job_id}/progress")
async def dossier_progress(job_id: str):
    """SSE event stream for a running pipeline job."""
    if job_id not in jobs:
        raise HTTPException(status_code=404, detail="Job not found")
    return EventSourceResponse(_sse_generator(job_id))


@app.get("/api/dossier/{job_id}")
async def dossier_status(job_id: str):
    """Poll endpoint for job status (alternative to SSE)."""
    job = jobs.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Job not found")
    return {
        "id": job["id"],
        "actor": job["actor"],
        "status": job["status"],
        "created": job["created"],
        "error": job.get("error"),
    }


# ---------------------------------------------------------------------------
# API: History
# ---------------------------------------------------------------------------

@app.get("/api/history")
async def get_history():
    """List all past dossier runs from output/dossiers/."""
    return {"dossiers": _list_dossiers()}


@app.get("/api/history/{name}")
async def get_dossier_detail(name: str):
    """List files in a specific dossier output directory."""
    _safe_output_path(name)          # validates the component

    entry = next((d for d in _list_dossiers() if d["name"] == name), None)
    if entry is None:
        raise HTTPException(status_code=404, detail="Dossier not found")

    files = []
    nested = (OUTPUT_DIR / name).is_dir()
    for filename in entry["files"]:
        # Try nested first (output/dossiers/<slug>/<file>), then flat
        # (output/dossiers/<file>). An empty slug directory can coexist
        # with flat files, so a blanket is_dir() check isn't enough.
        path = None
        if nested:
            candidate = _safe_output_path(name, filename)
            if candidate.is_file():
                path = candidate
        if path is None:
            candidate = _safe_output_path(filename)
            if candidate.is_file():
                path = candidate
        if path is None:
            continue
        files.append({
            "name": filename,
            "size": path.stat().st_size,
            "size_display": _format_bytes(path.stat().st_size),
            "ext": path.suffix.lower(),
        })

    return {"name": name, "files": files}


@app.get("/api/history/{name}/{filename}")
async def serve_dossier_file(name: str, filename: str):
    """
    Serve a specific output file from a past dossier.

    HTML files are served with text/html so the browser renders them.
    Everything else gets content-disposition: attachment for download.
    """
    # Try nested layout (output/dossiers/<slug>/<file>) first, then flat
    # (output/dossiers/<file>). Both may coexist when an empty slug
    # directory sits beside flat files.
    file_path = None
    if (OUTPUT_DIR / name).is_dir():
        candidate = _safe_output_path(name, filename)
        if candidate.is_file():
            file_path = candidate
    if file_path is None:
        candidate = _safe_output_path(filename)
        if candidate.is_file():
            file_path = candidate
    if file_path is None:
        raise HTTPException(status_code=404, detail="File not found")

    suffix = file_path.suffix.lower()
    media_map = {
        ".html": "text/html",
        ".json": "application/json",
        ".csv":  "text/csv",
        ".md":   "text/markdown; charset=utf-8",
        ".txt":  "text/plain; charset=utf-8",
        ".yaml": "text/yaml; charset=utf-8",
        ".yml":  "text/yaml; charset=utf-8",
        ".xml":  "application/xml",
    }
    media_type = media_map.get(suffix, "application/octet-stream")

    # HTML reports open in the browser; everything else downloads.
    #
    # A report embeds third-party content (vendor article titles, advisory
    # links) and is served from the same origin as /api/settings, so it is
    # sandboxed: no scripts, no same-origin privileges. Without this, one
    # hostile feed item in a report could read the user's API key names and
    # drive the settings API.
    if suffix == ".html":
        return FileResponse(
            file_path,
            media_type=media_type,
            headers={
                "Content-Security-Policy":
                    "sandbox; default-src 'none'; style-src 'unsafe-inline'; "
                    "img-src data:; font-src data:",
                "X-Content-Type-Options": "nosniff",
            },
        )

    return FileResponse(
        file_path,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


# ---------------------------------------------------------------------------
# API: Settings (API keys and .env)
# ---------------------------------------------------------------------------

@app.get("/api/settings")
async def get_settings():
    """Names, masked values and where each is kept. Never sends a raw key."""
    # Later places win, in the order theory.keys looks them up.
    found = {name: (value, "file") for name, value in _read_env().items()}
    try:
        found |= {name: (keys.keychain_get(name), "keychain") for name in keys.stored()}
    except keys.KeychainError as exc:
        logger.warning("Keychain not readable: %s", exc)
    for name in {*keys.KNOWN, *found}:
        value = os.environ.get(name, "").strip()
        if value and keys.is_secret(name):
            found[name] = (value, "environment")
    return {
        "keychain": keys.keychain_name(),
        "keys": [
            {"name": name, "masked": _mask(value), "length": len(value), "stored": where}
            for name, (value, where) in found.items()
        ],
    }


@app.put("/api/settings/{key}")
async def update_setting(key: str, request: Request):
    """Save a key in the keychain, or in .env if there is none. Settings go in .env."""
    body = await request.json()
    value = body.get("value")
    if value is None:
        raise HTTPException(status_code=400, detail="value is required")

    if not _ENV_KEY_RE.match(key):
        raise HTTPException(
            status_code=400,
            detail="key must be UPPER_SNAKE_CASE, starting with a letter",
        )

    value = _validate_env_value(value)
    if keys.is_secret(key) and value.strip() and keys.keychain_available():
        try:
            keys.store(key, value)
        except keys.KeychainError as exc:
            # Not written to .env instead: the user would think it was protected.
            raise HTTPException(status_code=503, detail=f"The keychain refused the key: {exc}") from exc
        keys.drop_from_env_file(ENV_FILE, {key})
        where = "keychain"
    else:
        env = _read_env()
        env[key] = value
        _write_env(env)
        where = "file"

    return {"key": key, "masked": _mask(value), "stored": where}


@app.delete("/api/settings/{key}")
async def delete_setting(key: str):
    """Remove a key from the keychain and from .env."""
    if not _ENV_KEY_RE.match(key):
        raise HTTPException(status_code=400, detail="Invalid key name")
    env = _read_env()
    try:
        in_keychain = keys.is_secret(key) and keys.delete(key)
    except keys.KeychainError as exc:
        raise HTTPException(status_code=503, detail=f"The keychain refused: {exc}") from exc
    if key in env:
        del env[key]
        _write_env(env)
    elif not in_keychain:
        raise HTTPException(status_code=404, detail="Key not found")
    return {"deleted": key}


# ---------------------------------------------------------------------------
# Static frontend (SPA)
# ---------------------------------------------------------------------------

if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


@app.get("/{full_path:path}")
async def serve_frontend(full_path: str):
    """Catch-all: serve the SPA index.html for any non-API route."""
    index = STATIC_DIR / "index.html"
    if index.is_file():
        page = index.read_text(encoding="utf-8")
        return HTMLResponse(content=page, headers={"Content-Security-Policy": _page_csp(page)})
    return HTMLResponse(
        content="<pre>THEORY\n\nFrontend not found.\nPlace index.html in server/static/</pre>",
        status_code=200,
    )
