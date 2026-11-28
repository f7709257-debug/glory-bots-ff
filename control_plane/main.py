
"""aiohttp entry point for the Glory dashboard and control plane."""
from __future__ import annotations

import logging
import os
from pathlib import Path
from urllib.parse import urlsplit

from aiohttp import web

from squad_worker import config
from squad_worker.db import Database

from . import api, auth, governor
from .supervisor import SquadSupervisor

LOG = logging.getLogger("glory.control_plane")
# Dashboard polling must never flood the console with aiohttp.access lines.
logging.getLogger("aiohttp.access").setLevel(logging.WARNING)
WEB_DIR = Path(__file__).resolve().parent / "web"


def _allowed_origins() -> set[str]:
    return {
        item.strip().rstrip("/")
        for item in os.environ.get("GLORY_ALLOWED_ORIGINS", "").split(",")
        if item.strip()
    }


def _origin_allowed(request: web.Request, origin: str) -> bool:
    parsed = urlsplit(origin)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return False
    if origin.rstrip("/") in _allowed_origins():
        return True
    forwarded_proto = request.headers.get("X-Forwarded-Proto", "").split(",")[0].strip()
    scheme = forwarded_proto or request.url.scheme
    forwarded_host = request.headers.get("X-Forwarded-Host", "").split(",")[0].strip()
    host = forwarded_host or request.host
    return (parsed.scheme.lower(), parsed.netloc.lower()) == (scheme.lower(), host.lower())


def _apply_cors(response: web.Response, origin: str) -> None:
    # Same-origin only: echo an explicitly allowed origin, never a wildcard.
    response.headers["Access-Control-Allow-Origin"] = origin
    response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["Vary"] = "Origin"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-CSRF-Token"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, DELETE, OPTIONS"


@web.middleware
async def api_middleware(request: web.Request, handler):
    is_api = request.path.startswith("/api/")
    origin = request.headers.get("Origin", "")
    if is_api and origin and not _origin_allowed(request, origin):
        return web.json_response(api.payload_error("Origin not allowed"), status=403)
    if is_api and request.method == "OPTIONS" and origin:
        response = web.Response(status=204)
        _apply_cors(response, origin)
        return response
    try:
        response = await handler(request)
    except auth.ApiError as exc:
        response = web.json_response(api.payload_error(exc.message), status=exc.status)
    except web.HTTPException as exc:
        if not is_api:
            raise
        response = web.json_response(api.payload_error(exc.reason or "HTTP error"), status=exc.status)
    except Exception as exc:  # pragma: no cover - defensive
        LOG.exception("Unhandled API error: %s", exc)
        if not is_api:
            raise
        response = web.json_response(api.payload_error("Internal server error"), status=500)
    if is_api and origin:
        _apply_cors(response, origin)
    return response


def _index(request: web.Request) -> web.Response:
    return web.FileResponse(WEB_DIR / "index.html")


def _health(request: web.Request) -> web.Response:
    return web.json_response({"ok": True, "service": "glory-control-plane"})


async def on_startup(app: web.Application) -> None:
    db: Database = app["db"]
    db.add_log("", "info", "Control plane starting")
    app["supervisor"].reconcile()
    app["governor"].start()


async def on_cleanup(app: web.Application) -> None:
    db: Database = app["db"]
    await app["governor"].stop()
    await app["supervisor"].shutdown()
    db.add_log("", "info", "Control plane stopped")


def create_app(db: Database | None = None, supervisor: SquadSupervisor | None = None) -> web.Application:
    """Build the aiohttp application (also used by in-process tests)."""
    app = web.Application(middlewares=[api_middleware])
    database = db or Database()
    auth.ensure_bootstrap_admin(database)
    control = supervisor or SquadSupervisor(database)
    app["governor"] = governor.CpuGovernor(control, database)
    api.register_routes(app, database, control)
    app.router.add_get("/health", _health)
    app.router.add_get("/", _index)
    app.router.add_get("/index.html", _index)
    # Optional assets under control_plane/web/ are served from /assets/; the
    # bundled dashboard itself is self-contained and needs none of them.
    app.router.add_static("/assets/", WEB_DIR, show_index=False, name="web-assets")
    app.on_startup.append(on_startup)
    app.on_cleanup.append(on_cleanup)
    return app


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    LOG.info("Starting Glory control plane on %s:%s", config.WEB_HOST, config.WEB_PORT)
    web.run_app(create_app(), host=config.WEB_HOST, port=config.WEB_PORT)


if __name__ == "__main__":
    main()

