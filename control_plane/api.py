
"""JSON API for the Glory control plane."""
from __future__ import annotations

import asyncio
import inspect
import json
import re
import time
import uuid
from pathlib import Path
from typing import Any, Optional

from aiohttp import web

from squad_worker import config
from squad_worker.db import (
    LOG_CATEGORIES,
    MATCH_STAGES,
    Database,
    normalize_log_category,
)

from . import auth
from .supervisor import SquadSupervisor

REGIONS = frozenset(
    {
        "BD", "IND", "ID", "VN", "TH", "PK", "ME", "SAC", "BR", "NA",
        "SG", "US", "MY", "PH", "RU", "TW",
    }
)
MODES = ("BR", "CS")
SETTING_KEY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
GUILD_FIELDS = (
    "clan_name", "guild_id", "level", "members", "max_members", "honor_points",
    "weekly_glory", "total_glory", "rank_score", "leader_name", "source",
)
BLOCKED_SETTING_KEYS = frozenset({"password", "secret", "token", "api_key", "private_key"})

# Worker liveness is derived from worker_status, not from the squad's stage.
# main.py writes a heartbeat every 5 seconds, so anything older than 4 beats is
# considered dead even if a stale stage/error row is still persisted.
WORKER_HEARTBEAT_TTL = 20.0

# Monitoring is additive: the structured categories mirror the log writer
# prefixes, and every snapshot field is read from persisted state plus the
# worker liveness check above.  Nothing is synthesized when data is missing.
MONITOR_CATEGORIES = frozenset({*LOG_CATEGORIES, "all"})
MONITOR_EVENT_LIMIT = 100
MONITOR_SNAPSHOT_EVENTS = 50
STREAM_INTERVAL_SECONDS = 1.5
STREAM_SNAPSHOT_EVERY = 4
GENERATION_STAGES = frozenset({
    "NEW_IDENTITY", "GENERATE", "GENERATING", "GENERATION", "LOGIN",
    "MSDK", "MAJOR", "TOKEN", "TOKEN_REFRESH",
})
MATCH_PHASE_STAGES = MATCH_STAGES | frozenset({
    "QUEUE", "QUEUEING", "MATCHMAKING", "MATCHMAKING_STARTED", "WAITING_MATCH",
})
_SSE_DETAIL_RE = re.compile(
    r"(?:^|[\s,;])(host|http|status|code|match_id|matchid|started_at|attempts?|message)"
    r"\s*[:=]\s*(\"[^\"]*\"|'[^']*'|[^\s,;]+)",
    re.IGNORECASE,
)


# --------------------------------------------------------------------- responses
def payload_ok(data: Any = None, **extra: Any) -> dict[str, Any]:
    result: dict[str, Any] = {"ok": True, "data": data, "error": None}
    result.update(extra)
    return result


def payload_error(message: str, **extra: Any) -> dict[str, Any]:
    result: dict[str, Any] = {"ok": False, "data": None, "error": str(message)}
    result.update(extra)
    return result


def json_ok(data: Any = None, status: int = 200, **extra: Any) -> web.Response:
    return web.json_response(payload_ok(data, **extra), status=status)


def json_error(message: str, status: int = 400, **extra: Any) -> web.Response:
    return web.json_response(payload_error(message, **extra), status=status)


# ----------------------------------------------------------------------- helpers
def _db(request: web.Request) -> Database:
    return request.app["db"]


def _supervisor(request: web.Request) -> SquadSupervisor:
    return request.app["supervisor"]


def _user(request: web.Request) -> dict[str, Any]:
    return auth.current_user(request) or {}


def _is_admin(request: web.Request) -> bool:
    return _user(request).get("role") == "admin"


def _owned_squad(request: web.Request, squad_id: str) -> dict[str, Any]:
    squad = _db(request).get_squad(str(squad_id))
    if not squad:
        raise auth.ApiError(404, f"Squad {squad_id} not found")
    if not _is_admin(request) and squad.get("owner_id") != _user(request).get("id"):
        raise auth.ApiError(403, "Squad belongs to another user")
    return squad


def _owned_squad_ids(request: web.Request) -> list[str]:
    return [str(s["id"]) for s in _db(request).list_squads(None if _is_admin(request) else _user(request).get("id"))]


def _audit(request: web.Request, action: str, details: str = "", squad_id: str = "") -> None:
    user = _user(request)
    who = user.get("username", "unknown")
    try:
        _db(request).add_log(squad_id or "", "audit", f"{action} by {who}: {details}"[:2000])
    except Exception:
        pass


async def _json_body(request: web.Request) -> dict[str, Any]:
    try:
        body = await request.json()
    except Exception:
        raise auth.ApiError(400, "Request body must be valid JSON")
    if not isinstance(body, dict):
        raise auth.ApiError(400, "Request body must be a JSON object")
    return body


def _parse_schedule(value: Any) -> list[str]:
    if value is None:
        return ["BR", "CS"]
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            raise auth.ApiError(400, "mode_schedule must be a JSON list of BR/CS")
    if not isinstance(value, list) or not value:
        raise auth.ApiError(400, "mode_schedule must be a non-empty list")
    schedule = [str(x).strip().upper() for x in value]
    if any(mode not in MODES for mode in schedule):
        raise auth.ApiError(400, "mode_schedule entries must be BR or CS")
    if len(schedule) > 8:
        raise auth.ApiError(400, "mode_schedule may contain at most 8 entries")
    return schedule


def _int_param(request: web.Request, name: str, default: int, low: int, high: int) -> int:
    raw = request.query.get(name)
    if raw is None or raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        raise auth.ApiError(400, f"{name} must be an integer")
    return max(low, min(high, value))


def _worker_is_live(status: Optional[dict[str, Any]], supervisor_running: bool) -> bool:
    """True only when a worker process currently owns the squad.

    A fresh (PID + heartbeat) row is authoritative even after the dashboard
    restarts and loses its in-memory supervisor.  A running supervisor process
    is accepted only when the status row is absent or not yet populated; a
    stale heartbeat with a PID is a dead/zombie worker, never a live match.
    """
    status = status or {}
    try:
        pid = int(status.get("pid") or 0)
    except (TypeError, ValueError):
        pid = 0
    try:
        heartbeat = float(status.get("heartbeat") or 0)
    except (TypeError, ValueError):
        heartbeat = 0.0
    if pid > 0 and heartbeat >= time.time() - WORKER_HEARTBEAT_TTL:
        return True
    if supervisor_running and (pid <= 0 or heartbeat <= 0):
        return True
    return False


def _resolve_squad_view(
    request: web.Request, squad_id: str, squad: Optional[dict[str, Any]] = None
) -> tuple[dict[str, Any], dict[str, Any], bool]:
    """Return API-safe squad/status views derived from persisted truth.

    The displayed stage always comes from the current ``squads.stage`` row;
    stale active stages are sanitized through the database helper, and the
    worker_status mirror is corrected as well.  ``live`` is the single source
    the dashboard uses before it may render an "In match" badge.
    """
    db = _db(request)
    view = dict(squad or db.get_squad(squad_id) or {})
    worker = dict(db.get_worker_status(squad_id) or {})
    live = _worker_is_live(worker, _supervisor(request).is_running(squad_id))
    stage = db.sanitize_stale_stage(squad_id, live=live)
    if stage is not None:
        view["stage"] = stage
    if not live:
        # A dead worker cannot have a usable PID/heartbeat.  Keep the real
        # error text; only the misleading liveness fields are cleared.
        worker["pid"] = 0
        worker["heartbeat"] = 0
        if stage is not None:
            worker["stage"] = stage
        if str(view.get("status") or "").lower() in ("running", "starting"):
            view["status"] = "idle"
    return view, worker, live


def _public_account(account: dict[str, Any]) -> dict[str, Any]:
    """Account view without credentials or device secrets."""
    keys = (
        "auth_uid", "uid", "account_id", "region", "stage", "status",
        "homor_equipped", "clan_joined", "token_expires_at", "cached_at",
        "last_error", "updated_at",
    )
    result = {key: account.get(key) for key in keys}
    result["homor_equipped"] = bool(account.get("homor_equipped"))
    result["clan_joined"] = bool(account.get("clan_joined"))
    return result


# ---------------------------------------------------------------- monitoring
def _field(sources: tuple[dict[str, Any], ...], keys: tuple[str, ...],
           default: Any = None) -> Any:
    """First non-empty persisted value from a list of (squad, worker) dicts."""
    for source in sources:
        if not isinstance(source, dict):
            continue
        for key in keys:
            value = source.get(key)
            if value is not None and value != "":
                return value
    return default


def _row_category(row: dict[str, Any]) -> str:
    value = str(row.get("category") or "").strip().lower()
    return value if value in LOG_CATEGORIES else "other"


def _category_param(request: web.Request, *, name: str = "category",
                    default: str = "all") -> str:
    value = normalize_log_category(request.query.get(name, default))
    if value and value not in MONITOR_CATEGORIES:
        raise auth.ApiError(400, f"Invalid {name}: {value}")
    return value


def _parse_log_details(message: Any) -> dict[str, Any]:
    """Extract truthful key/value details already present in a log message."""
    text = str(message or "")
    details: dict[str, Any] = {}
    body = re.sub(r"^\s*\[[^\]]+\]\s*", "", text)
    try:
        payload = json.loads(body)
    except (ValueError, TypeError):
        payload = None
    if isinstance(payload, dict):
        for key, value in payload.items():
            details[str(key).strip().lower()] = value
    for key, raw in _SSE_DETAIL_RE.findall(text):
        normalized = key.lower()
        if normalized == "attempt":
            normalized = "attempts"
        details.setdefault(normalized, raw.strip().strip("\"'"))
    return details


def _detail_from_logs(rows: list[dict[str, Any]], keys: tuple[str, ...]) -> Any:
    for row in rows:
        details = _parse_log_details(row.get("message"))
        for key in keys:
            value = details.get(key)
            if value is not None and value != "":
                return value
    return None


def _as_number(value: Any, integer: bool = False) -> Any:
    if value is None or isinstance(value, (int, float)):
        return value
    try:
        return int(str(value)) if integer else float(str(value))
    except (TypeError, ValueError):
        return value


def _monitor_snapshot(request: web.Request) -> dict[str, Any]:
    """Build the one-squad snapshot from persisted rows + worker liveness."""
    db = _db(request)
    squad_id = str(request.match_info["id"])
    view, worker, live = _resolve_squad_view(request, squad_id)
    sources = (view, worker)
    stage_text = str(view.get("stage") or "").upper()

    team_epoch = _field(sources, ("match_epoch", "team_epoch", "epoch"))
    if team_epoch in (0, "0"):
        team_epoch = None
    team = {
        "leader": _field(sources, ("leader_uid", "team_leader_uid", "teamLeaderUid", "leader")),
        "peers": _field(sources, ("peers", "peer_count", "peers_count",
                                  "team_peer_count", "ready_peers")),
        "accepted": _field(sources, ("invites_accepted", "accepted_invites",
                                     "accepted", "accepts")),
        "pending": _field(sources, ("invites_pending", "pending_invites", "pending")),
        "epoch": team_epoch,
        "error": _field(sources, ("last_team_error", "team_error", "formation_error", "error")),
        "rebuild_count": db.count_logs(squad_id, prefix="[REBUILD]", category="team"),
    }

    gen_rows = db.get_logs(squad_id, 200, 0, "generate")
    gen_stage = None
    for row in gen_rows:
        match = re.match(r"^\s*\[([A-Za-z0-9_]+)\]", str(row.get("message") or ""))
        if match:
            gen_stage = match.group(1).upper()
            break
    if gen_stage is None and stage_text in GENERATION_STAGES:
        gen_stage = stage_text
    gen_error = next(
        (row.get("message") for row in gen_rows
         if str(row.get("level") or "").lower() in ("error", "err", "warn", "warning", "critical", "fatal")),
        None,
    )
    if gen_error is None and gen_stage in GENERATION_STAGES:
        gen_error = view.get("error") or None
    generation = {
        "stage": gen_stage,
        "last_error": gen_error,
        "last_host": _detail_from_logs(gen_rows, ("host",)),
        "last_http": _detail_from_logs(gen_rows, ("http", "status")),
        "last_code": _detail_from_logs(gen_rows, ("code",)),
        "last_message": gen_rows[0].get("message") if gen_rows else None,
        "attempts": _as_number(_detail_from_logs(gen_rows, ("attempts",)), integer=True),
    }

    match_rows = db.get_logs(squad_id, 200, 0, "match")
    match_stage = stage_text if live and stage_text in MATCH_PHASE_STAGES else None
    results = db.get_match_results(squad_id, 1)
    match = {
        "stage": match_stage,
        "mode": _field((worker, view), ("mode", "next_mode")) if match_stage else None,
        "match_id": _detail_from_logs(match_rows, ("match_id", "matchid")) if match_stage else None,
        "started_at": _as_number(
            _detail_from_logs(match_rows, ("started_at",))
        ) if match_stage else None,
        "result": results[0] if results else None,
    }

    return {
        "squad": view,
        "worker_live": bool(live),
        "team": team,
        "generation": generation,
        "match": match,
        "accounts": [_public_account(a) for a in db.list_accounts(squad_id)],
        "events": db.get_logs(squad_id, MONITOR_SNAPSHOT_EVENTS),
    }


async def _client_disconnected(request: web.Request) -> bool:
    checker = getattr(request, "is_disconnected", None)
    if callable(checker):
        try:
            result = checker()
            if inspect.isawaitable(result):
                result = await result
            return bool(result)
        except Exception:
            pass
    transport = getattr(request, "transport", None)
    return transport is None or bool(transport.is_closing())


async def _sse_send(response: web.StreamResponse, event: str, data: Any) -> None:
    payload = json.dumps(data, separators=(",", ":"), default=str)
    await response.write(f"event: {event}\ndata: {payload}\n\n".encode("utf-8"))


def _decode_setting(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return value


# ------------------------------------------------------------------ guild cache
def _cache_dict() -> dict[str, Any]:
    try:
        raw = Path(config.GUILD_INFO_CACHE_FILE).read_text(encoding="utf-8")
        data = json.loads(raw)
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    if isinstance(data.get("entries"), dict):
        return data["entries"]
    if isinstance(data.get("data"), dict):
        return data["data"]
    return data


def _cached_guild_info(squad: dict[str, Any]) -> dict[str, Any]:
    region = str(squad.get("region") or "").upper()
    clan_id = str(squad.get("clan_id") or "")
    keys = (f"{region}:{clan_id}", clan_id, f"{region.lower()}:{clan_id}", region)
    db = None
    cache = _cache_dict()
    for key in keys:
        item = cache.get(key)
        if isinstance(item, dict):
            db = item
            break
    if db is None and len(cache) == 1:
        # Some cache writers store a single flat normalized snapshot.
        only = next(iter(cache.values()))
        if isinstance(only, dict) and (only.get("clan_name") or only.get("guild_id")):
            db = only
    if db is None:
        for key in (f"guild_info:{region}:{clan_id}", "guild_info_cache", "guild_info"):
            value = _decode_setting(_app_db_setting(key))
            if isinstance(value, dict) and (value.get("clan_name") or value.get("guild_id")):
                db = value
                break
    if db is None:
        try:
            # Agent 4 writes normalized guild snapshots to the log as JSON.
            rows = _app_db().query(
                "SELECT message FROM logs WHERE level='guild_info' ORDER BY id DESC LIMIT 25"
            )
            for row in rows:
                try:
                    item = json.loads(row["message"])
                except (ValueError, TypeError):
                    continue
                if isinstance(item, dict) and (item.get("clan_name") or item.get("guild_id")):
                    db = item
                    break
        except Exception:
            db = None
    return db or {}


# These two helpers are filled in by register_routes; they keep cache helpers
# usable without threading a Database through every function.
_APP_DB: Optional[Database] = None


def _app_db() -> Database:
    if _APP_DB is None:
        raise auth.ApiError(500, "Database is not configured")
    return _APP_DB


def _app_db_setting(key: str) -> Optional[str]:
    return _app_db().get_setting(key)


def _normalize_guild(raw: dict[str, Any], squad: dict[str, Any]) -> dict[str, Any]:
    info: dict[str, Any] = {}
    aliases = {
        "clan_name": ("clan_name", "clanName", "name", "guild_name"),
        "guild_id": ("guild_id", "clan_id", "guildId", "id"),
        "level": ("level", "clan_level", "guild_level"),
        "members": ("members", "member_num", "member_count", "current_members"),
        "max_members": ("max_members", "capacity", "max_members_count"),
        "honor_points": ("honor_points", "honor", "clan_honor"),
        "weekly_glory": ("weekly_glory", "weekGlory", "weekly_exp"),
        "total_glory": ("total_glory", "totalGlory", "total_exp", "guild_exp", "exp"),
        "rank_score": ("rank_score", "rankScore", "rank_score_current"),
        "leader_name": ("leader_name", "leader", "clan_leader"),
        "source": ("source",),
    }
    for field in GUILD_FIELDS:
        value = None
        for alias in aliases.get(field, (field,)):
            if alias in raw and raw[alias] is not None:
                value = raw[alias]
                break
        info[field] = value
    info["clan_name"] = str(info["clan_name"] or "")
    info["guild_id"] = str(info["guild_id"] or squad.get("clan_id") or "")
    info["source"] = str(info["source"] or ("cache" if raw else "unavailable"))
    return info


# ------------------------------------------------------------------------ routes
async def ping(request: web.Request) -> web.Response:
    """Public health probe — intentionally the only route besides login that is open."""
    return json_ok({"pong": True, "service": "glory-control-plane", "time": time.time()})


async def login(request: web.Request) -> web.Response:
    auth.check_login_rate(request)
    body = await _json_body(request)
    username = str(body.get("username", "")).strip().lower()
    password = str(body.get("password", ""))
    if not username or not password:
        raise auth.ApiError(400, "username and password are required")
    db = _db(request)
    user = auth.authenticate(db, username, password)
    if not user:
        auth.note_login_failure(request)
        _audit(request, "login_failed", f"username={username}")
        raise auth.ApiError(401, "Invalid username or password")
    auth.clear_login_failures(request)
    token = auth.create_session(db, int(user["id"]))
    request["user"] = user
    response = json_ok(
        {
            "user": {
                "id": user["id"], "username": user["username"], "role": user["role"],
                "quota_squads": user.get("quota_squads", 0),
            },
            "csrf_token": auth.csrf_token_for_session(token),
        }
    )
    auth.set_session_cookie(response, token, request)
    _audit(request, "login", f"username={username}")
    return response


@auth.require_user(csrf=True)
async def logout(request: web.Request) -> web.Response:
    token = auth.session_token(request)
    if token:
        _db(request).delete_session(token)
    _audit(request, "logout")
    response = json_ok({"logged_out": True})
    auth.clear_session_cookie(response)
    return response


@auth.require_user
async def me(request: web.Request) -> web.Response:
    user = _user(request)
    return json_ok(
        {
            "id": user.get("id"), "username": user.get("username"),
            "role": user.get("role"), "quota_squads": user.get("quota_squads", 0),
            "csrf_token": auth.new_csrf_token(request),
            "ui_poll_seconds": config.UI_POLL_SECONDS,
        }
    )


@auth.require_user
async def list_squads(request: web.Request) -> web.Response:
    db = _db(request)
    squads = db.list_squads(None if _is_admin(request) else _user(request).get("id"))
    results = db.get_match_results(None, 10000)
    by_squad: dict[str, list[dict[str, Any]]] = {}
    for result in results:
        by_squad.setdefault(str(result["squad_id"]), []).append(result)
    data = []
    for squad in squads:
        squad_id = str(squad["id"])
        squad_results = by_squad.get(squad_id, [])
        # Display truth: current persisted stage + real worker liveness.  A
        # stale IN_MATCH row on a dead worker is sanitized before it is sent.
        item, worker, live = _resolve_squad_view(request, squad_id, squad)
        item["matches"] = len(squad_results)
        item["gained_glory"] = sum(float(r.get("gained_glory") or 0) for r in squad_results)
        item["worker_pid"] = int(worker.get("pid") or 0)
        item["live"] = live
        data.append(item)
    return json_ok(data)


@auth.require_user(csrf=True)
async def create_squad(request: web.Request) -> web.Response:
    body = await _json_body(request)
    region = str(body.get("region", "IND")).strip().upper()
    if region not in REGIONS:
        raise auth.ApiError(400, f"Unsupported region: {region}")
    clan_id = str(body.get("clan_id", "")).strip()
    if not clan_id.isdigit() or not 1 <= len(clan_id) <= 20:
        raise auth.ApiError(400, "clan_id must be numeric")
    schedule = _parse_schedule(body.get("schedule", body.get("mode_schedule")))
    try:
        team_size = int(body.get("team_size", config.TEAM_SIZE))
    except (ValueError, TypeError):
        raise auth.ApiError(400, "team_size must be an integer")
    if not 1 <= team_size <= 8:
        raise auth.ApiError(400, "team_size must be between 1 and 8")
    name = str(body.get("name", "")).strip()[:80]
    user = _user(request)
    db = _db(request)
    if not _is_admin(request):
        quota = int(user.get("quota_squads") or 0)
        owned = len(db.list_squads(user.get("id")))
        if owned >= quota:
            raise auth.ApiError(403, f"Squad quota reached ({quota})")
    squad_id = "sq_" + uuid.uuid4().hex[:12]
    while db.get_squad(squad_id):
        squad_id = "sq_" + uuid.uuid4().hex[:12]
    db.add_squad(squad_id, int(user["id"]), region, clan_id, name, schedule)
    db.update_squad(squad_id, team_size=team_size)
    _audit(request, "squad_create", f"{squad_id} region={region} clan={clan_id}", squad_id)
    _supervisor(request).start(squad_id)
    # A newly launched worker begins at NEW_IDENTITY; never echo a stale stage.
    db.sanitize_stale_stage(squad_id, live=False, fallback="NEW_IDENTITY")
    squad = db.get_squad(squad_id)
    return json_ok(squad, status=201)


@auth.require_user(csrf=True)
async def start_squad(request: web.Request) -> web.Response:
    squad = _owned_squad(request, request.match_info["id"])
    squad_id = str(squad["id"])
    if not _supervisor(request).start(squad_id):
        raise auth.ApiError(409, "Squad could not be started (disabled, running or at capacity)")
    # The start command resets the worker to NEW_IDENTITY; drop any stale
    # IN_MATCH/QUEUE/FORM_TEAM stage left behind by a previous crashed run.
    _db(request).sanitize_stale_stage(squad_id, live=False, fallback="NEW_IDENTITY")
    _audit(request, "squad_start", squad_id, squad_id)
    return json_ok({"squad_id": squad["id"], "action": "start"})


@auth.require_user(csrf=True)
async def stop_squad(request: web.Request) -> web.Response:
    squad = _owned_squad(request, request.match_info["id"])
    squad_id = str(squad["id"])
    _supervisor(request).stop(squad_id)
    # Stop completed: an in-flight match/queue/formation stage is stale now.
    # PAUSED is explicit and the real squad error text is left untouched.
    _db(request).sanitize_stale_stage(squad_id, live=False, fallback="PAUSED")
    _audit(request, "squad_stop", squad_id, squad_id)
    return json_ok({"squad_id": squad["id"], "action": "stop"})


@auth.require_user(csrf=True)
async def restart_squad(request: web.Request) -> web.Response:
    squad = _owned_squad(request, request.match_info["id"])
    squad_id = str(squad["id"])
    if not _supervisor(request).restart(squad_id):
        raise auth.ApiError(409, "Squad could not be restarted (disabled or missing)")
    # The old worker is gone; the new one starts from NEW_IDENTITY.  Never let
    # its stale IN_MATCH row survive the restart command.
    _db(request).sanitize_stale_stage(squad_id, live=False, fallback="NEW_IDENTITY")
    _audit(request, "squad_restart", squad_id, squad_id)
    return json_ok({"squad_id": squad["id"], "action": "restart"})


@auth.require_user(csrf=True)
async def delete_squad(request: web.Request) -> web.Response:
    squad = _owned_squad(request, request.match_info["id"])
    squad_id = str(squad["id"])
    _supervisor(request).stop(squad_id)
    _db(request).delete_squad(squad_id)
    _audit(request, "squad_delete", squad_id, squad_id)
    return json_ok({"squad_id": squad_id, "deleted": True})


@auth.require_user
async def squad_status(request: web.Request) -> web.Response:
    squad = _owned_squad(request, request.match_info["id"])
    squad_id = str(squad["id"])
    db = _db(request)
    accounts = [_public_account(a) for a in db.list_accounts(squad_id)]
    results = db.get_match_results(squad_id, 100)
    # Same truth rules as /api/squads: sanitize stale stages and derive `live`
    # from worker_status heartbeat/PID instead of trusting a persisted stage.
    squad, status, live = _resolve_squad_view(request, squad_id, squad)
    status.pop("squad_id", None)
    return json_ok(
        {
            "squad": squad,
            "accounts": accounts,
            "worker_status": status,
            "live": live,
            "matches": len(results),
            "gained_glory": sum(float(r.get("gained_glory") or 0) for r in results),
            "rank_score": next(
                (r.get("rank_score") for r in results if r.get("rank_score") is not None), 0
            ),
        }
    )


# ------------------------------------------------------------ per-squad monitor
@auth.require_user
async def squad_monitor(request: web.Request) -> web.Response:
    """Coherent, one-squad snapshot for the Monitor page (persisted truth only)."""
    _owned_squad(request, request.match_info["id"])
    return json_ok(_monitor_snapshot(request))


@auth.require_user
async def squad_events(request: web.Request) -> web.Response:
    """Incremental categorized log events; ``after`` is an exclusive log id cursor."""
    squad = _owned_squad(request, request.match_info["id"])
    after = _int_param(request, "after", 0, 0, 2_000_000_000)
    limit = _int_param(request, "limit", MONITOR_EVENT_LIMIT, 1, 500)
    category = _category_param(request)
    rows = _db(request).get_log_events(str(squad["id"]), after, limit, category or None)
    return json_ok(
        {"events": rows, "count": len(rows), "after": after,
         "category": category or "all"}
    )


@auth.require_user
async def squad_stream(request: web.Request) -> web.StreamResponse:
    """SSE stream: initial snapshot, then delta events and heartbeats.

    Authentication is the same session cookie + squad ownership check as
    /api/squads/{id}/status.  No background task survives a disconnect: the
    only loop is this handler, which exits as soon as the client is gone.
    """
    squad = _owned_squad(request, request.match_info["id"])
    squad_id = str(squad["id"])
    category = _category_param(request)
    response = web.StreamResponse(status=200, headers={
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-cache, no-transform",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no",
    })
    await response.prepare(request)

    clients = request.app.setdefault("monitor_streams", set())
    client_id = uuid.uuid4().hex
    clients.add(client_id)
    cursor = 0
    tick = 0
    try:
        snapshot = _monitor_snapshot(request)
        cursor = max((int(e.get("id") or 0) for e in snapshot.get("events", [])), default=0)
        await _sse_send(response, "snapshot", snapshot)
        while True:
            await asyncio.sleep(STREAM_INTERVAL_SECONDS)
            tick += 1
            if await _client_disconnected(request):
                break
            rows = _db(request).get_log_events(
                squad_id, cursor, MONITOR_EVENT_LIMIT, category or None
            )
            if rows:
                cursor = max(int(row["id"]) for row in rows)
                await _sse_send(response, "events", {
                    "events": rows, "count": len(rows),
                    "after": cursor, "category": category or "all",
                })
            if tick % STREAM_SNAPSHOT_EVERY == 0:
                await _sse_send(response, "snapshot", _monitor_snapshot(request))
            else:
                await response.write(b": heartbeat\n\n")
    except (ConnectionResetError, BrokenPipeError):
        pass
    except asyncio.CancelledError:
        raise
    finally:
        clients.discard(client_id)
    return response


@auth.require_user
async def guild_info(request: web.Request) -> web.Response:
    squad_id = request.query.get("squad_id", "")
    db = _db(request)
    if squad_id:
        squad = _owned_squad(request, squad_id)
    else:
        owned = _owned_squad_ids(request)
        if not owned:
            empty = {key: (0 if key in ("level", "members", "max_members", "honor_points",
                                        "weekly_glory", "total_glory", "rank_score") else "")
                     for key in GUILD_FIELDS}
            empty["source"] = "unavailable"
            empty.update({"gained_glory": 0, "matches": 0, "squad_id": ""})
            return json_ok(empty)
        squad = db.get_squad(owned[0])
    squad_id = str(squad["id"])
    raw = _cached_guild_info(squad)
    info = _normalize_guild(raw, squad)
    results = db.get_match_results(squad_id, 10000)
    gained = sum(float(r.get("gained_glory") or 0) for r in results)
    rank_score = next(
        (float(r["rank_score"]) for r in results if r.get("rank_score") is not None), 0.0
    )
    baseline = db.get_baseline(f"{squad.get('region')}:{squad.get('clan_id')}")
    try:
        current_total = float(info.get("total_glory") or 0)
    except (TypeError, ValueError):
        current_total = 0.0
    baseline_gain = current_total - float(baseline.get("glory") or 0) if baseline else 0.0
    info["gained_glory"] = round(gained if gained > 0 else max(0.0, baseline_gain), 3)
    info["rank_score"] = rank_score if not raw.get("rank_score") else info["rank_score"]
    info["matches"] = len(results)
    info["squad_id"] = squad_id
    info["clan_id"] = squad.get("clan_id")
    info["region"] = squad.get("region")
    return json_ok(info)


@auth.require_user
async def results(request: web.Request) -> web.Response:
    db = _db(request)
    squad_id = request.query.get("squad_id", "")
    limit = _int_param(request, "limit", 100, 1, 1000)
    if squad_id:
        _owned_squad(request, squad_id)
        rows = db.get_match_results(squad_id, limit)
    else:
        rows = []
        for owned in _owned_squad_ids(request):
            rows.extend(db.get_match_results(owned, limit))
        rows.sort(key=lambda r: r.get("id", 0), reverse=True)
        rows = rows[:limit]
    gained = sum(float(r.get("gained_glory") or 0) for r in rows)
    return json_ok(
        {
            "results": rows,
            "count": len(rows),
            "total_gained_glory": round(gained, 3),
            "latest_rank_score": next(
                (r.get("rank_score") for r in rows if r.get("rank_score") is not None), 0
            ),
        }
    )


@auth.require_user
async def logs(request: web.Request) -> web.Response:
    db = _db(request)
    limit = _int_param(request, "limit", 200, 1, 1000)
    after_id = _int_param(request, "after_id", 0, 0, 2_000_000_000)
    squad_id = request.query.get("squad_id", "")
    level = request.query.get("level", "").strip()
    category = _category_param(request)
    if squad_id:
        _owned_squad(request, squad_id)
        rows = db.get_logs(squad_id, limit, after_id, category or None)
    elif _is_admin(request):
        rows = db.get_logs(None, limit, after_id, category or None)
    else:
        owned = _owned_squad_ids(request)
        if not owned:
            rows = []
        else:
            marks = ",".join("?" for _ in owned)
            params: list[Any] = [after_id, *owned, limit]
            rows = db.query(
                f"SELECT * FROM logs WHERE id>? AND (squad_id IN ({marks}) OR level='audit') "
                "ORDER BY id DESC LIMIT ?",
                params,
            )
    if level:
        rows = [row for row in rows if row.get("level") == level]
    if category:
        rows = [row for row in rows if _row_category(row) == category]
    return json_ok({"logs": rows, "count": len(rows)})


@auth.require_user
async def get_settings(request: web.Request) -> web.Response:
    db = _db(request)
    rows = db.query("SELECT key, value FROM settings ORDER BY key")
    values = {row["key"]: _decode_setting(row["value"]) for row in rows}
    # Expose the opt-in CPU settings even before an admin has saved them, so the
    # dashboard can render its controls with the documented trial defaults.
    for key, default in config.CPU_SETTING_DEFAULTS.items():
        values.setdefault(key, default)
    return json_ok(
        {
            "ui_poll_seconds": config.UI_POLL_SECONDS,
            "max_active_squads": config.MAX_ACTIVE_SQUADS,
            "team_size": config.TEAM_SIZE,
            "regions": sorted(REGIONS),
            "modes": list(MODES),
            "values": values,
        }
    )


@auth.require_admin(csrf=True)
async def set_settings(request: web.Request) -> web.Response:
    body = await _json_body(request)
    values = body.get("values", body.get("settings", body))
    if not isinstance(values, dict):
        raise auth.ApiError(400, "values must be an object")
    values = {k: v for k, v in values.items() if k not in (auth.CSRF_FIELD, "_csrf")}
    db = _db(request)
    updated: dict[str, Any] = {}
    for key, value in values.items():
        key = str(key)
        if not SETTING_KEY_RE.match(key) or key.lower() in BLOCKED_SETTING_KEYS:
            raise auth.ApiError(400, f"Invalid setting key: {key[:64]}")
        if not isinstance(value, (str, int, float, bool, dict, list, type(None))):
            raise auth.ApiError(400, f"Unsupported value for setting {key}")
        if key in config.CPU_SETTING_DEFAULTS:
            # Keep the three CPU controls as plain strings in the settings table.
            if key == config.CPU_CAP_ENABLED_KEY:
                stored = "1" if config.setting_bool(value) else "0"
            else:
                parsed = config.setting_float(value, float(config.CPU_SETTING_DEFAULTS[key]))
                stored = f"{parsed:g}"
            db.set_setting(key, stored)
            updated[key] = stored
            continue
        stored = value if isinstance(value, str) else json.dumps(value, separators=(",", ":"))
        db.set_setting(key, stored[:8000])
        updated[key] = value
    _audit(request, "settings_update", ", ".join(sorted(updated)))
    return json_ok({"updated": updated})


@auth.require_admin
async def admin_users(request: web.Request) -> web.Response:
    return json_ok(_db(request).list_users())


@auth.require_admin(csrf=True)
async def admin_create_user(request: web.Request) -> web.Response:
    body = await _json_body(request)
    username = str(body.get("username", "")).strip().lower()
    password = str(body.get("password", ""))
    role = str(body.get("role", "operator")).strip().lower()
    if not auth.USERNAME_RE.match(username):
        raise auth.ApiError(400, "username must be 3-32 letters, digits, _, . or -")
    if len(password) < 8:
        raise auth.ApiError(400, "password must be at least 8 characters")
    if role not in ("admin", "operator"):
        raise auth.ApiError(400, "role must be admin or operator")
    try:
        quota = int(body.get("quota_squads", 4))
    except (ValueError, TypeError):
        raise auth.ApiError(400, "quota_squads must be an integer")
    quota = max(0, min(100, quota))
    db = _db(request)
    if db.get_user_by_name(username):
        raise auth.ApiError(409, "Username already exists")
    salt = auth.new_salt_hex()
    user_id = db.add_user(username, auth.hash_password(password, salt), salt, role, quota)
    _audit(request, "user_create", f"{username} role={role}")
    return json_ok({"id": user_id, "username": username, "role": role, "quota_squads": quota}, status=201)


@auth.require_admin
async def admin_audit(request: web.Request) -> web.Response:
    limit = _int_param(request, "limit", 200, 1, 1000)
    after_id = _int_param(request, "after_id", 0, 0, 2_000_000_000)
    rows = _db(request).query(
        "SELECT * FROM logs WHERE level='audit' AND id>? ORDER BY id DESC LIMIT ?",
        (after_id, limit),
    )
    return json_ok({"audit": rows, "count": len(rows)})


# ------------------------------------------------------------------- registration
def register_routes(app: web.Application, db: Database, supervisor: SquadSupervisor) -> None:
    """Attach every API route listed in the build contract."""
    global _APP_DB
    _APP_DB = db
    app["db"] = db
    app["supervisor"] = supervisor
    router = app.router
    router.add_get("/api/ping", ping)
    router.add_post("/api/auth/login", login)
    router.add_post("/api/auth/logout", logout)
    router.add_get("/api/me", me)
    router.add_get("/api/squads", list_squads)
    router.add_post("/api/squads", create_squad)
    router.add_post("/api/squads/{id}/start", start_squad)
    router.add_post("/api/squads/{id}/stop", stop_squad)
    router.add_post("/api/squads/{id}/restart", restart_squad)
    router.add_delete("/api/squads/{id}", delete_squad)
    router.add_get("/api/squads/{id}/status", squad_status)
    router.add_get("/api/squads/{id}/monitor", squad_monitor)
    router.add_get("/api/squads/{id}/events", squad_events)
    router.add_get("/api/squads/{id}/stream", squad_stream)
    router.add_get("/api/guild/info", guild_info)
    router.add_get("/api/results", results)
    router.add_get("/api/logs", logs)
    router.add_get("/api/settings", get_settings)
    router.add_post("/api/settings", set_settings)
    router.add_get("/api/admin/users", admin_users)
    router.add_post("/api/admin/users", admin_create_user)
    router.add_get("/api/admin/audit", admin_audit)

