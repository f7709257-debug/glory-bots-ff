
"""Offline diagnostic report for a failed generation / team / match cycle.

Usage (from the glory_bot directory)::

    python diagnose.py [--db data/state.db] [--squad <id>] [--logs 30]

The tool is strictly read-only: it opens the same SQLite state store as the bot
with SQLite ``mode=ro`` (no schema DDL, WAL PRAGMAs or commits) and prints stored
facts.  It never contacts the game, starts/stops a worker, or edits bot code or
configuration.  Secrets (tokens, passwords, signatures, Authorization headers)
are redacted from every line it prints.

A post-START gateway EOF before the 0300 match-found frame is reported as a
REAL peer/connection failure (canonical CS Glory keeps the same TCP socket open
through match-found); our "expected transition / liveness watcher de-escalated"
log wording is surfaced as evidence, never downgraded to a benign event.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3  # noqa: F401  (kept for compatibility with older imports)
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from squad_worker import config
from squad_worker.db import Database

# main.py writes a heartbeat every 5 seconds; >=3 missed beats means dead.
HEARTBEAT_STALE_SECONDS = 15.0

_SOURCE_FIELDS = ("generation_source", "gen_source", "generation_flow", "source", "flow")
_SOURCE_SETTINGS = ("generation_source", "account_source", "account_generation_flow")
_TOPIC_RE = re.compile(
    r"team|invite|peer|generat|auth|homer|login|register|token|"
    r"rebuild|gop|host|epoch|gateway|match|offline",
    re.IGNORECASE,
)
_ERROR_RE = re.compile(
    r"error|fail|timed?\s*out|timeout|reject|unauthoriz|denied|stale|missing|"
    r"expired|unable|could\s+not|disconnect|offline|dead|abort",
    re.IGNORECASE,
)
_AUTH_RE = re.compile(
    r"unauthoriz|forbidden|\b401\b|\b403\b|"
    r"auth[ _-]?(?:failed|failure|reject|denied|error)|authentication failed",
    re.IGNORECASE,
)

# --- new, narrowly scoped parsers (all best-effort; no network calls) ---------
_REGISTER_RE = re.compile(
    r"guest\s*:?\s*register|register_account|"
    r"\[GENERATE\][^\n]{0,120}register",
    re.IGNORECASE,
)
_HTTP_STATUS_RE = re.compile(
    r"\b(?:http(?:[_-]?status)?|status(?:[_-]?code)?)\s*[:=]?\s*(\d{3})\b",
    re.IGNORECASE,
)
_CODE_RE = re.compile(
    r"\b(?:code|error[_-]?code|err[_-]?code|ret(?:urn)?[_-]?code|result)\s*[:=]\s*"
    r"[\"']?(-?\d+)[\"']?",
    re.IGNORECASE,
)
_MESSAGE_RE = re.compile(
    r"\b(?:message|msg|reason|detail)\s*[:=]\s*"
    r"(?:\"([^\"]{1,300})\"|'([^']{1,300})'|([^\n,;]{1,160}))",
    re.IGNORECASE,
)
_TEAM_ERROR_RE = re.compile(
    r"team|invite|peer|epoch|ready|start_match|matchmak|rebuild|handshake",
    re.IGNORECASE,
)
_TEAM_STAGES = frozenset({"FORM_TEAM", "REBUILD", "QUEUE", "TEAM_FAILED"})
_REBUILD_COLS = ("rebuild_count", "rebuilds", "team_rebuild_count", "rebuild_attempts")
_INVITE_COLS = ("invites", "team_invites", "invite_state", "invites_state")
_URL_RE = re.compile(r"https?://[^\s'\"]+", re.IGNORECASE)

# Gateway / peer-loss event shapes.  Canonical CS Glory keeps the same TCP
# socket open after READY+START and only treats the inbound 0300 match-found
# frame as a healthy transition.  An EOF after START but *before* 0300 is a
# real peer/connection failure.  Our code mislabels it as an "expected
# matchmaking socket transition" and de-escalates the liveness watcher, so the
# diagnostic must flag that exact log shape as a real failure (and name the
# account_id / auth_uid that was lost), not downgrade it to benign.
_POST_START_EOF_RE = re.compile(
    r"gateway reader stopped for\s+(\S+)\s+after START:\s*"
    r"expected matchmaking socket transition;\s*liveness watcher de-escalated",
    re.IGNORECASE,
)
_MARKED_OFFLINE_RE = re.compile(
    r"\baccount\s+(\S+)\s+marked offline:\s*(.+)$", re.IGNORECASE
)
_HARD_GATEWAY_DROP_RE = re.compile(
    r"(?:\[GW\]\s*)?gateway reader stopped:\s*(.+)$", re.IGNORECASE
)
_GATEWAY_CONNECTED_RE = re.compile(
    r"\[GW\]\s*gateway connected account_id=(\S+)\s+region=(\S+)\s+(\S+)",
    re.IGNORECASE,
)
_TEAM_FORMED_RE = re.compile(
    r"team formed leader=(\S+)\s+peers=(\[[^\]]*\])\s+code=(-?\d+)\s+epoch=(\d+)",
    re.IGNORECASE,
)
_MATCH_FOUND_RE = re.compile(r"match[- ]found|\b0300\b|match_code=", re.IGNORECASE)
_MATCH_TIMEOUT_RE = re.compile(r"match search timed out", re.IGNORECASE)
_TEAM_FAILURE_RE = re.compile(r"team failure\s+\d+:\s*(.+)", re.IGNORECASE)

# Redaction: never print a token/password/signature, even if a log line happens
# to contain one.  Everything user-visible goes through _text()/_redact().
_SECRET_ASSIGN_RE = re.compile(
    r"\b(access[_-]?token|refresh[_-]?token|auth[_-]?token|jwt|token|password|"
    r"passwd|pwd|client[_-]?secret|secret|authorization|api[_-]?key)\b"
    r"(\s*[:=]\s*)([\"']?)([^\s,;\"'}]{1,512})([\"']?)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE)
_SIGNATURE_RE = re.compile(r"\bSignature\s+[A-Fa-f0-9]{8,}", re.IGNORECASE)

_SIGNAL_PRIORITY = (
    "post-START EOF before match-found",
    "peer offline",
    "paused squad",
    "auth failure",
    "guest register rejected",
    "invite timeout",
    "missing live peer",
    "stale epoch",
    "stale in-match display",
)


def _redact(value: Any) -> str:
    """Strip credential-looking values from a string before it is printed."""
    text = str(value or "")
    # Strip Bearer/Signature credentials *before* the generic key=value pass,
    # otherwise "Authorization: Bearer <token>" would leave the token behind.
    text = _BEARER_RE.sub("Bearer <redacted>", text)
    text = _SIGNATURE_RE.sub("Signature <redacted>", text)
    text = _SECRET_ASSIGN_RE.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}<redacted>{m.group(5)}", text
    )
    return text


def _rows(db: Database, sql: str, params: Tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
    try:
        return list(db.query(sql, params))
    except Exception:
        return []


def _columns(db: Database, table: str) -> set[str]:
    try:
        return {str(row.get("name")) for row in db.query(f"PRAGMA table_info({table})")}
    except Exception:
        return set()


class _ReadOnlyDatabase:
    """Query-only stand-in for ``Database`` used by this diagnostic tool.

    ``Database.__init__`` runs schema DDL and WAL PRAGMAs, which touches (and
    updates the mtime of) the live state DB.  Diagnosis must not write there,
    so open the same file with SQLite's ``mode=ro`` and expose only ``query``.
    """

    def __init__(self, path: str) -> None:
        from pathlib import Path

        uri = Path(path).resolve().as_uri() + "?mode=ro"
        self.conn = sqlite3.connect(uri, uri=True, timeout=15.0)
        self.conn.row_factory = sqlite3.Row

    def query(self, sql: str, params: Tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
        return [dict(row) for row in self.conn.execute(sql, tuple(params)).fetchall()]

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass


def _ts(value: Any) -> str:
    try:
        number = float(value)
        if number <= 0:
            return "-"
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(number))
    except (TypeError, ValueError, OSError, OverflowError):
        return "-"


def _age(value: Any, now: float) -> Optional[float]:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number <= 0:
        return None
    return max(0.0, now - number)


def _text(value: Any) -> str:
    text = _redact(value).strip() if value is not None else ""
    return text if text else "-"


def _worker_state(worker: Optional[Dict[str, Any]], now: float) -> Tuple[str, bool]:
    """Return (human readable heartbeat description, is_live)."""
    if not worker:
        return "no worker_status row (pid=- heartbeat=-)", False
    try:
        pid = int(worker.get("pid") or 0)
    except (TypeError, ValueError):
        pid = 0
    age = _age(worker.get("heartbeat"), now)
    if age is None:
        age = _age(worker.get("updated_at"), now)
    age_text = f"{age:.1f}s" if age is not None else "never"
    live = pid > 0 and age is not None and age <= HEARTBEAT_STALE_SECONDS
    state = "LIVE" if live else "DEAD/STALE"
    return (
        f"pid={pid or '-'} heartbeat={age_text} ({state}) "
        f"stage={_text(worker.get('stage'))} mode={_text(worker.get('mode'))} "
        f"matches={int(worker.get('matches') or 0)}",
        live,
    )


def _relevant_logs(
    logs: List[Dict[str, Any]], limit: int
) -> Tuple[List[Dict[str, Any]], int]:
    """Keep team/generate/auth/homer *problems*, dropping heartbeat chatter."""
    selected: List[Dict[str, Any]] = []
    for row in logs:
        message = str(row.get("message") or "")
        lowered = message.lower()
        if "heartbeat" in lowered and "failed" not in lowered:
            continue
        # The expected post-START EOF is INFO, but it is central to this
        # diagnosis, so surface it explicitly instead of dropping it as chatter.
        if _POST_START_EOF_RE.search(message):
            selected.append(row)
            continue
        if not _TOPIC_RE.search(message):
            continue
        level = str(row.get("level") or "").lower()
        if level in ("warning", "error", "critical", "fatal") or _ERROR_RE.search(message):
            selected.append(row)
    return selected[: max(0, limit)], len(selected)


def _chronological(logs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    def key(row: Dict[str, Any]) -> int:
        try:
            return int(row.get("id") or 0)
        except (TypeError, ValueError):
            return 0

    return sorted(logs, key=key)


def _log_ref(row: Dict[str, Any]) -> str:
    return f"log#{row.get('id', '?')} @ {_ts(row.get('created_at'))}"


def _post_start_eofs(
    logs: List[Dict[str, Any]], accounts: Optional[List[Dict[str, Any]]] = None
) -> List[Dict[str, Any]]:
    """Post-START EOF *before* 0300 match-found: a real connection failure.

    The de-escalation text is our own (noncanonical) log wording.  Canonical
    CS Glory keeps the gateway socket open until a 0300 frame arrives, so this
    event is evidence of the peer that actually failed, not a benign handoff.
    """
    accounts = accounts or []
    id_by_key: Dict[str, Tuple[str, str]] = {}
    for row in accounts:
        auth_uid = str(row.get("auth_uid") or "").strip()
        if not auth_uid:
            continue
        for key in (auth_uid, row.get("uid"), row.get("account_id")):
            key = str(key or "").strip()
            if key:
                id_by_key[key] = (auth_uid, str(row.get("uid") or "-"))

    ordered = _chronological(logs)
    events: List[Dict[str, Any]] = []
    for row in ordered:
        message = str(row.get("message") or "")
        match = _POST_START_EOF_RE.search(message)
        if not match:
            continue
        account_id = match.group(1)
        auth_uid, game_uid = id_by_key.get(account_id, ("-", "-"))

        # Last observable packet stages for this account before the EOF.
        packets: List[str] = []
        saw_match_found = False
        for prior in ordered:
            try:
                if int(prior.get("id") or 0) >= int(row.get("id") or 0):
                    break
            except (TypeError, ValueError):
                continue
            prior_message = str(prior.get("message") or "")
            prior_ref = _log_ref(prior)
            connected = _GATEWAY_CONNECTED_RE.search(prior_message)
            if connected and connected.group(1) == account_id:
                packets.append(
                    f"gateway OnLine/connected {connected.group(3)} "
                    f"({connected.group(2)}) [{prior_ref}]"
                )
            elif _TEAM_FORMED_RE.search(prior_message):
                packets.append(f"team READY/START formed [{prior_ref}]")
            elif _MATCH_FOUND_RE.search(prior_message):
                saw_match_found = True
                packets.append(f"0300 match-found [{prior_ref}]")
        if not saw_match_found:
            packets.append("NO 0300 match-found frame before EOF (real failure)")

        events.append({
            "account_id": account_id,
            "auth_uid": auth_uid,
            "game_uid": game_uid,
            "time": _ts(row.get("created_at")),
            "ref": _log_ref(row),
            "message": _text(message),
            "packets": packets,
        })
    return events


def _peer_offlines(logs: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """Real peer-offline events: team._mark_dead() wrote its 'marked offline' log."""
    events: List[Dict[str, str]] = []
    for row in _chronological(logs):
        message = str(row.get("message") or "")
        match = _MARKED_OFFLINE_RE.search(message)
        if not match:
            continue
        events.append({
            "uid": match.group(1),
            "reason": _redact(match.group(2)).strip(),
            "time": _ts(row.get("created_at")),
            "ref": _log_ref(row),
            "message": _text(message),
        })
    return events


def _hard_gateway_drops(logs: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """Gateway reader stops that are *not* the expected post-START EOF."""
    events: List[Dict[str, str]] = []
    for row in _chronological(logs):
        message = str(row.get("message") or "")
        if _POST_START_EOF_RE.search(message):
            continue
        match = _HARD_GATEWAY_DROP_RE.search(message)
        if not match:
            continue
        events.append({
            "detail": _redact(match.group(1)).strip(),
            "time": _ts(row.get("created_at")),
            "ref": _log_ref(row),
            "message": _text(message),
        })
    return events


def _account_log_stages(
    logs: List[Dict[str, Any]], accounts: List[Dict[str, Any]]
) -> Tuple[Dict[str, Dict[str, str]], str]:
    """Return per-auth_uid last gateway/match stages plus the squad match stage.

    Only stored log lines are used.  ``account_id`` (the numeric id printed by
    the gateway) is mapped back to ``auth_uid`` through the accounts table, so
    a post-START EOF can be attributed to the right bot without guessing.
    """
    uid_by_key: Dict[str, str] = {}
    stages: Dict[str, Dict[str, str]] = {}
    for row in accounts:
        uid = str(row.get("auth_uid") or "").strip()
        if not uid:
            continue
        uid_by_key[uid] = uid
        for field in ("uid", "account_id"):
            key = str(row.get(field) or "").strip()
            if key:
                uid_by_key[key] = uid
        stages[uid] = {
            "account_id": _text(row.get("account_id")),
            "gateway": "-",
            "match": "-",
        }

    squad_match = "-"
    for row in _chronological(logs):
        message = str(row.get("message") or "")
        ref = _log_ref(row)
        when = _ts(row.get("created_at"))

        match = _GATEWAY_CONNECTED_RE.search(message)
        if match:
            uid = uid_by_key.get(match.group(1))
            if uid in stages:
                stages[uid]["gateway"] = (
                    f"connected {match.group(3)} ({match.group(2)}) at {when} [{ref}]"
                )
            continue
        match = _POST_START_EOF_RE.search(message)
        if match:
            uid = uid_by_key.get(match.group(1))
            if uid in stages:
                stages[uid]["gateway"] = (
                    f"post-START EOF BEFORE 0300 (REAL failure) at {when} [{ref}]"
                )
            continue
        match = _MARKED_OFFLINE_RE.search(message)
        if match:
            uid = match.group(1)
            if uid in stages:
                stages[uid]["match"] = (
                    f"marked offline: {_redact(match.group(2)).strip()} at {when} [{ref}]"
                )
            continue
        match = _TEAM_FORMED_RE.search(message)
        if match:
            try:
                peers = [str(item) for item in json.loads(match.group(2))]
            except (TypeError, ValueError):
                peers = []
            for uid in [match.group(1), *peers]:
                if uid in stages:
                    stages[uid]["match"] = (
                        f"team formed code={match.group(3)} epoch={match.group(4)} "
                        f"at {when} [{ref}]"
                    )
            continue
        if _MATCH_TIMEOUT_RE.search(message):
            squad_match = f"match search timed out at {when} [{ref}]"
            continue
        match = _TEAM_FAILURE_RE.search(message)
        if match:
            squad_match = (
                f"team failure: {_redact(match.group(1)).strip()} at {when} [{ref}]"
            )
    return stages, squad_match


def _append_gateway_diagnosis(
    lines: List[str],
    classification_title: str,
    accounts_title: str,
    squad_logs: List[Dict[str, Any]],
    squad_accounts: List[Dict[str, Any]],
) -> None:
    """Print post-START EOF as a real failure, plus peer-offline and stages."""
    post_eofs = _post_start_eofs(squad_logs, squad_accounts)
    peer_offlines = _peer_offlines(squad_logs)
    hard_drops = _hard_gateway_drops(squad_logs)
    account_stages, squad_match = _account_log_stages(squad_logs, squad_accounts)

    _section(lines, classification_title)
    lines.append(
        "    Post-START EOF BEFORE 0300 match-found (REAL peer/connection failure): "
        + str(len(post_eofs))
    )
    lines.append(
        "    Canonical CS Glory keeps the socket open; only an inbound 0300 frame "
        "is a healthy transition, so this EOF is NOT benign."
    )
    for event in post_eofs:
        lines.append(
            f"      {event['time']} account_id={event['account_id']} "
            f"auth_uid={event['auth_uid']} uid={event['game_uid']} [{event['ref']}]"
        )
        lines.append(f"        log: {event['message']}")
        lines.append("        last packets/stages before EOF:")
        for packet in event["packets"]:
            lines.append(f"          - {packet}")
    lines.append(
        "    Team-marked peer-offline events (team._mark_dead): "
        + str(len(peer_offlines))
    )
    for event in peer_offlines:
        lines.append(
            f"      {event['time']} uid={event['uid']} [{event['ref']}]: "
            f"{event['reason']}"
        )
    lines.append(
        "    Other hard gateway drops (no post-START EOF marker): "
        + str(len(hard_drops))
    )
    for event in hard_drops:
        lines.append(f"      {event['time']} [{event['ref']}]: {event['message']}")

    _section(lines, accounts_title)
    if not account_stages:
        lines.append("    (none)")
    for uid, stages in account_stages.items():
        lines.append(f"    auth_uid={uid} account_id={stages['account_id']}")
        lines.append(f"      gateway={stages['gateway']}")
        lines.append(
            f"      match={stages['match']}"
            + (f"; squad={squad_match}" if squad_match != "-" else "")
        )


def _classify_source(value: Any) -> Optional[str]:
    text = str(value or "").strip().lower()
    if not text:
        return None
    if re.search(r"cs[ _-]?glory|cs[ _-]?flow", text):
        return "CS Glory flow"
    if re.search(r"generator[ _-]?fixed|fixed[ _-]?generator|generatorfixed", text):
        return "generator-fixed flow"
    return None


def generation_source_hint(
    db: Database, accounts: List[Dict[str, Any]]
) -> str:
    """Only report a flow when the schema actually stores one; else say so."""
    account_cols = _columns(db, "accounts")
    for field in _SOURCE_FIELDS:
        if field in account_cols:
            values = {str(row.get(field) or "").strip() for row in accounts}
            values.discard("")
            for value in sorted(values):
                kind = _classify_source(value)
                if kind:
                    return f"{kind} (accounts.{field}={_redact(value)})"
            if values:
                return "unknown from schema (unrecognized accounts.%s value)" % field

    setting_cols = _columns(db, "settings")
    if "key" in setting_cols and "value" in setting_cols:
        settings = _rows(db, "SELECT key, value FROM settings")
        by_key = {str(row.get("key")): row.get("value") for row in settings}
        for key in _SOURCE_SETTINGS:
            kind = _classify_source(by_key.get(key))
            if kind:
                return f"{kind} (settings.{key})"

    # Some deployments embed the flow in the JSON device_profile blob.
    if "device_profile" in account_cols:
        for row in accounts:
            try:
                profile = json.loads(str(row.get("device_profile") or "{}"))
            except (TypeError, ValueError):
                continue
            if not isinstance(profile, dict):
                continue
            for key in _SOURCE_FIELDS:
                kind = _classify_source(profile.get(key))
                if kind:
                    return f"{kind} (accounts.device_profile.{key})"

    return "unknown from schema"


def _safe_host(value: Any) -> Optional[str]:
    """Return only scheme://host from a URL; drop paths, queries and secrets."""
    match = _URL_RE.search(str(value or ""))
    if not match:
        return None
    url = match.group(0)
    scheme = url.split("://", 1)[0].lower()
    netloc = url.split("://", 1)[-1].split("/", 1)[0].split("@")[-1]
    if not netloc:
        return None
    return f"{scheme}://{netloc}"


def _gop_host_hint(
    logs: List[Dict[str, Any]], accounts: List[Dict[str, Any]]
) -> str:
    """Best-effort GOP host from version.json, logs or device profiles.

    Only the host (never a path, query string or signed header) is printed.
    """
    version_path = str(getattr(config, "VERSION_FILE", "") or "")
    if version_path and os.path.exists(version_path):
        try:
            with open(version_path, "r", encoding="utf-8") as handle:
                cached = json.load(handle)
        except (OSError, TypeError, ValueError):
            cached = None
        if isinstance(cached, dict):
            by_key: Dict[str, List[str]] = {}
            all_hosts: List[str] = []
            for key in ("gop_1", "gop_urls", "gop_url"):
                raw = cached.get(key)
                if isinstance(raw, (list, tuple)):
                    raw = ";".join(str(item) for item in raw)
                hosts: List[str] = []
                for part in str(raw or "").replace(",", ";").split(";"):
                    host = _safe_host(part.strip())
                    if host and host not in hosts:
                        hosts.append(host)
                by_key[key] = hosts
                for host in hosts:
                    if host not in all_hosts:
                        all_hosts.append(host)
            for key in ("gop_1", "gop_urls", "gop_url"):
                hosts = by_key.get(key) or []
                if hosts:
                    host = hosts[0]
                    others = [item for item in all_hosts if item != host]
                    suffix = f"; other cached hosts: {', '.join(others)}" if others else ""
                    label = os.path.basename(version_path) + ":" + key
                    return f"{host} (source={label}){suffix}"

    for row in logs:
        message = str(row.get("message") or "")
        for url in _URL_RE.findall(message):
            host = _safe_host(url)
            if host and re.search(r"gop|guest|oauth|ffmconnect|connect", url, re.I):
                return f"{host} (source=log#{row.get('id', '?')})"
        # MSDK failures log "host=<host> HTTP <status> code=... message=...".
        for match in re.finditer(r"\bhost=([^\s,;]+)", message, re.I):
            value = match.group(1).strip("'\"")
            if re.search(r"gop|guest|oauth|ffmconnect|connect|garenanow", value, re.I):
                host = _safe_host(value) or f"https://{value.split('@')[-1]}"
                return f"{host} (source=log#{row.get('id', '?')}:host)"

    for row in accounts:
        try:
            profile = json.loads(str(row.get("device_profile") or "{}"))
        except (TypeError, ValueError):
            continue
        if not isinstance(profile, dict):
            continue
        for key in ("gop_url", "gop_1", "gop_host", "version_gop_url"):
            host = _safe_host(profile.get(key))
            if host:
                uid = str(row.get("auth_uid") or "-")
                return f"{host} (source=accounts.device_profile.{key} of {uid})"

    return "unknown (no GOP host in version.json / logs / device profiles)"


def _first_match(pattern: re.Pattern, text: str, group: int = 1) -> str:
    match = pattern.search(text)
    if not match:
        return ""
    value = match.group(group)
    return _redact(value).strip() if value else ""


def _register_evidence(
    logs: List[Dict[str, Any]], accounts: List[Dict[str, Any]]
) -> List[Dict[str, str]]:
    """Last guest-register HTTP status/code/message, without any secret values.

    ``logs`` are expected newest-first, so the first hit is the newest one.
    """
    evidence: List[Dict[str, str]] = []
    seen: set[str] = set()
    candidates: List[Tuple[str, str]] = []
    for row in logs:
        message = _redact(row.get("message"))
        if _REGISTER_RE.search(message):
            candidates.append((f"log#{row.get('id', '?')}", message))
    for row in accounts:
        error = _redact(row.get("last_error"))
        if _REGISTER_RE.search(error):
            candidates.append(
                (f"accounts.{row.get('auth_uid', '?')}.last_error", error)
            )
    for source, text in candidates:
        status = _first_match(_HTTP_STATUS_RE, text)
        code = _first_match(_CODE_RE, text)
        message = (
            _first_match(_MESSAGE_RE, text, 1)
            or _first_match(_MESSAGE_RE, text, 2)
            or _first_match(_MESSAGE_RE, text, 3)
        ).strip().strip("'\"")
        if message == "-":
            message = ""
        key = f"{status}|{code}|{message}"
        if key in seen:
            continue
        seen.add(key)
        evidence.append(
            {"source": source, "status": status, "code": code, "message": message}
        )
    return evidence


def _register_detail(item: Dict[str, str]) -> str:
    parts: List[str] = []
    if item.get("status"):
        parts.append(f"status={item['status']}")
    if item.get("code"):
        parts.append(f"code={item['code']}")
    if item.get("message"):
        parts.append(f"message=\"{item['message']}\"")
    return " ".join(parts) if parts else "failure recorded but no HTTP status/code/message"


def _peers_from(squad: Dict[str, Any], squad_logs: List[Dict[str, Any]],
                cols: set[str]) -> Tuple[List[str], str]:
    for field in ("peers", "peer_uids", "team_peers"):
        if field in cols and squad.get(field):
            try:
                peers = [str(item) for item in json.loads(str(squad[field]))]
            except (TypeError, ValueError):
                peers = [str(squad[field])]
            return peers, f"squads.{field}"
    for row in squad_logs:
        match = re.search(r"peers=(\[[^\]]*\])", str(row.get("message") or ""))
        if match:
            try:
                peers = [str(item) for item in json.loads(match.group(1))]
            except (TypeError, ValueError):
                peers = [match.group(1)]
            return peers, "log"
    return [], ""


def _invites_from(
    squad: Dict[str, Any], squad_logs: List[Dict[str, Any]], cols: set[str],
    peers: List[str],
) -> Tuple[List[str], List[str], str]:
    """Return (accepted, pending, source) for team invites."""
    for field in _INVITE_COLS:
        if field not in cols or not squad.get(field):
            continue
        try:
            raw = json.loads(str(squad[field]))
        except (TypeError, ValueError):
            raw = None
        if isinstance(raw, dict):
            accepted: List[str] = []
            pending: List[str] = []
            for uid, value in raw.items():
                uid = str(uid)
                if value is True or str(value).strip().lower() in ("1", "true", "yes", "accepted"):
                    accepted.append(uid)
                else:
                    pending.append(uid)
            return accepted, pending, f"squads.{field}"

    accepted, pending = [], []
    source = ""
    for row in squad_logs:
        message = str(row.get("message") or "")
        match = re.search(r"accepts? timed out:\s*([^\n]+)", message, re.I)
        if match:
            pending = [part.strip() for part in re.split(r"[,;\s]+", match.group(1)) if part.strip()]
            source = "log"
        for match in re.finditer(r"(?:invite\s+)?accept(?:ed)?\s+(?:for|by|from)\s+([^\s,;]+)", message, re.I):
            uid = match.group(1).strip("'\"")
            if uid and uid not in accepted:
                accepted.append(uid)
            source = "log"
        if re.search(r"team formed leader=", message, re.I):
            accepted = list(dict.fromkeys(accepted + peers))
            source = "log"
    if not source:
        return [], list(peers), "not persisted (assumed pending)"
    missing = [uid for uid in peers if uid not in accepted and uid not in pending]
    return accepted, pending + missing, source


def _rebuild_count(squad: Dict[str, Any], squad_logs: List[Dict[str, Any]],
                   cols: set[str]) -> Tuple[int, str]:
    for field in _REBUILD_COLS:
        if field in cols:
            try:
                return int(squad.get(field) or 0), f"squads.{field}"
            except (TypeError, ValueError):
                pass
    count = sum(
        1 for row in squad_logs
        if re.search(r"\bREBUILD\b|one bounded rebuild|reconnecting peer",
                     str(row.get("message") or ""), re.I)
    )
    return count, "logs (not persisted)"


def _last_team_error(squad: Dict[str, Any], squad_logs: List[Dict[str, Any]]) -> str:
    stage = str(squad.get("stage") or "").strip().upper()
    error = _text(squad.get("error"))
    if error != "-" and (stage in _TEAM_STAGES or _TEAM_ERROR_RE.search(error)):
        return error
    # Prefer an explicit failure (timeout/refusal) over a generic REBUILD note.
    for require_error_word in (True, False):
        for row in squad_logs:
            message = _text(row.get("message"))
            level = str(row.get("level") or "").lower()
            if not _TEAM_ERROR_RE.search(message):
                continue
            if require_error_word and not _ERROR_RE.search(message):
                continue
            if not require_error_word and level not in ("warning", "error", "critical", "fatal"):
                continue
            return message
    return "-"


def _fake_in_match(stage: Any, worker: Optional[Dict[str, Any]],
                   worker_text: str, live: bool) -> Tuple[bool, str]:
    """Explicit guard: IN_MATCH in DB must have a live worker behind it."""
    stage_text = str(stage or "").strip().upper()
    if "IN_MATCH" not in stage_text:
        return False, f"not applicable (stage={_text(stage)})"
    if not live:
        return True, (
            f"STALE FAKE IN-MATCH: stage=IN_MATCH but worker is {worker_text}; "
            "dashboard must not show an active match"
        )
    worker_stage = str((worker or {}).get("stage") or "").strip().upper()
    if worker_stage and "IN_MATCH" not in worker_stage:
        return True, (
            f"stage mismatch: squad stage=IN_MATCH but worker stage={worker_stage} "
            f"({worker_text})"
        )
    return False, f"consistent: stage=IN_MATCH with a live worker ({worker_text})"


def _offline_accounts(
    accounts: List[Dict[str, Any]], now: float
) -> List[Tuple[str, str]]:
    offline: List[Tuple[str, str]] = []
    for row in accounts:
        uid = str(row.get("auth_uid") or "-")
        status = str(row.get("status") or "").lower()
        stage = str(row.get("stage") or "").upper()
        error = _text(row.get("last_error"))
        reason = ""
        if status in ("offline", "disconnected", "dead", "stopped"):
            reason = f"status={status}"
        elif re.search(r"offline|disconnect|socket closed|peer lost", error, re.IGNORECASE):
            reason = "last_error mentions offline/disconnect/peer lost"
        elif stage in ("OFFLINE", "LOGGED_OUT", "LOGOUT", "PEER_LOST"):
            reason = f"stage={stage}"
        else:
            try:
                expires = float(row.get("token_expires_at") or 0)
            except (TypeError, ValueError):
                expires = 0.0
            if expires > 0 and expires < now:
                reason = f"token expired at {_ts(expires)}"
        if reason:
            offline.append((uid, reason + (f"; last_error={error}" if error != "-" else "")))
    return offline


def _collect_signals(
    squad: Dict[str, Any],
    worker: Optional[Dict[str, Any]],
    accounts: List[Dict[str, Any]],
    logs: List[Dict[str, Any]],
    now: float,
    live: bool,
    register_evidence: List[Dict[str, str]],
    fake_in_match: bool,
) -> Dict[str, str]:
    """Collect failure signals from stored rows and logs only."""
    found: Dict[str, str] = {}
    status = str(squad.get("status") or "").lower()
    stage = str(squad.get("stage") or "").upper()
    errors = [squad.get("error"), (worker or {}).get("error")]
    errors.extend(row.get("last_error") for row in accounts)
    error_text = " | ".join(_redact(value) for value in errors if value)
    log_text = "\n".join(_redact(row.get("message") or "") for row in logs)

    post_eofs = _post_start_eofs(logs, accounts)
    if post_eofs:
        event = post_eofs[-1]
        found["post-START EOF before match-found"] = (
            f"account_id={event['account_id']} auth_uid={event['auth_uid']} "
            f"at {event['time']} [{event['ref']}]: {event['message']} "
            "(no 0300 match-found before EOF; real peer/connection failure)"
        )
    peer_offlines = _peer_offlines(logs)
    if peer_offlines:
        event = peer_offlines[-1]
        found["peer offline"] = (
            f"uid={event['uid']} at {event['time']} [{event['ref']}]: {event['reason']}"
        )
    if "paused" in status or "pause" in stage.lower():
        found["paused squad"] = f"status={status or '-'} stage={stage or '-'}"
    if register_evidence:
        item = register_evidence[0]
        found["guest register rejected"] = (
            f"{_register_detail(item)} (source={item['source']})"
        )
    if _AUTH_RE.search(error_text) or _AUTH_RE.search(log_text):
        snippet = _AUTH_RE.search(error_text) or _AUTH_RE.search(log_text)
        assert snippet is not None
        found["auth failure"] = f"stored error/log matches '{snippet.group(0)}'"
    if re.search(r"accept wait timed out|invite.*timed?\s*out|timed?\s*out.*invite", log_text, re.I):
        found["invite timeout"] = "team accept/invite wait timed out in logs"
    if re.search(r"peer.*not live|peers not live|missing peer", log_text, re.I):
        found["missing live peer"] = "log reports peers not live in time"
    elif stage in ("FORM_TEAM", "QUEUE", "REBUILD") and not live:
        found["missing live peer"] = (
            f"stage={stage} but worker " + ("has no live heartbeat" if worker else "has no worker_status row")
        )
    try:
        epoch = int(squad.get("match_epoch") or 0)
    except (TypeError, ValueError):
        epoch = 0
    if epoch <= 0 and (stage == "FORM_TEAM" or squad.get("leader_uid")):
        found["stale epoch"] = f"match_epoch={epoch} while stage={stage or '-'}"
    if re.search(r"stale epoch|epoch mismatch|epoch stale", log_text, re.I):
        found["stale epoch"] = "log mentions stale/mismatched epoch"
    if fake_in_match:
        found["stale in-match display"] = (
            "stage=IN_MATCH but worker heartbeat/PID is dead, stale or mismatched"
        )
    return found


def _root_causes(
    squad: Dict[str, Any],
    worker: Optional[Dict[str, Any]],
    accounts: List[Dict[str, Any]],
    logs: List[Dict[str, Any]],
    now: float,
    live: bool,
    register_evidence: Optional[List[Dict[str, str]]] = None,
    fake_in_match: bool = False,
) -> List[Tuple[str, str]]:
    """Rank possible failures using stored rows only (flat, legacy order)."""
    found = _collect_signals(
        squad, worker, accounts, logs, now, live,
        register_evidence or [], fake_in_match,
    )
    return [(name, found[name]) for name in _SIGNAL_PRIORITY if name in found]


def _symptom_causes(
    signals: Dict[str, str],
    register_evidence: List[Dict[str, str]],
    fake_text: str,
) -> List[Tuple[str, List[Tuple[str, str]]]]:
    """Ranked likely causes for each of the three common support symptoms."""
    register: List[Tuple[str, str]] = []
    if "guest register rejected" in signals:
        detail = signals["guest register rejected"]
        label = (
            "guest register HTTP rejection" if "status=" in detail
            else "guest register failure (no HTTP detail stored)"
        )
        register.append((label, detail))
    elif register_evidence:
        item = register_evidence[0]
        register.append(("guest register failure with no HTTP detail",
                         f"{_register_detail(item)} (source={item['source']})"))
    if "auth failure" in signals:
        register.append(("auth/login rejection", signals["auth failure"]))
    if not register:
        register.append(("no register rejection stored",
                         "check generator logs and the GOP host line above"))

    team: List[Tuple[str, str]] = []
    for name in (
        "post-START EOF before match-found", "peer offline", "invite timeout",
        "missing live peer", "stale epoch", "paused squad",
    ):
        if name in signals:
            team.append((name, signals[name]))
    if not team:
        team.append(("no team failure signal", "team state in stored rows looks consistent"))

    display: List[Tuple[str, str]] = []
    if "stale in-match display" in signals:
        display.append(("dead/stale worker behind IN_MATCH", signals["stale in-match display"]))
        display.append(("status not reconciled after worker exit", fake_text))
    else:
        display.append(("no stale in-match display", fake_text))
    return [
        ("register failure", register),
        ("team not forming", team),
        ("stale in-match display", display),
    ]


def _section(lines: List[str], title: str) -> None:
    lines.append("")
    lines.append(title)


def build_report(
    db_path: str,
    squad_id: Optional[str] = None,
    logs: int = 30,
    now: Optional[float] = None,
) -> str:
    """Build the human-readable report string (no printing, no writes)."""
    moment = time.time() if now is None else float(now)
    lines: List[str] = [
        "Glory diagnosis",
        f"db: {db_path}",
        f"generated: {_ts(moment)}",
    ]

    if not os.path.exists(str(db_path)):
        lines.append("")
        lines.append(f"Database not found: {db_path}")
        return "\n".join(lines) + "\n"

    db = _ReadOnlyDatabase(str(db_path))
    squad_rows = _rows(db, "SELECT * FROM squads ORDER BY created_at DESC")
    if squad_id:
        squad_rows = [row for row in squad_rows if str(row.get("id")) == str(squad_id)]
    worker_rows = _rows(db, "SELECT * FROM worker_status")
    workers = {str(row.get("squad_id")): row for row in worker_rows}
    account_rows = _rows(db, "SELECT * FROM accounts")
    if squad_id:
        account_rows = [row for row in account_rows if str(row.get("squad_id")) == str(squad_id)]
    log_rows = _rows(db, "SELECT * FROM logs ORDER BY id DESC LIMIT 5000")
    if squad_id:
        log_rows = [row for row in log_rows if str(row.get("squad_id")) == str(squad_id)]
    selected_logs, log_count = _relevant_logs(log_rows, logs)

    lines.append(
        f"Squads: {len(squad_rows)}  Accounts: {len(account_rows)}  "
        f"Worker statuses: {len(workers)}"
    )
    lines.append(f"Generation source hint: {generation_source_hint(db, account_rows)}")
    lines.append(f"GOP host: {_gop_host_hint(log_rows, account_rows)}")

    if squad_id and not squad_rows:
        lines.append("")
        lines.append(f"Squad {squad_id} not found in database.")
        if account_rows or log_rows:
            _append_gateway_diagnosis(
                lines,
                f"  Log-only gateway/peer-loss diagnosis for {squad_id}:",
                f"  Per-account last gateway/match stage for {squad_id} (from logs):",
                log_rows,
                account_rows,
            )

    all_causes: List[Tuple[str, str, str]] = []
    for squad in squad_rows:
        sid = str(squad.get("id") or "-")
        worker = workers.get(sid)
        worker_text, live = _worker_state(worker, moment)
        squad_accounts = [row for row in account_rows if str(row.get("squad_id")) == sid]
        squad_logs = [row for row in log_rows if str(row.get("squad_id")) == sid]
        register_evidence = _register_evidence(squad_logs, squad_accounts)
        fake, fake_text = _fake_in_match(squad.get("stage"), worker, worker_text, live)
        signals = _collect_signals(
            squad, worker, squad_accounts, squad_logs, moment, live,
            register_evidence, fake,
        )
        causes = [(name, signals[name]) for name in _SIGNAL_PRIORITY if name in signals]

        _section(lines, f"=== Squad {sid} ===")
        lines.append(
            f"  name={_text(squad.get('name'))} status={_text(squad.get('status'))} "
            f"stage={_text(squad.get('stage'))} next_mode={_text(squad.get('next_mode'))}"
        )
        lines.append(f"  region={_text(squad.get('region'))}")
        lines.append(f"  worker: {worker_text}")
        lines.append(
            f"  match_epoch={int(squad.get('match_epoch') or 0)} "
            f"leader_uid={_text(squad.get('leader_uid'))}"
        )

        cols = _columns(db, "squads")
        peers, peer_source = _peers_from(squad, squad_logs, cols)
        accepted, pending, invite_source = _invites_from(
            squad, squad_logs, cols, peers
        )
        rebuild_count, rebuild_source = _rebuild_count(squad, squad_logs, cols)
        lines.append(
            "  peers="
            + (", ".join(peers) if peers else "-")
            + (f" ({peer_source})" if peer_source else "")
            + f"  match_epoch={int(squad.get('match_epoch') or 0)}"
        )
        lines.append(
            "  Team invites: accepted="
            + (", ".join(accepted) if accepted else "-")
            + " pending="
            + (", ".join(pending) if pending else "-")
            + f" (source={invite_source})"
        )
        lines.append(f"  REBUILD count: {rebuild_count} (source={rebuild_source})")
        lines.append(f"  last error: {_text(squad.get('error'))}")
        lines.append(f"  last team error: {_last_team_error(squad, squad_logs)}")

        if register_evidence:
            item = register_evidence[0]
            lines.append(
                f"  Guest register: {_register_detail(item)} (source={item['source']})"
            )
        elif re.search(r"register", " ".join(
            str(row.get("message") or "") for row in squad_logs
        ), re.I):
            lines.append(
                "  Guest register: failure recorded but no HTTP status/code/message "
                "in stored rows/logs"
            )
        else:
            lines.append("  Guest register: no failure signal in stored rows/logs")

        lines.append(f"  Fake in match check: {fake_text}")

        _section(lines, f"  Accounts for {sid}:")
        if not squad_accounts:
            lines.append("    (none)")
        for account in squad_accounts:
            lines.append(
                f"    auth_uid={_text(account.get('auth_uid'))} uid={_text(account.get('uid'))} "
                f"stage={_text(account.get('stage'))} status={_text(account.get('status'))} "
                f"homor_equipped={int(account.get('homor_equipped') or 0)} "
                f"clan_joined={int(account.get('clan_joined') or 0)}"
            )
            lines.append(
                f"      last_error={_text(account.get('last_error'))} "
                f"token_expires={_ts(account.get('token_expires_at'))}"
            )
        offline = _offline_accounts(squad_accounts, moment)
        lines.append(
            "  Offline accounts: "
            + (
                "; ".join(f"{uid} ({reason})" for uid, reason in offline)
                if offline
                else "none detected from stored fields"
            )
        )

        _append_gateway_diagnosis(
            lines,
            "  Gateway/peer-loss event classification:",
            f"  Per-account last gateway/match stage for {sid} (from logs):",
            squad_logs,
            squad_accounts,
        )

        if causes:
            name, evidence = causes[0]
            lines.append(f"  Likely root cause: {name} - {evidence}")
            if len(causes) > 1:
                lines.append(
                    "  Other signals: "
                    + "; ".join(f"{other} ({why})" for other, why in causes[1:])
                )
            all_causes.append((sid, name, evidence))
        else:
            lines.append("  Likely root cause: no obvious failure signal in stored rows/logs")

        _section(lines, "  Root causes by symptom (ranked):")
        for symptom, ranked in _symptom_causes(signals, register_evidence, fake_text):
            lines.append(f"    {symptom}:")
            for rank, (cause, evidence) in enumerate(ranked, 1):
                lines.append(f"      {rank}) {cause} - {evidence}")

    if len(squad_rows) > 1 and all_causes:
        _section(lines, "Likely root causes (summary)")
        for sid, name, evidence in all_causes:
            lines.append(f"  {sid}: {name} - {evidence}")

    _section(lines, f"Relevant logs (count={log_count}, showing {len(selected_logs)} newest):")
    if not selected_logs:
        lines.append("  (none)")
    for row in selected_logs:
        lines.append(
            f"  [{_text(row.get('level'))}] {_text(row.get('squad_id'))} "
            f"{_ts(row.get('created_at'))}: {_text(row.get('message'))}"
        )

    report = "\n".join(lines) + "\n"
    db.close()
    return report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--db", default=config.DB_PATH, help=f"SQLite state DB (default: {config.DB_PATH})"
    )
    parser.add_argument("--squad", default=None, help="restrict the report to one squad id")
    parser.add_argument(
        "--logs", type=int, default=30, help="how many relevant log lines to print (default: 30)"
    )
    args = parser.parse_args(argv)
    try:
        report = build_report(args.db, args.squad, args.logs)
    except Exception as exc:  # keep the CLI useful even against a partial/legacy DB
        print(f"diagnose: could not read database: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    sys.stdout.write(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

