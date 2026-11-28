"""Squad worker state machine.

One process owns one squad.  Every match walks the full contract sequence::

    NEW_IDENTITY -> GENERATE -> CACHE -> EQUIP_HOMER -> JOIN_CLAN
    -> TOKEN_CHECK -> FORM_TEAM -> QUEUE -> IN_MATCH -> CLAIM
    -> MEASURE -> TEARDOWN -> COOLDOWN -> (switch mode) -> repeat

Sibling modules are imported lazily so this module stays importable while the
other agents are still writing theirs.  TeamCoordinator and every match object
are created fresh for each match; tokens are never refreshed while IN_MATCH.

The FORM_TEAM -> QUEUE boundary mirrors normal CS Glory: team formation is
timer-driven over locally registered, live sockets.  The leader sends
create -> team_fresh -> invite x2 -> waits 5.5s -> team_fresh -> waits 1s ->
READY (0519) -> 2s -> START (0515); there is no server accept/roster echo to
wait for.  Canonical CS Glory then keeps the SAME TCP gateway open, re-sends
READY+START on its 90s cadence, and waits for the inbound ``0300`` match-found
frame (packet_length >= 300, payload from offset 10).  Only that real match
info may publish IN_MATCH; the match engines build UDP 447/448 afterwards.

QUEUE and IN_MATCH require formation_ready + START, a live roster, and a fresh
match_epoch.  There is no canonical match-found deadline: MATCH_SEARCH_TIMEOUT
is only a local safety wait aligned to the 90s START retry cadence.  An EOF
before match-found is a genuine socket failure and lands at TEAM_FAILED, as
does any other fatal error or the local safety timeout.  No fake match stage is
ever emitted.
"""
from __future__ import annotations

import asyncio
import importlib
import json
import random
import time
import uuid
from typing import Any, Optional

from . import config

# Captured before any test/mock replaces asyncio.sleep with a no-op.  The
# gateway-failure watcher must really yield so cancellation and other tasks
# progress; a no-op sleep would busy-loop and delay failure propagation.
_REAL_SLEEP = asyncio.sleep


STAGES = (
    "NEW_IDENTITY",
    "GENERATE",
    "CACHE",
    "EQUIP_HOMER",
    "JOIN_CLAN",
    "TOKEN_CHECK",
    "FORM_TEAM",
    "REBUILD",
    "QUEUE",
    "IN_MATCH",
    "CLAIM",
    "MEASURE",
    "TEARDOWN",
    "COOLDOWN",
    "TEAM_FAILED",
    "PAUSED",
)
MODE_ID = {"BR": 1, "CS": 15}  # CS Glory protocol: 1 = BR, 15 = CS


class _LogThrottle:
    """First message per key is always shown; repeats are rate-limited."""

    def __init__(self) -> None:
        self._last: dict[Any, float] = {}

    def allow(self, key: Any, window: float) -> bool:
        now = time.monotonic()
        previous = self._last.get(key)
        if previous is not None and now - previous < window:
            return False
        self._last[key] = now
        return True

_MODULE_NAMES = {
    "identity": "squad_worker.identity",
    "token_cache": "squad_worker.token_cache",
    "generator": "squad_worker.generator",
    "homer": "squad_worker.homer",
    "match_br": "squad_worker.match_br",
    "match_cs": "squad_worker.match_cs",
    "gateway": "squad_worker.gateway",
    "team": "squad_worker.team",
    "clan": "squad_worker.clan",
    "rewards": "squad_worker.rewards",
}


class PipelineError(Exception):
    """Base class for a controlled pipeline stop."""


class AuthFailure(PipelineError):
    """A login/token refresh was rejected; requires a manual start."""


class TeamFailure(PipelineError):
    """Gateway, team handshake or matchmaking failed."""


class MatchSearchTimeout(PipelineError):
    """No 0300 match-found before the local safety wait; recycle the team."""


class PipelineStopped(PipelineError):
    """Stop/restart interrupted a long wait."""


def _module(name: str):
    try:
        return importlib.import_module(name)
    except Exception:
        return None


def _normalize_mode(value: Any) -> Optional[str]:
    mode = str(value or "").strip().upper()
    if mode in ("BR", "CS"):
        return mode
    if mode in ("1", "15"):
        return {1: "BR", 15: "CS"}.get(int(mode))
    return None


def _is_auth_failure(exc: BaseException) -> bool:
    text = str(exc).lower()
    markers = (
        "auth_failed",
        "auth failed",
        "unauthorized",
        "forbidden",
        "401",
        "403",
        "invalid token",
        "token expired",
        "protection bypass",
        "login rejected",
    )
    return any(marker in text for marker in markers)


def _mask(uid: str) -> str:
    uid = str(uid or "")
    return f"{uid[:4]}..." if len(uid) > 4 else (uid or "<unknown>")


def _region_text(value: Any) -> str:
    """Normalise a region label without inventing a default."""
    return str(value or "").strip().upper()


def _gateway_socket_failure(gateway: Any) -> Optional[str]:
    """Return a reason when a squad socket died before match-found.

    Normal CS Glory has no healthy post-START EOF: the same TCP connection must
    survive until the inbound ``0300`` match-found frame.  Strict identity
    checks avoid treating an unconfigured MagicMock attribute as a failure.
    """
    if gateway is None:
        return None
    probe = getattr(gateway, "reader_closed_by_peer", None)
    if callable(probe):
        try:
            if probe() is True:
                return "graceful gateway EOF"
        except Exception:
            pass
    if getattr(gateway, "reader_eof", None) is True:
        return "graceful gateway EOF"
    reader_error = getattr(gateway, "reader_error", None)
    if isinstance(reader_error, str) and reader_error:
        return reader_error
    if getattr(gateway, "connected", None) is False:
        return "gateway socket closed"
    return None


class SquadPipeline:
    def __init__(self, squad_id: str, db: Any, log: Any = None):
        self.squad_id = str(squad_id)
        self.db = db
        self.log = log

        # ``stop_event`` is the external handle (main.py / SIGTERM).  The other
        # two are internal: request_stop() and the restart command.
        self.stop_event = asyncio.Event()
        self._external_stop = asyncio.Event()
        self._restart_event = asyncio.Event()

        self._modules: Optional[dict[str, Any]] = None
        self._cache: Any = None
        self._token_mod: Any = None
        self._identity: Any = None

        # The squad's region is read once from ``squads.region`` at the start of
        # every cycle and then treated as immutable for the whole lifetime of
        # that squad's pipelines.  Nothing downstream may default it or derive
        # it from a JWT / generated-account hint.
        self._region: str = ""

        self._accounts: dict[str, dict] = {}
        self._identities: dict[str, dict] = {}
        self._gateways: dict[str, Any] = {}
        self._homers: list[Any] = []
        self._coordinator: Any = None
        # match_epoch captured after a real formation.  QUEUE/IN_MATCH are only
        # allowed while the coordinator is still on this exact epoch.
        self._match_epoch: Optional[int] = None

        self._team_failures = 0
        self._match_reform_cycles = 0
        self._matches = 0
        self._mode = "BR"
        self._paused = False

        # Log de-duplication: identical info is shown once per stage; identical
        # warnings/errors at most once per ``LOG_RATE_LIMIT_SECONDS`` per key.
        self._log_stage = "NEW_IDENTITY"
        self._log_throttle = _LogThrottle()
        self._info_seen: set[Any] = set()

    # ------------------------------------------------------------------ utils
    def request_stop(self) -> None:
        self.stop_event.set()

    def _log(self, message: str, level: str = "info", *, force: bool = False) -> None:
        text = str(message)[:1000]
        level = str(level or "info").lower()
        stage = self._log_stage or "NEW_IDENTITY"
        key = (stage, level, text)
        if not force:
            window = max(0.0, float(getattr(config, "LOG_RATE_LIMIT_SECONDS", 10.0)))
            if level in ("info", "debug"):
                if key in self._info_seen:
                    return
                self._info_seen.add(key)
            elif not self._log_throttle.allow(key, window):
                return
        try:
            self.db.add_log(self.squad_id, level, text)
        except Exception:
            pass
        if self.log is None:
            return
        try:
            try:
                self.log(text, level)
            except TypeError:
                self.log(text)
        except Exception:
            pass

    def _current_stage(self) -> str:
        try:
            row = self.db.get_squad(self.squad_id) or {}
        except Exception:
            row = {}
        return str(row.get("stage") or "NEW_IDENTITY")

    def _enforce_region(self, data: Any, source: str) -> None:
        """Force the chosen squad region onto a mutable data dict.

        Generated accounts, cached entries and refreshed tokens may carry a
        region derived from a JWT hint (or a stale hardcoded default).  That
        value is never authoritative: ``squads.region`` wins.  Only region
        labels and the squad id are logged -- never tokens or credentials.
        """
        if not isinstance(data, dict) or not self._region:
            return
        observed = _region_text(data.get("region"))
        if observed and observed != self._region:
            self._log(
                f"[REGION] squad={self.squad_id} chosen={self._region} "
                f"observed={observed} source={source} corrected",
                "warning", force=True,
            )
        hint = _region_text(data.get("server_region_hint"))
        if hint and hint != self._region:
            self._log(
                f"[REGION] squad={self.squad_id} chosen={self._region} "
                f"server_hint={hint} source={source} ignored",
                "warning", force=True,
            )
        data["region"] = self._region

    def _squad_match_epoch(self) -> Optional[int]:
        """Read the persisted epoch, without treating a missing row as a value."""
        try:
            squad = self.db.get_squad(self.squad_id) or {}
        except Exception:
            return None
        try:
            return int(squad.get("match_epoch") or 0)
        except (TypeError, ValueError):
            return None

    def _coordinator_match_epoch(self) -> Optional[int]:
        """Current coordinator epoch, falling back to the persisted value."""
        coordinator = self._coordinator
        if coordinator is not None:
            for name in ("match_epoch", "_epoch", "epoch"):
                try:
                    value = getattr(coordinator, name)
                except Exception:
                    continue
                # Never let a mock/object without a real integer become an epoch.
                if isinstance(value, bool) or not isinstance(value, (int, float, str)):
                    continue
                try:
                    return int(value)
                except (TypeError, ValueError):
                    continue
        return self._squad_match_epoch()

    def _require_real_formation(self, stage: str) -> None:
        """Gate QUEUE/IN_MATCH on canonical timer-driven formation.

        Normal CS Glory has no server accept/roster echo: membership is local
        socket liveness and the leader proceeds create -> fresh -> invite x2 ->
        5.5s -> fresh -> 1s -> READY -> START on timers.  ``formation_ready`` and
        ``match_started`` are only set after that sequence, so a missing flag or
        dead socket deliberately fails closed without a fake match stage.
        """
        coordinator = self._coordinator
        if coordinator is None:
            raise TeamFailure(f"refusing {stage}: no team coordinator")
        if getattr(coordinator, "formation_ready", False) is not True:
            raise TeamFailure(f"refusing {stage}: team never reached READY/START")
        if getattr(coordinator, "match_started", False) is not True:
            raise TeamFailure(f"refusing {stage}: team START was never issued")
        verify = getattr(coordinator, "verify_peers_live", None)
        if callable(verify) and verify() is False:
            raise TeamFailure(f"refusing {stage}: a squad member went offline")

    def _assert_match_epoch(self, stage: str) -> None:
        """Reject stale match results from an older formation epoch."""
        expected = self._match_epoch
        if expected is None:
            raise TeamFailure(f"refusing {stage}: team match epoch unavailable")
        observed = self._coordinator_match_epoch()
        if observed != expected:
            raise TeamFailure(
                f"stale match epoch before {stage} "
                f"(expected={expected}, observed={observed})"
            )

    @staticmethod
    def _matchmaking_timeout() -> float:
        """Local safety wait; canonical CS Glory has no match-found deadline.

        ``config.MATCH_SEARCH_TIMEOUT`` is aligned with the canonical 90s
        READY+START retry cadence.  It is a deployment guard, not a protocol
        stage, and is deliberately not forced to any other value here.
        """
        try:
            configured = float(getattr(config, "MATCH_SEARCH_TIMEOUT", 90.0))
        except (TypeError, ValueError):
            configured = 90.0
        return configured if configured > 0 else 90.0

    async def _watch_gateway_failure(
        self, gateways: dict[str, Any], deadline: float
    ) -> Optional[str]:
        """Poll for a pre-match-found socket failure during the bounded wait."""
        while True:
            for uid, gateway in gateways.items():
                reason = _gateway_socket_failure(gateway)
                if reason:
                    return f"squad socket for {uid} failed before match-found: {reason}"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            await _REAL_SLEEP(min(0.05, remaining))

    def _log_match_status(
        self,
        message: str,
        mode: str,
        version: Any,
        timeout: float,
        search_started: float,
        *,
        level: str = "warning",
        error: Any = None,
        force: bool = False,
    ) -> None:
        """One bracketed MATCH line with the full matchmaking context."""
        waited = time.monotonic() - search_started
        text = (
            f"[MATCH] {message} mode={mode} region={self._region} "
            f"version={version} waited={waited:.1f}s timeout={timeout:.1f}s "
            f"epoch={self._match_epoch} squad={self.squad_id}"
        )
        if error is not None:
            text += f" error={str(error)[:500]}"
        self._log(text, level, force=force)

    def _transition(
        self,
        stage: str,
        status: Optional[str] = None,
        error: Optional[str] = None,
    ) -> None:
        """Persist a stage/status transition before doing any more work."""
        self._log_stage = stage
        squad_fields: dict[str, Any] = {"stage": stage}
        if status is not None:
            squad_fields["status"] = status
        if error is not None:
            squad_fields["error"] = str(error)[:1000]
        elif status in ("running", "starting", "idle"):
            squad_fields["error"] = None
        try:
            self.db.update_squad(self.squad_id, **squad_fields)
        except Exception as exc:
            self._log(f"squad transition write failed: {exc}", "warning")

        try:
            self.db.upsert_worker_status(
                self.squad_id,
                stage=stage,
                mode=str(self._mode or ""),
                matches=self._matches,
                error=str(error)[:500] if error else None,
            )
        except Exception:
            pass

        for uid in list(self._accounts):
            try:
                # Keep an explicit PEER_LOST marker visible on the account row;
                # only a fresh cycle clears it when preparation restarts.
                existing = self.db.get_account(uid) or {}
                offline = str(existing.get("stage") or "") == "PEER_LOST"
                if offline and stage not in ("NEW_IDENTITY", "GENERATE"):
                    continue
                fields: dict[str, Any] = {"stage": stage}
                if status is not None:
                    fields["status"] = status
                fields["last_error"] = str(error)[:500] if error else None
                self.db.upsert_account(uid, self.squad_id, **fields)
            except Exception:
                pass

    def _load_modules(self) -> dict[str, Any]:
        if self._modules is not None:
            return self._modules
        mods: dict[str, Any] = {}
        missing: list[str] = []
        for attr, name in _MODULE_NAMES.items():
            try:
                mods[attr] = importlib.import_module(name)
            except Exception as exc:
                missing.append(f"{name}: {exc}")
        if missing:
            raise PipelineError("missing sibling modules: " + "; ".join(missing))
        self._modules = mods
        self._token_mod = mods["token_cache"]
        try:
            self._cache = mods["token_cache"].TokenCache()
        except Exception as exc:
            raise PipelineError(f"token cache init failed: {exc}") from exc
        try:
            self._identity = mods["identity"].DeviceIdentity(self.db)
        except Exception as exc:
            raise PipelineError(f"identity init failed: {exc}") from exc
        return mods

    @staticmethod
    def _account_uid(ad: dict) -> str:
        return str(
            ad.get("auth_uid")
            or ad.get("uid")
            or ad.get("account_id")
            or ""
        ).strip()

    @staticmethod
    def _schedule(squad: dict) -> list[str]:
        try:
            raw = json.loads(squad.get("mode_schedule") or '["BR","CS"]')
        except Exception:
            raw = ["BR", "CS"]
        if not isinstance(raw, list):
            raw = ["BR", "CS"]
        modes = [_normalize_mode(item) for item in raw]
        modes = [mode for mode in modes if mode]
        return modes or ["BR", "CS"]

    @staticmethod
    def _normalize_match_info(info: dict) -> dict:
        out = dict(info or {})
        key = out.get("key")
        if key is not None and not isinstance(key, (bytes, bytearray)):
            if isinstance(key, str):
                try:
                    out["key"] = bytes.fromhex(key)
                except Exception:
                    out["key"] = key.encode("utf-8", "replace")[:16].ljust(16, b"\0")
            else:
                try:
                    out["key"] = bytes(key)
                except Exception:
                    out["key"] = b"\0" * 16
        if out.get("port") is not None:
            try:
                out["port"] = int(out["port"])
            except Exception:
                pass
        return out

    # ------------------------------------------------------------- stop/commands
    def _shutdown_requested(self) -> bool:
        """True only for a real stop (SIGTERM, stop command, --once teardown)."""
        return self.stop_event.is_set() or self._external_stop.is_set()

    def _stop_requested(self) -> bool:
        """True for anything that must interrupt a long wait, including restart."""
        return self._shutdown_requested() or self._restart_event.is_set()

    async def _sleep_or_stop(self, delay: float) -> None:
        end = time.monotonic() + max(0.0, float(delay))
        while time.monotonic() < end:
            if self._stop_requested():
                return
            await asyncio.sleep(min(0.25, end - time.monotonic()))

    async def _wait_any_stop(self) -> None:
        tasks = [
            asyncio.create_task(event.wait())
            for event in (self.stop_event, self._external_stop, self._restart_event)
        ]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except asyncio.CancelledError:
            pass
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _wait_task_or_stop(self, task: asyncio.Task) -> Any:
        watcher = asyncio.create_task(self._wait_any_stop())
        try:
            done, _ = await asyncio.wait(
                {task, watcher}, return_when=asyncio.FIRST_COMPLETED
            )
            if task in done:
                return task.result()
            raise PipelineStopped("stopped while waiting for match")
        finally:
            if not task.done():
                task.cancel()
            if not watcher.done():
                watcher.cancel()
            await asyncio.gather(task, watcher, return_exceptions=True)

    def _poll_commands(self, stop_event: Any = None) -> Optional[str]:
        try:
            commands = self.db.pop_commands(self.squad_id) or []
        except Exception:
            return None

        action: Optional[str] = None
        for command in commands:
            name = str(command.get("command") or "").strip().lower()
            try:
                payload = json.loads(command.get("payload") or "{}")
                if not isinstance(payload, dict):
                    payload = {}
            except Exception:
                payload = {}

            if name == "start":
                self._paused = False
                self._team_failures = 0
                self._transition("NEW_IDENTITY", "running", None)
                self._log("start command received", "info")
                action = "start"
            elif name == "stop":
                self.request_stop()
                if stop_event is not None:
                    stop_event.set()
                # Never leave a stale IN_MATCH stage visible after a stop.
                self._transition("NEW_IDENTITY", "idle", None)
                self._log("stop command received", "warning")
                action = "stop"
            elif name == "restart":
                self._paused = False
                self._team_failures = 0
                self._restart_event.set()
                self._transition("NEW_IDENTITY", "starting", None)
                self._log("restart command received", "warning")
                action = "restart"
            elif name == "set_mode":
                mode = _normalize_mode(
                    payload.get("mode")
                    or payload.get("next_mode")
                    or payload.get("value")
                )
                if mode:
                    self._mode = mode
                    try:
                        self.db.update_squad(self.squad_id, next_mode=mode)
                    except Exception:
                        pass
                    self._transition(self._current_stage(), None, None)
                    self._log(f"set_mode command received: {mode}", "info")
                    action = "set_mode"
        return action

    def _is_paused(self) -> bool:
        if self._paused:
            return True
        try:
            squad = self.db.get_squad(self.squad_id) or {}
        except Exception:
            return False
        return str(squad.get("status") or "").lower() in ("paused", "error")

    async def _wait_for_start(self, stop_event: Any = None) -> None:
        self._log("worker paused; waiting for a start command", "warning")
        while self._is_paused() and not self._stop_requested():
            self._poll_commands(stop_event or self._external_stop)
            if self._stop_requested():
                return
            await self._sleep_or_stop(1.0)

    # -------------------------------------------------------------- preparation
    async def _prepare_accounts(
        self, squad: dict, region: str
    ) -> tuple[list[dict], dict[str, dict]]:
        mods = self._load_modules()
        generator = mods["generator"]
        self._transition("NEW_IDENTITY", "running", None)

        rows = self.db.list_accounts(self.squad_id) or []
        rows = [
            row for row in rows
            if not str(row.get("auth_uid") or "").startswith("_pending:")
        ]
        try:
            team_size = max(1, int(squad.get("team_size") or config.TEAM_SIZE))
        except Exception:
            team_size = max(1, int(config.TEAM_SIZE))
        rows = rows[:team_size]

        # Always publish the GENERATE stage, even when every account already
        # exists and no new guest needs to be created.
        self._transition("GENERATE", "running", None)

        identities: dict[str, dict] = {}
        for row in rows:
            uid = str(row.get("auth_uid") or "")
            if not uid:
                continue
            ident = None
            try:
                ident = self._identity.profile_for(uid)
            except Exception:
                ident = None
            if not ident:
                try:
                    ident = self._identity.get_or_create(uid, region)
                except Exception as exc:
                    raise PipelineError(f"identity for {_mask(uid)} failed: {exc}") from exc
            ident = dict(ident or {})
            self._enforce_region(ident, "identity")
            identities[uid] = ident

        need = team_size - len(rows)
        for index in range(max(0, need)):
            pending = f"_pending:{self.squad_id}:{index}:{uuid.uuid4().hex[:8]}"
            try:
                ident = dict(self._identity.get_or_create(pending, region) or {})
            except Exception as exc:
                raise PipelineError(f"new identity failed: {exc}") from exc
            self._enforce_region(ident, "identity")

            self._transition("GENERATE", "running", None)
            try:
                ad = await generator.generate_account(region, ident, log=self._log)
            except Exception as exc:
                if _is_auth_failure(exc):
                    raise AuthFailure(f"account generation rejected: {exc}") from exc
                raise PipelineError(f"account generation failed: {exc}") from exc
            if not ad:
                raise AuthFailure("account generation returned no account")

            ad = dict(ad)
            auth_uid = self._account_uid(ad)
            if not auth_uid:
                raise PipelineError("generated account has no auth uid")
            ad.setdefault("auth_uid", auth_uid)
            ad.setdefault("squad_id", self.squad_id)
            # A generated ad may already carry a JWT-derived region (or a
            # server hint).  Neither is authoritative: overwrite, never keep.
            self._enforce_region(ad, "generate")

            try:
                self._cache.set(auth_uid, ad)
            except Exception as exc:
                raise PipelineError(f"token cache write failed: {exc}") from exc
            try:
                self.db.upsert_account(
                    auth_uid,
                    self.squad_id,
                    uid=str(ad.get("uid") or ""),
                    password=str(ad.get("password") or ""),
                    open_id=str(ad.get("open_id") or ""),
                    account_id=str(ad.get("account_id") or ""),
                    region=self._region,
                    device_id=str(ident.get("device_id") or ""),
                    device_profile=json.dumps(ident, ensure_ascii=False),
                    stage="CACHE",
                    status="idle",
                    token_expires_at=float(ad.get("jwt_exp") or 0),
                    cached_at=time.time(),
                    homor_equipped=0,
                    clan_joined=0,
                )
            except Exception as exc:
                self._log(f"account row write failed: {exc}", "warning")
            try:
                self.db.execute("DELETE FROM accounts WHERE auth_uid=?", (pending,))
            except Exception:
                pass
            identities[auth_uid] = ident

        self._transition("CACHE", "running", None)
        ads: list[dict] = []
        for row in rows:
            uid = str(row.get("auth_uid") or "")
            entry = None
            try:
                entry = self._cache.get(uid)
            except Exception:
                entry = None
            if entry:
                ad = dict(entry)
            else:
                peek = None
                try:
                    peek = self._cache.peek(uid)
                except Exception:
                    peek = None
                ad = dict(row)
                ad.update(dict(peek or {}))
            ad.setdefault("auth_uid", uid)
            ad.setdefault("squad_id", self.squad_id)
            self._enforce_region(ad, "cache")
            ads.append(ad)

        seen = {self._account_uid(ad) for ad in ads}
        for uid, _ident in identities.items():
            if uid in seen:
                continue
            entry = None
            try:
                entry = self._cache.get(uid)
            except Exception:
                entry = None
            if not entry:
                continue
            ad = dict(entry)
            ad.setdefault("auth_uid", uid)
            ad.setdefault("squad_id", self.squad_id)
            self._enforce_region(ad, "cache")
            ads.append(ad)
            seen.add(uid)

        self._accounts = {self._account_uid(ad): ad for ad in ads if self._account_uid(ad)}
        return ads, identities

    # ------------------------------------------------------------------- homer
    @staticmethod
    def _crypto_adapters():
        """Adapt the contract crypto API to the legacy hex-string call shape."""
        crypto = _module("squad_worker.protocol.crypto")
        try:
            from .clan import _encrypt as clan_encrypt, _varint
        except Exception:  # pragma: no cover - clan.py is owned by this agent
            clan_encrypt = None
            _varint = None

        def encrypt(value: Any) -> str:
            raw = bytes.fromhex(value) if isinstance(value, str) else bytes(value)
            if crypto is not None and hasattr(crypto, "encrypt_aes"):
                result = crypto.encrypt_aes(raw)
            elif clan_encrypt is not None:
                result = clan_encrypt(raw)
            else:
                raise PipelineError("no AES helper available for Homer")
            if isinstance(result, str):
                return result
            return bytes(result).hex()

        def create_proto(fields: Any) -> bytes:
            if crypto is not None and hasattr(crypto, "create_proto"):
                return bytes(crypto.create_proto(fields))
            if _varint is None:
                raise PipelineError("no protobuf helper available for Homer")
            out = bytearray()
            for key, value in (fields or {}).items():
                number = int(key)
                if isinstance(value, (bytes, bytearray)):
                    out += _varint((number << 3) | 2)
                    out += _varint(len(value))
                    out += bytes(value)
                else:
                    out += _varint(number << 3)
                    out += _varint(int(value))
            return bytes(out)

        return encrypt, create_proto

    async def _equip_homer(self, ads: list[dict]) -> list[dict]:
        self._transition("EQUIP_HOMER", "running", None)
        homer = self._modules["homer"]
        if not hasattr(homer, "equip_homer"):
            return ads
        encrypt, create_proto = self._crypto_adapters()
        for ad in ads:
            uid = self._account_uid(ad)
            if not (ad.get("token") and ad.get("server_url")):
                continue
            try:
                ok = await homer.equip_homer(
                    str(ad["token"]),
                    str(ad["server_url"]),
                    str(ad.get("release_version") or "OB55"),
                    encrypt,
                    create_proto,
                    log=self._log,
                )
            except Exception as exc:
                ok = False
                self._log(f"homer equip failed for {_mask(uid)}: {exc}", "warning")
            if ok:
                try:
                    self.db.upsert_account(uid, self.squad_id, homor_equipped=1)
                except Exception:
                    pass
        return ads

    # --------------------------------------------------------------- clan/token
    async def _join_clan(self, ads: list[dict], squad: dict) -> None:
        self._transition("JOIN_CLAN", "running", None)
        clan_id = str(squad.get("clan_id") or "").strip()
        if not clan_id:
            self._log("squad has no clan id; skipping join", "warning")
            return
        for ad in ads:
            uid = self._account_uid(ad)
            try:
                ok = await self._modules["clan"].join_clan(
                    ad, clan_id, self.db, log=self._log, region=self._region
                )
            except Exception as exc:
                ok = False
                self._log(f"clan join failed for {_mask(uid)}: {exc}", "warning")
            if ok:
                try:
                    self.db.upsert_account(uid, self.squad_id, clan_joined=1)
                except Exception:
                    pass

    async def _token_check(
        self, ads: list[dict], identities: dict[str, dict]
    ) -> list[dict]:
        # IMPORTANT: this is the only refresh point, and it is always before
        # QUEUE / IN_MATCH.  Nothing below calls login_existing.
        self._transition("TOKEN_CHECK", "running", None)
        margin = float(getattr(config, "TOKEN_REFRESH_MARGIN", 15 * 60))
        refreshed: list[dict] = []
        for ad in ads:
            uid = self._account_uid(ad)
            entry: dict[str, Any] = {}
            try:
                entry = dict(self._cache.peek(uid) or {})
            except Exception:
                entry = {}
            if not entry:
                entry = dict(ad)
            # The cache entry and the in-flight ad must both carry the chosen
            # region before they are used to build a refresh request.
            self._enforce_region(entry, "cache")
            self._enforce_region(ad, "token_check")

            expired = False
            if hasattr(self._token_mod, "is_expired"):
                try:
                    expired = bool(self._token_mod.is_expired(entry, margin))
                except TypeError:
                    try:
                        expired = bool(self._token_mod.is_expired(entry))
                    except Exception:
                        expired = False
                except Exception:
                    expired = False
            else:
                exp = float(entry.get("jwt_exp") or entry.get("exp") or 0)
                expired = bool(exp and exp - time.time() < margin)
            if not ad.get("token"):
                expired = True

            if expired:
                account = dict(self.db.get_account(uid) or {}) if uid else {}
                account.update(dict(ad))
                account.update(entry)
                # generator.login_existing() derives its login region from
                # account["region"] (falling back to the JWT hint).  Enforce
                # the squad region first so that fallback is never reached.
                self._enforce_region(account, "refresh_request")
                identity = identities.get(uid) or self._identities.get(uid) or {}
                if not identity:
                    try:
                        identity = dict(self._identity.profile_for(uid) or {})
                    except Exception:
                        identity = {}
                identity = dict(identity)
                self._enforce_region(identity, "identity")
                try:
                    fresh = await self._modules["generator"].login_existing(
                        account, identity, log=self._log
                    )
                except Exception as exc:
                    if _is_auth_failure(exc):
                        raise AuthFailure(f"token refresh rejected: {exc}") from exc
                    raise PipelineError(f"token refresh failed for {_mask(uid)}: {exc}") from exc
                if not fresh:
                    raise AuthFailure(f"token refresh rejected for {_mask(uid)}")
                fresh = dict(fresh)
                fresh.setdefault("auth_uid", uid)
                fresh.setdefault("squad_id", self.squad_id)
                # Overwrite a wrong/derived region rather than keeping it via
                # setdefault(); the old fallback also reintroduced "IND".
                self._enforce_region(fresh, "refresh")
                try:
                    self._cache.set(uid, fresh)
                except Exception as exc:
                    raise PipelineError(f"refreshed token cache write failed: {exc}") from exc
                ad = fresh
                self._log(f"token refreshed for {_mask(uid)}", "info")
            refreshed.append(ad)

        self._accounts = {
            self._account_uid(ad): ad for ad in refreshed if self._account_uid(ad)
        }
        return refreshed

    # ------------------------------------------------------------- team / queue
    async def _connect_gateway(self, uid: str, ad: dict, gateway: Any) -> None:
        """Bounded reconnect attempts before giving up on one account."""
        attempts = max(1, int(getattr(config, "GATEWAY_RECONNECT_ATTEMPTS", 3)))
        delay = max(0.0, float(getattr(config, "GATEWAY_RECONNECT_DELAY", 0.25)))
        last_error = "gateway connect returned false"
        for attempt in range(1, attempts + 1):
            try:
                connected = gateway.connect()
                if hasattr(connected, "__await__"):
                    connected = await connected
                if connected is not False:
                    return
            except Exception as exc:
                if _is_auth_failure(exc):
                    raise AuthFailure(f"gateway auth failed: {exc}") from exc
                last_error = f"{type(exc).__name__}: {exc}"
            if attempt < attempts:
                self._log(
                    f"gateway reconnect {attempt}/{attempts - 1} for {_mask(uid)}",
                    "warning",
                )
                await self._sleep_or_stop(delay)
        try:
            self.db.upsert_account(
                uid, self.squad_id, stage="PEER_LOST", status="error",
                last_error=str(last_error)[:500],
            )
        except Exception:
            pass
        raise TeamFailure(
            f"gateway offline for {_mask(uid)} after {attempts} attempts: {last_error}"
        )

    async def _form_team(self, ads: list[dict], mode: str) -> dict[str, Any]:
        epoch_before = self._squad_match_epoch()
        self._match_epoch = None
        self._transition("FORM_TEAM", "running", None)
        gateways: dict[str, Any] = {}
        for ad in ads:
            uid = self._account_uid(ad)
            self._enforce_region(ad, "gateway")
            # A single cached functional IP can be blackholed even when the
            # token is fine.  Same-region squad mates carry alternative
            # GetLoginData endpoints; pass them as fallbacks, never hardcoded.
            fallback_addrs: list[Any] = []
            for peer in ads:
                if self._account_uid(peer) == uid:
                    continue
                if _region_text(peer.get("region")) != self._region:
                    continue
                value = peer.get("functional_addrs")
                if isinstance(value, str) and value.strip():
                    fallback_addrs.append(value.strip())
                elif isinstance(value, (list, tuple, dict)) and value:
                    fallback_addrs.append(value)
            try:
                # The explicit region is the lock: even a gateway given a
                # wrongly-labelled ad must open the chosen region's prefixes.
                gateway = self._modules["gateway"].GameGateway(
                    ad, log=self._log, region=self._region,
                    fallback_addrs=fallback_addrs,
                )
            except Exception as exc:
                if _is_auth_failure(exc):
                    raise AuthFailure(f"gateway init failed: {exc}") from exc
                raise TeamFailure(f"gateway init failed for {_mask(uid)}: {exc}") from exc
            await self._connect_gateway(uid, ad, gateway)
            # If a fallback worked, remember it for later cycles instead of
            # retrying the dead address on every reconnection.
            chosen = getattr(gateway, "chosen_addr", None)
            if isinstance(chosen, str) and chosen:
                ad["functional_addrs"] = chosen
                self._accounts[uid] = ad
                try:
                    self._cache.set(uid, ad)
                except Exception:
                    pass
            gateways[uid] = gateway
        self._gateways = gateways

        try:
            self._coordinator = self._modules["team"].TeamCoordinator(
                self.squad_id, gateways, self.db, log=self._log, region=self._region
            )
            ok = await self._coordinator.form_team(MODE_ID.get(mode, 1), ads)
        except Exception as exc:
            if _is_auth_failure(exc):
                raise AuthFailure(f"team auth failed: {exc}") from exc
            raise TeamFailure(f"team formation failed: {exc}") from exc
        if not ok:
            # The coordinator's bounded recovery is exhausted; run_cycle()
            # publishes TEAM_FAILED.  No fake QUEUE/IN_MATCH is ever emitted.
            raise TeamFailure("team formation failed (no usable team after rebuild)")

        # A reported True is not enough: the canonical timer sequence must have
        # issued READY + START and the local roster must still be live.
        self._require_real_formation("QUEUE")

        # Each attempt must run on a fresh epoch.  Stale match info published by
        # an older formation can then never be mistaken for this team's match.
        epoch = self._coordinator_match_epoch()
        if epoch is None:
            raise TeamFailure("team match epoch unavailable; refusing to queue")
        if epoch_before is not None and epoch <= epoch_before:
            raise TeamFailure(
                f"team match epoch did not advance ({epoch_before} -> {epoch}); "
                "refusing to queue"
            )
        self._match_epoch = epoch

        self._team_failures = 0
        if ads:
            try:
                self.db.update_squad(
                    self.squad_id, leader_uid=self._account_uid(ads[0])
                )
            except Exception:
                pass
        return gateways

    async def _queue(
        self, gateways: dict[str, Any], ads: list[dict], mode: str
    ) -> dict:
        if not ads:
            raise TeamFailure("no accounts to queue")
        # Publish QUEUE only after the formation evidence is still valid.  A
        # coordinator with zero confirms (or a missing READY/START) can never
        # make the leader enter matchmaking.
        self._require_real_formation("QUEUE")
        self._assert_match_epoch("QUEUE")
        self._transition("QUEUE", "running", None)
        uid = self._account_uid(ads[0])
        leader = gateways.get(uid)
        if leader is None:
            raise TeamFailure("leader gateway missing")

        timeout = self._matchmaking_timeout()
        version = (ads[0].get("client_version") if ads else None) or "1.134.14"
        search_started = time.monotonic()
        deadline = search_started + timeout

        # Canonical team CS never sends the solo start_matchmaking packet: the
        # coordinator's START (0515 f1=9) is the matchmaking trigger, and the
        # same TCP socket must stay open until the 0300 match-found frame.
        for uid, gateway in gateways.items():
            reason = _gateway_socket_failure(gateway)
            if reason:
                message = f"squad socket for {uid} failed before match-found: {reason}"
                self._log_match_status(
                    "socket failed before match-found", mode, version, timeout,
                    search_started, level="error", force=True, error=message,
                )
                raise TeamFailure(message)

        # QUEUE stays visible for the whole local safety wait.  The coordinator
        # owns the canonical READY+START 90s retransmit cadence; this side only
        # waits for real match info and watches for a premature socket failure.
        info: Any = None
        wait_task = asyncio.create_task(self._coordinator.wait_for_start(timeout))
        watch_task = asyncio.create_task(
            self._watch_gateway_failure(gateways, deadline)
        )
        stop_task = asyncio.create_task(self._wait_any_stop())
        try:
            done, _ = await asyncio.wait(
                {wait_task, watch_task, stop_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if stop_task in done:
                raise PipelineStopped("stopped while waiting for match")
            if watch_task in done:
                reason = watch_task.result()
                if reason:
                    self._log_match_status(
                        "socket failed before match-found", mode, version, timeout,
                        search_started, level="error", force=True, error=reason,
                    )
                    raise TeamFailure(reason)
            if wait_task in done:
                try:
                    info = wait_task.result()
                except (PipelineStopped, AuthFailure, asyncio.CancelledError):
                    raise
                except TeamFailure as exc:
                    self._log_match_status(
                        "matchmaking aborted", mode, version, timeout, search_started,
                        level="error", force=True, error=exc,
                    )
                    raise
                except Exception as exc:
                    # Includes PeerLostError from the coordinator liveness watcher.
                    self._log_match_status(
                        "matchmaking aborted", mode, version, timeout, search_started,
                        level="error", force=True,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                    raise TeamFailure(f"[MATCH] matchmaking aborted: {exc}") from exc
        finally:
            for task in (wait_task, watch_task, stop_task):
                if not task.done():
                    task.cancel()
            await asyncio.gather(wait_task, watch_task, stop_task, return_exceptions=True)

        if not info:
            for gateway in gateways.values():
                found = getattr(gateway, "match_info", None)
                if isinstance(found, dict) and found:
                    info = found
                    break
        if not info:
            self._log_match_status(
                "match search timed out; recycling team", mode, version, timeout,
                search_started, level="warning", force=True,
            )
            raise MatchSearchTimeout("match search timed out")
        # Never hand an older epoch's match packet to the match engines.
        self._assert_match_epoch("IN_MATCH")
        return self._normalize_match_info(info)

    # ------------------------------------------------------------------- match
    def _homer_factory(self, host: str, port: int, key: bytes):
        """Create a fresh connected HomerCaster for one match instance."""
        try:
            homer_cls = self._modules["homer"].HomerCaster
            caster = homer_cls(str(host), int(port), bytes(key), log=self._log)
            caster.connect()
        except Exception as exc:
            self._log(f"homer caster disabled: {exc}", "warning")
            return None
        self._homers.append(caster)
        return caster

    async def _bridge_stop(self, target: asyncio.Event) -> None:
        tasks = [
            asyncio.create_task(event.wait())
            for event in (self.stop_event, self._external_stop, self._restart_event)
        ]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            target.set()
        except asyncio.CancelledError:
            pass
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def _play(
        self, ads: list[dict], match_info: dict, mode: str
    ) -> list[dict]:
        # IN_MATCH is dashboard-visible: only publish it for a real, verified
        # team, on the same epoch that queued, and a usable matchmaking result.
        self._require_real_formation("IN_MATCH")
        self._assert_match_epoch("IN_MATCH")
        if not isinstance(match_info, dict) or not (
            match_info.get("token") and match_info.get("key")
        ):
            raise TeamFailure("refusing IN_MATCH: matchmaking returned no usable match")
        self._transition("IN_MATCH", "running", None)
        attr = "match_br" if mode == "BR" else "match_cs"
        cls_name = "BRMatch" if mode == "BR" else "CSMatch"
        match_cls = getattr(self._modules[attr], cls_name)

        match_stop = asyncio.Event()
        bridge = asyncio.create_task(self._bridge_stop(match_stop))
        jobs = []
        for ad in ads:
            try:
                # Fresh match object per account per match: no shared session.
                self._enforce_region(ad, "match")
                mi = dict(match_info)
                self._enforce_region(mi, "match_info")
                instance = match_cls(
                    ad,
                    mi,
                    homor_factory=self._homer_factory,
                    log=self._log,
                    region=self._region,
                )
                jobs.append(asyncio.create_task(instance.play(match_stop)))
            except Exception as exc:
                jobs.append(
                    asyncio.sleep(
                        0,
                        result={
                            "ok": False,
                            "rank": None,
                            "ended": False,
                            "error": str(exc),
                        },
                    )
                )
        try:
            raw_results = await asyncio.gather(*jobs, return_exceptions=True)
        finally:
            bridge.cancel()
            await asyncio.gather(bridge, return_exceptions=True)

        results: list[dict] = []
        for item in raw_results:
            if isinstance(item, BaseException):
                results.append(
                    {"ok": False, "rank": None, "ended": False, "error": str(item)}
                )
            else:
                results.append(dict(item or {}))
        self._matches += 1
        try:
            self.db.upsert_worker_status(
                self.squad_id, stage="IN_MATCH", matches=self._matches
            )
        except Exception:
            pass
        return results

    # -------------------------------------------------------- claim / measure
    async def _claim(
        self, ads: list[dict], results: list[dict], mode: str
    ) -> list[dict]:
        self._transition("CLAIM", "running", None)
        claims: list[dict] = []
        for index, ad in enumerate(ads):
            result = dict(results[index] if index < len(results) else {})
            result.setdefault("mode", mode)
            result.setdefault("squad_id", self.squad_id)
            result.setdefault("account_id", str(ad.get("account_id") or ""))
            result.setdefault("rank", None)
            # Rewards keys its cache on region; always stamp the chosen one.
            self._enforce_region(result, "rewards_meta")
            try:
                claim = await self._modules["rewards"].claim_match(
                    ad, result, self.db, log=self._log
                )
            except Exception as exc:
                claim = {"error": str(exc)}
                self._log(f"claim failed: {exc}", "warning")
            claims.append(dict(claim or {}))
        return claims

    async def _measure(self, ads: list[dict], squad: dict) -> None:
        self._transition("MEASURE", "running", None)
        if not ads:
            return
        try:
            await self._modules["rewards"].refresh_profile(
                ads[0], self.db, log=self._log
            )
        except Exception as exc:
            self._log(f"profile measure failed: {exc}", "warning")
        try:
            info = await self._modules["clan"].fetch_guild_info(
                ads[0],
                self._region,
                str(squad.get("clan_id") or ""),
                log=self._log,
            )
            if info and info.get("source") != "none":
                self._log(
                    "clan measure: "
                    f"weekly={info.get('weekly_glory')} "
                    f"total={info.get('total_glory')} "
                    f"rank_score={info.get('rank_score')}",
                    "info",
                )
        except Exception as exc:
            self._log(f"clan measure failed: {exc}", "warning")

    # ---------------------------------------------------- teardown / cooldown
    async def _teardown(self) -> None:
        self._transition("TEARDOWN", None, None)
        for gateway in list(self._gateways.values()):
            try:
                await gateway.close()
            except Exception:
                pass
        self._gateways.clear()

        if self._coordinator is not None:
            try:
                self._coordinator.reset()
            except Exception:
                pass
            self._coordinator = None

        for caster in list(self._homers):
            try:
                closing = getattr(caster, "close", None)
                if closing:
                    result = closing()
                    if asyncio.iscoroutine(result):
                        await result
            except Exception:
                pass
        self._homers.clear()

    async def _recycle_team_after_timeout(self, timeout: float) -> None:
        """Leave an unmatched team and start a fresh formation, never pause."""
        self._match_reform_cycles += 1
        self._log(
            f"[MATCH] match search timed out after {timeout:.0f}s; leaving team and "
            f"reforming with fresh invites (cycle {self._match_reform_cycles})",
            "warning", force=True,
        )
        # Closing every gateway is how this bot "leaves" the old squad.  A new
        # TeamCoordinator + fresh READY/START then creates a genuinely new team.
        await self._teardown()
        self._paused = False
        self._transition("FORM_TEAM", "running", None)
        try:
            delay = max(0.0, float(getattr(config, "MATCH_REFORM_DELAY", 3.0)))
        except (TypeError, ValueError):
            delay = 3.0
        if delay:
            await _REAL_SLEEP(delay)

    async def _cooldown_and_switch(self, squad: dict) -> None:
        self._transition("COOLDOWN", "running", None)
        try:
            low = float(getattr(config, "MATCH_COOLDOWN_MIN", 8.0))
            high = float(getattr(config, "MATCH_COOLDOWN_MAX", 15.0))
        except Exception:
            low, high = 8.0, 15.0
        if high < low:
            low, high = high, low
        await self._sleep_or_stop(random.uniform(low, high))

        schedule = self._schedule(squad)
        if self._mode in schedule:
            next_mode = schedule[(schedule.index(self._mode) + 1) % len(schedule)]
        else:
            next_mode = schedule[0]
        self._mode = next_mode
        try:
            self.db.update_squad(self.squad_id, next_mode=next_mode)
        except Exception:
            pass
        # Flush the new mode into worker_status as part of the COOLDOWN step.
        self._transition("COOLDOWN", "running", None)
        self._log(f"mode switched to {next_mode}", "info")

    # -------------------------------------------------------------- public API
    async def run_cycle(self) -> None:
        """Run exactly one match lifecycle (or stop early on a command)."""
        action = self._poll_commands(self._external_stop)
        if action == "stop" or self._shutdown_requested():
            return
        if self._restart_event.is_set():
            # A restart event is an internal "loop again" signal, not a stop.
            # Consume it here before any wait begins.
            await self._teardown()
            self._restart_event.clear()
            self._transition("NEW_IDENTITY", "running", None)
        if self._is_paused():
            await self._wait_for_start(self._external_stop)
            return

        squad = self.db.get_squad(self.squad_id)
        if not squad:
            self._log("squad no longer exists; stopping worker", "error")
            self.request_stop()
            return
        self._mode = _normalize_mode(squad.get("next_mode")) or "BR"
        # Single authoritative source.  Read once per cycle and never replaced
        # by JWT claims, generated-account hints or cache contents.  "IND" is
        # only the DB column default when a squad row has no region at all.
        region = _region_text(squad.get("region")) or "IND"
        self._region = region
        self._enforce_region(squad, "squad")

        try:
            self._load_modules()
            self._transition("NEW_IDENTITY", "running", None)
            ads, identities = await self._prepare_accounts(squad, region)
            self._identities = identities
            ads = await self._equip_homer(ads)
            await self._join_clan(ads, squad)

            # A match-search timeout is NOT a failure: leave the unmatched team
            # and build a fresh one with new invites.  Accounts, region and mode
            # stay exactly the same; only squad sockets/epochs are replaced.
            reforming = False
            while True:
                action = self._poll_commands(self._external_stop)
                if action == "stop" or self._shutdown_requested():
                    await self._teardown()
                    return
                # Refresh before EVERY formation, not just once per outer cycle.
                # A 300s search plus repeated reforms can outlive the token;
                # building a gateway from that stale ad caused the reconnect
                # storm seen at 06:30.  This is still never called in IN_MATCH.
                ads = await self._token_check(ads, identities)
                try:
                    gateways = await self._form_team(ads, self._mode)
                    match_info = await self._queue(gateways, ads, self._mode)
                except MatchSearchTimeout:
                    reforming = True
                    await self._recycle_team_after_timeout(self._matchmaking_timeout())
                    continue
                except TeamFailure as exc:
                    if not reforming:
                        raise
                    # A broken reform attempt is retried too; only auth/stop
                    # errors are allowed to pause the squad.
                    self._log(
                        f"[TEAM] reform attempt failed; recycling again: {exc}",
                        "warning", force=True,
                    )
                    await self._recycle_team_after_timeout(self._matchmaking_timeout())
                    continue
                break

            results = await self._play(ads, match_info, self._mode)
            await self._claim(ads, results, self._mode)
            await self._measure(ads, squad)
            await self._teardown()
            await self._cooldown_and_switch(squad)
        except PipelineStopped:
            await self._teardown()
            return
        except asyncio.CancelledError:
            await self._teardown()
            raise
        except AuthFailure as exc:
            await self._teardown()
            self._paused = True
            # Use an explicit stage: a stale DB value must never keep showing
            # IN_MATCH on the dashboard after a failure.
            self._transition("PAUSED", "paused", str(exc))
            self._log(f"auth failure; waiting for start: {exc}", "error", force=True)
        except TeamFailure as exc:
            # TeamCoordinator already performed exactly one bounded rebuild.
            # A second failure pauses the squad with an explicit, visible stage.
            self._team_failures += 1
            await self._teardown()
            self._paused = True
            self._transition("TEAM_FAILED", "paused", str(exc))
            self._log(
                f"[TEAM] team failure {self._team_failures}: {exc}",
                "error", force=True,
            )
        except PipelineError as exc:
            await self._teardown()
            self._paused = True
            self._transition("PAUSED", "paused", str(exc))
            self._log(f"pipeline paused: {exc}", "error", force=True)
        except Exception as exc:
            await self._teardown()
            self._paused = True
            self._transition("PAUSED", "error", str(exc))
            self._log(f"unexpected cycle error: {exc}", "error", force=True)

    async def run(self, stop_event: asyncio.Event) -> None:
        """Run cycles until stop_event, request_stop() or a stop command."""
        if stop_event is not None:
            self._external_stop = stop_event
        self._log("pipeline started", "info")
        self._transition("NEW_IDENTITY", "running", None)

        while not self._shutdown_requested():
            action = self._poll_commands(self._external_stop)
            if action == "stop" or self._shutdown_requested():
                break
            if self._restart_event.is_set():
                # run() polls too; a restart consumed while paused still needs
                # to be handled here rather than treated as a shutdown.
                await self._teardown()
                self._restart_event.clear()
                self._transition("NEW_IDENTITY", "running", None)
            if self._is_paused():
                await self._wait_for_start(self._external_stop)
                continue
            try:
                await self.run_cycle()
            except asyncio.CancelledError:
                await self._teardown()
                raise
            except Exception as exc:  # defensive: run_cycle handles its own errors
                self._log(f"run loop error: {exc}", "error")
                await self._sleep_or_stop(2.0)

        await self._teardown()
        self._transition("NEW_IDENTITY", "idle", None)
        self._log("pipeline stopped", "info")
