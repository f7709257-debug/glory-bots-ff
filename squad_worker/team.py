
"""Deterministic squad formation with bounded, epoch-guarded handshakes.

The leader is always the *first account in the persisted roster*; there is no
packet-based election and no module-level mutable state.  Every asynchronous
wait is bounded by configuration (with safe local defaults).  A formation is
reported as successful once every local socket was live, the canonical timer
sequence completed, every member was READY, and the leader issued START.  A disconnected peer is marked in the DB,
the current team is torn down, and at most one bounded rebuild is attempted.

The packet shapes and handshake order are ported *exactly* from the canonical
normal CS Glory reference (``canonical CS client``):

    create_team(mode)  prefix 0515, f1=1, f2.f3=mode (1=BR, 15=CS)
    team_fresh(id)     prefix 0515, f1=72, f2.f1=numeric account id
    invite(peer)       prefix 0515, f1=2, f2={f1:peer id, f2:region, f4:1}
    accept(inviter)    prefix 0515, f1=4, f2={f1/f3:inviter id, f10:group_id}
    ready(id)          prefix 0519, f1=15, f2={f1:id, f2:1}
    start_match(id)    prefix 0515, f1=9, f2.f1=id, f2.f7.f3=region

Inbound ``0500`` squad packets are decoded with the reference's field scan:
team code from fields 11/5/1/3 (7 digits, logging only), group token from
f5.f8 (20-40 chars), and inviter id from fields 1/2/3/4/6/7/13/15/20 (6-15
digits, own id excluded).  A non-leader auto-accepts with two ``0515``
opcode-4 packets 0.4s apart when it sees ``group_id + inviter``; there is NO
server accept/roster echo and NO joined-uid confirmation in canonical CS Glory.
The leader proceeds on elapsed time plus local socket liveness:

    create -> 1.5s -> fresh#1 -> 1.0s -> invite x2 (0.6s gap)
    -> 5.5s -> fresh#2 -> 1.0s -> READY(all) -> START(leader)

While waiting for the same-socket ``0300`` match-found frame, READY + leader
START are re-sent every 90s (``CS_TEAM_START_RETRY``).  An EOF before that
frame is a genuine connection failure, never an expected transition.

The leader is the first persisted account, never elected from a packet.  Peers
that drop mid-handshake are actively reconnected with a fresh socket; only a
genuine socket loss can trigger the single bounded rebuild.
"""
from __future__ import annotations

import asyncio
import time
from typing import Any, Callable, Optional

from squad_worker import config

from .gateway import GameGateway, decode_protobuf_dict, parse_match_packet


# Canonical normal-csglory ``0500`` squad-packet field map (app.py:2885-2934).
_TEAM_ECHO_PREFIX = b"\x05\x00"
_TEAM_CODE_FIELDS = (11, 5, 1, 3)          # first 7-digit value = squad code
_TEAM_GROUP_FIELD = 8                     # f5.f8, 20-40 character token
_TEAM_ID_FIELDS = (1, 2, 3, 4, 6, 7, 13, 15, 20)  # 6-15 digit account ids
_TEAM_ID_MIN_LEN = 6
_TEAM_ID_MAX_LEN = 15


def _echo_field(container: Any, key: Any) -> Any:
    """Read a decoded protobuf field like the old ``{str(k): {'data': v}}`` map."""
    if not isinstance(container, dict):
        return None
    value = container.get(key) if key in container else container.get(str(key))
    if isinstance(value, dict) and "data" in value:
        return value["data"]
    return value


def _parse_csglory_team_echo(raw: bytes, own_ids: Any = ()) -> dict:
    """Parse a real CS Glory ``0500`` invite/accept/roster echo.

    This mirrors the canonical inbound handler verbatim (including the 5-byte
    payload offset, the field priorities and the digit-length filters).  The
    team code is dashboard metadata only; the 20-40 char group token plus a
    6-15 digit inviter id are the sole auto-accept condition on a peer.  There
    is deliberately no joined-member gate: canonical CS Glory never sends a
    server accept/roster confirmation.
    """
    result: dict[str, Any] = {
        "team_code": None, "group_id": None, "members": [], "inviter": None,
    }
    if len(raw) <= 10 or bytes(raw[:2]) != _TEAM_ECHO_PREFIX:
        return result

    # The reference reads ``hex_data[10:]`` (5 bytes in).  Try the same offset
    # first; the other offsets only tolerate slightly different framing.
    decoded: Optional[dict] = None
    for offset in (5, 6, 4, 2, 10, 0):
        if offset >= len(raw):
            continue
        try:
            candidate = decode_protobuf_dict(bytes(raw[offset:]))
        except Exception:
            continue
        if candidate:
            decoded = candidate
            break
    if not decoded:
        return result

    f5 = _echo_field(decoded, 5)
    if not isinstance(f5, dict):
        f5 = decoded

    for candidate in (f5, decoded):
        for key in _TEAM_CODE_FIELDS:
            value = _echo_field(candidate, key)
            if value is None:
                continue
            text = str(value)
            if text.isdigit() and len(text) == 7:
                result["team_code"] = text
                break
        if result["team_code"]:
            break

    group_id = _echo_field(f5, _TEAM_GROUP_FIELD) or _echo_field(decoded, _TEAM_GROUP_FIELD)
    if group_id and 20 <= len(str(group_id)) <= 40:
        result["group_id"] = str(group_id)

    own = {str(value) for value in (own_ids or ()) if value not in (None, "")}
    seen: set[str] = set()
    for candidate in (f5, decoded):
        for key in _TEAM_ID_FIELDS:
            value = _echo_field(candidate, key)
            text = str(value) if value is not None else ""
            if not text.isdigit():
                continue
            if not (_TEAM_ID_MIN_LEN <= len(text) <= _TEAM_ID_MAX_LEN):
                continue
            if text in own or text in seen:
                continue
            seen.add(text)
            result["members"].append(text)
    if result["members"]:
        result["inviter"] = result["members"][0]
    return result


def _normalise_region(value: Any) -> str:
    """Normalise a region label; callers pass the authoritative squad region."""
    return str(value or "").strip().upper()


def _cfg(name: str, default: Any) -> Any:
    """Read a config value at call time (missing keys use the safe default)."""
    try:
        value = getattr(config, name)
    except Exception:
        return default
    try:
        return type(default)(value)
    except Exception:
        return default


async def _delay(name: str, default: float) -> None:
    """A bounded, configurable pacing pause between team handshake steps."""
    delay = max(0.0, float(_cfg(name, default)))
    if delay:
        await asyncio.sleep(delay)


class PeerLostError(RuntimeError):
    """Raised when a squad member disconnects during a matchmaking wait."""


class _LogThrottle:
    """Allow the first message per key, then at most one per ``window`` seconds."""

    def __init__(self, window: float):
        self.window = max(0.0, float(window))
        self._last: dict[Any, float] = {}

    def allow(self, key: Any, *, force: bool = False, now: Optional[float] = None) -> bool:
        stamp = time.monotonic() if now is None else float(now)
        if force:
            self._last[key] = stamp
            return True
        previous = self._last.get(key)
        if previous is not None and stamp - previous < self.window:
            return False
        self._last[key] = stamp
        return True


class TeamCoordinator:
    """Coordinate one squad's team handshake across per-account gateways."""

    def __init__(
        self,
        squad_id: str,
        gateways: dict[str, GameGateway],
        db: Any,
        log: Optional[Callable[..., None]] = None,
        region: Optional[str] = None,
    ):
        self.squad_id = str(squad_id)
        self.gateways: dict[str, GameGateway] = gateways or {}
        self.db = db
        self.log = log

        # The coordinator never derives a region from a packet or a JWT.  An
        # explicit region (from the pipeline's squad row) wins; otherwise use
        # the already-locked gateway region, then the persisted squad row.
        self.region = _normalise_region(region)
        if not self.region:
            for gateway in self.gateways.values():
                self.region = _normalise_region(getattr(gateway, "region", None))
                if self.region:
                    break
        if not self.region:
            self.region = self._load_region()

        # Public, inspectable handshake state.
        self.leader_uid: Optional[str] = None
        self.peers: list[str] = []
        self.invites: dict[str, bool] = {}
        # ``team_code`` is dashboard metadata only.  Canonical CS Glory never
        # waits for a server accept/roster echo: formation is timer-driven over
        # locally registered, live sockets.
        self.team_code: Optional[str] = None
        self.formation_ready = False
        self.match_started = False
        self.dead_peers: list[str] = []

        self._epoch = self._load_epoch()
        self._accept_tasks: set[asyncio.Task] = set()
        self._packet_callbacks: dict[str, Callable[[bytes], Any]] = {}
        self._match_callbacks: list[Callable[[dict], Any]] = []
        self._start_future: Optional[asyncio.Future] = None
        self._match_info: Optional[dict] = None
        self._handled_groups: dict[str, set[str]] = {}
        self._peer_ids: dict[str, str] = {}
        self._reconnect_counts: dict[str, int] = {}
        self._dead_marked: set[str] = set()
        self._last_error: Optional[str] = None
        # Canonical CS Glory re-sends READY (0519) and the leader's START (0515)
        # every 90s on the same TCP sockets while waiting for match-found.
        self._start_retry_targets: list[tuple[str, int]] = []
        self._start_retry_leader: Optional[tuple[str, int]] = None

        self._log_throttle = _LogThrottle(float(_cfg("LOG_RATE_LIMIT_SECONDS", 10.0)))
        self._info_seen: set[Any] = set()

    # ------------------------------------------------------------------ utils
    def _log(
        self,
        message: str,
        level: str = "info",
        *,
        force: bool = False,
        stage: Optional[str] = None,
    ) -> None:
        if not callable(self.log):
            return
        text = str(message)[:1000]
        level = str(level or "info").lower()
        key = (self._epoch, stage or "TEAM", level, text)
        if not force:
            if level in ("info", "debug"):
                if key in self._info_seen:
                    return
                self._info_seen.add(key)
            elif not self._log_throttle.allow(key):
                return
        try:
            self.log(text, level)
        except TypeError:
            try:
                self.log(text)
            except Exception:
                pass
        except Exception:
            pass

    def _load_epoch(self) -> int:
        try:
            squad = self.db.get_squad(self.squad_id)
        except Exception:
            squad = None
        try:
            return int((squad or {}).get("match_epoch") or 0)
        except (TypeError, ValueError):
            return 0

    def _load_region(self) -> str:
        try:
            squad = self.db.get_squad(self.squad_id) or {}
        except Exception:
            squad = {}
        return _normalise_region(squad.get("region")) or "IND"

    def _persist_squad(self, **fields: Any) -> None:
        """Persist team state even if the dashboard has not created the squad row."""
        try:
            existing = self.db.get_squad(self.squad_id)
        except Exception:
            existing = None
        if existing is None:
            try:
                now = time.time()
                self.db.execute(
                    "INSERT OR IGNORE INTO squads"
                    "(id,region,clan_id,mode_schedule,status,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (self.squad_id, self.region or "IND", "", '["BR","CS"]',
                     "running", now, now),
                )
            except Exception as exc:
                self._log(f"could not create squad row: {exc}", "warning")
                return
        if "stage" in fields and fields.get("status") in ("running", "starting", "idle"):
            fields.setdefault("error", None)
        try:
            self.db.update_squad(self.squad_id, **fields)
        except Exception as exc:
            self._log(f"could not persist squad team state: {exc}", "warning")

    def _persisted_roster(self, accounts: list[dict]) -> list[dict]:
        """Rebuild the roster from persisted accounts; first row is the leader."""
        try:
            rows = self.db.list_accounts(self.squad_id) or []
        except Exception:
            rows = []
        by_uid = {
            str(a.get("auth_uid") or a.get("uid") or a.get("account_id") or ""): a
            for a in accounts
        }
        roster: list[dict] = []
        seen: set[str] = set()
        for row in rows:
            uid = str(row.get("auth_uid") or "")
            if not uid or uid.startswith("_pending:"):
                continue
            account = dict(by_uid.get(uid) or {})
            if not account:
                account = dict(row)
            account.setdefault("auth_uid", uid)
            self._enforce_region(account)
            for key in ("uid", "account_id"):
                if not account.get(key) and row.get(key):
                    account[key] = row[key]
            roster.append(account)
            seen.add(uid)
        for account in accounts:
            uid = str(account.get("auth_uid") or account.get("uid") or account.get("account_id") or "")
            if uid not in seen:
                account = dict(account)
                self._enforce_region(account)
                roster.append(account)
                seen.add(uid)
        return roster

    def _enforce_region(self, account: dict) -> None:
        """Keep every roster account labelled with the chosen squad region."""
        if not isinstance(account, dict) or not self.region:
            return
        observed = _normalise_region(account.get("region"))
        if observed and observed != self.region:
            self._log(
                f"[REGION] squad={self.squad_id} chosen={self.region} "
                f"observed={observed} source=team corrected",
                "warning", force=True,
            )
        hint = _normalise_region(account.get("server_region_hint"))
        if hint and hint != self.region:
            self._log(
                f"[REGION] squad={self.squad_id} chosen={self.region} "
                f"server_hint={hint} ignored",
                "warning", force=True,
            )
        account["region"] = self.region

    def _resolve_uids(self, accounts: list[dict]) -> list[str]:
        """Map accounts to gateway keys, preserving the caller's order."""
        gateway_keys = list(self.gateways.keys())
        uids: list[str] = []
        for index, account in enumerate(accounts):
            candidates = []
            if isinstance(account, dict):
                candidates = [str(account.get(k)) for k in ("auth_uid", "uid", "account_id")
                              if account.get(k) not in (None, "")]
            chosen = next((c for c in candidates if c in self.gateways), None)
            if chosen is None and index < len(gateway_keys):
                chosen = gateway_keys[index]
            if chosen is None:
                chosen = candidates[0] if candidates else str(index)
            uids.append(chosen)
        return uids

    @staticmethod
    def _numeric_id(account: Any, fallback: str = "") -> int:
        value = None
        if isinstance(account, dict):
            value = account.get("account_id") or account.get("uid") or account.get("auth_uid")
        if value in (None, ""):
            value = fallback
        try:
            return int(str(value).strip())
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def _alive(gateway: Any) -> bool:
        if gateway is None:
            return False
        # A stale ``connected`` flag is not enough: a peer may have lost its
        # TCP session without the reader loop having flipped the flag yet.
        writer = getattr(gateway, "writer", None)
        if writer is not None:
            closing = getattr(writer, "is_closing", None)
            if callable(closing):
                try:
                    if closing():
                        return False
                except Exception:
                    return False
        value = getattr(gateway, "connected", None)
        if callable(value):
            try:
                value = value()
            except Exception:
                value = False
        if value is None:
            probe = getattr(gateway, "is_connected", None)
            if callable(probe):
                try:
                    value = probe()
                except Exception:
                    value = False
            else:
                value = writer is not None
        return bool(value)

    async def _reconnect(self, gateway: Any) -> bool:
        """One bounded reconnect attempt on an existing gateway object.

        Prefer ``GameGateway.reconnect()`` (fresh socket) over ``connect()``,
        which intentionally short-circuits on an already-set ``connected``
        flag.  This is what lets a peer that dropped *during* the CS Glory
        handshake come back instead of leaving the squad stuck in FORM_TEAM.
        """
        if gateway is None:
            return False
        try:
            reconnect = getattr(gateway, "reconnect", None)
            connect = reconnect if callable(reconnect) else getattr(gateway, "connect", None)
            if not callable(connect):
                return False
            result = connect()
            if hasattr(result, "__await__"):
                result = await result
            return result is not False
        except Exception as exc:
            self._log(
                f"peer reconnect failed: {type(exc).__name__}: {exc}",
                "warning", stage="REBUILD",
            )
            return False

    async def _reattach_once(self, gateway: Any) -> bool:
        """One bounded reconnect/reattach during matchmaking.

        Uses the existing reconnect knobs: ``PEER_RECONNECT_DELAY`` as a small
        settle pause and ``TEAM_SEND_TIMEOUT`` as the hard bound.  Exactly one
        reconnect is attempted; a failure is reported by the caller as a real
        peer loss rather than being retried forever.
        """
        if gateway is None:
            return False
        delay = max(0.0, float(_cfg("PEER_RECONNECT_DELAY", 0.25)))
        if delay:
            await asyncio.sleep(delay)
        timeout = max(0.1, float(_cfg("TEAM_SEND_TIMEOUT", 5.0)))
        try:
            ok = await asyncio.wait_for(self._reconnect(gateway), timeout=timeout)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._log(
                f"[MATCH] reattach failed: {type(exc).__name__}: {exc}",
                "warning", force=True,
            )
            return False
        return bool(ok)

    def _mark_recovered(self, uid: str) -> None:
        if uid not in self._dead_marked:
            return
        self._dead_marked.discard(uid)
        if uid in self.dead_peers:
            self.dead_peers.remove(uid)
        try:
            self.db.upsert_account(
                uid, self.squad_id, stage="FORM_TEAM", status="running", last_error=None
            )
        except Exception:
            pass
        self._log(f"peer {uid} reconnected", "info", stage="REBUILD")

    def _mark_dead(self, uid: str, reason: str) -> None:
        """Mark a disconnected account clearly, once, for the dashboard."""
        uid = str(uid)
        if uid not in self.dead_peers:
            self.dead_peers.append(uid)
        if uid in self._dead_marked:
            return
        self._dead_marked.add(uid)
        try:
            self.db.upsert_account(
                uid, self.squad_id, stage="PEER_LOST", status="error",
                last_error=str(reason)[:500],
            )
        except Exception as exc:
            self._log(f"could not mark {uid} offline: {exc}", "warning")
        self._log(
            f"[TEAM] account {uid} marked offline: {reason}",
            "error", force=True, stage="PEER_LOST",
        )

    async def _send(self, gateway: Any, packet: bytes) -> bool:
        if gateway is None:
            return False
        try:
            result = gateway.send(packet)
            if hasattr(result, "__await__"):
                return bool(await result)
            return bool(result)
        except Exception as exc:
            self._log(f"team send failed: {type(exc).__name__}: {exc}", "warning")
            return False

    @staticmethod
    def _invalidate(gateway: Any) -> None:
        """Force the next liveness check to reopen a fresh socket.

        A failed send is the earliest signal that a peer dropped mid-handshake,
        often before its reader loop has cleared ``connected``.  Clearing the
        flag here prevents the coordinator from treating a stale gateway as
        alive for the rest of the CS Glory handshake.
        """
        try:
            setattr(gateway, "connected", False)
        except Exception:
            pass

    async def _send_bounded(
        self, gateway: Any, packet: bytes, timeout: float, label: str
    ) -> bool:
        try:
            sent = await asyncio.wait_for(
                self._send(gateway, packet), timeout=max(0.01, timeout)
            )
            if not sent:
                self._invalidate(gateway)
            return bool(sent)
        except asyncio.TimeoutError:
            self._log(f"team {label} send timed out", "warning", force=True)
            self._invalidate(gateway)
            return False
        except asyncio.CancelledError:
            raise

    # ------------------------------------------------------------------ reset
    def reset(self) -> None:
        """Invalidate every callback, clear handshake state, bump DB epoch."""
        self._epoch += 1
        for callback in list(self._match_callbacks):
            for gateway in self.gateways.values():
                remover = getattr(gateway, "remove_match_found_callback", None)
                if callable(remover):
                    try:
                        remover(callback)
                    except Exception:
                        pass
        self._match_callbacks.clear()

        for uid, callback in list(self._packet_callbacks.items()):
            gateway = self.gateways.get(uid)
            remover = getattr(gateway, "remove_on_packet", None) if gateway else None
            if callable(remover):
                try:
                    remover(callback)
                except Exception:
                    pass
        self._packet_callbacks.clear()

        for task in list(self._accept_tasks):
            if not task.done():
                task.cancel()
        self._accept_tasks.clear()

        if self._start_future is not None and not self._start_future.done():
            self._start_future.cancel()
        self._start_future = None

        self.leader_uid = None
        self.peers = []
        self.invites = {}
        self.team_code = None
        self.formation_ready = False
        self.match_started = False
        self.dead_peers = []
        self._match_info = None
        self._handled_groups = {}
        self._peer_ids = {}
        self._dead_marked.clear()
        self._last_error = None
        self._start_retry_targets = []
        self._start_retry_leader = None

        self._persist_squad(match_epoch=self._epoch, leader_uid="")

    # --------------------------------------------------------------- callback
    def _register_packet_callbacks(self, uids: list[str], accounts: list[dict]) -> None:
        epoch = self._epoch
        # Exclude *all* local identifiers from echoed member ids, just like the
        # reference excludes both uid_str and current_account_data.account_id.
        numeric_ids: dict[str, set[str]] = {}
        for uid, account in zip(uids, accounts):
            ids = {str(uid), str(self._numeric_id(account, uid))}
            if isinstance(account, dict):
                for key in ("account_id", "uid", "auth_uid"):
                    value = account.get(key)
                    if value not in (None, ""):
                        ids.add(str(value))
            numeric_ids[uid] = ids
        for uid in uids:
            gateway = self.gateways.get(uid)
            if gateway is None or not hasattr(gateway, "on_packet"):
                continue
            own_ids = numeric_ids.get(uid, {uid})

            def make_callback(account_uid: str, account_ids: set[str]) -> Callable[[bytes], Any]:
                def callback(raw: bytes) -> None:
                    if account_uid != self.leader_uid and account_uid not in self.peers:
                        return
                    self._on_packet(account_uid, raw, account_ids, epoch)
                return callback

            callback = make_callback(uid, own_ids)
            self._packet_callbacks[uid] = callback
            try:
                gateway.on_packet(callback)
            except Exception as exc:
                self._log(f"on_packet registration failed for {uid}: {exc}", "warning")

    def _on_packet(self, uid: str, raw: bytes, own_account_ids: Any, epoch: int) -> None:
        if epoch != self._epoch:
            return  # stale epoch: never mutate the current handshake
        try:
            gateway = self.gateways.get(uid)
            if isinstance(own_account_ids, (str, int, float)):
                own_account_ids = (own_account_ids,)
            team = _parse_csglory_team_echo(bytes(raw), own_account_ids)
            if team["team_code"]:
                self.team_code = team["team_code"]
            if team["group_id"] and team["inviter"] and uid != self.leader_uid:
                # Canonical accept condition (app.py 2920): a non-leader that
                # sees a 20-40 char group token plus a 6-15 digit inviter id
                # answers twice, 0.4s apart.  No joined-uid list, no team_code,
                # and no server confirmation is needed or expected.
                self._auto_accept(uid, team["group_id"], team["inviter"], epoch, gateway)

            if bytes(raw[:2]) == b"\x03\x00":
                # Match info must carry the chosen region; fall back to the
                # coordinator's locked region rather than a hardcoded default.
                region = _normalise_region(getattr(gateway, "region", None)) or self.region
                info = parse_match_packet(bytes(raw), region=region)
                if info:
                    self._publish_match(info, epoch)
        except Exception as exc:
            self._log(f"team packet handler error ({uid}): {type(exc).__name__}: {exc}", "warning")

    def _auto_accept(
        self,
        uid: str,
        group_id: str,
        inviter_uid: str,
        epoch: int,
        gateway: Any,
    ) -> None:
        handled = self._handled_groups.setdefault(uid, set())
        if group_id in handled:
            return
        handled.add(group_id)
        task = asyncio.create_task(
            self._send_accept(uid, group_id, inviter_uid, epoch, gateway)
        )
        self._accept_tasks.add(task)
        task.add_done_callback(self._accept_tasks.discard)

    async def _send_accept(
        self,
        uid: str,
        group_id: str,
        inviter_uid: str,
        epoch: int,
        gateway: Any,
    ) -> None:
        try:
            try:
                inviter = int(str(inviter_uid).strip())
            except ValueError:
                inviter = 0
            if not inviter or gateway is None:
                return
            packet = gateway.accept_invite(inviter, group_id)
            for attempt in range(2):
                if epoch != self._epoch:
                    return
                await self._send(gateway, packet)
                if attempt == 0:
                    await _delay("TEAM_ACCEPT_RETRY_DELAY", 0.4)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._log(f"auto-accept failed for {uid}: {type(exc).__name__}: {exc}", "warning")

    def _publish_match(self, info: dict, epoch: Optional[int] = None) -> None:
        if epoch is not None and epoch != self._epoch:
            return
        if not self.formation_ready:
            return  # never publish a match for a team that was not READY/STARTED
        self._match_info = dict(info)
        self.match_started = True
        future = self._start_future
        if future is not None and not future.done():
            future.set_result(dict(info))

    # ------------------------------------------------------------- formation
    def verify_peers_live(self) -> bool:
        """Synchronous liveness check used by the pipeline before QUEUE/IN_MATCH.

        Canonical CS Glory keeps the same TCP gateway open until the ``0300``
        match-found frame arrives.  There is no healthy post-START EOF, so any
        missing peer -- including one whose reader ended gracefully -- is a
        real peer loss and must fail closed here.
        """
        uids = [uid for uid in ([self.leader_uid] + list(self.peers)) if uid]
        if not uids or (not self.formation_ready and not uids):
            return False
        missing = [uid for uid in uids if not self._alive(self.gateways.get(uid))]
        if not missing:
            return True
        error = "peer lost before match: " + ", ".join(missing)
        for uid in missing:
            self._mark_dead(uid, error)
        self.formation_ready = False
        self._last_error = error
        self._persist_squad(stage="TEAM_FAILED", status="paused", error=error)
        return False

    async def form_team(self, mode_id: int, accounts: list[dict]) -> bool:
        """Form from the persisted roster; at most one bounded rebuild."""
        self.reset()  # fresh match_epoch for every match attempt
        roster = self._persisted_roster(accounts)
        if await self._form_once(mode_id, roster):
            return True

        error = self._last_error or "team formation failed"
        self._log(f"{error}; one bounded rebuild", "warning", force=True, stage="REBUILD")
        self._persist_squad(stage="REBUILD", status="running", error=error)
        self.reset()
        roster = self._persisted_roster(accounts)
        if await self._form_once(mode_id, roster):
            return True

        error = self._last_error or "team formation failed after rebuild"
        self._persist_squad(stage="TEAM_FAILED", status="paused", error=error)
        self.reset()
        return False

    async def _wait_for_peers(self, uids: list[str]) -> bool:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + float(_cfg("PEER_WAIT_TIMEOUT", 30.0))
        attempts = max(1, int(_cfg("PEER_RECONNECT_ATTEMPTS", 2)))
        retry_delay = max(0.0, float(_cfg("PEER_RECONNECT_DELAY", 0.25)))
        poll = max(0.01, float(_cfg("PEER_POLL_INTERVAL", 0.1)))
        self._reconnect_counts = {uid: 0 for uid in uids}

        while True:
            missing = [uid for uid in uids if not self._alive(self.gateways.get(uid))]
            if not missing:
                return True
            for uid in missing:
                if self._reconnect_counts.get(uid, 0) >= attempts:
                    error = f"peer {uid} offline; reconnect attempts exhausted"
                    self._mark_dead(uid, error)
                    self._last_error = error
                    self._persist_squad(stage="REBUILD", status="running", error=error)
                    return False
                self._reconnect_counts[uid] += 1
                self._log(
                    f"reconnecting peer {uid} "
                    f"({self._reconnect_counts[uid]}/{attempts})",
                    "warning", stage="REBUILD",
                )
                if await self._reconnect(self.gateways.get(uid)):
                    self._mark_recovered(uid)
                    if self._alive(self.gateways.get(uid)):
                        continue
                if self._reconnect_counts[uid] < attempts and retry_delay:
                    await asyncio.sleep(min(retry_delay, max(0.0, deadline - loop.time())))
            if loop.time() >= deadline:
                error = "team peers not live in time: " + ", ".join(
                    uid for uid in uids if not self._alive(self.gateways.get(uid))
                )
                for uid in uids:
                    if not self._alive(self.gateways.get(uid)):
                        self._mark_dead(uid, error)
                self._last_error = error
                self._persist_squad(stage="REBUILD", status="running", error=error)
                return False
            await asyncio.sleep(poll)

    async def _form_once(self, mode_id: int, accounts: list[dict]) -> bool:
        accounts = list(accounts or [])
        if len(accounts) < 2:
            self._last_error = "team needs at least two accounts"
            self._log(self._last_error, "warning", force=True)
            return False
        uids = self._resolve_uids(accounts)
        if not await self._wait_for_peers(uids):
            return False

        # Epoch is captured here so every callback can reject stale events.
        self.leader_uid = uids[0]
        self.peers = list(uids[1:])
        self.invites = {peer: False for peer in self.peers}
        self.team_code = None
        self.formation_ready = False
        self.match_started = False
        self._handled_groups = {}
        self._peer_ids = {
            str(self._numeric_id(account, uid)): uid
            for account, uid in zip(accounts, uids)
        }
        self._peer_ids.update({uid: uid for uid in uids})
        self._persist_squad(
            leader_uid=self.leader_uid,
            match_epoch=self._epoch,
            stage="FORM_TEAM",
            status="running",
        )
        self._register_packet_callbacks(uids, accounts)

        leader_gateway = self.gateways.get(self.leader_uid)
        leader_id = self._numeric_id(accounts[0], self.leader_uid)
        if leader_gateway is None or not leader_id:
            self._last_error = "team leader has no gateway or numeric account id"
            self._log(self._last_error, "warning", force=True)
            return False

        send_timeout = float(_cfg("TEAM_SEND_TIMEOUT", 5.0))
        # 1) CS Glory order: create squad with the requested mode (1=BR, 15=CS),
        #    then refresh the leader's roster before inviting anybody.
        if not await self._send_bounded(
            leader_gateway, leader_gateway.create_team(int(mode_id)), send_timeout, "create"
        ):
            self._last_error = "create_team send failed"
            return False
        # Canonical timing: 1.5s after create, 1.0s after the first roster query.
        await _delay("TEAM_CREATE_GAP", 1.5)
        if not await self._send_bounded(
            leader_gateway, leader_gateway.team_fresh(leader_id), send_timeout, "fresh"
        ):
            self._last_error = "initial team_fresh send failed"
            return False
        await _delay("TEAM_FRESH_GAP", 1.0)

        # 2) Invite each peer twice, ~0.6s apart (peers auto-accept in _on_packet).
        for index, peer_uid in enumerate(self.peers):
            peer_account = accounts[index + 1]
            peer_id = self._numeric_id(peer_account, peer_uid)
            if not peer_id:
                self._last_error = f"peer {peer_uid} has no numeric account id"
                return False
            delivered = False
            for attempt in range(2):
                if await self._send_bounded(
                    leader_gateway, leader_gateway.invite(peer_id), send_timeout, "invite"
                ):
                    delivered = True
                if attempt == 0:
                    await _delay("TEAM_INVITE_GAP", 0.6)
            if not delivered:
                self._mark_dead(peer_uid, "team invite could not be sent")
                self._last_error = f"team invite failed for {peer_uid}"
                return False

        # 3) Canonical timer wait (reference: INVITE_TIMEOUT 2.5s + 3.0s =
        #    5.5s).  CS Glory has NO server accept/roster echo: the leader
        #    advances on elapsed time and local socket liveness, never on a
        #    fabricated confirmed-peer list.  Invites may stay pending forever
        #    in the UI while the team is actually formed.
        await _delay("TEAM_POST_INVITE_WAIT", 5.5)

        # A peer may have dropped while the handshake was in flight.  This is
        # the same bounded reconnect path as before, still exactly once per
        # formation attempt for a genuinely dead peer.
        if not await self._wait_for_peers([self.leader_uid] + self.peers):
            return False

        # 4) CS Glory order: refresh the roster, READY every member, then START
        #    from the leader (members never issue START themselves).
        if not await self._send_bounded(
            leader_gateway, leader_gateway.team_fresh(leader_id), send_timeout, "fresh"
        ):
            self._last_error = "final team_fresh send failed"
            return False
        # Canonical: second roster refresh, 1.0s settle, then READY frames.
        await _delay("TEAM_ACCEPT_SETTLE_DELAY", 1.0)
        ready_targets = [
            (uid, self._numeric_id(account, uid)) for uid, account in zip(uids, accounts)
        ]
        for uid, numeric_id in ready_targets:
            gateway = self.gateways.get(uid)
            if gateway is None:
                self._mark_dead(uid, "gateway missing at ready stage")
                self._last_error = f"gateway missing for {uid} at ready stage"
                return False
            if not await self._send_bounded(
                gateway, gateway.ready(numeric_id), send_timeout, "ready"
            ):
                self._mark_dead(uid, "ready packet failed")
                self._last_error = f"ready send failed for {uid}"
                return False
        self._start_retry_targets = list(ready_targets)
        # Canonical leader gap: BR 1.0s, CS 2.0s (CS_TEAM_LEADER_DELAY).
        # TEAM_READY_GAP, when configured, overrides the reference value.
        leader_gap = float(
            _cfg("TEAM_READY_GAP", _cfg("CS_TEAM_LEADER_DELAY", 2.0)
                 if int(mode_id) == 15 else 1.0)
        )
        await asyncio.sleep(max(0.0, leader_gap))
        if not await self._send_bounded(
            leader_gateway, leader_gateway.start_match(leader_id), send_timeout, "start"
        ):
            self._last_error = "start_match send failed"
            return False

        self.formation_ready = True
        self.match_started = True
        self._start_retry_leader = (self.leader_uid, leader_id)
        # Canonical keeps these sockets open until the 0300 match-found frame.
        # No per-gateway "expected EOF" marker exists: a reader drop is real.
        self._last_error = None
        self._log(
            f"[TEAM] team formed leader={self.leader_uid} peers={self.peers} "
            f"code={self.team_code or '-'} epoch={self._epoch}",
            "info",
        )
        return True

    # ---------------------------------------------------------- match waiting
    async def _watch_liveness(
        self, uids: list[str], future: asyncio.Future, epoch: int
    ) -> None:
        """Watch peers while the leader waits for the canonical 0300 frame.

        There is no healthy socket transition after READY/START in normal CS
        Glory: EOF or any other lost socket before match-found is a genuine
        failure.  Each missing peer gets one visible, bounded reconnect attempt;
        if it does not recover, the peer is marked offline and the team fails.
        Stale epochs are ignored on every poll.
        """
        interval = max(0.01, float(_cfg("LIVENESS_POLL_INTERVAL", 0.1)))
        try:
            while not future.done() and epoch == self._epoch:
                missing = [uid for uid in uids if not self._alive(self.gateways.get(uid))]
                if missing:
                    recovered: list[str] = []
                    for uid in missing:
                        self._log(
                            f"[MATCH] peer gateway dropped during matchmaking: {uid}; "
                            "attempting one bounded reconnect/reattach",
                            "warning", force=True,
                        )
                        gateway = self.gateways.get(uid)
                        if await self._reattach_once(gateway) and self._alive(gateway):
                            recovered.append(uid)
                            self._log(
                                f"[MATCH] peer {uid} reattached; matchmaking continues",
                                "info", force=True,
                            )

                    still_missing = [uid for uid in missing if uid not in recovered]
                    if still_missing:
                        error = "peer lost during matchmaking: " + ", ".join(still_missing)
                        self._log(f"[MATCH] {error}", "error", force=True)
                        for uid in still_missing:
                            self._mark_dead(uid, error)
                        self.formation_ready = False
                        self._last_error = error
                        self._persist_squad(
                            stage="TEAM_FAILED", status="paused", error=error
                        )
                        if not future.done():
                            future.set_exception(PeerLostError(error))
                        return
                await asyncio.sleep(interval)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._log(f"liveness watcher failed: {exc}", "warning")
            if not future.done():
                future.set_exception(exc)

    async def _retry_ready_start(self, epoch: int, future: asyncio.Future) -> None:
        """Canonical 90s retransmit of READY + leader START on the same sockets.

        Normal CS Glory re-sends READY (0519) and START (0515) every
        ``CS_TEAM_START_RETRY`` seconds while waiting for the inbound ``0300``
        match-found frame.  This never fabricates a match or hides a dead peer:
        a failed send invalidates the socket and the liveness watcher fails the
        team.  Stale epochs and a completed match stop the cadence.
        """
        interval = max(0.05, float(_cfg("CS_TEAM_START_RETRY", 90.0)))
        send_timeout = float(_cfg("TEAM_SEND_TIMEOUT", 5.0))
        try:
            while not future.done() and epoch == self._epoch and self.formation_ready:
                await asyncio.sleep(interval)
                if future.done() or epoch != self._epoch or not self.formation_ready:
                    break
                leader = self._start_retry_leader
                if leader is None:
                    break
                leader_uid, leader_id = leader
                leader_gateway = self.gateways.get(leader_uid)
                if leader_gateway is None or not self._alive(leader_gateway):
                    break
                ok = True
                for uid, numeric_id in self._start_retry_targets:
                    gateway = self.gateways.get(uid)
                    if gateway is None or not self._alive(gateway):
                        ok = False
                        break
                    if not await self._send_bounded(
                        gateway, gateway.ready(numeric_id), send_timeout, "ready-retry"
                    ):
                        ok = False
                        break
                if not ok or future.done() or epoch != self._epoch:
                    break
                if not await self._send_bounded(
                    leader_gateway, leader_gateway.start_match(leader_id),
                    send_timeout, "start-retry",
                ):
                    break
                self._log(
                    f"[TEAM] re-sent READY+START after {interval:g}s "
                    f"(canonical retry) epoch={epoch}",
                    "info", force=True,
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._log(f"READY/START retry task failed: {exc}", "warning")

    async def wait_for_start(self, timeout: float) -> Optional[dict]:
        """Return match info once any gateway reports a match, else ``None``.

        Raises :class:`PeerLostError` if a squad member disconnects while the
        leader is in the matchmaking queue.
        """
        if not self.formation_ready:
            return None
        for gateway in self.gateways.values():
            existing = getattr(gateway, "match_info", None)
            if isinstance(existing, dict) and existing:
                return dict(existing)
        if self._match_info is not None:
            return dict(self._match_info)

        epoch = self._epoch
        uids = [uid for uid in ([self.leader_uid] + list(self.peers)) if uid]
        loop = asyncio.get_running_loop()
        future: asyncio.Future = loop.create_future()
        self._start_future = future

        def on_match(info: dict, captured_epoch: int = epoch) -> None:
            if captured_epoch != self._epoch or future.done() or future.cancelled():
                return
            future.set_result(dict(info))

        self._match_callbacks.append(on_match)
        for gateway in self.gateways.values():
            registrar = getattr(gateway, "on_match_found", None)
            if callable(registrar):
                try:
                    registrar(on_match)
                except Exception:
                    pass
        watcher = asyncio.create_task(self._watch_liveness(uids, future, epoch))
        retry = asyncio.create_task(self._retry_ready_start(epoch, future))
        try:
            return await asyncio.wait_for(future, timeout=max(0.0, float(timeout)))
        except asyncio.TimeoutError:
            return None
        except asyncio.CancelledError:
            raise
        finally:
            for task in (watcher, retry):
                if not task.done():
                    task.cancel()
            await asyncio.gather(watcher, retry, return_exceptions=True)
            if self._start_future is future:
                self._start_future = None
            for gateway in self.gateways.values():
                remover = getattr(gateway, "remove_match_found_callback", None)
                if callable(remover):
                    try:
                        remover(on_match)
                    except Exception:
                        pass
            if on_match in self._match_callbacks:
                self._match_callbacks.remove(on_match)

