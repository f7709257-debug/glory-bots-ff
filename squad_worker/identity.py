
"""Stable per-account device identities.

The fixed values below are the working CS Glory MajorLogin profile from
``canonical CS client``.  Random *hardware* profiles were
rejected by Garena with ``BR_AUTH_ABNORMAL_GAME_CLIENT``, so only the two IDs
vary per account; everything else stays byte-for-byte stable.  IDs are
CS-style UUID4 values generated once, then persisted in SQLite so every
refresh of an account reuses exactly the same device identity.
"""
from __future__ import annotations

import copy
import json
import threading
import uuid
from typing import Any, Dict, Optional

from .db import Database

_FIXED_PROFILE: Dict[str, Any] = {
    "brand": "samsung",
    "model": "SM-A146B",
    "gpu": "Mali-G57 MC2",
    "system_software": "Android OS 14 / API-34 (UP1A.231005.007/E156BXXS6AYD4)",
    "screen_width": 2340,
    "screen_height": 1080,
    "screen_dpi": "295",
    "memory": 5586,
    "client_device_string": "samsung SM-A146B",
    "cpu_string": "ARM64 FP ASIMD AES | 2200 | 8",
    "gpu_string": "Mali-G57 MC2",
    "opengl_string": "OpenGL ES 3.2 v1.r38p1",
    "app_path": (
        "/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/"
        "com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/lib/arm64"
    ),
    "install_path": (
        "/data/app/~~OlJmIW-Yzl-44x2WnJP4Nw==/"
        "com.garena.game.ffi-_eDk_pQQMiFk1YUeqwJBvQ==/base.apk"
    ),
    "invite_code": "dd9d4c174e0472d34b7fd34bd5924bc9",
}

_PROFILE_KEYS = tuple(_FIXED_PROFILE) + ("device_id", "gop_device_id")


class DeviceIdentity:
    """Thread-safe device identity store backed by ``accounts.device_profile``."""

    def __init__(self, db: Database):
        self.db = db
        self._lock = threading.RLock()
        self._cache: Dict[str, Dict[str, Any]] = {}

    # ------------------------------------------------------------------ public
    def get_or_create(self, auth_uid: str, region: str) -> dict:
        """Return the saved profile for ``auth_uid``, creating it once if needed."""
        key = str(auth_uid)
        with self._lock:
            row = self._load_row(key)
            stored = self._decode_profile(row.get("device_profile") if row else None)
            if stored and stored.get("device_id") and stored.get("gop_device_id"):
                profile = self._merge(stored)
                self._cache[key] = profile
                self._persist(key, row, profile, region)
                return copy.deepcopy(profile)

            profile = self._new_profile(key)
            self._persist(key, row, profile, region)
            self._cache[key] = profile
            return copy.deepcopy(profile)

    def profile_for(self, auth_uid: str) -> dict:
        """Return the profile for ``auth_uid`` (creates a stable one if absent)."""
        key = str(auth_uid)
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
                return copy.deepcopy(cached)

            row = self._load_row(key)
            stored = self._decode_profile(row.get("device_profile") if row else None)
            if stored and stored.get("device_id") and stored.get("gop_device_id"):
                profile = self._merge(stored)
                self._cache[key] = profile
                return copy.deepcopy(profile)

            return self.get_or_create(key, (row or {}).get("region") or "IND")

    # ----------------------------------------------------------------- private
    def _load_row(self, key: str) -> Optional[Dict[str, Any]]:
        try:
            row = self.db.get_account(key)
            return dict(row) if row else None
        except Exception:
            return None

    @staticmethod
    def _decode_profile(raw: Any) -> Optional[Dict[str, Any]]:
        if not raw:
            return None
        if isinstance(raw, dict):
            return dict(raw)
        try:
            value = json.loads(raw)
            return dict(value) if isinstance(value, dict) else None
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _device_id(auth_uid: str) -> str:
        # CS Glory uses a random UUID4 per newly created account.  The result
        # is persisted by get_or_create(), so refreshes keep this exact ID.
        return "Google|" + str(uuid.uuid4())

    @classmethod
    def _gop_device_id(cls, auth_uid: str) -> str:
        return "02-" + str(uuid.uuid4())

    @classmethod
    def _new_profile(cls, auth_uid: str) -> Dict[str, Any]:
        profile = copy.deepcopy(_FIXED_PROFILE)
        profile["device_id"] = cls._device_id(auth_uid)
        profile["gop_device_id"] = cls._gop_device_id(auth_uid)
        return profile

    @classmethod
    def _merge(cls, stored: Dict[str, Any]) -> Dict[str, Any]:
        """Keep every fixed field stable while accepting older saved profiles."""
        merged = copy.deepcopy(_FIXED_PROFILE)
        for key in _PROFILE_KEYS:
            if key in stored and stored[key] not in (None, ""):
                merged[key] = stored[key]
        # IDs are the only per-account values and must always be present.
        merged["device_id"] = str(stored.get("device_id") or "")
        merged["gop_device_id"] = str(stored.get("gop_device_id") or "")
        return merged

    def _persist(self, key: str, row: Optional[Dict[str, Any]],
                 profile: Dict[str, Any], region: str) -> None:
        squad_id = str((row or {}).get("squad_id") or "")
        fields: Dict[str, Any] = {
            "device_id": profile["device_id"],
            "device_profile": json.dumps(profile, sort_keys=True),
        }
        if region:
            fields["region"] = str(region).upper()
        elif row and row.get("region"):
            fields["region"] = str(row["region"]).upper()

        # Re-check under the lock: another thread may have created the row while
        # we were building the profile.  Never overwrite an existing saved ID.
        fresh = self._load_row(key)
        if fresh and fresh.get("device_profile"):
            saved = self._decode_profile(fresh["device_profile"]) or {}
            if saved.get("device_id"):
                stable = self._merge(saved)
                self._cache[key] = stable
                if fresh.get("device_id") != stable["device_id"]:
                    self.db.upsert_account(
                        key, str(fresh.get("squad_id") or ""),
                        device_id=stable["device_id"],
                        device_profile=json.dumps(stable, sort_keys=True),
                    )
                return

        try:
            self.db.upsert_account(key, squad_id, **fields)
        except Exception:
            # The in-memory profile is still stable for this process; the next
            # call will retry the write.
            pass

## FILE: `squad_worker/main.py`

"""Squad worker entry point.

    python -m squad_worker.main --squad-id <id> [--once]

Loads the squad from the shared DB, runs :class:`SquadPipeline`, installs a
SIGTERM handler and writes a 5-second heartbeat with portable CPU usage.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import signal
import sys
import time
from typing import Optional

from squad_worker import config
from squad_worker.cpu import cpu_percent, prime as prime_cpu
from squad_worker.db import Database
from squad_worker.pipeline import SquadPipeline


HEARTBEAT_INTERVAL = 5.0


async def _heartbeat(
    db: Database,
    squad_id: str,
    stop_event: asyncio.Event,
    pipeline: SquadPipeline,
) -> None:
    prime_cpu(os.getpid())

    while not stop_event.is_set():
        try:
            squad = db.get_squad(squad_id) or {}
            worker = db.get_worker_status(squad_id) or {}
            try:
                cpu = float(cpu_percent(os.getpid()))
            except Exception:
                cpu = 0.0
            db.upsert_worker_status(
                squad_id,
                pid=os.getpid(),
                heartbeat=time.time(),
                cpu_percent=round(cpu, 2),
                stage=str(squad.get("stage") or worker.get("stage") or ""),
                mode=str(squad.get("next_mode") or worker.get("mode") or ""),
                matches=int(worker.get("matches") or 0),
                error=squad.get("error") or worker.get("error") or None,
            )
        except Exception as exc:
            try:
                db.add_log(squad_id, "warning", f"heartbeat failed: {exc}")
            except Exception:
                pass

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=HEARTBEAT_INTERVAL)
            return
        except asyncio.TimeoutError:
            continue


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m squad_worker.main",
        description="Run one Glory squad worker process.",
    )
    parser.add_argument(
        "--squad-id",
        required=True,
        help="ID of the squad to run (must already exist in the database)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single pipeline cycle and exit (for smoke tests)",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    squad_id = str(args.squad_id).strip()
    if not squad_id:
        print("error: --squad-id must not be empty", file=sys.stderr)
        return 2

    db = Database()
    if db.get_squad(squad_id) is None:
        print(
            f"error: squad {squad_id!r} does not exist in {config.DB_PATH}",
            file=sys.stderr,
        )
        return 2

    pipeline = SquadPipeline(squad_id, db, log=None)
    stop_event = asyncio.Event()

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def _handle_signal() -> None:
        stop_event.set()
        pipeline.request_stop()

    for signum in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(signum, _handle_signal)
        except (NotImplementedError, RuntimeError, ValueError):
            try:
                signal.signal(signum, lambda *_sig: _handle_signal())
            except Exception:
                pass

    async def _runner() -> None:
        heartbeat = asyncio.create_task(
            _heartbeat(db, squad_id, stop_event, pipeline)
        )
        try:
            if args.once:
                await pipeline.run_cycle()
            else:
                await pipeline.run(stop_event)
        except asyncio.CancelledError:
            pass
        finally:
            stop_event.set()
            pipeline.request_stop()
            heartbeat.cancel()
            try:
                await heartbeat
            except (asyncio.CancelledError, Exception):
                pass

    code = 0
    try:
        loop.run_until_complete(_runner())
    except KeyboardInterrupt:
        code = 130
    except Exception as exc:
        print(f"error: squad worker crashed: {exc}", file=sys.stderr)
        code = 1
    finally:
        try:
            loop.close()
        except Exception:
            pass
    return code


if __name__ == "__main__":
    raise SystemExit(main())

## FILE: `squad_worker/match_api.py`

"""End-of-match lobby calls, ported from ``canonical match API client``.

When a real client reaches the result screen it immediately POSTs a fixed run of
lobby endpoints with an encrypted empty protobuf body and the account's real
JWT.  The old bot played the UDP match and then went silent, which looks wrong
from the server side.  This module reproduces that lobby traffic.

All calls are best-effort: a failure is logged and skipped, never raised,
because the match is already over and nothing downstream depends on a reply.
"""
from __future__ import annotations

import threading
from typing import Optional

import requests
import urllib3

from . import config
from .match_common import call_log

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Captured client host; MajorLogin's host (field 10) overrides it at runtime.
BASE_URL = "https://clientbp.ppmainecoonghj.com"

# Exact spelling/casing matters; the old guesses returned 404.
ENDPOINTS = (
    "GetMatchmakingBlacklist",
    "GetPlayerHippoRankingInfo",
    "GetModeStatsConfig",
    "GetBRRankingInfo",
    "InitPlayerCSRankingInfo",
    "GetPlayerRankingInfo",
    "GetBM26SysRedDotInfo",
    "GetOccupationInfo",
)

_lock = threading.Lock()
_dead: set[str] = set()


# ---------------------------------------------------------------------------
# Match-search timeout diagnostics
#
# The squad coordinator owns the bounded wait (``config.MATCH_SEARCH_TIMEOUT``,
# passed to ``TeamCoordinator.wait_for_start``), so the engines are not alive
# yet when it expires.  These helpers give the owner of that wait one canonical
# bracketed line with the *exact* configured timeout, so a timeout can no
# longer be mistaken for a gateway/peer-loss bug.  ``pipeline._queue`` should
# call ``log_match_search_timeout`` immediately before raising ``TeamFailure``
# for the "no info" branch (see the cross-file request in the handoff report).
# ---------------------------------------------------------------------------

def _fmt_seconds(value) -> str:
    try:
        return f"{float(value):.1f}"
    except (TypeError, ValueError):
        return str(value)


def format_match_search_timeout(mode, region, version, waited, timeout,
                                squad=None) -> str:
    """Return the canonical ``[MATCH] match search timed out ...`` message."""
    message = (
        f"[MATCH] match search timed out "
        f"mode={str(mode or '?').strip().upper()} "
        f"region={str(region or '?').strip().upper()} "
        f"version={str(version or '?').strip()} "
        f"waited={_fmt_seconds(waited)}s "
        f"timeout={_fmt_seconds(timeout)}s"
    )
    if squad:
        message += f" squad={squad}"
    return message


def log_match_search_timeout(log, mode, region, version, waited, timeout,
                             squad=None) -> str:
    """Log the canonical timeout line and return it for the failure message."""
    message = format_match_search_timeout(
        mode, region, version, waited, timeout, squad=squad
    )
    call_log(log, message, "warning")
    return message


def set_base_url(url: Optional[str]) -> None:
    """Point the lobby calls at the host returned by MajorLogin."""
    global BASE_URL
    if not url:
        return
    cleaned = str(url).strip().rstrip("/")
    if not cleaned.startswith("http"):
        cleaned = "https://" + cleaned
    with _lock:
        BASE_URL = cleaned


def get_base_url() -> str:
    with _lock:
        return BASE_URL


def _live_release_version() -> str:
    try:
        from .protocol import starconfig

        return str(starconfig.get_client_version("IND") or "OB55")
    except Exception:
        return "OB55"


def _headers(jwt_token: str) -> dict[str, str]:
    host = get_base_url().split("//", 1)[-1].split("/", 1)[0]
    return {
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": f"Bearer {jwt_token}",
        "Content-Type": "application/x-www-form-urlencoded",
        "Host": host,
        "ReleaseVersion": _live_release_version(),
        "User-Agent": (
            "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
        ),
        "X-GA": "v1 1",
        "X-Unity-Version": "2018.4.12f1",
    }


def _payload() -> bytes:
    """AES block produced by encrypting an empty protobuf body."""
    try:
        from .protocol.crypto import encrypt_aes

        result = encrypt_aes(b"")
        if isinstance(result, str):
            return bytes.fromhex(result)
        return bytes(result)
    except Exception:
        # Fixed protocol constant captured from the client, not a secret.
        return bytes.fromhex("1a725b2c56ec52ba7d09623454c0a003")


def call_endpoint(name: str, jwt_token: str, timeout: Optional[float] = None,
                  verbose: bool = False) -> bool:
    """POST one lobby endpoint. Returns True on any 2xx response."""
    with _lock:
        if name in _dead:
            return False
    url = f"{get_base_url()}/{name}"
    try:
        response = requests.post(
            url,
            headers=_headers(jwt_token),
            data=_payload(),
            verify=False,
            timeout=float(timeout or getattr(config, "HTTP_TIMEOUT", 10.0)),
        )
    except Exception as exc:
        if verbose:
            print(f"[api] {name:<28} failed: {exc!r}")
        return False
    if 200 <= response.status_code < 300:
        if verbose:
            print(f"[api] {name:<28} {response.status_code} ({len(response.content)} bytes)")
        return True
    if response.status_code == 404:
        with _lock:
            _dead.add(name)
    if verbose:
        print(f"[api] {name:<28} {response.status_code}")
    return False


def claim_match_rewards(jwt_token: str, verbose: bool = False) -> int:
    """Run the complete result-screen sequence. Returns number of 2xx replies."""
    if not jwt_token:
        if verbose:
            print("[api] no token - skipping end-of-match calls")
        return 0
    done = 0
    for name in ENDPOINTS:
        if call_endpoint(name, jwt_token, verbose=verbose):
            done += 1
    if verbose:
        print(f"[api] {done}/{len(ENDPOINTS)} succeeded")
    return done

## FILE: `squad_worker/match_br.py`

"""Battle-Royale match engine (async port of ``canonical BR client``).

One :class:`BRMatch` plays exactly one match and owns all of its session state:
a fresh UDP socket, fresh RUDP counters, a fresh field mask, fresh movement and
plane state.  The threaded reference engine was rewritten on asyncio; no team
or coordinator code from that folder is used here.
"""
from __future__ import annotations

import asyncio
import math
import random
import socket
import struct
import threading
import time
from typing import Optional

from squad_worker import config
from squad_worker.match_common import (
    call_log,
    crc7_byte,
    crc7_u16,
    crc7_buf,
    put_string,
    put_varint,
    put_zigvarint,
    read_varint,
    tea_decrypt,
    tea_encrypt,
    zigzag_decode,
)

# ---------------------------------------------------------------------------
# Wire constants (from canonical client / ff_udp.py)
# ---------------------------------------------------------------------------

MTU_LIMIT = 1300
UDP_HEAD_AND_ENCRY_SIZE = 40
MSG_KEY_MIN, MSG_KEY_MID, MSG_KEY_MAX = 90, 100, 110
HDR_UNRELIABLE, HDR_RELIABLE = 8, 10
F_SENDOPTION, F_CMD, F_ORDERID, F_FLAGS, F_LENGTH = 0, 1, 2, 3, 4
FIELD_SIZE = {0: 1, 1: 2, 2: 2, 3: 1, 4: 2}

SENDOPTION_HELLO = 1
SENDOPTION_NONE = 0
SENDOPTION_RELIABLE = 2
FLAG_ENCRYPTED = 1
PING_INTERVAL = 4.0

# Generator.FORCED_CLIENT_VERSION / FORCED_CLIENT_VERSION_CODE.  The gateway
# patches the same version into the matchmaking packet; using older fallbacks
# here would make the post-match-found join advertise a different client than
# the one that just queued successfully.
DEFAULT_CLIENT_VERSION = "1.134.14"
DEFAULT_CLIENT_VERSION_CODE = "2019121269"

CMD_HELLO = 1
CMD_ACK = 2
CMD_PING = 3
CMD_JOIN_PREPARE = 447
CMD_JOIN_POST = 448

CMD_PLAYER_JOIN = 101
CMD_MATCH_END = 103
CMD_START_FIRE = 104
CMD_STOP_FIRE = 105
CMD_DEAD = 107
CMD_CHANGE_INVENTORY = 108
CMD_PICKUP = 111
CMD_SAFE_ZONE = 117
CMD_KNOCK_DOWN = 139
CMD_KNOCK_REVIVE = 140
CMD_START_RESCUE = 142
CMD_STOP_RESCUE = 143
CMD_PENDING_REVIVE = 256
CMD_REVIVE = 393
CMD_SHOW_MATCH_RESULT = 407
CMD_QUICK_CHAT = 551
CMD_GRI_SYNC = 1901
CMD_SERVER_TIME = 2000
CMD_MY_STATE = 2001
CMD_OTHER_STATES = 2012
CMD_PLAYER_STATE_UPLOAD = 2001
CMD_SKILL_STATE = 250

POSE_KNOCKDOWN = 8
POSE_DASHING = 2

REVIVE_RANGE = 3000.0
REVIVE_TIMEOUT = 12.0
REVIVE_RETRY = 1.5

PHASE_PREPARE = 1
PHASE_FIGHT = 3
PHASE_ROUND_END = 5

PLANE_PHASE_NONE = "none"
PLANE_PHASE_WAITING = "waiting"
PLANE_PHASE_PLANE = "plane"
PLANE_PHASE_JUMP = "jump"
PLANE_PHASE_PARACHUTE = "parachute"
