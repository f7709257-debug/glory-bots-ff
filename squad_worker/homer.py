
"""Homer skill caster and rest-side equip flow.

Ported from ``canonical skill channel``: a dedicated UDP
socket sends cmd 248 (RUDP_USE_ACTIVE_SKILL) with an OICQ/TEA payload, a CRC7
header and an ordered (cycling) message key.  Nothing happens at import time.
"""
from __future__ import annotations

import asyncio
import random
import socket
import struct
from typing import Optional

import aiohttp

from squad_worker.match_common import (
    call_log,
    crc7_buf,
    uleb_encode,
    zigzag_encode,
)

SKILL_ID = 5506
CMD_USE_ACTIVE_SKILL = 248

# The skill channel uses its own msg-key window, separate from the match
# session's 90..109 range.  Keys are handed out in order, current value first.
_MSG_KEY_MIN = 0x6E  # 110
_MSG_KEY_MAX = 0x75  # 117
_MSG_KEY_COUNT = _MSG_KEY_MAX - _MSG_KEY_MIN + 1

# homor_rudp.py's skill TEA differs subtly from the generic app.py variant:
# its CBC feedback chains the *plaintext* block (pi = data[i:i+8]) rather than
# the XORed block.  The skill payload spans several blocks, so replicate the
# reference exactly instead of reusing match_common.tea_encrypt.
_DELTA = 0x9E3779B9
_ROUNDS = 16
_M32 = 0xFFFFFFFF


def _tea_enc_block_words(v0: int, v1: int, k0: int, k1: int,
                         k2: int, k3: int):
    s = 0
    for _ in range(_ROUNDS):
        s = (s + _DELTA) & _M32
        v0 = (v0 + ((((v1 << 4) + k0) & _M32)
                    ^ ((v1 + s) & _M32)
                    ^ (((v1 >> 5) + k1) & _M32))) & _M32
        v1 = (v1 + ((((v0 << 4) + k2) & _M32)
                    ^ ((v0 + s) & _M32)
                    ^ (((v0 >> 5) + k3) & _M32))) & _M32
    return v0, v1


def _tea_encode_skill(payload: bytes, key: bytes) -> bytes:
    """Byte-for-byte port of homor_rudp.tea_encode for cmd 248."""
    if not key or len(key) < 16:
        raise ValueError("skill TEA requires a 16-byte key")
    pad_len = (8 - (len(payload) + 10) % 8) % 8
    padded = bytes([pad_len, 0, 0]) + bytes(pad_len) + bytes(payload) + bytes(7)
    if len(padded) % 8:
        padded += bytes(8 - len(padded) % 8)
    k0, k1, k2, k3 = struct.unpack("<4I", bytes(key)[:16])
    out = bytearray(len(padded))
    pi = pc = bytes(8)
    for off in range(0, len(padded), 8):
        blk = bytes(a ^ b for a, b in zip(padded[off:off + 8], pc))
        e0, e1 = _tea_enc_block_words(
            struct.unpack_from("<I", blk, 0)[0],
            struct.unpack_from("<I", blk, 4)[0], k0, k1, k2, k3)
        enc = struct.pack("<2I", e0, e1)
        out[off:off + 8] = bytes(a ^ b for a, b in zip(enc, pi))
        pi = padded[off:off + 8]      # plaintext-block feedback (homor variant)
        pc = bytes(out[off:off + 8])
    return bytes(out)


_ROLE_HEADERS = {
    "x-ga": "v1 1",
    "content-type": "application/x-www-form-urlencoded",
    "accept-encoding": "deflate, gzip",
    "user-agent": (
        "UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
    ),
    "accept": "*/*",
    "x-unity-version": "2022.3.47f1",
}


def _role_headers(jwt_token: str, server_url: str, release_version: str) -> dict:
    host = (str(server_url)
            .replace("https://", "").replace("http://", "")
            .split("/")[0])
    headers = dict(_ROLE_HEADERS)
    headers.update({
        "authorization": f"Bearer {jwt_token}",
        "host": host,
        "releaseversion": str(release_version),
    })
    return headers


def _encoded_body(encrypt_aes_fn, create_proto_fn, fields: dict) -> bytes:
    """create_proto(fields) -> bytes, encrypt_aes(hex) -> hex, then bytes."""
    proto_hex = create_proto_fn(fields).hex()
    encrypted = encrypt_aes_fn(proto_hex)
    if isinstance(encrypted, (bytes, bytearray)):
        return bytes(encrypted)
    return bytes.fromhex(str(encrypted))


async def _post_role(url: str, payload: bytes, headers: dict) -> bool:
    timeout = aiohttp.ClientTimeout(total=6)
    try:
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(url, headers=headers, data=payload) as resp:
                await resp.read()
                return int(resp.status) == 200
    except (asyncio.TimeoutError, OSError, aiohttp.ClientError):
        return False
    except Exception:
        return False


async def _give_account_newbie_roles(jwt_token: str, server_url: str,
                                     release_version: str,
                                     encrypt_aes_fn, create_proto_fn,
                                     log=None) -> bool:
    url = f"{str(server_url).rstrip('/')}/GiveAccountNewbieRoles"
    payload = _encoded_body(encrypt_aes_fn, create_proto_fn, {"1": 1})
    ok = await _post_role(url, payload,
                          _role_headers(jwt_token, server_url, release_version))
    call_log(log, f"[HOMER] GiveAccountNewbieRoles {'OK' if ok else 'FAILED'}",
             "debug" if ok else "warning")
    return ok


async def _select_preset_loadout(jwt_token: str, server_url: str,
                                 release_version: str,
                                 encrypt_aes_fn, create_proto_fn,
                                 log=None) -> bool:
    url = f"{str(server_url).rstrip('/')}/SelectPresetLoadout"
    fields = {
        "1": {"1": 102000037},
        "2": {"1": 102000037, "2": 50462976,
              "3": 414929892933512066, "4": 0},
        "6": {"1": {"1": 1, "2": 102000037,
                    "3": {"1": 3, "2": SKILL_ID},
                    "6": "PRESET 1", "7": 1}},
        "11": 1,
    }
    payload = _encoded_body(encrypt_aes_fn, create_proto_fn, fields)
    ok = await _post_role(url, payload,
                          _role_headers(jwt_token, server_url, release_version))
    call_log(log, f"[HOMER] SelectPresetLoadout {'OK' if ok else 'FAILED'}",
             "debug" if ok else "warning")
    return ok


async def equip_homer(jwt_token: str, server_url: str, release_version: str,
                      encrypt_aes_fn, create_proto_fn, log=None) -> bool:
    """Equip the Homer skill.  True only when *both* rest-side calls succeed."""
    ok1 = await _give_account_newbie_roles(
        jwt_token, server_url, release_version,
        encrypt_aes_fn, create_proto_fn, log)
    await asyncio.sleep(0.4)
    ok2 = await _select_preset_loadout(
        jwt_token, server_url, release_version,
        encrypt_aes_fn, create_proto_fn, log)
    return bool(ok1) and bool(ok2)


def cs_first_cast_at(session_start: float, start_delay: float = 20.0) -> float:
    """First legal CS cast time.

    Garena's CS purchase phase blocks active skills for roughly 20s after the
    match starts (OB44 "Active skills cannot be used during the CS purchase
    phase").  The returned timestamp is the earliest legal cmd-248 send.
    """
    try:
        start = float(session_start)
    except (TypeError, ValueError):
        start = 0.0
    try:
        delay = float(start_delay)
    except (TypeError, ValueError):
        delay = 20.0
    return start + max(0.0, delay)


def cs_cast_due(now: float, landed: bool, next_cast_at: float) -> bool:
    """Whether the CS caster may fire on this tick.

    A cast needs both a spawned/landed player state and an elapsed cooldown /
    purchase-phase gate.  This keeps the bot from spamming cmd 248 at 2.6s
    intervals while the real skill is locked or cooling down.
    """
    return bool(landed) and float(now) >= float(next_cast_at)


class HomerCaster:
    """Async sender for the cmd 248 skill packet on a private UDP socket."""

    SKILL_ID = SKILL_ID

    def __init__(self, host: str, port: int, key: bytes, log=None):
        if not key or len(key) < 16:
            raise ValueError("HomerCaster requires a 16-byte match key")
        self.server_addr = (str(host), int(port))
        self.key = bytes(key)[:16]
        self.log = log
        self._sock: Optional[socket.socket] = None
        self._order_id = random.randint(0x8000, 0xFFF0) & 0xFFFF
        self._msg_key = random.randint(_MSG_KEY_MIN, _MSG_KEY_MAX)
        self._lock = asyncio.Lock()

    # -- lifecycle ---------------------------------------------------------

    def connect(self) -> None:
        """Open the private, non-blocking UDP socket (idempotent)."""
        if self._sock is not None:
            return
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 131072)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
        except Exception:
            pass
        sock.setblocking(False)
        self._sock = sock

    async def _ensure_connected(self) -> None:
        if self._sock is None:
            self.connect()

    async def close(self) -> None:
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass

    # -- key ordering ------------------------------------------------------

    def _next_order(self) -> int:
        self._order_id = (self._order_id + 1) & 0xFFFF
        return self._order_id

    def _next_msg_key(self) -> int:
        """Return the current key first, then advance (the "ordered" fix)."""
        current = self._msg_key
        self._msg_key = _MSG_KEY_MIN + (
            (self._msg_key - _MSG_KEY_MIN + 1) % _MSG_KEY_COUNT
        )
        return current

    # -- packet ------------------------------------------------------------

    def build_packet(self, tick: int, x: int, y: int, z: int,
                     target_uid: int = 0) -> bytes:
        payload = (
            uleb_encode(self.SKILL_ID)
            + uleb_encode(target_uid)
            + zigzag_encode(tick)
            + zigzag_encode(x)
            + zigzag_encode(y)
            + zigzag_encode(z)
        )
        enc = _tea_encode_skill(payload, self.key)
        k = self.key[0]
        kk = (k << 8) | k
        frame = bytearray([self._next_msg_key(), 0x00])
        frame += struct.pack("<H", self._next_order() ^ kk)
        frame += struct.pack("<H", CMD_USE_ACTIVE_SKILL ^ kk)
        frame += struct.pack("<H", len(enc) ^ kk)
        frame += enc
        frame[1] = crc7_buf(0, bytes(frame[2:])) & 0x7F
        return bytes(frame)

    # -- cast --------------------------------------------------------------

    async def cast(self, tick: int, x: int, y: int, z: int,
                   target_uid: int = 0) -> bool:
        """Send one Homer skill packet.  Network errors are swallowed."""
        try:
            await self._ensure_connected()
            pkt = self.build_packet(tick, x, y, z, target_uid)
            async with self._lock:
                loop = asyncio.get_running_loop()
                await loop.sock_sendto(self._sock, pkt, self.server_addr)
            return True
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            call_log(self.log, f"[HOMER] cast failed: {exc!r}", "debug")
            return False


__all__ = [
    "HomerCaster", "equip_homer", "cs_first_cast_at", "cs_cast_due",
    "SKILL_ID", "CMD_USE_ACTIVE_SKILL",
]

