
"""Clash-Squad match engine (async port of ``canonical CS client``).

One :class:`CSMatch` plays exactly one match.  It owns a fresh UDP socket, a
fresh :class:`MoveState`, fresh RUDP ACK bookkeeping and a fresh Homer caster;
there is no module-level match state and no thread-per-match.  Only standard
library helpers from :mod:`squad_worker.match_common` are used for TEA/CRC7.
"""
from __future__ import annotations

import asyncio
import collections
import itertools
import math
import random
import socket
import struct
import time
from typing import Optional

from squad_worker import config
from squad_worker.homer import cs_cast_due, cs_first_cast_at
from squad_worker.match_common import (
    call_log,
    crc7_buf,
    encode_header,
    layouts_from_mask,
    parse_layout,
    read_varint,
    tea_decrypt,
    tea_encrypt,
    uleb_encode,
    zigzag_decode,
    zigzag_encode,
)

# ---------------------------------------------------------------------------
# Wire constants (from canonical CS client / app.py)
# ---------------------------------------------------------------------------

MSG_KEY_HELLO = 0x63
MSG_KEY_447 = 0x5E
MSG_KEY_448 = 0x5A
MSG_KEY_ACK = 0x68
MSG_KEY_PING = 0x6D
PING_KEYS = [0x66, 0x6D, 0x69, 0x6C, 0x6B, 0x6E, 0x6F, 0x70]
AUTO_MOVE_MSG_KEYS = list(range(0x64, 0x6E))

CMD_HELLO = 1
CMD_ACK = 2
CMD_PING = 3
CMD_JOIN_MATCH = 100
CMD_JOIN_MATCH_FINISHED = 130
CMD_PLAYER_STATE_SYNC = 2001
# CS delivers the initial own-state with CMD_JOIN_MATCH (100), not the
# BR-style CMD_PLAYER_STATE_SYNC (2001).  Waiting only for 2001 left slot and
# position unset, so every join died with "no own-state ... after join".
CMD_OWN_STATE = CMD_JOIN_MATCH
CMD_JOIN_PREPARE = 447
CMD_JOIN_POST = 448
CMD_MATCH_END = 103
CMD_DEAD = 107

# Generator.FORCED_CLIENT_VERSION / FORCED_CLIENT_VERSION_CODE — keep the
# post-match-found join on the same client version as the queued matchmaking
# packet (IND is pinned to 1.134.14).
DEFAULT_CLIENT_VERSION = "1.134.14"
DEFAULT_CLIENT_VERSION_CODE = "2019121269"

FIELD_SIZE = {0: 1, 1: 2, 2: 2, 3: 1, 4: 2}
FIELD_NAMES = {0: "sendOption", 1: "cmd", 2: "orderId", 3: "flags", 4: "length"}

# Pre-computed, bounded fallback layouts for packets received before we know
# the match's field-order mask.  Computed once at import (no I/O).
_ALL_LAYOUTS = (
    [("RUDP", list(p)) for p in itertools.permutations((0, 1, 2, 3, 4))]
    + [("nonRUDP", list(p)) for p in itertools.permutations((0, 1, 3, 4))]
)

AUTO_MOVE_START_DELAY = 3.0
AUTO_MOVE_SPAWN_TIMEOUT = 30.0
AUTO_MOVE_LAND_TIMEOUT = 8.0
AUTO_MOVE_WALK_SPEED = 352.0
AUTO_MOVE_RUN_SPEED = 546.0
AUTO_MOVE_RUN_CHANCE = 0.6
AUTO_MOVE_RADIUS = 6000.0
AUTO_MOVE_MIN_LEG = 1500.0
AUTO_MOVE_TURN_PER_TICK = 25.0
AUTO_MOVE_PAUSE_RANGE = (0.6, 2.5)
AUTO_MOVE_RESYNC_DISTANCE = 2500.0
AUTO_MOVE_DEFAULT_RTT = 120

CS_MAX_MATCH_DURATION = 700.0
CS_MATCH_IDLE_TIMEOUT = 10.0
HELLO_HANDSHAKE_TIMEOUT = 25.0
RECV_CHUNK = 65535

CSOVERSEA_BLOCK = bytes.fromhex(
    "ca0163736f7665727365612e7374726f6e67686f6c642e66726565666972656d6f62696c652e636f6d"
    "3b302e302e302e303b33342e3132362e37362e34353b33342e38372e3137372e31343b33342e38372e"
    "3137302e3233303b33352e3138352e3138332e35370000010000000100000000000000000000000001"
    "00000000000100010000030100b0e5e4a487da8cdf110200"
)


# ---------------------------------------------------------------------------
# Small wire helpers
# ---------------------------------------------------------------------------

def has_ssan_zig(n: int) -> bytes:
    """Old ``has_ssan_zig``: varint of ``n << 1`` (non-negative lengths)."""
    try:
        z = (int(n) << 1) & 0xFFFFFFFFFFFFFFFF
    except Exception:
        z = 0
    return uleb_encode(z)


def float_to_u32(f: float) -> int:
    return struct.unpack("<I", struct.pack("<f", float(f) + 0.0))[0]


def read_varints(buf: bytes) -> list:
    out, off = [], 0
    while off < len(buf):
        v, off = read_varint(buf, off)
        out.append(v)
    return out


def build_packet(msg_key: int, layout, so: int, cmd: int, oid: Optional[int],
                 flags: int, content: bytes, key: bytes,
                 encrypted: bool = True) -> bytes:
    """Build one CS-framed datagram (TEA-CBC body + masked header + CRC7)."""
    if not key or len(key) < 16:
        raise ValueError("CS build_packet requires a 16-byte key")
    k = key[0]
    v80 = ((k << 8) | k) & 0xFFFF
    body = tea_encrypt(content, key) if encrypted else bytes(content)
    hdr = bytearray([msg_key & 0xFF, 0x00])
    hdr += encode_header(layout, so, cmd, oid, flags, len(body), k, v80)
    pkt = bytearray(hdr + body)
    pkt[1] = crc7_buf(0, bytes(pkt[2:])) & 0x7F
    return bytes(pkt)


def build_cs_hello_packet(text: str, key: bytes, layout) -> bytes:
    data = str(text).encode("utf-8")[:25]
    content = (len(data).to_bytes(4, "little") + data
               + b"\x00" * max(0, 30 - 4 - len(data)))
    return build_packet(MSG_KEY_HELLO, layout, 1, CMD_HELLO, 0, 1, content, key)


def build_cs_match_startup_packets(token: str, udp_key, match_code, account_id,
                                   block_val, server_ip: str = "", region: str = "IND",
                                   client_version: str = DEFAULT_CLIENT_VERSION,
                                   client_version_code: str = DEFAULT_CLIENT_VERSION_CODE,
                                   access_token: str = ""):
    """Return (list[bytes] thunder packets, bytes sharma packet)."""
    if isinstance(udp_key, str):
        udp_key = bytes.fromhex(udp_key)
    udp_key = bytes(udp_key)
    if len(udp_key) < 16:
        raise ValueError("CS startup requires a 16-byte UDP key")

    layout = parse_layout(match_code) if match_code else [0, 1, 2, 3, 4]

    raw = token.encode("utf-8") if isinstance(token, str) else bytes(token)
    chunk_size = 1060
    chunks = [raw[i:i + chunk_size] for i in range(0, len(raw), chunk_size)] or [b""]
    if len(chunks) > 1:
        thunder_chunks = chunks[:-1]
        sharma_chunk = chunks[-1]
    else:
        thunder_chunks = chunks
        sharma_chunk = b""

    thunder_packets = []
    for idx, chunk in enumerate(thunder_chunks):
        garena420 = has_ssan_zig(len(chunk)) + chunk
        thunder_packets.append(build_packet(
            MSG_KEY_447, layout, 2, CMD_JOIN_PREPARE, idx, 1,
            garena420, udp_key))

    # "BD" was an old hardcoded fallback that could silently flip an IND
    # squad's startup region; the caller always supplies the locked region.
    reg = str(region or "IND").upper()
    mid = bytes.fromhex("0000000000000101060101")
    mid += has_ssan_zig(len(reg)) + reg.encode("utf-8")
    mid += bytes.fromhex("0001030001000004")
    mid += has_ssan_zig(len(client_version)) + client_version.encode("utf-8")
    mid += has_ssan_zig(len(client_version_code)) + client_version_code.encode("utf-8")
    mid += CSOVERSEA_BLOCK
    clean_ip = str(server_ip or "").split(":")[0] or "0.0.0.0"
    mid += has_ssan_zig(len(clean_ip)) + clean_ip.encode("utf-8")
    clean_tok = str(access_token or "").strip()
    if clean_tok:
        mid += has_ssan_zig(len(clean_tok)) + clean_tok.encode("utf-8")
    mid += has_ssan_zig(len(sharma_chunk)) + sharma_chunk

    tg = (uleb_encode(int(account_id))
          + uleb_encode(int(block_val or 0))
          + uleb_encode(1)
          + uleb_encode(15)                  # Clash Squad mode id
          + uleb_encode(int(block_val or 0))
          + uleb_encode(1)
          + mid)
    sharma = build_packet(
        MSG_KEY_448, layout, 2, CMD_JOIN_POST, len(thunder_packets), 1,
        tg, udp_key)
    return thunder_packets, sharma


def try_header(data: bytes, layout, k: int, v80: int) -> Optional[dict]:
    off, out = 2, {}
    for code in layout:
        size = FIELD_SIZE.get(int(code), 1)
        if off + size > len(data):
            return None
        name = FIELD_NAMES.get(int(code))
        if name is None:
            return None
        if size == 1:
            out[name] = data[off] ^ k
        else:
            out[name] = ((data[off] | (data[off + 1] << 8)) ^ v80) & 0xFFFF
        off += size
    out["headerLen"] = off
    return out


def decode_packet(packet, key: bytes, mask=None) -> Optional[dict]:
    """Decode a CS datagram; ``mask`` selects the two known layouts when set."""
    data = bytes(packet) if isinstance(packet, (bytes, bytearray)) else bytes.fromhex(packet)
    if len(data) < 8 or not key or len(key) < 16:
        return None
    k = key[0]
    v80 = ((k << 8) | k) & 0xFFFF
    crc_ok = (data[1] & 0x7F) == crc7_buf(0, data[2:])
    layouts = ([("RUDP", layouts_from_mask(mask)[0]),
                ("nonRUDP", layouts_from_mask(mask)[1])]
               if mask else _ALL_LAYOUTS)

    best = None
    for kind, layout in layouts:
        f = try_header(data, layout, k, v80)
        if not f:
            continue
        if f["flags"] > 7 or f["sendOption"] > 7:
            continue
        extra = 3 if (f["flags"] & 4) else 0
        if f["length"] != len(data) - f["headerLen"] - extra:
            continue
        header_len = f["headerLen"]
        ack_order = None
        if extra:
            if header_len + extra > len(data):
                continue
            ack_order = ((data[header_len] | (data[header_len + 1] << 8)) ^ v80) & 0xFFFF
            header_len += extra
        body = data[header_len:header_len + f["length"]]
        if f["flags"] & 1:
            content = tea_decrypt(body, key)
            if content is None:
                continue
        else:
            content = body
        score = (1 if crc_ok else 0) + (1 if content is not None else 0)
        cand = {
            "kind": kind, "cmd": f["cmd"], "flags": f["flags"],
            "sendOption": f["sendOption"], "orderId": f.get("orderId"),
            "ackOrder": ack_order, "length": f["length"],
            "content": content, "crcOk": crc_ok, "score": score,
        }
        if best is None or cand["score"] > best["score"]:
            best = cand
    return best


def peek_reliable_order(packet, key: bytes, mask) -> Optional[int]:
    data = bytes(packet) if isinstance(packet, (bytes, bytearray)) else bytes.fromhex(packet)
    try:
        if len(data) < 8 or not key or len(key) < 16:
            return None
        k = key[0]
        v80 = ((k << 8) | k) & 0xFFFF
        if (data[1] & 0x7F) != crc7_buf(0, data[2:]):
            return None
        f = try_header(data, layouts_from_mask(mask)[0], k, v80)
        if not f or f["flags"] > 7 or f["sendOption"] > 7 or f.get("orderId") is None:
            return None
        extra = 3 if (f["flags"] & 4) else 0
        if f["length"] != len(data) - f["headerLen"] - extra or not (f["flags"] & 1):
            return None
        return f["orderId"]
    except Exception:
        return None


def classify(frame: dict) -> str:
    cmd = frame.get("cmd")
    if cmd == CMD_HELLO:
        return "HELLO"
    if cmd == CMD_ACK:
        return "ACK"
    if cmd == CMD_PING:
        return "PING"
    if cmd in (CMD_JOIN_MATCH, CMD_JOIN_PREPARE, CMD_JOIN_POST):
        return "JOIN_MATCH"
    return "DATA"


def reply_for(frame: dict, key: bytes, mask, ack_key: int = MSG_KEY_ACK,
              ping_key: int = MSG_KEY_PING, hello_key: int = 0x5B,
              ack_style: str = "short") -> Optional[bytes]:
    typ = classify(frame)
    nr = layouts_from_mask(mask)[1]
    content = frame.get("content") or b""
    if typ == "HELLO":
        if ack_style == "echo":
            return build_packet(hello_key, nr, 1, 1, None, 1,
                                content or b"\x10\x00\x00\x00", key)
        return build_packet(ack_key, nr, 0, 2, None, 1, b"\x01\x00", key)
    if typ == "ACK":
        return build_packet(ack_key, nr, 0, 2, None, 1,
                            content or b"\x01\x00", key)
    if typ == "PING":
        counter = content[:4] if len(content) >= 4 else content
        return build_packet(ping_key, nr, 0, 3, None, 0,
                            counter + b"\x00\x00\x00", key, encrypted=False)
    if typ == "JOIN_MATCH":
        return build_packet(ack_key, nr, 0, 2, None, 1, b"\x02\x00", key)
    return None


def build_player_state_sync_2001(key: bytes, mask, msg_key: int, slot, pos,
                                 stick, move_input, vel, physx_state,
                                 physx_pose, facing, net_tick, counter_ms,
                                 ack_order=None) -> bytes:
    body = bytearray()
    body += uleb_encode((1 << 24) | int(slot))
    for value in (*pos, *stick, *move_input, *vel):
        body += zigzag_encode(int(round(value)))
    body += uleb_encode(int(physx_state))
    body += uleb_encode(int(physx_pose))
    for f in facing:
        body += uleb_encode(float_to_u32(f))
    body += b"\x00\x00"
    body += uleb_encode(int(net_tick))
    body += b"\x00\x00\x00"
    body += uleb_encode(int(counter_ms))
    body = bytes(body)

    k = key[0]
    v80 = ((k << 8) | k) & 0xFFFF
    nr = layouts_from_mask(mask)[1]
    flags = 4 if ack_order is not None else 0
    hdr = bytearray([msg_key & 0xFF, 0x00])
    hdr += encode_header(nr, 0, CMD_PLAYER_STATE_SYNC, None, flags, len(body), k, v80)
    if ack_order is not None:
        a = ((int(ack_order) & 0xFFFF) ^ v80) & 0xFFFF
        hdr += bytes([a & 0xFF, a >> 8, k])
    pkt = bytearray(hdr + body)
    pkt[1] = crc7_buf(0, bytes(pkt[2:])) & 0x7F
    return bytes(pkt)


# ---------------------------------------------------------------------------
# Per-match state
# ---------------------------------------------------------------------------

class MoveState:
    """Server-derived movement state, reset for every match."""

    def __init__(self, account_id: int = 0):
        self.account_id = int(account_id or 0)
        self.session_start = time.time()
        self.slot = None
        self.server_pos = None
        self.server_physx_state = None
        self.server_vel_y = 0
        self.server_update_seq = 0
        self.pending_ack = None
        self.rtt_ms = None
        self.ping_sent = {}
        self.cmd_counts = collections.Counter()
        self.undecoded = 0
        self.last_2001_head = None
        self.last_2001_vars = None
        self.last_2001_raw = b""
        self.own_state_candidates = []
        self.own_state_source = None
        self.landed = False

    def on_server_frame(self, frame: dict) -> None:
        cmd = frame.get("cmd")
        self.cmd_counts[cmd] += 1
        if frame.get("kind") == "RUDP" and frame.get("orderId") is not None:
            oid = frame["orderId"]
            if self.pending_ack is None or ((oid - self.pending_ack) & 0xFFFF) < 0x8000:
                self.pending_ack = oid
        if cmd in (CMD_OWN_STATE, CMD_PLAYER_STATE_SYNC):
            self._on_own_state(frame.get("content") or b"")
            if self.slot is not None:
                self.own_state_source = cmd
        elif cmd == CMD_PING:
            c = frame.get("content") or b""
            if len(c) >= 4:
                sent = self.ping_sent.pop(struct.unpack_from("<I", c, 0)[0], None)
                if sent is not None:
                    self.rtt_ms = int((time.time() - sent) * 1000)

    @staticmethod
    def _plausible_pos(pos) -> bool:
        values = tuple(int(value) for value in pos)
        return (len(values) == 3 and any(values)
                and all(abs(value) <= 4_000_000 for value in values))

    def _apply_own_state(self, slot, pos, vel_y, physx_state, source: str) -> bool:
        slot = int(slot)
        pos = tuple(int(value) for value in pos)
        if not (1 <= slot <= 64) or not self._plausible_pos(pos):
            return False
        self.slot = slot
        self.server_pos = pos
        self.server_vel_y = int(vel_y)
        self.server_physx_state = int(physx_state)
        self.server_update_seq += 1
        if self.server_physx_state == 0 and self.server_vel_y == 0:
            self.landed = True
        self.own_state_source = source
        return True

    def _own_state_candidates(self, v: list):
        """Find an unambiguous slot/position triple in a cmd-100 body.

        Live Clash Squad servers do not use the old ``[0, 2, slot, x, y, z]``
        prefix for the initial state.  We accept that layout first, then look
        for a full ``(1 << 24) | slot`` id, then the account id, and only as a
        last resort scan small slot values.  Ambiguous candidates are logged
        rather than guessed.
        """
        candidates = []

        def consider(slot, pos_at, tag, priority):
            if pos_at + 3 >= len(v):
                return
            slot = int(slot)
            if not (1 <= slot <= 64):
                return
            pos = tuple(zigzag_decode(v[pos_at + i]) for i in range(3))
            if not self._plausible_pos(pos):
                return
            candidates.append((priority, slot, pos, tag, pos_at))

        for i, value in enumerate(v):
            if 0x01000000 <= value <= 0x01000040:
                consider(value & 0xFF, i + 1, "full-id", 0)

        if self.account_id:
            for i, value in enumerate(v):
                if value == self.account_id:
                    for offset in (1, 2, 3):
                        if i + offset < len(v):
                            consider(v[i + offset], i + offset + 1,
                                     f"uid+{offset}", 1)

        if not candidates and v and v[0] == 2:
            for i in range(1, min(len(v) - 3, 24)):
                consider(v[i], i + 1, f"scan@{i}", 2)

        self.own_state_candidates = candidates[:8]
        if not candidates:
            return None
        candidates.sort()
        best = candidates[0]
        if best[0] != 2:
            if len([item for item in candidates if item[0] == best[0]]) != 1:
                return None
            return best
        # The scan fallback is inherently noisy: pick the triple with the
        # largest coordinate magnitudes (a real spawn position), and refuse
        # to guess when two triples tie.
        scored = [item for item in candidates if item[0] == 2]
        top = max(sum(abs(value) for value in item[2]) for item in scored)
        winners = [item for item in scored
                   if sum(abs(value) for value in item[2]) == top]
        return winners[0] if len(winners) == 1 else None

    def _on_own_state(self, content: bytes) -> None:
        self.last_2001_raw = bytes(content[:64])
        try:
            v = read_varints(content)
        except Exception:
            self.last_2001_head = f"unparseable {content[:12].hex()}"
            return
        self.last_2001_head = v[:4]
        self.last_2001_vars = v[:48]
        self.own_state_candidates = []
        if len(v) >= 16 and v[0] == 0 and v[1] == 2:
            self._apply_own_state(
                v[2], (zigzag_decode(v[3]), zigzag_decode(v[4]),
                       zigzag_decode(v[5])),
                zigzag_decode(v[12]), v[14], "2001",
            )
            return
        candidate = self._own_state_candidates(v)
        if candidate is None:
            return
        self._apply_own_state(
            candidate[1], candidate[2], 0, 0,
            f"cmd100:{candidate[3]}",
        )


# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------

class _CSSession:
    def __init__(self, ad: dict, match_info: dict, homor_factory=None, log=None,
                 region: Optional[str] = None, mode: Optional[str] = None):
        self.ad = dict(ad or {})
        self.mi = dict(match_info or {})
        self.log = log
        self.failure_reason: Optional[str] = None
        self.mode = str(mode or "CS").strip().upper()

        chosen = str(region or "").strip().upper()
        if chosen:
            for label, data in (("account", self.ad), ("match_info", self.mi)):
                observed = str(data.get("region") or "").strip().upper()
                if observed and observed != chosen:
                    call_log(
                        self.log,
                        f"[REGION] squad={self.ad.get('squad_id') or '-'} "
                        f"chosen={chosen} observed={observed} source={label} corrected",
                        "warning",
                    )
                hint = str(data.get("server_region_hint") or "").strip().upper()
                if hint and hint != chosen:
                    call_log(
                        self.log,
                        f"[REGION] squad={self.ad.get('squad_id') or '-'} "
                        f"chosen={chosen} server_hint={hint} ignored",
                        "warning",
                    )
                data["region"] = chosen

        ip = str(self.mi.get("ip") or self.ad.get("ip") or "")
        port = self.mi.get("port") or self.ad.get("port") or 0
        self.addr = (ip, int(port))
        self.account_id = int(self.mi.get("account_id")
                              or self.ad.get("account_id")
                              or self.ad.get("uid") or 0)
        self.jwt = str(self.mi.get("token") or self.ad.get("token") or "")

        key = self.mi.get("key") or self.ad.get("aes_ak") or b""
        if isinstance(key, str):
            try:
                key = bytes.fromhex(key)
            except Exception:
                key = key.encode("utf-8")
        self.key = bytes(key)

        self.code = self.mi.get("code") or self.mi.get("mask") or self.ad.get("mask")
        self.layout = parse_layout(self.code) if self.code else [0, 1, 2, 3, 4]
        # Prefer the account's locked region over match-info hints.  "IND" is
        # only a last-resort fallback, never a region flip to "BD".
        self.region = str(
            region or self.ad.get("region") or self.mi.get("region") or "IND"
        ).strip().upper()
        # The match-found packet's field 1 is exposed as ``match_id`` by
        # gateway.parse_match_packet.  The CS reference uses exactly that value
        # as block_val in the 448 join body; ignoring it produced block_val=0
        # and a rejected join even though the server IP/token were correct.
        self.block_val = int(
            self.mi.get("block_val")
            if self.mi.get("block_val") is not None
            else (self.mi.get("block")
                  if self.mi.get("block") is not None
                  else (self.mi.get("match_id") or 0))
        )
        self.client_version = str(
            self.mi.get("client_version") or self.ad.get("client_version")
            or self.ad.get("release_version") or DEFAULT_CLIENT_VERSION)
        self.client_version_code = str(
            self.mi.get("client_version_code")
            or self.ad.get("client_version_code") or DEFAULT_CLIENT_VERSION_CODE)
        self.access_token = str(self.mi.get("access_token")
                                or self.ad.get("access_token") or "")
        self._log_handoff()

        self.state = MoveState(account_id=self.account_id)
        self.sock: Optional[socket.socket] = None
        self._stop = asyncio.Event()
        self._external_watch = None
        self._ping_task = None
        self._move_task = None
        self._homer_task = None
        self._send_lock = asyncio.Lock()
        self._homor_factory = homor_factory if callable(homor_factory) else None
        self._homor = None
        self.match_over = False
        self.rank = None
        self.errors = 0
        self._udp_debug_seen = 0
        self._own_state_debug_logged = False

    # -- helpers -----------------------------------------------------------

    def _log(self, msg: str, level: str = "info") -> None:
        call_log(self.log, msg, level)

    def _udp_debug(self, direction: str, data: bytes,
                   decoded: Optional[dict] = None) -> None:
        """Opt-in bounded hex dump of the first match datagrams."""
        if not getattr(config, "MATCH_UDP_DEBUG", False) or not data:
            return
        try:
            limit = max(0, int(getattr(config, "MATCH_UDP_DEBUG_FRAMES", 12) or 0))
        except (TypeError, ValueError):
            limit = 12
        if self._udp_debug_seen >= limit:
            return
        self._udp_debug_seen += 1
        meta = ""
        if isinstance(decoded, dict):
            meta = (
                f" cmd={decoded.get('cmd')} order={decoded.get('orderId')} "
                f"flags={decoded.get('flags')}"
            )
        self._log(
            f"[UDP-DBG] CS {direction} n={self._udp_debug_seen} "
            f"len={len(data)} head={bytes(data[:64]).hex()}{meta}",
            "debug",
        )

    def _error(self, msg: str) -> None:
        self.errors += 1
        if self.errors <= 20:
            self._log(f"[CS] {msg}", "warning")

    def _log_handoff(self) -> None:
        """One bracketed audit line for the post-START squad -> match handoff."""
        self._log(
            f"[MATCH] CS handoff server={self.addr[0] or '-'}:{self.addr[1] or 0} "
            f"game_mode=15 block_val={self.block_val} region={self.region} "
            f"version={self.client_version} "
            f"token_source={'match_info' if self.mi.get('token') else 'account'} "
            f"squad={self.ad.get('squad_id') or '-'}",
            "debug",
        )

    def _match_fail(self, reason: str) -> bool:
        """Log a single unambiguous reason and report a bounded failure."""
        self.failure_reason = str(reason)
        self._log(
            f"[MATCH] CS squad={self.ad.get('squad_id') or '-'} "
            f"server={self.addr[0] or '-'}:{self.addr[1] or 0} "
            f"reason={self.failure_reason}",
            "warning",
        )
        return False

    async def _wait(self, seconds: float) -> bool:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=max(0.0, seconds))
            return True
        except asyncio.TimeoutError:
            return False

    async def _watch_external(self, stop_event: asyncio.Event) -> None:
        try:
            await stop_event.wait()
        except asyncio.CancelledError:
            return
        self._stop.set()

    async def _send_bytes(self, pkt: bytes, addr=None) -> None:
        if self.sock is None or not pkt:
            return
        try:
            self._udp_debug("OUT", pkt)
            loop = asyncio.get_running_loop()
            async with self._send_lock:
                await loop.sock_sendto(self.sock, pkt, addr or self.addr)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._error(f"send: {exc!r}")

    async def _recv(self, timeout: float):
        try:
            loop = asyncio.get_running_loop()
            data, addr = await asyncio.wait_for(
                loop.sock_recvfrom(self.sock, RECV_CHUNK), timeout)
            return data, addr
        except (asyncio.TimeoutError, BlockingIOError, OSError):
            return None, None

    # -- startup packets ---------------------------------------------------

    def _hello(self) -> bytes:
        return build_cs_hello_packet(f"{self.account_id}_2585", self.key, self.layout)

    def _build_startup(self):
        return build_cs_match_startup_packets(
            self.jwt, self.key, self.code or "".join(str(c) for c in self.layout),
            self.account_id, self.block_val, server_ip=f"{self.addr[0]}:{self.addr[1]}",
            region=self.region, client_version=self.client_version,
            client_version_code=self.client_version_code,
            access_token=self.access_token)

    async def _ack(self, order_id: int, addr=None, content: Optional[bytes] = None) -> None:
        body = (content if content is not None
                else (int(order_id) & 0xFFFF).to_bytes(2, "little"))
        pkt = build_packet(
            MSG_KEY_ACK, self.layout, 0, CMD_ACK, None, 1, body, self.key)
        await self._send_bytes(pkt, addr)

    # -- keepalive ---------------------------------------------------------

    async def _keepalive(self) -> None:
        idx = 0
        while not self._stop.is_set() and not self.match_over:
            counter = int(time.time() * 1000) & 0xFFFFFFFF
            pkt = build_packet(
                PING_KEYS[idx % len(PING_KEYS)], self.layout, 0, CMD_PING,
                None, 0, struct.pack("<I", counter) + b"\x00\x00\x00",
                self.key, encrypted=False)
            self.state.ping_sent = {
                c: t for c, t in self.state.ping_sent.items()
                if time.time() - t < 10.0
            }
            self.state.ping_sent[counter] = time.time()
            await self._send_bytes(pkt)
            idx += 1
            if await self._wait(3.0):
                return

    # -- movement ----------------------------------------------------------

    async def _auto_move_loop(self) -> None:
        base = 1.0 / max(0.5, float(config.MOVE_TICK_HZ or 4.5))
        jitter = max(0.0, float(config.MOVE_TICK_JITTER or 0.0))
        spawn_deadline = time.time() + AUTO_MOVE_SPAWN_TIMEOUT
        landed_deadline = None
        while not self._stop.is_set() and not self.match_over:
            if self.state.slot is not None and self.state.server_pos is not None:
                if landed_deadline is None:
                    landed_deadline = time.time() + AUTO_MOVE_LAND_TIMEOUT
                if self.state.landed or time.time() > landed_deadline:
                    self.state.landed = True
                    break
            elif time.time() > spawn_deadline:
                self._match_fail("no own-state (cmd 100/2001) after join")
                return
            if await self._wait(0.2):
                return
        if await self._wait(AUTO_MOVE_START_DELAY):
            return

        pos = list(self.state.server_pos or (0, 0, 0))
        anchor = tuple(pos)
        seen_seq = self.state.server_update_seq
        heading = random.uniform(-math.pi, math.pi)
        stick = (math.sin(heading) * 100.0, 0.0, math.cos(heading) * 100.0)
        target = None
        speed = 0.0
        pause_until = time.time() + random.uniform(*AUTO_MOVE_PAUSE_RANGE)
        recent_sent = collections.deque(maxlen=40)
        last_send = time.time()

        while not self._stop.is_set() and not self.match_over:
            now = time.time()
            dt_ms = max(1.0, (now - last_send) * 1000.0)
            last_send = now

            if self.state.server_update_seq != seen_seq and self.state.server_pos:
                seen_seq = self.state.server_update_seq
                sx, sy, sz = self.state.server_pos
                if recent_sent and all(
                        math.hypot(sx - p[0], sz - p[2]) > AUTO_MOVE_RESYNC_DISTANCE
                        for p in recent_sent):
                    pos = [sx, sy, sz]
                    anchor = (sx, sy, sz)
                    target = None
                    recent_sent.clear()
                    pause_until = now + random.uniform(*AUTO_MOVE_PAUSE_RANGE)

            if target is None and now >= pause_until:
                cand = (pos[0], pos[2])
                for _ in range(10):
                    ang = random.uniform(-math.pi, math.pi)
                    dist = random.uniform(0, AUTO_MOVE_RADIUS)
                    cand = (anchor[0] + math.sin(ang) * dist,
                            anchor[2] + math.cos(ang) * dist)
                    if math.hypot(cand[0] - pos[0], cand[1] - pos[2]) >= AUTO_MOVE_MIN_LEG:
                        break
                target = cand
                run = random.random() < AUTO_MOVE_RUN_CHANCE
                speed = AUTO_MOVE_RUN_SPEED if run else AUTO_MOVE_WALK_SPEED

            move_input = (0.0, 0.0)
            vel = (0.0, 0.0, 0.0)
            pose = 0
            if target is not None:
                dx, dz = target[0] - pos[0], target[1] - pos[2]
                remaining = math.hypot(dx, dz)
                step = speed * dt_ms / 100.0
                if remaining <= step:
                    pos[0], pos[2] = target
                    target = None
                    pause_until = now + random.uniform(*AUTO_MOVE_PAUSE_RANGE)
                else:
                    want = math.atan2(dx, dz)
                    diff = (want - heading + math.pi) % (2 * math.pi) - math.pi
                    max_turn = math.radians(AUTO_MOVE_TURN_PER_TICK)
                    heading += max(-max_turn, min(max_turn, diff))
                    ux, uz = math.sin(heading), math.cos(heading)
                    stick = (ux * 100.0, 0.0, uz * 100.0)
                    move_input = (stick[0], stick[2])
                    vel = (ux * speed, 0.0, uz * speed)
                    pose = 2 if speed >= AUTO_MOVE_RUN_SPEED else 0
                    pos[0] += ux * step
                    pos[2] += uz * step

            facing = (math.sin(heading), 0.0, math.cos(heading))
            rtt = self.state.rtt_ms if self.state.rtt_ms is not None else AUTO_MOVE_DEFAULT_RTT
            ack = None
            if self.state.pending_ack is not None:
                ack, self.state.pending_ack = self.state.pending_ack, None
            try:
                pkt = build_player_state_sync_2001(
                    self.key, self.code or "01234",
                    random.choice(AUTO_MOVE_MSG_KEYS),
                    self.state.slot, pos, stick, move_input, vel, 0, pose,
                    facing, max(1, min(1000, rtt)),
                    int((now - self.state.session_start) * 1000), ack_order=ack)
                await self._send_bytes(pkt)
                recent_sent.append((round(pos[0]), round(pos[1]), round(pos[2])))
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._error(f"move send: {exc!r}")
                return
            if await self._wait(base * (1.0 + random.uniform(-jitter, jitter))):
                return

    # -- Homer -------------------------------------------------------------

    async def _setup_homer(self) -> None:
        if not self._homor_factory:
            return
        try:
            caster = self._homor_factory(self.addr[0], self.addr[1], self.key)
            if caster is None:
                return
            connect = getattr(caster, "connect", None)
            if callable(connect):
                result = connect()
                if asyncio.iscoroutine(result):
                    await result
            self._homor = caster
            self._log("[CS] Homer caster attached", "debug")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._disable_homer(f"setup: {exc!r}")

    def _disable_homer(self, reason: str = "") -> None:
        self._homor = None
        self._homor_factory = None
        if reason:
            self._log(f"[CS] Homer disabled ({reason})", "debug")

    async def _homer_loop(self) -> None:
        interval = max(0.5, float(config.HOMOR_CS_INTERVAL or 60.0))
        jitter = max(0.0, float(config.HOMOR_JITTER or 0.0))
        start_delay = max(0.0, float(config.HOMOR_CS_START_DELAY or 0.0))
        session_start = float(self.state.session_start)
        next_cast = cs_first_cast_at(session_start, start_delay)
        cast_no = 0
        while not self._stop.is_set() and not self.match_over:
            now = time.time()
            if cs_cast_due(now, self.state.landed, next_cast):
                try:
                    tick = int((now - session_start) * 1000) & 0xFFFFFFFF
                    pos = self.state.server_pos or (0, 0, 0)
                    ok = await self._homor.cast(tick, pos[0], pos[1], pos[2])
                    if not ok:
                        self._disable_homer("cast failed")
                        return
                    cast_no += 1
                    self._log(
                        f"[CS] Homer cast #{cast_no} "
                        f"t={now - session_start:.1f}s next={interval:.0f}s",
                        "debug",
                    )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._disable_homer(f"cast: {exc!r}")
                    return
                next_cast = now + interval * (1.0 + random.uniform(-jitter, jitter))
            if await self._wait(max(0.01, min(next_cast - time.time(), 0.1))):
                return

    # -- receive loop ------------------------------------------------------

    async def _run_receiver(self) -> None:
        started = time.time()
        last_activity = time.time()
        ack_state = "waiting_for_hello_reply"   # -> ready_to_send_thunder -> thunder_sharma_sent
        thunder_sent = False
        ack_top, ack_sent_at = None, 0.0

        hello = self._hello()
        await self._send_bytes(hello)
        self._ping_task = asyncio.create_task(self._keepalive())

        while not self._stop.is_set() and not self.match_over:
            if time.time() - started > CS_MAX_MATCH_DURATION:
                break
            if (ack_state == "thunder_sharma_sent"
                    and time.time() - last_activity > CS_MATCH_IDLE_TIMEOUT
                    and self.state.landed):
                break

            data, addr = await self._recv(
                float(getattr(config, "UDP_SOCKET_TIMEOUT", 0.2) or 0.2))
            now = time.time()
            if data:
                last_activity = now
                frame = decode_packet(data, self.key, self.code)
                self._udp_debug("IN", data, frame)

                if not frame:
                    oid = peek_reliable_order(data, self.key, self.code or "01234")
                    if oid is not None:
                        nxt = (oid + 1) & 0xFFFF
                        fresh = ack_top is None or (
                            ((nxt - ack_top) & 0xFFFF) < 0x8000 and nxt != ack_top)
                        if fresh or now - ack_sent_at > 0.25:
                            await self._ack(nxt if fresh else ack_top, addr)
                            ack_top, ack_sent_at = (nxt if fresh else ack_top), now
                else:
                    self.state.on_server_frame(frame)
                    cmd = frame.get("cmd")
                    order_id = frame.get("orderId")
                    flags = frame.get("flags", 0)

                    if cmd == CMD_OWN_STATE and not self._own_state_debug_logged:
                        self._own_state_debug_logged = True
                        self._log(
                            f"[CS] own-state cmd={cmd} acct={self.account_id} "
                            f"slot={self.state.slot} "
                            f"head={self.state.last_2001_head} "
                            f"vars={self.state.last_2001_vars} "
                            f"raw={self.state.last_2001_raw.hex()} "
                            f"candidates={self.state.own_state_candidates}",
                            "debug",
                        )

                    if cmd in (CMD_MATCH_END, CMD_DEAD):
                        self.match_over = True
                        body = frame.get("content") or b""
                        self.rank = body[1] if len(body) > 1 else None
                        self._log(f"[CS] match end (cmd {cmd})", "info")
                        continue

                    if cmd == CMD_JOIN_MATCH_FINISHED:
                        if order_id is not None:
                            await self._ack((order_id + 1) & 0xFFFF, addr)
                        continue

                    if (flags & 1) and order_id is not None:
                        next_expected = (order_id + 1) & 0xFFFF
                        await self._ack(next_expected, addr)
                        if ack_top is None or ((next_expected - ack_top) & 0xFFFF) < 0x8000:
                            ack_top, ack_sent_at = next_expected, now

                    ptype = classify(frame)
                    if ptype == "HELLO" and ack_state == "waiting_for_hello_reply":
                        reply = reply_for(frame, self.key, self.code or "01234",
                                          ack_style="short")
                        if reply:
                            await self._send_bytes(reply, addr)
                        ack_state = "ready_to_send_thunder"
                    elif ptype == "ACK":
                        if ack_state in ("waiting_for_hello_reply", "ack_sent_waiting"):
                            ack_state = "ready_to_send_thunder"
                    elif ptype == "PING":
                        reply = reply_for(frame, self.key, self.code or "01234")
                        if reply:
                            await self._send_bytes(reply, addr)

            if ack_state == "waiting_for_hello_reply" and now - started > HELLO_HANDSHAKE_TIMEOUT:
                self._match_fail("hello handshake timed out (match server did not reply)")
                return
            if now - started > 7.0 and ack_state == "waiting_for_hello_reply" \
                    and now - last_activity > 7.0:
                await self._send_bytes(self._hello())
                last_activity = now

            if ack_state == "ready_to_send_thunder" and not thunder_sent:
                thunder_sent = True
                try:
                    thunder_packets, sharma = self._build_startup()
                    for pkt in thunder_packets:
                        await self._send_bytes(pkt)
                        await self._wait(0.05)
                    await self._wait(0.1)
                    await self._ack(0, content=b"\x01\x00")  # "prepare ACK" body
                    await self._wait(0.2)
                    await self._send_bytes(sharma)
                    ack_state = "thunder_sharma_sent"
                    self._log(f"[CS] thunder({len(thunder_packets)}) + sharma sent", "debug")
                    self._move_task = asyncio.create_task(self._auto_move_loop())
                    await self._setup_homer()
                    if self._homor is not None:
                        self._homer_task = asyncio.create_task(self._homer_loop())
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._match_fail(f"startup error: {type(exc).__name__}: {exc}")
                    return

    # -- lifecycle ---------------------------------------------------------

    async def _claim(self) -> None:
        delay = float(getattr(config, "MATCH_RESULT_DELAY", 6.45) or 6.45)
        await self._wait(min(delay, 2.0))
        if delay > 2.0:
            await self._wait(delay - 2.0)

    async def run(self, stop_event: asyncio.Event) -> bool:
        if not self.addr[0] or not self.addr[1] or len(self.key) < 16:
            return self._match_fail("invalid match address/key")
        self._external_watch = asyncio.create_task(self._watch_external(stop_event))
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 131072)
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
            except Exception:
                pass
            self.sock.bind(("0.0.0.0", 0))
            self.sock.setblocking(False)

            if await self._wait(0):
                return False
            await self._run_receiver()
            if self.match_over and not self._stop.is_set():
                await self._claim()
            return bool(self.match_over) and not self._stop.is_set()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            return self._match_fail(f"run error: {type(exc).__name__}: {exc}")
        finally:
            await self._close_impl()

    async def _close_impl(self) -> None:
        self._stop.set()
        tasks = (self._external_watch, self._ping_task,
                 self._move_task, self._homer_task)
        for task in tasks:
            if task is not None:
                task.cancel()
        for task in tasks:
            if task is not None:
                try:
                    await task
                except asyncio.CancelledError:
                    pass
                except Exception:
                    pass
        if self._homor is not None:
            try:
                await self._homor.close()
            except Exception:
                pass
            self._homor = None
        if self.sock is not None:
            try:
                self.sock.close()
            except Exception:
                pass
            self.sock = None


class CSMatch:
    """Play one complete Clash-Squad match."""

    def __init__(self, ad: dict, match_info: dict, homor_factory=None, log=None,
                 region: Optional[str] = None, mode: Optional[str] = None):
        self.ad = ad or {}
        self.match_info = match_info or {}
        self.homor_factory = homor_factory
        self.log = log
        self.region = str(region or "").strip().upper()
        self.mode = str(mode or "CS").strip().upper()

    async def play(self, stop_event: asyncio.Event) -> dict:
        result = {"ok": False, "rank": None, "ended": False, "error": None}
        session = _CSSession(
            self.ad, self.match_info, self.homor_factory, self.log,
            region=self.region, mode=self.mode,
        )
        try:
            ok = await session.run(stop_event)
            result["ok"] = bool(ok)
            result["rank"] = session.rank
            result["ended"] = bool(session.match_over)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            result["error"] = f"{type(exc).__name__}: {exc}"
            call_log(self.log, f"[MATCH] CS match error: {exc!r}", "error")
        if not result["ok"] and not result["error"]:
            result["error"] = session.failure_reason or "match server rejected/closed"
        return result


__all__ = ["CSMatch"]


## FILE: `squad_worker/pipeline.py`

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

