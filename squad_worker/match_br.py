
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
PLANE_PHASE_LANDED = "landed"

ZONE_RADIUS_SCALE = 1000.0
ZONE_DANGER_FRACTION = 0.75
RESYNC_DIST = 120000.0
BLOCK_DIST = 1500.0
BLOCK_TICKS = 5
SLIDE_ANGLE = 65.0
SLIDE_HOLD = 1.5

WALK_SPEED = 5150.0
SEND_HZ = 10.0
STEP_PER_TICK = WALK_SPEED / SEND_HZ
SERVER_TICK_HZ = 30.0

DEFAULT_CLIENT_URL = (
    "csoversea.stronghold.freefiremobile.com;0.0.0.0;"
    "34.126.76.45;34.87.177.14;34.87.170.230;35.185.183.57"
)


def resolve_game_mode(value, default: int = 1) -> int:
    """Normalise a match-found mode field to the numeric game-mode id.

    ``gateway.parse_match_packet`` emits a numeric id (1 = BR, 15 = CS) while
    squad/schedule code uses the strings ``"BR"``/``"CS"``.  Treating a numeric
    ``1`` as a string made it miss the ``"BR"`` comparison and silently select
    the Clash-Squad id 15 for a Battle-Royale match.
    """
    if value is None or value == "":
        return int(default)
    if isinstance(value, bool):
        return 1 if value else int(default)
    if isinstance(value, int):
        return value if value > 0 else int(default)
    text = str(value).strip().upper()
    if text in ("BR", "1"):
        return 1
    if text in ("CS", "15"):
        return 15
    try:
        parsed = int(text)
        return parsed if parsed > 0 else int(default)
    except (TypeError, ValueError):
        return int(default)


# ---------------------------------------------------------------------------
# Low-level packet helpers
# ---------------------------------------------------------------------------

def is_reliable(cmd: int, send_option: int) -> bool:
    if cmd == CMD_ACK or not 1 <= send_option <= 5:
        return False
    return bool((0x13 >> (send_option - 1)) & 1)


def gen_msg_key(cmd: int, send_option: int) -> int:
    if is_reliable(cmd, send_option):
        return random.randrange(MSG_KEY_MIN, MSG_KEY_MID)
    return random.randrange(MSG_KEY_MID, MSG_KEY_MAX)


def encode_packet(cmd: int, send_option: int, order_id: int, flags: int,
                  body: bytes, key: bytes, order) -> bytes:
    reliable = is_reliable(cmd, send_option)
    payload = tea_encrypt(body, key) if flags & FLAG_ENCRYPTED else body
    if UDP_HEAD_AND_ENCRY_SIZE + len(payload) > MTU_LIMIT:
        raise ValueError("payload exceeds MTU guard")
    k = key[0]
    kk = k | (k << 8)
    masked = {
        F_SENDOPTION: send_option ^ k,
        F_CMD: cmd ^ kk,
        F_ORDERID: (order_id or 0) ^ kk,
        F_FLAGS: flags ^ k,
        F_LENGTH: len(payload) ^ kk,
    }
    out = bytearray([gen_msg_key(cmd, send_option), 0])
    crc = 0
    for fid in order:
        if fid == F_ORDERID and not reliable:
            continue
        v = masked[fid]
        if FIELD_SIZE[fid] == 1:
            crc = crc7_byte(crc, v)
            out.append(v)
        else:
            crc = crc7_u16(crc, v)
            out += struct.pack("<H", v)
    out += payload
    out[1] = crc7_buf(crc, payload)
    return bytes(out)


def decode_packet(pkt: bytes, key: bytes, order):
    if len(pkt) < HDR_UNRELIABLE:
        return None
    k = key[0]
    kk = k | (k << 8)
    msg_key, crc = pkt[0], pkt[1]
    if not MSG_KEY_MIN <= msg_key <= MSG_KEY_MAX:
        return None
    if crc7_buf(0, pkt[2:]) != crc:
        return None
    reliable = msg_key < MSG_KEY_MID
    hdr = HDR_RELIABLE if reliable else HDR_UNRELIABLE
    if len(pkt) < hdr:
        return None
    off, f = 2, {F_ORDERID: 0}
    for fid in order:
        if fid == F_ORDERID and not reliable:
            continue
        if FIELD_SIZE[fid] == 1:
            f[fid] = pkt[off] ^ k
        else:
            f[fid] = struct.unpack_from("<H", pkt, off)[0] ^ kk
        off += FIELD_SIZE[fid]
    payload = pkt[hdr:]
    if f[F_FLAGS] & FLAG_ENCRYPTED:
        body = tea_decrypt(payload, key)
        if body is None:
            return None
    else:
        body = payload
    return {
        "MsgKey": msg_key,
        "Cmd": f[F_CMD],
        "OrderID": f.get(F_ORDERID, 0),
        "Flags": f[F_FLAGS],
        "SendOption": f[F_SENDOPTION],
        "Length": f[F_LENGTH],
        "reliable": reliable,
        "body": body,
    }


def parse_udp_mask(mask) -> list:
    """Normalise a BR header field-order mask.

    ``gateway.parse_match_packet`` emits ``mask`` as a **list of ints** (the
    digits of the match-found ``code``), while older account caches may carry
    a digit string.  The previous ``str(mask)`` path raised ValueError on a
    list and silently fell back to ``01234``, so every BR hello used the wrong
    header layout and the match server never replied.  Accept both shapes and
    reject anything that is not a permutation of 0..4.
    """
    text = (mask.decode("ascii", "ignore")
            if isinstance(mask, (bytes, bytearray)) else str(mask))
    try:
        order = [int(c) for c in text if c.isdigit()]
    except (TypeError, ValueError):
        return [0, 1, 2, 3, 4]
    if len(order) != 5 or sorted(order) != [0, 1, 2, 3, 4]:
        return [0, 1, 2, 3, 4]
    return order


def _zig(v: int) -> int:
    return (int(v) << 1) ^ (int(v) >> 63)


def _rd_varint(b: bytes, p: int):
    return read_varint(b, p)


def _zag(v: int) -> int:
    return zigzag_decode(v)


def build_hello_body(account_id: int, suffix: str = "0") -> bytes:
    raw = f"{account_id}_{suffix}".encode("utf-8")
    body = bytearray()
    body += struct.pack("<i", len(raw))
    body += raw
    body += bytes(9)
    return bytes(body)


def parse_hello_res(body: bytes):
    if not body or len(body) < 4:
        return None
    p = 0
    n = struct.unpack_from("<i", body, p)[0]
    p += 4
    if n < 0 or p + n > len(body):
        return None
    session_key = body[p:p + n].decode("utf-8", "replace")
    p += n
    result = {"SessionKey": session_key, "OrderID": 0, "RequiredID": 0, "Addr": ""}
    if p + 4 <= len(body):
        result["OrderID"] = struct.unpack_from("<H", body, p)[0]
        p += 2
        result["RequiredID"] = struct.unpack_from("<H", body, p)[0]
        p += 2
    if p + 4 <= len(body):
        m = struct.unpack_from("<i", body, p)[0]
        p += 4
        if 0 <= m <= len(body) - p:
            result["Addr"] = body[p:p + m].decode("utf-8", "replace")
    return result


def build_ack_body(required_order_id: int, mask: bytes = b"") -> bytes:
    body = bytearray()
    body += struct.pack("<H", int(required_order_id) & 0xFFFF)
    body += mask
    return bytes(body)


def _dg_size(token_len: int, reliable: bool = True) -> int:
    zv = bytearray()
    put_zigvarint(zv, token_len)
    body = len(zv) + token_len
    return (HDR_RELIABLE if reliable else HDR_UNRELIABLE) + (
        1 + 2 + body + 7 + ((8 - ((1 + 2 + body + 7) % 8)) % 8)
    )


def split_token(token: str):
    token = str(token or "")
    raw = int(len(token) * 0.85)
    p1 = raw - (raw % 40)
    while UDP_HEAD_AND_ENCRY_SIZE + _dg_size(p1) > MTU_LIMIT and p1 > 40:
        p1 -= 40
    return token[:p1], token[p1:]


def build_join_prepare_body(token_part1: str) -> bytes:
    body = bytearray()
    put_string(body, token_part1)
    return bytes(body)


def build_join_info_head(account_id: int, game_mode: int = 1, match_mode: int = 1,
                         map_id: int = 1, country: str = "MA",
                         client_version: str = "1.132.12",
                         client_version_code: str = "2019121229",
                         client_url: str = DEFAULT_CLIENT_URL,
                         match_id: int = 0, client_ip: str = "",
                         client_fingerprint: str = "") -> bytes:
    """JoinMatchReqInfo body, field-for-field as in ff_udp.build_join_info_head."""
    room = int(match_id or 0)
    b = bytearray()
    put_varint(b, int(account_id))             # UserID
    put_varint(b, room)                        # RoomID
    b.append(1)                                # RoomType
    b.append(int(game_mode) & 0xFF)            # GameMode
    put_varint(b, room)                        # ServiceRoomID
    b.append(int(map_id) & 0xFF)               # MapID
    b.append(0)                                # IsReconnect
    put_varint(b, 0)                           # CustomRoomIndex
    put_varint(b, 0)                           # GroupIcon
    b.append(0)                                # IsPCClient
    b.append(1)                                # IsEmulator
    b.append(0)                                # IsEmulatorPool
    b.append(1)                                # SystemPlatform
    b.append(2)                                # CPUType
    b.append(3)                                # ChannelType
    b.append(1)                                # EnableFFANTIHACKTick
    b.append(1)                                # ClientLanguage
    put_string(b, country)                     # CountryCode
    put_varint(b, 0)                           # Role
    b.append(1)                                # BuildVariantType
    b.append(2)                                # NewbieChoice
    b.append(0)                                # FactionType
    b.append(1)                                # RankMapCount
    b.append(0)                                # IfHaveMapsBonus
    b.append(0)                                # GSReplayEnabled
    b.append(4)                                # AccountType
    put_string(b, client_version)
    put_string(b, client_version_code)
    put_string(b, client_url)
    b.append(0)                                # NoPowerGun
    b.append(0)                                # Gender
    put_varint(b, 0)                           # FriendCount
    b.append(0)                                # IsCadet
    put_varint(b, 0)                           # DriftBottleOwnerID
    put_string(b, "")                          # DriftBottleOwnerName
    b.append(1)                                # MobileReplayEnabled
    # Workshop block (flattened) -------------------------------------------
    put_string(b, "")
    put_string(b, "")
    b.append(0)
    put_varint(b, 0)
    put_varint(b, 0)
    b.append(0)
    b.append(0)
    b.append(0)
    put_varint(b, 0)
    put_string(b, "")
    put_varint(b, 0)
    b.append(0)
    b.append(1)                                # IsTransferReport
    b.append(0)                                # IsHalfWayJoin
    b.append(0)                                # ShowDamageType
    put_varint(b, 0)
    put_varint(b, 0)
    b.append(0)                                # QuickMsgVocal
    b.append(1)                                # IsBagShow
    put_string(b, "")                          # SamoAIParam
    put_varint(b, 0)                           # MapLayerID
    b.append(0)                                # IsVoiceBeMuted
    b.append(0)                                # IsReconnectWithoutParseToken
    b.append(0)                                # GroupMode
    b.append(int(match_mode) & 0xFF)           # MatchMode
    b.append(0)                                # IsAIChatOpen
    put_varint(b, 0)                           # NEW_0xD8
    b.append(2)                                # NEW_0xE0
    b.append(0)                                # NEW_0xE1
    put_string(b, client_ip or "")
    put_string(b, client_fingerprint or "")
    return bytes(b)


def build_join_post_body(account_id: int, token_part2: str, game_mode: int = 1,
                         match_mode: int = 1, map_id: int = 1, match_id: int = 0,
                         region: str = "ALL", **meta) -> bytes:
    body = bytearray()
    body += build_join_info_head(
        int(account_id), game_mode=game_mode, match_mode=match_mode,
        map_id=map_id, match_id=match_id,
        country=meta.get("country") or region,
        client_version=meta.get("client_version") or "1.132.12",
        client_version_code=meta.get("client_version_code") or "2019121229",
        client_url=meta.get("client_url") or DEFAULT_CLIENT_URL,
        client_ip=meta.get("client_ip", ""),
        client_fingerprint=meta.get("client_fingerprint", ""))
    put_string(body, token_part2)
    return bytes(body)


def build_ping_body(send_tick: int, average_ping: int = 0,
                    ping_a500: int = 0, rudp_resend_rate: int = 0) -> bytes:
    o = bytearray()
    put_zigvarint(o, int(send_tick) & 0xFFFFFFFF)
    put_zigvarint(o, average_ping)
    put_zigvarint(o, ping_a500)
    put_zigvarint(o, rudp_resend_rate)
    return bytes(o)


def build_server_time_ack(tick: int) -> bytes:
    o = bytearray()
    put_varint(o, int(tick) & 0xFFFFFFFF)
    return bytes(o)


def decode_server_time(body: bytes):
    if not body:
        return None
    try:
        tick, p = _rd_varint(body, 0)
        phase = body[p] if p < len(body) else 0
    except (IndexError, ValueError):
        return None
    return tick, phase


def parse_player_join(body: bytes):
    if not body or len(body) < 4:
        return None
    try:
        p = 0
        user_id, p = _rd_varint(body, p)
        _samo, p = _rd_varint(body, p)
        player_id, p = _rd_varint(body, p)
        raw_len, p = _rd_varint(body, p)
        n = _zag(raw_len)
        name = body[p:p + n].decode("utf-8", "replace")
    except (IndexError, ValueError):
        return None
    return user_id, player_id, name


def decode_players_v2(body: bytes) -> dict:
    players = {}
    if not body or len(body) < 4:
        return players
    p = 2
    while p < len(body) - 1:
        try:
            short_id = body[p]; p += 1
            x, p = _rd_varint(body, p)
            y, p = _rd_varint(body, p)
            z, p = _rd_varint(body, p)
            vx, p = _rd_varint(body, p)
            vy, p = _rd_varint(body, p)
            vz, p = _rd_varint(body, p)
            yrot = body[p]; p += 1
            aim_y = body[p]; p += 1
            aim_xz = body[p]; p += 1
            physx_state = body[p]; p += 1
            physx_pose = body[p]; p += 1
            platform, p = _rd_varint(body, p)
            custom = body[p]; p += 1
        except (IndexError, ValueError):
            break
        pos = (_zag(x), _zag(y), _zag(z))
        if not (1 <= short_id <= 64) or any(abs(v) > 4000000 for v in pos):
            break
        players[short_id] = {
            "pos": pos,
            "vel": (_zag(vx), _zag(vy), _zag(vz)),
            "yrot": yrot, "aim_y": aim_y, "aim_xz": aim_xz,
            "physx_state": physx_state, "physx_pose": physx_pose,
            "platform": platform, "custom": custom,
        }
    return players


def decode_safezone(body: bytes):
    if not body or len(body) < 10:
        return None
    try:
        p = 0
        stage = body[p]; p += 1
        ox, p = _rd_varint(body, p)
        oz, p = _rd_varint(body, p)
        outer_radius, p = _rd_varint(body, p)
        ix, p = _rd_varint(body, p)
        iz, p = _rd_varint(body, p)
        inner_radius, p = _rd_varint(body, p)
    except (IndexError, ValueError):
        return None
    return {
        "stage": stage,
        "outer_center": (_zag(ox), _zag(oz)), "outer_radius": outer_radius,
        "inner_center": (_zag(ix), _zag(iz)), "inner_radius": inner_radius,
    }


def get_match_phase(body: bytes):
    if not body or len(body) < 2:
        return None
    try:
        block_len = struct.unpack_from("<H", body, 0)[0]
        p, end = 2, min(2 + block_len, len(body))
        fields = {}
        while p < end:
            fid = body[p]; p += 1
            if p >= end:
                break
            value, p = _rd_varint(body, p)
            fields[fid] = value
    except (IndexError, ValueError, struct.error):
        return None
    value = fields.get(3, 0)
    if value < 0x10000:
        return None
    return ((value >> 16) & 0xFFFF,
            fields.get(2),
            (value >> 32) & 0xFFFFFFFF,
            value & 0xFFFF)


def decode_quick_chat(body: bytes):
    if not body or len(body) < 3:
        return None
    try:
        p = 0
        chat_id, p = _rd_varint(body, p)
        _item, p = _rd_varint(body, p)
        sender, p = _rd_varint(body, p)
    except (IndexError, ValueError):
        return None
    return chat_id, sender & 0xFF, sender, (sender >> 24) & 0xFF


def build_start_rescue_body(target_player_id: int, server_time: int) -> bytes:
    body = bytearray()
    put_varint(body, int(target_player_id))
    put_varint(body, int(server_time))
    return bytes(body)


def build_purchase(item_id: int, quantity: int = 1) -> bytes:
    out = bytearray()
    put_varint(out, 0); put_varint(out, 2)
    put_varint(out, item_id); put_varint(out, quantity)
    return bytes(out)


def build_switch_weapon(player_id: int, unique_id: int) -> bytes:
    out = bytearray()
    put_varint(out, player_id); put_varint(out, unique_id)
    return bytes(out)


def build_start_fire(player_id: int, weapon_unique: int, tick: int,
                     state: int = 1) -> bytes:
    out = bytearray()
    for v in (player_id, weapon_unique, tick, state):
        put_varint(out, v)
    out += bytes(4)
    return bytes(out)


def build_stop_fire(player_id: int, weapon_unique: int, ammo: int, tick: int) -> bytes:
    out = bytearray()
    for v in (player_id, weapon_unique, ammo, tick):
        put_varint(out, v)
    out += bytes(4)
    return bytes(out)


def parse_pickup(body: bytes):
    player_id, pos = read_varint(body, 0)
    unique_id, pos = read_varint(body, pos)
    item_id, pos = read_varint(body, pos)
    return player_id, unique_id, item_id


def _put_float_bits(o: bytearray, f: float) -> None:
    bits = struct.unpack("<I", struct.pack("<f", float(f)))[0]
    put_varint(o, bits)


def build_player_state_upload(player_id: int, pos, rot, tdir, vel, aim_float,
                              physx_state: int = 0, physx_pose: int = 0,
                              platform: int = 0, low_grav: int = 0,
                              ping: int = 0, jump: int = 0, slide: int = 0,
                              custom: int = 0) -> bytes:
    o = bytearray()
    put_varint(o, player_id)
    for v in pos:
        put_zigvarint(o, v)
    for v in rot:
        put_zigvarint(o, v)
    for v in tdir:
        put_zigvarint(o, v)
    for v in vel:
        put_zigvarint(o, v)
    o.append(physx_state & 0xFF)
    o.append(physx_pose & 0xFF)
    for f in aim_float:
        _put_float_bits(o, f)
    put_varint(o, platform)
    o.append(1 if low_grav else 0)
    put_varint(o, ping)
    o.append(jump & 0xFF)
    put_varint(o, slide)
    o.append(custom & 0xFF)
    return bytes(o)


def build_c2s_player_state(player_id: int, pos, rot, tdir, vel, aim_float,
                           server_time: int, **kw) -> bytes:
    o = bytearray()
    o += build_player_state_upload(player_id, pos, rot, tdir, vel, aim_float, **kw)
    put_varint(o, int(server_time) & 0xFFFFFFFF)
    return bytes(o)


def build_position_body(my_player_id: int, old_pos, new_pos, server_time: int,
                        aim_yaw: float = 0.0, speed: int = 500, ping: int = 90,
                        target_yrot=None, target_aim_y=None, target_aim_xz=None,
                        copy_state=None, copy_pose=None) -> bytes:
    """Build the cmd 2001 upload body from an old and a new position."""
    new_pos = (int(new_pos[0]), int(new_pos[1]), int(new_pos[2]))
    old_pos = (int(old_pos[0]), int(old_pos[1]), int(old_pos[2]))
    dx = new_pos[0] - old_pos[0]
    dz = new_pos[2] - old_pos[2]
    dist = math.sqrt(dx * dx + dz * dz)
    if dist >= 1:
        ux, uz = dx / dist, dz / dist
        velocity = (int(ux * speed), 0, int(uz * speed))
        rotation = (int(ux * 100), 0, int(uz * 100))
        tdir = (int(ux * 100), int(uz * 100))
        aim = (ux, 0.0, uz)
        pose = POSE_DASHING
    else:
        velocity = (0, 0, 0)
        if target_aim_xz is not None or target_aim_y is not None:
            fx = float(target_aim_xz or 0)
            fz = float(target_aim_y or 0)
            n = math.sqrt(fx * fx + fz * fz)
            if n > 0:
                fx, fz = fx / n, fz / n
        else:
            fx = fz = 0.0
        if fx == 0.0 and fz == 0.0:
            rad = math.radians(aim_yaw)
            fx, fz = math.sin(rad), math.cos(rad)
        rotation = (int(fx * 100), 0, int(fz * 100))
        tdir = (int(fx * 100), int(fz * 100))
        aim = (fx, 0.0, fz)
        pose = 0
    state = 0
    if copy_state is not None:
        state = copy_state
    if copy_pose is not None and copy_pose != POSE_DASHING:
        pose = copy_pose
    return build_c2s_player_state(
        player_id=my_player_id, pos=new_pos, rot=rotation, tdir=tdir,
        vel=velocity, aim_float=aim, server_time=server_time,
        physx_state=state, physx_pose=pose, ping=ping)


# ---------------------------------------------------------------------------
# State + planner (ported from canonical client / ff_match.py)
# ---------------------------------------------------------------------------

class Snapshot:
    __slots__ = (
        "my_id", "my_short", "my_pos", "target_short", "target_pos",
        "target_vel", "target_seen_at", "target_yrot", "target_aim_y",
        "target_aim_xz", "target_state", "target_pose", "server_tick",
        "tick_local", "tick_rate", "zone_center", "zone_radius", "server_pos",
        "blocked_ticks", "phase", "round_no", "alive", "downed", "rescuing",
        "rescue_started", "joined_at", "plane_phase", "plane_pos",
        "plane_started", "jumped_at",
    )

    def __init__(self, **kw):
        for key in self.__slots__:
            setattr(self, key, kw.get(key))


class MatchState:
    def __init__(self):
        self._lock = threading.Lock()
        self.my_id = None
        self.my_short = None
        self.my_pos = None
        self.roster = {}
        self.target_short = None
        self.target_pos = None
        self.target_vel = (0.0, 0.0)
        self.target_seen_at = None
        self.target_yrot = 0
        self.target_aim_y = 0
        self.target_aim_xz = 0
        self.target_state = 0
        self.target_pose = 0
        self.server_tick = None
        self.tick_local = None
        self.tick_rate = SERVER_TICK_HZ
        self.zone_center = None
        self.zone_radius = 0.0
        self.server_pos = None
        self.blocked_ticks = 0
        self.phase = None
        self.round_no = None
        self.alive = True
        self.downed = {}
        self.rescuing = None
        self.rescue_started = 0.0
        self.joined_at = None
        self.plane_phase = PLANE_PHASE_NONE
        self.plane_pos = None
        self.plane_started = None
        self.jumped_at = None

    def teammates(self):
        with self._lock:
            if self.my_id is None:
                return set()
            team = (self.my_id >> 24) & 0xFF
            return {short for short, (full, _) in self.roster.items()
                    if (full >> 24) & 0xFF == team and short != self.my_short}

    def full_id_of(self, short_id):
        with self._lock:
            entry = self.roster.get(short_id)
            return entry[0] if entry else None

    def name_of(self, short_id):
        with self._lock:
            return self.roster.get(short_id, (0, "?"))[1]

    def mark_down(self, short_id, pos=None):
        with self._lock:
            if pos is not None or short_id not in self.downed:
                self.downed[short_id] = pos

    def clear_down(self, short_id):
        with self._lock:
            self.downed.pop(short_id, None)

    def begin_rescue(self, full_id, now):
        with self._lock:
            if self.rescuing is not None:
                return False
            self.rescuing = full_id
            self.rescue_started = now
            return True

    def end_rescue(self, full_id=None):
        with self._lock:
            if full_id is not None and self.rescuing != full_id:
                return None
            done = self.rescuing
            self.rescuing = None
            self.rescue_started = 0.0
            return done

    def snapshot(self):
        with self._lock:
            return Snapshot(
                my_id=self.my_id, my_short=self.my_short, my_pos=self.my_pos,
                target_short=self.target_short, target_pos=self.target_pos,
                target_vel=self.target_vel, target_seen_at=self.target_seen_at,
                target_yrot=self.target_yrot, target_aim_y=self.target_aim_y,
                target_aim_xz=self.target_aim_xz, target_state=self.target_state,
                target_pose=self.target_pose, server_tick=self.server_tick,
                tick_local=self.tick_local, tick_rate=self.tick_rate,
                zone_center=self.zone_center, zone_radius=self.zone_radius,
                server_pos=self.server_pos, blocked_ticks=self.blocked_ticks,
                phase=self.phase, round_no=self.round_no, alive=self.alive,
                downed=dict(self.downed), rescuing=self.rescuing,
                rescue_started=self.rescue_started, joined_at=self.joined_at,
                plane_phase=self.plane_phase, plane_pos=self.plane_pos,
                plane_started=self.plane_started, jumped_at=self.jumped_at)

    def set_alive(self, alive):
        with self._lock:
            changed = alive != self.alive
            self.alive = alive
            return changed

    def set_phase(self, phase, round_no):
        with self._lock:
            changed = phase != self.phase
            self.phase = phase
            if round_no is not None:
                self.round_no = round_no
            return changed, self.round_no

    def set_zone(self, center, radius):
        with self._lock:
            self.zone_center = center
            self.zone_radius = radius

    def set_identity(self, full_id):
        with self._lock:
            self.my_id = full_id
            self.my_short = full_id & 0xFF
            if self.joined_at is None:
                self.joined_at = time.time()

    def add_player(self, full_id, name):
        with self._lock:
            self.roster[full_id & 0xFF] = (full_id, name)

    def set_my_pos(self, pos):
        with self._lock:
            self.my_pos = (int(pos[0]), int(pos[1]), int(pos[2]))

    def seed_my_pos(self, pos):
        with self._lock:
            pos = (int(pos[0]), int(pos[1]), int(pos[2]))
            self.server_pos = pos
            if self.my_pos is None:
                self.my_pos = pos
                self.blocked_ticks = 0
                return
            dx = pos[0] - self.my_pos[0]
            dz = pos[2] - self.my_pos[2]
            gap = math.sqrt(dx * dx + dz * dz)
            if gap > RESYNC_DIST:
                self.my_pos = pos
                self.blocked_ticks = 0
            elif gap > BLOCK_DIST:
                self.blocked_ticks += 1
                if self.blocked_ticks >= BLOCK_TICKS:
                    self.my_pos = pos
            else:
                self.blocked_ticks = 0

    def set_target(self, short_id):
        with self._lock:
            if self.my_short is not None and short_id == self.my_short:
                return False
            if short_id != self.target_short:
                self.target_pos = None
            self.target_vel = (0.0, 0.0)
            self.target_seen_at = None
            self.target_short = short_id
            return True

    def update_target(self, info, now):
        with self._lock:
            prev_pos, prev_seen = self.target_pos, self.target_seen_at
            self.target_pos = info["pos"]
            self.target_seen_at = now
            if prev_pos is not None and prev_seen is not None:
                dt = now - prev_seen
                if 0.01 < dt < 2.0:
                    vx = (info["pos"][0] - prev_pos[0]) / dt
                    vz = (info["pos"][2] - prev_pos[2]) / dt
                    if abs(vx) < 30000 and abs(vz) < 30000:
                        self.target_vel = (vx, vz)
            self.target_yrot = info.get("yrot", self.target_yrot)
            self.target_aim_y = info.get("aim_y", self.target_aim_y)
            self.target_aim_xz = info.get("aim_xz", self.target_aim_xz)
            self.target_state = info.get("physx_state", self.target_state)
            self.target_pose = info.get("physx_pose", self.target_pose)

    def sync_clock(self, tick, now):
        with self._lock:
            if self.server_tick is not None and self.tick_local is not None:
                dt = now - self.tick_local
                dtick = tick - self.server_tick
                if dt > 0.5 and 0 < dtick < 10000:
                    self.tick_rate = self.tick_rate * 0.7 + (dtick / dt) * 0.3
            self.server_tick = tick
            self.tick_local = now

    def set_plane_phase(self, phase, now=None):
        with self._lock:
            old = self.plane_phase
            self.plane_phase = phase
            if phase == PLANE_PHASE_WAITING and self.plane_started is None:
                self.plane_started = now or time.time()
            elif phase == PLANE_PHASE_PLANE and old != PLANE_PHASE_PLANE:
                self.plane_started = now or time.time()
            elif phase == PLANE_PHASE_JUMP:
                self.jumped_at = now or time.time()
            return old != phase

    def set_plane_pos(self, pos):
        with self._lock:
            pos = (int(pos[0]), int(pos[1]), int(pos[2]))
            self.plane_pos = pos
            self.my_pos = pos


class MovementPlanner:
    """Pure planner: snapshot in, next position out.  No I/O, no clock."""

    def __init__(self, step=STEP_PER_TICK, max_step=STEP_PER_TICK * 1.25,
                 stick_dist=150.0, far_dist=8000.0, lead=0.2,
                 climb_rate=0.35, coast_limit=3.0, auto_zone=True,
                 fixed_step=None, turn_degrees=0.0, move_in_prepare=True,
                 orbit_fraction=0.55, orbit_speed=6.0, dodge=500.0):
        self.step = float(step)
        self.max_step = float(max_step)
        self.stick_dist = float(stick_dist)
        self.far_dist = float(far_dist)
        self.lead = float(lead)
        self.climb_rate = float(climb_rate)
        self.coast_limit = float(coast_limit)
        self.auto_zone = bool(auto_zone)
        self.fixed_step = fixed_step
        self.turn_degrees = float(turn_degrees)
        self.move_in_prepare = bool(move_in_prepare)
        self.orbit_fraction = float(orbit_fraction)
        self.orbit_speed = float(orbit_speed)
        self.dodge = float(dodge)
        self._orbit_angle = 0.0
        self._yaw = 0.0
        self._slide_sign = 1.0
        self._slide_until = 0.0
        self._dodge_tries = 1

    def next_yaw(self):
        if self.turn_degrees:
            self._yaw = (self._yaw + self.turn_degrees) % 360.0
        return self._yaw

    def orbit_point(self, snap, now):
        if snap.zone_center is None or snap.zone_radius <= 0:
            return None
        cx, cz = snap.zone_center[0], snap.zone_center[-1]
        r = snap.zone_radius * self.orbit_fraction
        if r <= 1:
            return None
        stride = float(self.fixed_step) if self.fixed_step else self.step
        max_deg = math.degrees(stride / r) * 0.85
        self._orbit_angle = (self._orbit_angle
                             + min(self.orbit_speed, max_deg)) % 360.0
        rad = math.radians(self._orbit_angle)
        y = snap.my_pos[1] if snap.my_pos else 0
        return (cx + r * math.cos(rad), y, cz + r * math.sin(rad))

    def aim_point(self, snap, now):
        target = None
        if snap.target_pos is not None:
            if snap.target_seen_at is None:
                target = snap.target_pos
            else:
                gap = now - snap.target_seen_at
                if gap <= 0.05 or gap > self.coast_limit:
                    target = snap.target_pos
                else:
                    vx, vz = snap.target_vel
                    target = (snap.target_pos[0] + vx * gap,
                              snap.target_pos[1],
                              snap.target_pos[2] + vz * gap)
        rescue = self.rescue_point(snap)
        if rescue is not None:
            return rescue
        zone = self.zone_point(snap)
        if target is None:
            return zone
        if zone is not None and self.outside_zone(snap, target):
            return zone
        if zone is not None and snap.zone_center is not None:
            cx = snap.zone_center[0]
            cz = snap.zone_center[-1]
            return ((target[0] + cx) * 0.5,
                    target[1] if len(target) > 1 else
                    (snap.my_pos[1] if snap.my_pos else 0),
                    (target[2] + cz) * 0.5)
        return target

    def rescue_point(self, snap):
        if snap.rescuing is not None:
            return snap.my_pos
        if not snap.downed or snap.my_pos is None:
            return None
        best = best_dist = None
        for pos in snap.downed.values():
            if pos is None:
                continue
            dx = pos[0] - snap.my_pos[0]
            dz = pos[2] - snap.my_pos[2]
            dist = math.sqrt(dx * dx + dz * dz)
            if best_dist is None or dist < best_dist:
                best, best_dist = pos, dist
        return best

    def zone_point(self, snap):
        if not self.auto_zone or snap.zone_center is None or snap.zone_radius <= 0:
            return None
        cx, cz = snap.zone_center[0], snap.zone_center[-1]
        y = snap.my_pos[1] if snap.my_pos else 0
        ring = snap.zone_radius * self.orbit_fraction
        if snap.my_pos is not None:
            dx = snap.my_pos[0] - cx
            dz = snap.my_pos[2] - cz
            if math.sqrt(dx * dx + dz * dz) <= ring * 1.15:
                if math.sqrt(dx * dx + dz * dz) > 1:
                    self._orbit_angle = math.degrees(math.atan2(dz, dx))
                orbit = self.orbit_point(snap, 0)
                if orbit is not None:
                    return orbit
        return (cx, y, cz)

    def outside_zone(self, snap, point):
        if snap.zone_center is None or snap.zone_radius <= 0:
            return False
        cx, cz = snap.zone_center[0], snap.zone_center[-1]
        dx = point[0] - cx
        dz = point[2] - cz
        return math.sqrt(dx * dx + dz * dz) > snap.zone_radius * ZONE_DANGER_FRACTION

    def plan(self, snap, now):
        if snap.my_pos is None or snap.my_id is None:
            return None
        my = snap.my_pos
        if snap.phase is None:
            return my, 0.0, False
        moving_phases = (PHASE_FIGHT,)
        if self.move_in_prepare:
            moving_phases = (PHASE_FIGHT, PHASE_PREPARE, 2, 9)
        if snap.phase not in moving_phases:
            return my, 0.0, False
        aim = self.aim_point(snap, now)
        if aim is None:
            return my, 0.0, False
        dx = aim[0] - my[0]
        dz = aim[2] - my[2]
        dist = math.sqrt(dx * dx + dz * dz)
        new_y = int(my[1] + (aim[1] - my[1]) * self.climb_rate)
        if dist > self.far_dist:
            vx, vz = snap.target_vel
            dx += vx * self.lead
            dz += vz * self.lead
            dist = math.sqrt(dx * dx + dz * dz)
        if dist <= self.stick_dist or dist < 1e-6:
            return (my[0], new_y, my[2]), dist, False
        if snap.blocked_ticks >= BLOCK_TICKS:
            if now > self._slide_until:
                self._slide_sign = -self._slide_sign
                self._slide_until = now + SLIDE_HOLD
                self._dodge_tries = min(self._dodge_tries + 1, 6)
            reach = self.dodge * self._dodge_tries
            ux, uz = dx / dist, dz / dist
            px, pz = -uz * self._slide_sign, ux * self._slide_sign
            side = (my[0] + px * reach, new_y, my[2] + pz * reach)
            if snap.zone_center is not None and self.outside_zone(snap, side):
                px, pz = -px, -pz
                self._slide_sign = -self._slide_sign
                side = (my[0] + px * reach, new_y, my[2] + pz * reach)
            return (int(side[0]), new_y, int(side[2])), dist, True
        self._dodge_tries = 1
        step = float(self.fixed_step) if self.fixed_step else (
            self.max_step if dist > self.far_dist else self.step)
        move = step if dist > step else dist
        return (int(my[0] + dx / dist * move), new_y,
                int(my[2] + dz / dist * move)), dist, True

    def server_time(self, snap, now):
        if snap.server_tick is None:
            if snap.joined_at is None:
                return 0
            return int((now - snap.joined_at) * 1000.0) & 0xFFFFFFFF
        ticks = snap.server_tick + (now - snap.tick_local) * snap.tick_rate
        return int(ticks * 1000.0 / snap.tick_rate) & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Session
# ---------------------------------------------------------------------------

class _BRSession:
    def __init__(self, ad: dict, match_info: dict, homor_factory=None, log=None,
                 region: Optional[str] = None, mode: Optional[str] = None):
        self.ad = dict(ad or {})
        self.mi = dict(match_info or {})
        self.log = log
        self.failure_reason: Optional[str] = None
        self.seen_joins: list[tuple[int, int]] = []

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

        self.host = str(self.mi.get("ip") or "")
        self.port = int(self.mi.get("port") or 0)
        self.addr = (self.host, self.port)
        self.account_id = int(self.ad.get("account_id") or self.ad.get("uid") or 0)
        # Team packets carry auth_uid/uid while match join bodies carry the
        # numeric account_id.  Accept either as "us" in a cmd-101 frame.
        self.identity_ids = {
            self.account_id,
            int(self.ad.get("uid") or 0),
            int(self.ad.get("auth_uid") or 0),
        } - {0}
        self.jwt = str(self.mi.get("token") or self.ad.get("token") or "")
        key = self.mi.get("key") or self.ad.get("aes_ak") or b""
        if isinstance(key, str):
            try:
                key = bytes.fromhex(key)
            except Exception:
                key = key.encode()
        self.key = bytes(key)
        self.order = parse_udp_mask(self.mi.get("mask") or self.ad.get("mask"))
        # The account carries the locked squad region; match-info hints never
        # override it.  "IND" replaces the old bare "ALL" fallback.
        self.region = str(
            region or self.ad.get("region") or self.mi.get("region") or "IND"
        ).strip().upper()
        self.match_id = int(self.mi.get("match_id") or 0)
        # The explicit squad mode wins; otherwise honour the numeric mode from
        # the match-found packet (1 = BR, 15 = CS) before any string fallback.
        declared_mode = str(mode or "").strip().upper()
        raw_mode = declared_mode or self.mi.get("mode")
        self.game_mode = int(
            self.mi.get("game_mode")
            if self.mi.get("game_mode") is not None
            else resolve_game_mode(raw_mode, default=1)
        )
        self.map_id = int(self.mi.get("map_id") or 1)
        if self.mi.get("match_mode") is not None:
            self.match_mode = int(self.mi["match_mode"])
        else:
            self.match_mode = config.resolve_match_mode(self.game_mode)
        self.suffix = str(self.ad.get("suffix", "0"))
        self.meta = {
            "country": self.region,
            "client_version": str(
                self.mi.get("client_version") or self.ad.get("client_version")
                or self.ad.get("release_version") or DEFAULT_CLIENT_VERSION
            ),
            "client_version_code": str(
                self.mi.get("client_version_code") or self.ad.get("client_version_code")
                or DEFAULT_CLIENT_VERSION_CODE
            ),
            "client_url": self.ad.get("client_url") or DEFAULT_CLIENT_URL,
            "client_ip": self.ad.get("client_ip", ""),
            "client_fingerprint": self.ad.get("client_fingerprint", ""),
        }
        self._log_handoff()

        self.state = MatchState()
        self.planner = MovementPlanner(
            fixed_step=getattr(config, "Boot_movement_amount", None)
                       or getattr(config, "MOVE_STEP", None),
            turn_degrees=float(getattr(config, "Boot_turn_degrees", 0.0) or 0.0),
            move_in_prepare=bool(getattr(config, "Boot_move_in_prepare", True)),
            orbit_fraction=float(getattr(config, "Boot_orbit_fraction", 0.55) or 0.55),
            orbit_speed=float(getattr(config, "Boot_orbit_speed", 6.0) or 6.0),
            dodge=float(getattr(config, "Boot_dodge_amount", 500.0) or 500.0),
        )

        self.sock: Optional[socket.socket] = None
        self._stop = asyncio.Event()
        self._external_watch = None
        self._receiver_task = None
        self._homor_factory = homor_factory if callable(homor_factory) else None
        self._homor = None
        self._next_homer = 0.0
        self._last_rescue_send = 0.0
        self._last_action = 0.0
        self._ammo = 30
        self._inventory = {}
        self._weapon = None
        self.match_over = False
        self.rank = None
        self.errors = 0
        self.packets_in = 0
        self.decoded_in = 0
        self._udp_debug_seen = 0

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
                f" cmd={decoded.get('Cmd')} order={decoded.get('OrderID')} "
                f"reliable={decoded.get('reliable')} "
                f"mask={''.join(str(c) for c in self.order)}"
            )
        self._log(
            f"[UDP-DBG] BR {direction} n={self._udp_debug_seen} "
            f"len={len(data)} head={bytes(data[:64]).hex()}{meta}",
            "debug",
        )

    def _error(self, msg: str) -> None:
        self.errors += 1
        if self.errors <= 20:
            self._log(f"[BR] {msg}", "warning")

    def _log_handoff(self) -> None:
        """One bracketed audit line for the post-START squad -> match handoff."""
        self._log(
            f"[MATCH] BR handoff server={self.host or '-'}:{self.port or 0} "
            f"game_mode={self.game_mode} map_id={self.map_id} "
            f"match_mode={self.match_mode} region={self.region} "
            f"version={self.meta['client_version']} "
            f"token_source={'match_info' if self.mi.get('token') else 'account'} "
            f"squad={self.ad.get('squad_id') or '-'}",
            "debug",
        )

    def _match_fail(self, reason: str) -> bool:
        """Log a single unambiguous reason and report a bounded failure."""
        self.failure_reason = str(reason)
        self._log(
            f"[MATCH] BR squad={self.ad.get('squad_id') or '-'} "
            f"server={self.host or '-'}:{self.port or 0} "
            f"reason={self.failure_reason}",
            "warning",
        )
        return False

    async def _wait(self, seconds: float) -> bool:
        """Wait up to *seconds*; True when a stop was requested."""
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

    async def _recv(self, timeout: float):
        try:
            loop = asyncio.get_running_loop()
            data, _ = await asyncio.wait_for(
                loop.sock_recvfrom(self.sock, 4096), timeout)
            if data:
                self._udp_debug("IN", data)
            return data
        except (asyncio.TimeoutError, BlockingIOError, OSError):
            return None

    def _send(self, cmd: int, body: bytes, send_option: Optional[int] = None,
              flags: Optional[int] = None, order_id: int = 0) -> bool:
        if self.sock is None:
            return False
        if send_option is None:
            send_option = SENDOPTION_NONE
        if flags is None:
            flags = FLAG_ENCRYPTED
        try:
            pkt = encode_packet(cmd, send_option, order_id, flags,
                                body or b"", self.key, self.order)
            self._udp_debug("OUT", pkt)
            self.sock.sendto(pkt, self.addr)
            return True
        except Exception as exc:
            self._error(f"send cmd {cmd}: {exc!r}")
            return False

    def _send_position(self, my_id, old_pos, new_pos, tick, **kw) -> None:
        body = build_position_body(my_id, old_pos, new_pos, tick, **kw)
        self._send(CMD_PLAYER_STATE_UPLOAD, body,
                   send_option=SENDOPTION_NONE, flags=FLAG_ENCRYPTED)

    def _send_ping(self) -> None:
        body = build_ping_body(int(time.time() * 1000) & 0xFFFFFFFF)
        self._send(CMD_PING, body, send_option=SENDOPTION_NONE, flags=0)

    # -- handshake / join --------------------------------------------------

    async def _handshake(self, timeout: float = 12.0) -> bool:
        hello = build_hello_body(self.account_id, self.suffix)
        deadline = time.time() + timeout
        self._send(CMD_HELLO, hello, send_option=SENDOPTION_HELLO)
        next_resend = time.time() + 0.3
        while time.time() < deadline and not self._stop.is_set():
            data = await self._recv(0.1)
            if data:
                dec = decode_packet(data, self.key, self.order)
                if dec and dec["Cmd"] == CMD_HELLO:
                    res = parse_hello_res(dec["body"]) or {}
                    req = (int(res.get("OrderID", 0)) + 1) & 0xFFFF
                    self._send(CMD_ACK, build_ack_body(req),
                               send_option=SENDOPTION_NONE)
                    return True
            if time.time() >= next_resend:
                self._send(CMD_HELLO, hello, send_option=SENDOPTION_HELLO)
                next_resend = time.time() + 0.3
            else:
                await self._wait(0.03)
        return False

    async def _join(self, timeout: float = 10.0) -> bool:
        part1, part2 = split_token(self.jwt)
        body447 = build_join_prepare_body(part1)
        body448 = build_join_post_body(
            self.account_id, part2, game_mode=self.game_mode,
            map_id=self.map_id, match_mode=self.match_mode,
            match_id=self.match_id, region=self.region, **self.meta)

        self._send(CMD_JOIN_PREPARE, body447,
                   send_option=SENDOPTION_RELIABLE, order_id=0)
        deadline = time.time() + timeout
        next_resend = time.time() + 0.3
        acked = False
        while time.time() < deadline and not acked and not self._stop.is_set():
            data = await self._recv(0.12)
            if data:
                dec = decode_packet(data, self.key, self.order)
                if dec:
                    if dec["Cmd"] == CMD_ACK:
                        acked = True
                        break
                    if dec["reliable"] and dec["Cmd"] != CMD_ACK:
                        req = (dec["OrderID"] + 1) & 0xFFFF
                        self._send(CMD_ACK, build_ack_body(req),
                                   send_option=SENDOPTION_NONE)
            if time.time() >= next_resend:
                self._send(CMD_JOIN_PREPARE, body447,
                           send_option=SENDOPTION_RELIABLE, order_id=0)
                next_resend = time.time() + 0.3
            else:
                await self._wait(0.03)
        if not acked:
            return False
        if await self._wait(0.1):
            return False
        self._send(CMD_JOIN_POST, body448,
                   send_option=SENDOPTION_RELIABLE, order_id=1)
        return True

    async def _wait_for_join(self, timeout: float = 12.0) -> bool:
        deadline = time.time() + timeout
        while time.time() < deadline and not self._stop.is_set():
            if self.state.snapshot().my_id is not None:
                return True
            await self._wait(0.1)
        joined = self.state.snapshot().my_id is not None
        if not joined:
            self._log(
                f"[BR] own join timeout acct={self.account_id} "
                f"ids={sorted(self.identity_ids)} "
                f"joins={len(self.seen_joins)} "
                f"seen={[(uid, hex(pid)) for uid, pid in self.seen_joins[:8]]}",
                "debug",
            )
        return joined

    async def _setup_homer(self) -> None:
        if not self._homor_factory:
            return
        try:
            caster = self._homor_factory(self.host, self.port, self.key)
            if caster is None:
                return
            connect = getattr(caster, "connect", None)
            if callable(connect):
                result = connect()
                if asyncio.iscoroutine(result):
                    await result
            self._homor = caster
            self._log("[BR] Homer caster attached", "debug")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._disable_homer(f"setup: {exc!r}")

    def _disable_homer(self, reason: str = "") -> None:
        self._homor = None
        self._homor_factory = None
        if reason:
            self._log(f"[BR] Homer disabled ({reason})", "debug")

    # -- receive / dispatch ------------------------------------------------

    async def _receiver(self) -> None:
        next_ping = time.time()
        while not self._stop.is_set() and not self.match_over:
            data = await self._recv(0.25)
            now = time.time()
            if now >= next_ping:
                self._send_ping()
                next_ping = now + PING_INTERVAL
            if not data:
                continue
            self.packets_in += 1
            dec = decode_packet(data, self.key, self.order)
            if dec is None:
                continue
            self.decoded_in += 1
            if dec["reliable"]:
                req = (dec["OrderID"] + 1) & 0xFFFF
                self._send(CMD_ACK, build_ack_body(req),
                           send_option=SENDOPTION_NONE)
            self._dispatch(dec["Cmd"], dec["body"], now)

    def _dispatch(self, cmd: int, body: bytes, now: float) -> None:
        handlers = {
            CMD_PLAYER_JOIN: self.on_player_join,
            CMD_MATCH_END: self.on_match_end,
            CMD_DEAD: self.on_down,
            CMD_KNOCK_DOWN: self.on_down,
            CMD_PENDING_REVIVE: self.on_down,
            CMD_KNOCK_REVIVE: self.on_revive_done,
            CMD_START_RESCUE: self.on_rescue_started,
            CMD_STOP_RESCUE: self.on_rescue_stopped,
            CMD_REVIVE: self.on_revive,
            CMD_GRI_SYNC: self.on_gri,
            CMD_SERVER_TIME: self.on_server_time,
            CMD_MY_STATE: self.on_my_state,
            CMD_OTHER_STATES: self.on_other_states,
            CMD_QUICK_CHAT: self.on_quick_chat,
            CMD_SAFE_ZONE: self.on_safe_zone,
            CMD_PICKUP: self.on_pickup,
            CMD_SKILL_STATE: self.on_skill_state,
        }
        handler = handlers.get(cmd)
        if handler is None or body is None:
            return
        try:
            handler(body, now)
        except Exception as exc:
            self._error(f"handler cmd {cmd}: {exc!r}")

    # -- packet handlers ---------------------------------------------------

    def on_player_join(self, body, now):
        info = parse_player_join(body)
        if not info:
            return
        uid, full_id, name = info
        self.seen_joins.append((int(uid), int(full_id)))
        self.state.add_player(full_id, name)
        if uid in self.identity_ids:
            self.state.set_identity(full_id)
            self._log(f"[BR] joined as 0x{full_id:08X}", "debug")

    def on_match_end(self, body, now):
        if self.match_over:
            return
        self.match_over = True
        self.rank = body[1] if len(body) > 1 else 0
        self._log(f"[BR] match end (rank {self.rank})", "info")

    def on_down(self, body, now):
        if not body:
            return
        pid, _ = _rd_varint(body, 0)
        snap = self.state.snapshot()
        if snap.my_id is not None and pid == snap.my_id:
            if self.state.set_alive(False):
                self._log("[BR] we are down", "warning")
            return
        short = pid & 0xFF
        if short in self.state.teammates():
            self.state.mark_down(short)
            self._log(f"[BR] teammate 0x{pid:08X} is down", "debug")

    def on_revive(self, body, now):
        if not body:
            return
        pid, _ = _rd_varint(body, 0)
        snap = self.state.snapshot()
        if snap.my_id is None or pid != snap.my_id:
            return
        if self.state.set_alive(True):
            self._log("[BR] revived", "info")

    def on_revive_done(self, body, now):
        if not body:
            return
        try:
            target_id, _ = _rd_varint(body, 0)
        except (IndexError, ValueError):
            return
        if self.state.end_rescue(target_id) is not None:
            self._log(f"[BR] revived 0x{target_id:08X}", "debug")

    def on_rescue_started(self, body, now):
        if not body:
            return
        success = body[0] != 0
        try:
            _, p = _rd_varint(body, 1)
            target_id, p = _rd_varint(body, p)
            _, p = _rd_varint(body, p)
            _, p = _rd_varint(body, p)
        except (IndexError, ValueError):
            return
        if not success and self.state.end_rescue(target_id) is not None:
            self._log(f"[BR] revive of 0x{target_id:08X} refused", "debug")

    def on_rescue_stopped(self, body, now):
        if not body:
            return
        try:
            _, p = _rd_varint(body, 0)
            target_id, p = _rd_varint(body, p)
        except (IndexError, ValueError):
            return
        self.state.end_rescue(target_id)

    def on_gri(self, body, now):
        parsed = get_match_phase(body)
        if parsed is None:
            return
        phase, round_no, _, _ = parsed
        self.state.set_phase(phase, round_no)

    def on_server_time(self, body, now):
        parsed = decode_server_time(body)
        if parsed is None:
            return
        tick = parsed[0]
        self.state.sync_clock(tick, now)
        self._send(CMD_SERVER_TIME, build_server_time_ack(tick),
                   send_option=SENDOPTION_NONE)

    def on_my_state(self, body, now):
        if len(body) < 4:
            return
        try:
            _, p = _rd_varint(body, 0)
            _, p = _rd_varint(body, p)
            p += 1
            x, p = _rd_varint(body, p)
            y, p = _rd_varint(body, p)
            z, p = _rd_varint(body, p)
        except (IndexError, ValueError):
            return
        snap = self.state.snapshot()
        if snap.plane_phase in (PLANE_PHASE_NONE, PLANE_PHASE_LANDED):
            self.state.seed_my_pos((_zag(x), _zag(y), _zag(z)))

    def on_other_states(self, body, now):
        players = decode_players_v2(body)
        snap = self.state.snapshot()
        mates = self.state.teammates()
        for short, info in players.items():
            if short not in mates:
                continue
            if info.get("physx_pose") == POSE_KNOCKDOWN:
                self.state.mark_down(short, info["pos"])
            elif short in snap.downed:
                self.state.clear_down(short)
        if snap.target_short is None:
            return
        info = players.get(snap.target_short)
        if info is not None:
            self.state.update_target(info, now)

    def on_quick_chat(self, body, now):
        parsed = decode_quick_chat(body)
        if parsed is None:
            return
        chat_id, short_id, _, _ = parsed
        if chat_id in (1, 2):
            self.state.set_target(short_id)

    def on_safe_zone(self, body, now):
        zone = decode_safezone(body)
        if zone is None:
            return
        center = zone.get("inner_center") or zone.get("outer_center")
        radius = zone.get("inner_radius") or zone.get("outer_radius") or 0
        if not center or radius <= 0:
            return
        self.state.set_zone(center, radius * ZONE_RADIUS_SCALE)

    def on_pickup(self, body, now):
        try:
            player_id, unique_id, item_id = parse_pickup(body)
        except (IndexError, ValueError):
            return
        snap = self.state.snapshot()
        if snap.my_id is not None and player_id != snap.my_id:
            return
        if len(self._inventory) < 64:
            self._inventory[unique_id] = item_id
        if item_id <= 200 and self._weapon is None:
            self._weapon = unique_id

    def on_skill_state(self, body, now):
        # Informational only: Homer is driven by the dedicated caster, not by
        # the generic timed skill packet.  Never re-enable cmd 248 here.
        return

    # -- plane / movement --------------------------------------------------

    def _plane_phase_handler(self, snap, now) -> bool:
        """True => movement blocked (still waiting/plane/jump/parachute)."""
        phase = snap.plane_phase
        if phase == PLANE_PHASE_NONE:
            self.state.set_plane_phase(PLANE_PHASE_WAITING, now)
            return True
        if phase == PLANE_PHASE_WAITING:
            if now - (snap.plane_started or now) < 30.0:
                return True
            self.state.set_plane_phase(PLANE_PHASE_PLANE, now)
            return True
        if phase == PLANE_PHASE_PLANE:
            elapsed = now - (snap.plane_started or now)
            duration = 30.0
            tx, tz = (snap.zone_center[0], snap.zone_center[-1]) if snap.zone_center else (0.0, 0.0)
            px = tx - 8000.0 * (duration - elapsed)
            progress = min(elapsed / duration, 1.0)
            py = 36000.0 - 8000.0 * progress
            self.state.set_plane_pos((int(px), int(py), int(tz)))
            if py <= 28000.0:
                self.state.set_plane_phase(PLANE_PHASE_JUMP, now)
            return True
        if phase == PLANE_PHASE_JUMP:
            if now - (snap.jumped_at or now) > 1.5:
                self.state.set_plane_phase(PLANE_PHASE_PARACHUTE, now)
            return True
        if phase == PLANE_PHASE_PARACHUTE:
            px, py, pz = snap.plane_pos or (0, 0, 0)
            tx, tz = (snap.zone_center[0], snap.zone_center[-1]) if snap.zone_center else (0.0, 0.0)
            dx, dz = tx - px, tz - pz
            dist = math.sqrt(dx * dx + dz * dz)
            if dist > 100:
                amount = min(300.0, dist)
                nx, nz = px + dx / dist * amount, pz + dz / dist * amount
            else:
                nx, nz = tx, tz
            ny = py - 200.0
            if ny <= 500.0:
                self.state.set_plane_pos((int(nx), 500, int(nz)))
                self.state.set_plane_phase(PLANE_PHASE_LANDED, now)
                self._log("[BR] landed", "debug")
                return False
            self.state.set_plane_pos((int(nx), int(ny), int(nz)))
            return True
        return False

    def _tend_downed(self, snap, now) -> None:
        if snap.rescuing is not None:
            if now - snap.rescue_started > REVIVE_TIMEOUT:
                abandoned = self.state.end_rescue()
                if abandoned is not None:
                    self._log(f"[BR] revive of 0x{abandoned:08X} timed out", "debug")
            elif now - self._last_rescue_send >= REVIVE_RETRY:
                self._last_rescue_send = now
                self._send(CMD_START_RESCUE,
                           build_start_rescue_body(snap.rescuing,
                                                   self.planner.server_time(snap, now)),
                           send_option=SENDOPTION_RELIABLE)
            return
        if not snap.downed or snap.my_pos is None:
            return
        best, best_dist = None, REVIVE_RANGE
        for short, pos in snap.downed.items():
            if pos is None:
                if best is None:
                    best = short
                continue
            dx = pos[0] - snap.my_pos[0]
            dz = pos[2] - snap.my_pos[2]
            dist = math.sqrt(dx * dx + dz * dz)
            if dist <= best_dist:
                best, best_dist = short, dist
        if best is None:
            return
        full_id = self.state.full_id_of(best)
        if full_id is None or full_id == snap.my_id:
            return
        if not self.state.begin_rescue(full_id, now):
            return
        self._last_rescue_send = now
        self._send(CMD_START_RESCUE,
                   build_start_rescue_body(full_id,
                                           self.planner.server_time(snap, now)),
                   send_option=SENDOPTION_RELIABLE)

    def _act(self, snap, now) -> None:
        """Pickup-driven weapon switch and short fire bursts (no skill spam)."""
        if now - self._last_action < 3.0:
            return
        if snap.my_id is None or not snap.alive:
            return
        self._last_action = now
        if snap.phase == PHASE_PREPARE:
            if self._weapon is not None:
                self._send(CMD_CHANGE_INVENTORY,
                           build_switch_weapon(snap.my_id, self._weapon),
                           send_option=SENDOPTION_RELIABLE)
            return
        if snap.phase == PHASE_FIGHT and self._weapon is not None:
            tick = self.planner.server_time(snap, now)
            self._send(CMD_START_FIRE,
                       build_start_fire(snap.my_id, self._weapon, tick),
                       send_option=SENDOPTION_RELIABLE)
            self._ammo = max(0, self._ammo - 1)
            if self._ammo == 0:
                self._ammo = 30
            self._send(CMD_STOP_FIRE,
                       build_stop_fire(snap.my_id, self._weapon, self._ammo, tick + 6),
                       send_option=SENDOPTION_RELIABLE)

    def _movement_tick(self, now: float) -> None:
        try:
            snap = self.state.snapshot()
            if not snap.alive:
                return
            if self._plane_phase_handler(snap, now):
                if snap.my_pos and snap.my_id:
                    pos = (int(snap.my_pos[0]), int(snap.my_pos[1]), int(snap.my_pos[2]))
                    self._send_position(snap.my_id, pos, pos,
                                        self.planner.server_time(snap, now))
                return
            self._tend_downed(snap, now)
            self._act(snap, now)
            planned = self.planner.plan(snap, now)
            if planned is None:
                return
            new_pos, _, _ = planned
            old_pos = snap.my_pos
            self.state.set_my_pos(new_pos)
            self._send_position(
                snap.my_id, old_pos, new_pos,
                self.planner.server_time(snap, now),
                aim_yaw=self.planner.next_yaw(),
                target_yrot=snap.target_yrot, target_aim_y=snap.target_aim_y,
                target_aim_xz=snap.target_aim_xz,
                copy_state=snap.target_state, copy_pose=snap.target_pose)
            # Intentionally no generic timed cmd 248 packet here: the Homer
            # caster owns that channel, avoiding a double cast.
        except Exception as exc:
            self._error(f"movement tick: {exc!r}")

    # -- result / lifecycle ------------------------------------------------

    async def _claim(self) -> None:
        delay = float(getattr(config, "MATCH_RESULT_DELAY", 6.45) or 6.45)
        await self._wait(min(delay, 2.0))
        if delay > 2.0:
            await self._wait(delay - 2.0)
        self._send(CMD_SHOW_MATCH_RESULT, b"",
                   send_option=SENDOPTION_RELIABLE, order_id=0)
        await self._wait(1.0)

    async def run(self, stop_event: asyncio.Event) -> bool:
        if not self.host or not self.port or len(self.key) < 1:
            return self._match_fail("invalid match address/key")
        self._external_watch = asyncio.create_task(self._watch_external(stop_event))
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 131072)
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 131072)
            except Exception:
                pass
            self.sock.setblocking(False)
            if await self._wait(0):
                return False
            if not await self._handshake():
                return self._match_fail(
                    "hello handshake timed out (match server did not reply)")
            if not await self._join():
                return self._match_fail("no ACK for join-prepare (447)")
            self._receiver_task = asyncio.create_task(self._receiver())
            if not await self._wait_for_join():
                return self._match_fail("no player-join (101) after timeout")
            await self._setup_homer()

            base_interval = 1.0 / max(0.5, float(config.MOVE_TICK_HZ or 10.0))
            move_jitter = max(0.0, float(config.MOVE_TICK_JITTER or 0.0))
            homor_interval = max(0.5, float(config.HOMOR_BR_INTERVAL or 4.0))
            homor_jitter = max(0.0, float(config.HOMOR_JITTER or 0.0))
            self._next_homer = time.time() + homor_interval
            next_move = time.time()

            while not self._stop.is_set() and not self.match_over:
                now = time.time()
                if now >= next_move:
                    self._movement_tick(now)
                    next_move = now + base_interval * (
                        1.0 + random.uniform(-move_jitter, move_jitter))
                if (self._homor is not None and now >= self._next_homer):
                    snap = self.state.snapshot()
                    landed = snap.plane_phase == PLANE_PHASE_LANDED
                    if landed and snap.alive and snap.rescuing is None \
                            and snap.my_pos is not None and snap.my_id is not None:
                        tick = self.planner.server_time(snap, now)
                        ok = await self._homor.cast(tick, *snap.my_pos)
                        if not ok:
                            self._disable_homer("cast failed")
                    self._next_homer = now + homor_interval * (
                        1.0 + random.uniform(-homor_jitter, homor_jitter))
                await self._wait(max(0.01, min(next_move - time.time(), 0.05)))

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
        for task in (self._external_watch, self._receiver_task):
            if task is not None:
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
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


class BRMatch:
    """Play one complete Battle-Royale match."""

    def __init__(self, ad: dict, match_info: dict, homor_factory=None, log=None,
                 region: Optional[str] = None, mode: Optional[str] = None):
        self.ad = ad or {}
        self.match_info = match_info or {}
        self.homor_factory = homor_factory
        self.log = log
        self.region = str(region or "").strip().upper()
        self.mode = str(mode or "BR").strip().upper()

    async def play(self, stop_event: asyncio.Event) -> dict:
        result = {"ok": False, "rank": None, "ended": False, "error": None}
        session = _BRSession(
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
            call_log(self.log, f"[MATCH] BR match error: {exc!r}", "error")
        if not result["ok"] and not result["error"]:
            result["error"] = session.failure_reason or "match server rejected/closed"
        return result


__all__ = ["BRMatch"]


