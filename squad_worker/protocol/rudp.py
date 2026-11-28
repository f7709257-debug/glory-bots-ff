
"""Low-level RUDP framing helpers ported from ``canonical client/ff_udp.py``.

All functions are symmetric, side-effect free (apart from the random message
key generator) and depend only on :mod:`squad_worker.protocol.crypto` and the
region-aware version registry in :mod:`squad_worker.protocol.starconfig`.
"""
from __future__ import annotations

import random
import struct
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:  # package import
    from . import crypto
    from .starconfig import get_client_version, get_client_version_code
except ImportError:  # pragma: no cover - direct-script fallback
    import crypto  # type: ignore
    from starconfig import get_client_version, get_client_version_code  # type: ignore


# ---------------------------------------------------------------------------
# Wire constants
# ---------------------------------------------------------------------------
MTU_LIMIT = 1300
UDP_HEAD_AND_ENCRY_SIZE = 40
MSG_KEY_MIN, MSG_KEY_MID, MSG_KEY_MAX = 90, 100, 110
HDR_UNRELIABLE, HDR_RELIABLE = 8, 10
F_SENDOPTION, F_CMD, F_ORDERID, F_FLAGS, F_LENGTH = 0, 1, 2, 3, 4
FIELD_SIZE = {F_SENDOPTION: 1, F_CMD: 2, F_ORDERID: 2, F_FLAGS: 1, F_LENGTH: 2}

CMD_HELLO = 1
CMD_ACK = 2
CMD_PING = 3
CMD_JOIN_PREPARE = 447
CMD_JOIN_POST = 448

SENDOPTION_NONE = 0
SENDOPTION_HELLO = 1
SENDOPTION_RELIABLE = 2
FLAG_ENCRYPTED = 1
PING_INTERVAL = 4
DEFAULT_DEACTIVE_TIME = 10

CLIENT_URL = (
    "csoversea.stronghold.freefiremobile.com;0.0.0.0;"
    "34.126.76.45;34.87.177.14;34.87.170.230;35.185.183.57"
)

# Raw AES auth datagram constants (captured OB55 layout).
AUTH_AES_KEY = bytes([
    0x19, 0x47, 0xB9, 0x74, 0xD9, 0x73, 0xF3, 0x7F,
    0x42, 0x06, 0x01, 0x38, 0x42, 0x00, 0x10, 0x30,
])
AUTH_AES_IV = bytes([
    0x28, 0x7F, 0xCA, 0x7A, 0xF9, 0x67, 0xF3, 0x7A,
    0x65, 0x02, 0x01, 0x10, 0x40, 0x40, 0x00, 0x30,
])
AUTH_CMD_MIN = 0x65
AUTH_CMD_WRAP = 0x31


# ---------------------------------------------------------------------------
# Varint helpers (zigzag for coordinate fields)
# ---------------------------------------------------------------------------
def _zig(v: int) -> int:
    return (int(v) << 1) ^ (int(v) >> 63)


def _unzig(v: int) -> int:
    return (int(v) >> 1) ^ -(int(v) & 1)


def put_varint(out: bytearray, value: int) -> None:
    value = int(value) & 0xFFFFFFFFFFFFFFFF
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)


def put_zigvarint(out: bytearray, value: int) -> None:
    put_varint(out, _zig(value))


def read_varint(data: bytes, pos: int = 0) -> Tuple[int, int]:
    value = shift = 0
    while pos < len(data):
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
        if shift > 63:
            break
    return value, pos


def put_string(out: bytearray, text: str) -> None:
    raw = str(text).encode("utf-8")
    put_zigvarint(out, len(raw))
    out += raw


# ---------------------------------------------------------------------------
# Reliability / framing
# ---------------------------------------------------------------------------
def is_reliable(cmd: int, send_option: int) -> bool:
    if cmd == CMD_ACK or not 1 <= int(send_option) <= 5:
        return False
    return bool((0x13 >> (int(send_option) - 1)) & 1)


def gen_msg_key(cmd: int, send_option: int) -> int:
    if is_reliable(cmd, send_option):
        return random.randrange(MSG_KEY_MIN, MSG_KEY_MID)
    return random.randrange(MSG_KEY_MID, MSG_KEY_MAX)


def encode_packet(cmd: int, send_option: int, order_id: int, flags: int,
                  body: bytes, key: bytes, order: Sequence[int]) -> bytes:
    """Build one framed, optionally TEA-encrypted UDP datagram."""
    reliable = is_reliable(cmd, send_option)
    payload = crypto.tea_enc(bytes(body), key) if flags & FLAG_ENCRYPTED else bytes(body)
    if UDP_HEAD_AND_ENCRY_SIZE + len(payload) > MTU_LIMIT:
        raise ValueError("payload exceeds MTU guard")
    k = key[0]
    kk = k | (k << 8)
    masked = {
        F_SENDOPTION: send_option ^ k,
        F_CMD: cmd ^ kk,
        F_ORDERID: order_id ^ kk,
        F_FLAGS: flags ^ k,
        F_LENGTH: len(payload) ^ kk,
    }
    out = bytearray([gen_msg_key(cmd, send_option), 0])
    crc = 0
    for fid in order:
        if fid == F_ORDERID and not reliable:
            continue
        value = masked[fid]
        if FIELD_SIZE[fid] == 1:
            crc = crypto.crc7_byte(crc, value)
            out.append(value)
        else:
            crc = crypto.crc7_u16(crc, value)
            out += struct.pack("<H", value)
    out += payload
    out[1] = crypto.crc7_buff(crc, payload)
    return bytes(out)


def decode_packet(pkt: bytes, key: bytes, order: Sequence[int]) -> Optional[Dict[str, Any]]:
    """Decode one UDP datagram. Returns ``None`` on a bad key/CRC/short frame."""
    if len(pkt) < HDR_UNRELIABLE:
        return None
    k = key[0]
    kk = k | (k << 8)
    msg_key, crc = pkt[0], pkt[1]
    if not MSG_KEY_MIN <= msg_key <= MSG_KEY_MAX:
        return None
    if crypto.crc7_buff(0, pkt[2:]) != crc:
        return None
    reliable = msg_key < MSG_KEY_MID
    hdr = HDR_RELIABLE if reliable else HDR_UNRELIABLE
    if len(pkt) < hdr:
        return None
    off = 2
    fields: Dict[int, int] = {F_ORDERID: 0}
    for fid in order:
        if fid == F_ORDERID and not reliable:
            continue
        if FIELD_SIZE[fid] == 1:
            fields[fid] = pkt[off] ^ k
        else:
            fields[fid] = struct.unpack_from("<H", pkt, off)[0] ^ kk
        off += FIELD_SIZE[fid]
    payload = pkt[hdr:]
    if fields[F_FLAGS] & FLAG_ENCRYPTED:
        body = crypto.tea_dec(payload, key)
    else:
        body = payload
    return {
        "MsgKey": msg_key,
        "Cmd": fields[F_CMD],
        "OrderID": fields.get(F_ORDERID, 0),
        "Flags": fields[F_FLAGS],
        "SendOption": fields[F_SENDOPTION],
        "Length": fields[F_LENGTH],
        "reliable": reliable,
        "body": body,
    }


def parse_udp_mask(mask: Any) -> List[int]:
    if isinstance(mask, (list, tuple)):
        order = [int(c) for c in mask]
    else:
        text = str(mask or "")
        if len(text) != 5:
            return [F_SENDOPTION, F_CMD, F_ORDERID, F_FLAGS, F_LENGTH]
        order = [int(c) for c in text]
    if sorted(order) != [0, 1, 2, 3, 4]:
        return [F_SENDOPTION, F_CMD, F_ORDERID, F_FLAGS, F_LENGTH]
    return order


# ---------------------------------------------------------------------------
# HELLO / ACK / token split
# ---------------------------------------------------------------------------
def build_hello_body(account_id: int, suffix: str = "0") -> bytes:
    raw = ("%s_%s" % (account_id, suffix)).encode("utf-8")
    body = bytearray()
    body += struct.pack("<i", len(raw))
    body += raw
    body += bytes(9)
    return bytes(body)


def parse_hello_res(body: Optional[bytes]) -> Optional[Dict[str, Any]]:
    if body is None or len(body) < 4:
        return None
    pos = 0
    size = struct.unpack_from("<i", body, pos)[0]
    pos += 4
    session_key = body[pos:pos + size].decode("utf-8", "replace")
    pos += size
    if pos + 4 > len(body):
        return {"SessionKey": session_key}
    order_id = struct.unpack_from("<H", body, pos)[0]
    pos += 2
    required_id = struct.unpack_from("<H", body, pos)[0]
    pos += 2
    addr = ""
    if pos + 4 <= len(body):
        size = struct.unpack_from("<i", body, pos)[0]
        pos += 4
        addr = body[pos:pos + size].decode("utf-8", "replace")
    return {
        "SessionKey": session_key,
        "OrderID": order_id,
        "RequiredID": required_id,
        "Addr": addr,
    }


def build_ack_body(required_order_id: int, mask: bytes = b"") -> bytes:
    body = bytearray()
    body += struct.pack("<H", required_order_id & 0xFFFF)
    body += mask
    return bytes(body)


def _dg_size(token_len: int, reliable: bool = True) -> int:
    zig = bytearray()
    put_zigvarint(zig, token_len)
    size = len(zig) + token_len
    return (HDR_RELIABLE if reliable else HDR_UNRELIABLE) + crypto.tea_encrypt_len(size)


def split_token(token: str) -> Tuple[str, str]:
    raw = int(len(token) * 0.85)
    first = raw - (raw % 40)
    while UDP_HEAD_AND_ENCRY_SIZE + _dg_size(first) > MTU_LIMIT and first > 40:
        first -= 40
    return token[:first], token[first:]


def build_join_prepare_body(token_part1: str) -> bytes:
    body = bytearray()
    put_string(body, token_part1)
    return bytes(body)


# ---------------------------------------------------------------------------
# JoinMatchReqInfo (Cmd 448 body) - order and widths must match the client
# ---------------------------------------------------------------------------
def live_client_version(region: Optional[str] = None) -> str:
    return get_client_version(region)


def live_client_version_code(region: Optional[str] = None) -> str:
    return get_client_version_code(region)


def build_join_info_head(account_id: int, game_mode: int = 15, match_mode: int = 1,
                         map_id: int = 1, country: Optional[str] = None,
                         client_version: Optional[str] = None,
                         client_version_code: Optional[str] = None,
                         client_url: Optional[str] = None, room_id: int = 0,
                         match_id: int = 0, drift_bottle_owner_id: int = 0,
                         drift_bottle_owner_name: str = "",
                         enable_antihack_tick: int = 1, friend_count: int = 0,
                         client_ip: str = "", client_fingerprint: str = "",
                         session_tag: int = 0, is_emulator: int = 1,
                         region: Optional[str] = None) -> bytes:
    region = str(region or "IND").upper()
    country = country or "MA"
    client_version = client_version or live_client_version(region)
    client_version_code = client_version_code or live_client_version_code(region)
    client_url = client_url or CLIENT_URL

    room = int(match_id or room_id)
    b = bytearray()
    put_varint(b, int(account_id))                  # UserID
    put_varint(b, room)                             # RoomID
    b.append(1)                                     # RoomType
    b.append(int(game_mode) & 0xFF)                 # GameMode
    put_varint(b, room)                             # ServiceRoomID
    b.append(int(map_id) & 0xFF)                    # MapID
    b.append(0)                                     # IsReconnect
    put_varint(b, 0)                                # CustomRoomIndex
    put_varint(b, 0)                                # GroupIcon
    b.append(0)                                     # IsPCClient
    b.append(int(is_emulator) & 0xFF)               # IsEmulator
    b.append(0)                                     # IsEmulatorPool
    b.append(1)                                     # SystemPlatform
    b.append(2)                                     # CPUType
    b.append(3)                                     # ChannelType
    b.append(int(enable_antihack_tick) & 0xFF)      # EnableFFANTIHACKTick
    b.append(1)                                     # ClientLanguage
    put_string(b, country)                          # CountryCode
    put_varint(b, 0)                                # Role
    b.append(1)                                     # BuildVariantType
    b.append(2)                                     # NewbieChoice
    b.append(0)                                     # FactionType
    b.append(1)                                     # RankMapCount
    b.append(0)                                     # IfHaveMapsBonus
    b.append(0)                                     # GSReplayEnabled
    b.append(4)                                     # AccountType
    put_string(b, client_version)
    put_string(b, client_version_code)
    put_string(b, client_url)
    b.append(0)                                     # NoPowerGun
    b.append(0)                                     # Gender
    put_varint(b, int(friend_count))
    b.append(0)                                     # IsCadet
    put_varint(b, int(drift_bottle_owner_id))
    put_string(b, drift_bottle_owner_name or "")
    b.append(1)                                     # MobileReplayEnabled
    # flattened Workshop block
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
    b.append(0)                                     # IsSpecialPool
    b.append(1)                                     # IsTransferReport
    b.append(0)                                     # IsHalfWayJoin
    b.append(0)                                     # ShowDamageType
    put_varint(b, 0)
    put_varint(b, 0)
    b.append(0)
    b.append(1)                                     # IsBagShow
    put_string(b, "")                               # SamoAIParam
    put_varint(b, 0)                                # MapLayerID
    b.append(0)
    b.append(0)
    b.append(0)                                     # GroupMode
    b.append(int(match_mode) & 0xFF)                # MatchMode
    b.append(0)                                     # IsAIChatOpen
    put_varint(b, int(session_tag))
    b.append(2)
    b.append(0)
    put_string(b, client_ip or "")
    put_string(b, client_fingerprint or "")
    return bytes(b)


def build_join_post_body(account_id: int, token_part2: str, game_mode: int = 15,
                         match_mode: int = 1, map_id: int = 1, room_id: int = 0,
                         match_id: int = 0, country: Optional[str] = None,
                         client_version: Optional[str] = None,
                         client_version_code: Optional[str] = None,
                         client_url: Optional[str] = None,
                         drift_bottle_owner_id: int = 0,
                         drift_bottle_owner_name: str = "",
                         enable_antihack_tick: int = 1, friend_count: int = 0,
                         client_ip: str = "", client_fingerprint: str = "",
                         session_tag: int = 0, is_emulator: int = 1,
                         region: Optional[str] = None) -> bytes:
    body = bytearray()
    body += build_join_info_head(
        account_id, game_mode=game_mode, match_mode=match_mode, map_id=map_id,
        room_id=room_id, match_id=match_id, country=country,
        client_version=client_version, client_version_code=client_version_code,
        client_url=client_url, drift_bottle_owner_id=drift_bottle_owner_id,
        drift_bottle_owner_name=drift_bottle_owner_name,
        enable_antihack_tick=enable_antihack_tick, friend_count=friend_count,
        client_ip=client_ip, client_fingerprint=client_fingerprint,
        session_tag=session_tag, is_emulator=is_emulator, region=region,
    )
    put_string(body, token_part2)
    return bytes(body)


# ---------------------------------------------------------------------------
# Misc packet bodies useful to the match engines
# ---------------------------------------------------------------------------
def build_ping_body(send_tick: int, average_ping: int = 0, ping_a500: int = 0,
                    rudp_resend_rate: int = 0) -> bytes:
    out = bytearray()
    put_zigvarint(out, int(send_tick) & 0xFFFFFFFF)
    put_zigvarint(out, average_ping)
    put_zigvarint(out, ping_a500)
    put_zigvarint(out, rudp_resend_rate)
    return bytes(out)


def build_start_rescue_body(target_player_id: int, server_time: int) -> bytes:
    body = bytearray()
    put_varint(body, int(target_player_id))
    put_varint(body, int(server_time))
    return bytes(body)


def build_stop_rescue_body(target_player_id: int) -> bytes:
    body = bytearray()
    put_varint(body, int(target_player_id))
    return bytes(body)


# ---------------------------------------------------------------------------
# Player state helpers
# ---------------------------------------------------------------------------
def _read_vec3(body: bytes, pos: int) -> Tuple[Tuple[int, int, int], int]:
    values = []
    for _ in range(3):
        raw, pos = read_varint(body, pos)
        values.append(_unzig(raw))
    return tuple(values), pos  # type: ignore[return-value]


def decode_player_state(body: bytes) -> Optional[Dict[str, Any]]:
    try:
        pos = 0
        raw, pos = read_varint(body, pos)
        match_time = _unzig(raw)
        raw, pos = read_varint(body, pos)
        count = _unzig(raw)
        players = []
        for _ in range(count):
            pid = body[pos]
            pos += 1
            ppos, pos = _read_vec3(body, pos)
            rot, pos = _read_vec3(body, pos)
            tdir_x, pos = read_varint(body, pos)
            tdir_z, pos = read_varint(body, pos)
            vel, pos = _read_vec3(body, pos)
            physx_state = body[pos]
            pos += 1
            physx_pose = body[pos]
            pos += 1
            aim, pos = _read_vec3(body, pos)
            platform, pos = read_varint(body, pos)
            custom = body[pos] if pos < len(body) else 0
            pos += 1
            players.append({
                "pid": pid, "pos": ppos, "rot": rot,
                "tdir": (_unzig(tdir_x), _unzig(tdir_z)),
                "vel": vel, "physx_state": physx_state, "physx_pose": physx_pose,
                "aim": aim, "platform": platform, "custom": custom,
            })
        self_replay = body[pos] if pos < len(body) else 0
        pos += 1
        tick, pos = read_varint(body, pos) if pos < len(body) else (0, pos)
        return {
            "match_time": match_time, "count": count, "players": players,
            "self_replay": self_replay, "tick": tick,
        }
    except (IndexError, ValueError, struct.error):
        return None


def _put_float_bits(out: bytearray, value: float) -> None:
    bits = struct.unpack("<I", struct.pack("<f", float(value)))[0]
    put_varint(out, bits)


def build_player_state_upload(player_id: int, pos, rot, tdir, vel, aim_float,
                              physx_state: int = 0, physx_pose: int = 0,
                              platform: int = 0, low_grav: int = 0,
                              ping: int = 0, jump: int = 0, slide: int = 0,
                              custom: int = 0) -> bytes:
    o = bytearray()
    put_varint(o, int(player_id))
    for vec in (pos, rot, vel):
        put_zigvarint(o, vec[0])
        put_zigvarint(o, vec[1])
        put_zigvarint(o, vec[2])
    put_zigvarint(o, tdir[0])
    put_zigvarint(o, tdir[1])
    o.append(physx_state & 0xFF)
    o.append(physx_pose & 0xFF)
    for value in aim_float:
        _put_float_bits(o, value)
    put_varint(o, platform)
    o.append(1 if low_grav else 0)
    put_varint(o, ping)
    o.append(jump & 0xFF)
    put_varint(o, slide)
    o.append(custom & 0xFF)
    return bytes(o)


def build_c2s_player_state(player_id: int, pos, rot, tdir, vel, aim_float,
                           server_time: int, **kwargs) -> bytes:
    body = bytearray(build_player_state_upload(
        player_id, pos, rot, tdir, vel, aim_float, **kwargs
    ))
    put_varint(body, int(server_time) & 0xFFFFFFFF)
    return bytes(body)


def extract_my_player_id(body: Optional[bytes], account_id: int) -> Optional[int]:
    if not body or len(body) < 3:
        return None
    try:
        pos = 0
        user_id, pos = read_varint(body, pos)
        _, pos = read_varint(body, pos)
        player_id, pos = read_varint(body, pos)
    except (IndexError, ValueError):
        return None
    return player_id if user_id == int(account_id) else None


def parse_player_join(body: Optional[bytes]) -> Optional[Tuple[int, int, str]]:
    if not body or len(body) < 4:
        return None
    try:
        pos = 0
        user_id, pos = read_varint(body, pos)
        _, pos = read_varint(body, pos)
        player_id, pos = read_varint(body, pos)
        raw_len, pos = read_varint(body, pos)
        name = body[pos:pos + _unzig(raw_len)].decode("utf-8", "replace")
    except (IndexError, ValueError):
        return None
    return user_id, player_id, name


# ---------------------------------------------------------------------------
# Raw AES auth datagram (sent before the TEA HELLO when enabled)
# ---------------------------------------------------------------------------
def auth_cmd_has_identity(cmd: int) -> bool:
    return ((int(cmd) - AUTH_CMD_MIN) & 0xFF) <= AUTH_CMD_WRAP


def auth_aes_encrypt(data: bytes, key: Optional[bytes] = None,
                     iv: Optional[bytes] = None) -> bytes:
    return crypto.aes_encrypt(bytes(data), key or AUTH_AES_KEY, iv or AUTH_AES_IV)


def auth_aes_decrypt(data: bytes, key: Optional[bytes] = None,
                     iv: Optional[bytes] = None) -> bytes:
    return crypto.aes_decrypt(bytes(data), key or AUTH_AES_KEY, iv or AUTH_AES_IV)


def serialize_auth_packet(cmd: int, region: int, data: bytes, account_id: int,
                          kts: int, server_addr: Optional[str] = None,
                          server_port: int = 0, need_watermark: bool = False,
                          watermark_enabled: bool = False,
                          watermark_key: Any = None) -> bytes:
    out = bytearray()
    out.append(int(cmd) & 0xFF)
    out.append(int(region) & 0xFF)
    if auth_cmd_has_identity(cmd):
        out += struct.pack(">Q", int(account_id) & 0xFFFFFFFFFFFFFFFF)
        out += struct.pack(">I", int(kts) & 0xFFFFFFFF)
        if need_watermark and watermark_enabled:
            out += struct.pack(">I", 0)
    if data:
        out += struct.pack(">i", len(data))
        out += bytes(data)
    return bytes(out)


def build_auth_packet(token: str, account_id: int, server_addr: str,
                      server_port: int, cmd: int = 0x65, region: int = 0x19,
                      kts: Optional[int] = None) -> bytes:
    payload = token if isinstance(token, (bytes, bytearray)) else str(token).encode("utf-8")
    return serialize_auth_packet(
        cmd, region, auth_aes_encrypt(payload), account_id,
        int(kts if kts is not None else time.time()),
        server_addr=server_addr, server_port=server_port,
    )

