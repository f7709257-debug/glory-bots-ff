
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


## FILE: `squad_worker/match_common.py`

"""Self-contained wire helpers shared by the BR / CS match engines and Homer.

The game protocol uses an OICQ-style TEA block cipher (16 rounds, CBC with the
previous plaintext *and* previous ciphertext chained), a 7-bit CRC and
LEB128 / zigzag varints.  These helpers are byte-for-byte compatible with the
reference implementations under ``canonical BR client`` and
``canonical CS client half fixed``.

Nothing in this module performs I/O or imports anything outside the standard
library, so every match module stays importable without a network.
"""
from __future__ import annotations

import struct
from typing import Iterable, Optional

_DELTA = 0x9E3779B9
_ROUNDS = 16
_M32 = 0xFFFFFFFF
_SALT_LEN = 2
_ZERO_LEN = 7
_FIELD_SIZES = {0: 1, 1: 2, 2: 2, 3: 1, 4: 2}


# ---------------------------------------------------------------------------
# TEA (OICQ variant)
# ---------------------------------------------------------------------------

def _tea_enc_block(blk: bytes, k) -> bytes:
    y, z = struct.unpack("<2I", blk)
    s = 0
    for _ in range(_ROUNDS):
        s = (s + _DELTA) & _M32
        y = (y + ((((z << 4) & _M32) + k[0]) ^ (z + s) ^ ((z >> 5) + k[1]))) & _M32
        z = (z + ((((y << 4) & _M32) + k[2]) ^ (y + s) ^ ((y >> 5) + k[3]))) & _M32
    return struct.pack("<2I", y, z)


def _tea_dec_block(blk: bytes, k) -> bytes:
    y, z = struct.unpack("<2I", blk)
    s = (_DELTA << 4) & _M32
    for _ in range(_ROUNDS):
        z = (z - ((((y << 4) & _M32) + k[2]) ^ (y + s) ^ ((y >> 5) + k[3]))) & _M32
        y = (y - ((((z << 4) & _M32) + k[0]) ^ (z + s) ^ ((z >> 5) + k[1]))) & _M32
        s = (s - _DELTA) & _M32
    return struct.pack("<2I", y, z)


def _words(key: bytes):
    return list(struct.unpack("<4I", bytes(key)[:16]))


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _oicq_pad(payload: bytes) -> bytes:
    """[pad_len][0][0][pad bytes][payload][7 zero bytes]."""
    pad_len = (8 - (len(payload) + _SALT_LEN + _ZERO_LEN + 1) % 8) % 8
    return bytes([pad_len, 0, 0]) + bytes(pad_len) + bytes(payload) + bytes(_ZERO_LEN)


def tea_encrypt(data: bytes, key: bytes) -> bytes:
    """Encrypt *data* with the OICQ-style TEA used by every game channel."""
    if not key or len(key) < 16:
        raise ValueError("tea_encrypt requires a 16-byte key")
    k = _words(key)
    plain = _oicq_pad(bytes(data))
    out = bytearray(len(plain))
    iv_p = iv_c = bytes(8)
    for off in range(0, len(plain), 8):
        blk = _xor(plain[off:off + 8], iv_c)
        out[off:off + 8] = _xor(_tea_enc_block(blk, k), iv_p)
        iv_p, iv_c = blk, bytes(out[off:off + 8])
    return bytes(out)


def tea_decrypt(buf: bytes, key: bytes) -> Optional[bytes]:
    """Reverse :func:`tea_encrypt`; ``None`` on a bad CRC/pad/length."""
    if not key or len(key) < 16 or len(buf) < 16 or len(buf) % 8:
        return None
    k = _words(key)
    pad = _tea_dec_block(buf[0:8], k)[0] & 7
    out_len = len(buf) - pad - 1 - _SALT_LEN - _ZERO_LEN
    if out_len < 0:
        return None
    plain = bytearray(len(buf))
    iv_p = iv_c = bytes(8)
    for off in range(0, len(buf), 8):
        c = buf[off:off + 8]
        blk = _tea_dec_block(_xor(c, iv_p), k)
        plain[off:off + 8] = _xor(blk, iv_c)
        iv_p, iv_c = blk, c
    at = 1 + pad + _SALT_LEN
    if bytes(plain[at + out_len:]) != bytes(_ZERO_LEN):
        return None
    return bytes(plain[at:at + out_len])


# ---------------------------------------------------------------------------
# CRC-7
# ---------------------------------------------------------------------------

def _build_crc7_table():
    table = []
    for b in range(256):
        c = 0
        for i in range(8):
            top = ((c >> 6) & 1) ^ ((b >> (7 - i)) & 1)
            c = (c << 1) & 0x7F
            if top:
                c ^= 0x09
        table.append(c)
    return table


_CRC7 = _build_crc7_table()


def crc7_byte(crc: int, b: int) -> int:
    return _CRC7[((crc << 1) ^ b) & 0xFF]


def crc7_u16(crc: int, v: int) -> int:
    return crc7_byte(crc7_byte(crc, v & 0xFF), (v >> 8) & 0xFF)


def crc7_buf(crc: int, data: bytes) -> int:
    for b in data:
        crc = _CRC7[((crc << 1) ^ b) & 0xFF]
    return crc


# ---------------------------------------------------------------------------
# Varints / zigzag
# ---------------------------------------------------------------------------

def uleb_encode(n: int) -> bytes:
    n &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def zigzag_encode(n: int) -> bytes:
    n = int(n)
    return uleb_encode((n << 1) ^ (n >> 63))


def zigzag_decode(n: int) -> int:
    return (n >> 1) ^ -(n & 1)


def read_varint(data: bytes, p: int):
    v = i = 0
    while True:
        c = data[p + i]
        v |= (c & 0x7F) << (7 * i)
        i += 1
        if not c & 0x80:
            return v, p + i


def put_varint(out: bytearray, v: int) -> None:
    v = int(v)
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)


def put_zigvarint(out: bytearray, v: int) -> None:
    put_varint(out, (int(v) << 1) ^ (int(v) >> 63))


def put_string(out: bytearray, s: str) -> None:
    raw = str(s).encode("utf-8")
    put_zigvarint(out, len(raw))
    out += raw


# ---------------------------------------------------------------------------
# Shared header encoder
# ---------------------------------------------------------------------------

def encode_header(layout: Iterable[int], so: int, cmd: int, oid: Optional[int],
                  flags: int, length: int, k: int, v80: int) -> bytes:
    """Mask one header using a field-order layout and the key-derived bytes."""
    values = {0: so, 1: cmd, 2: oid if oid is not None else 0,
              3: flags, 4: length}
    out = bytearray()
    for code in layout:
        code = int(code)
        val = int(values.get(code, 0) or 0)
        if _FIELD_SIZES.get(code, 1) == 1:
            out.append((val & 0xFF) ^ k)
        else:
            v = ((val & 0xFFFF) ^ v80) & 0xFFFF
            out += struct.pack("<H", v)
    return bytes(out)


def parse_layout(mask) -> list:
    """Accept a digit string or a sequence of field ids."""
    if isinstance(mask, str):
        return [int(c) for c in mask.strip() if c.isdigit()]
    return [int(c) for c in mask]


def layouts_from_mask(mask) -> tuple:
    """Return (full_layout, non-RUDP layout) for a CS-style mask."""
    ru = parse_layout(mask)
    nr = [c for c in ru if c != 2]
    return ru, nr


# ---------------------------------------------------------------------------
# Small logging adapter (log may be a plain callable or (level, message))
# ---------------------------------------------------------------------------

def call_log(log, message: str, level: str = "info") -> None:
    """Best-effort logging that tolerates the common logger signatures."""
    if not callable(log):
        return
    attempts = (
        lambda: log(message, level),
        lambda: log(level, message),
        lambda: log(message),
    )
    for attempt in attempts:
        try:
            attempt()
            return
        except TypeError:
            continue
        except Exception:
            return

## FILE: `squad_worker/match_cs.py`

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

