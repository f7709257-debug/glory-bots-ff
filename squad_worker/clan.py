
"""Clan join and guild-info helpers for squad workers.

The request shapes are the ones used by ``canonical client/app.py`` and
``canonical CS client``: a small protobuf request encrypted with the
game AES key, posted to the region client host with the account's real JWT.

Guild-info replies are parsed with ``guild_info_pb.parse_and_normalize`` when
that helper is available and with a self-contained infoClan decoder otherwise.
The member activity fields are mapped according to infoClan.proto:
field 10 = weeklyActivity and field 11 = totalActivity (the old generator had
those two swapped).
"""
from __future__ import annotations

import asyncio
import base64
import importlib
import json
import os
import ssl
import time
from typing import Any, Optional

import aiohttp

from . import config


# --- protocol constants (mirror protocol/crypto.py; not account credentials) ---
try:  # pragma: no cover - depends on parallel agent's module being present
    from .protocol import crypto as _crypto
except Exception:  # pragma: no cover
    _crypto = None

AES_KEY = getattr(
    _crypto,
    "AES_KEY",
    bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56]),
)
AES_IV = getattr(
    _crypto,
    "AES_IV",
    bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37]),
)

REGION_CLIENT_URL = {
    "BD": "https://clientbp.ppmainecoonghj.com",
    "IND": "https://client.ind.freefiremobile.com",
    "ID": "https://clientbp.ggpolarbear.com",
    "ME": "https://clientbp.ggpolarbear.com",
    "PK": "https://clientbp.ggpolarbear.com",
    "VN": "https://clientbp.ggpolarbear.com",
    "TH": "https://clientbp.ggpolarbear.com",
    "TW": "https://clientbp.ggpolarbear.com",
    "RU": "https://clientbp.ggpolarbear.com",
    "SG": "https://clientbp.ggpolarbear.com",
    "SAC": "https://client.us.freefiremobile.com",
    "BR": "https://client.us.freefiremobile.com",
    "US": "https://client.us.freefiremobile.com",
    "NA": "https://client.us.freefiremobile.com",
}

GUILD_INFO_PATHS = ("/GetClanInfoByClanID", "/GetClanMainPageInfo")
GUILD_INFO_CACHE_TTL = 120.0
GUILD_INFO_FAIL_TTL = 300.0
RESPONSE_OFFSETS = (0, 64, 48, 32, 80, 16, 128, 8, 96, 112, 144)

_JOINED: set[str] = set()
_CACHE: dict[str, dict] = {}
_CACHE_TIME = 0.0
_FETCH_LOCKS: dict[str, asyncio.Lock] = {}
_FAILURES: dict[str, float] = {}


def _log(log: Any, message: str, level: str = "info") -> None:
    if log is None:
        return
    try:
        try:
            log(message, level)
        except TypeError:
            log(message)
    except Exception:
        pass


def _optional_module(*names: str):
    for name in names:
        try:
            return importlib.import_module(name)
        except Exception:
            continue
    return None


# ------------------------------------------------------------------- protobuf
def _varint(value: int) -> bytes:
    value &= 0xFFFFFFFFFFFFFFFF
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            byte |= 0x80
        out.append(byte)
        if not value:
            return bytes(out)


def _field_varint(number: int, value: int) -> bytes:
    return _varint((number << 3) | 0) + _varint(int(value))


def _read_varint(data: bytes, offset: int) -> tuple[Optional[int], int]:
    result = 0
    shift = 0
    while offset < len(data):
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, offset
        shift += 7
    return None, offset


def _decode_fields(data: bytes) -> dict[int, list[Any]]:
    """Minimal length-delimited protobuf decoder used as infoClan fallback."""
    fields: dict[int, list[Any]] = {}
    offset = 0
    size = len(data)
    while offset < size:
        key, offset = _read_varint(data, offset)
        if key is None:
            break
        number, wire = key >> 3, key & 0x07
        if not number:
            break
        if wire == 0:
            value, offset = _read_varint(data, offset)
            if value is None:
                break
            fields.setdefault(number, []).append(value)
        elif wire == 2:
            length, offset = _read_varint(data, offset)
            if length is None or length < 0 or offset + length > size:
                break
            fields.setdefault(number, []).append(bytes(data[offset : offset + length]))
            offset += length
        elif wire == 1:
            offset += 8
        elif wire == 5:
            offset += 4
        else:  # groups and malformed wire types are not used by infoClan
            break
    return fields


def _first(fields: dict[int, list[Any]], number: int, default: Any = None) -> Any:
    fields = fields or {}
    values = fields.get(number)
    if values is None:
        # Synthetic / normalized callers use numeric string keys.
        values = fields.get(str(number))
    return values[0] if values else default


def _nested(value: Any) -> dict[int, list[Any]]:
    if isinstance(value, dict):
        return value
    if isinstance(value, (bytes, bytearray)):
        return _decode_fields(bytes(value))
    return {}


def _int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except Exception:
        return int(default)


def _text(value: Any) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value) if value is not None else ""


def _encrypt(payload: bytes) -> bytes:
    """AES-CBC encrypt exactly as canonical client does."""
    try:
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import pad

        return AES.new(AES_KEY, AES.MODE_CBC, AES_IV).encrypt(
            pad(bytes(payload), AES.block_size)
        )
    except Exception:
        if _crypto is not None and hasattr(_crypto, "encrypt_aes"):
            result = _crypto.encrypt_aes(bytes(payload))
            if isinstance(result, str):
                return bytes.fromhex(result)
            return bytes(result)
        raise


def _request_bytes(clan_id: str, with_garena: bool) -> Optional[bytes]:
    """Serialize reqClan/GuildReq; manual bytes match the generated pb2 wire."""
    gid = _int(clan_id, 0)
    if with_garena:  # GuildReq: guildId=1 (int64), garena=2 (int32)
        module = _optional_module(
            "squad_worker.protocol.pb.infoClan_pb2",
            "squad_worker.protocol.infoClan_pb2",
            "infoClan_pb2",
        )
        if module is not None:
            try:
                message = module.GuildReq()
                message.guildId = gid
                message.garena = 1
                return message.SerializeToString()
            except Exception:
                pass
        return _field_varint(1, gid) + _field_varint(2, 1)

    # reqClan.proto: MyMessage.field_1 = 1 (int64)
    module = _optional_module(
        "squad_worker.protocol.pb.reqClan_pb2",
        "squad_worker.protocol.reqClan_pb2",
        "reqClan_pb2",
    )
    if module is not None:
        try:
            message = module.MyMessage()
            message.field_1 = gid
            return message.SerializeToString()
        except Exception:
            pass
    return _field_varint(1, gid)


def _region_from_jwt(jwt_token: str) -> str:
    try:
        part = str(jwt_token or "").split(".")[1]
        part += "=" * (-len(part) % 4)
        claims = json.loads(base64.urlsafe_b64decode(part))
        return str(claims.get("lock_region") or claims.get("noti_region") or "IND").upper()
    except Exception:
        return "IND"


def _jwt_region_hint(jwt_token: str) -> str:
    """Return a JWT region claim only for a genuinely decodable JWT.

    Synthetic/non-JWT tokens (``synthetic-token`` in offline tests, or opaque
    tokens in the field) have no region claims and must not be turned into a
    fake hint that would emit a spurious ``[REGION]`` mismatch log.
    """
    text = str(jwt_token or "")
    if text.count(".") < 2:
        return ""
    try:
        part = text.split(".")[1]
        part += "=" * (-len(part) % 4)
        claims = json.loads(base64.urlsafe_b64decode(part))
        return str(
            claims.get("lock_region") or claims.get("noti_region") or ""
        ).strip().upper()
    except Exception:
        return ""


def _region_url(region: str) -> str:
    return REGION_CLIENT_URL.get(str(region or "").upper(), REGION_CLIENT_URL["IND"])


def _session_headers(jwt: str, base: str, release: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {jwt}",
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Content-Type": "application/x-www-form-urlencoded",
        "Host": base.replace("https://", "").replace("http://", "").split("/")[0],
        "ReleaseVersion": str(release or "OB55"),
        "User-Agent": "UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "X-Unity-Version": "2022.3.47f1",
    }


def _empty_info() -> dict[str, Any]:
    return {
        "clan_name": "",
        "guild_id": "",
        "level": 0,
        "members": 0,
        "max_members": 0,
        "honor_points": 0,
        "weekly_glory": 0,
        "total_glory": 0,
        "rank_score": 0,
        "leader_name": "",
        "source": "none",
    }


# ------------------------------------------------------------------ join clan
async def join_clan(ad: dict, clan_id: str, db: Any, log: Any = None,
                    region: Optional[str] = None) -> bool:
    """Send the generator-fixed RequestJoinClan call once per account.

    ``accounts.clan_joined`` is the restart-safe dedupe marker.
    """
    jwt = str(ad.get("token") or ad.get("access_token") or ad.get("jwt") or "")
    if not jwt or not str(clan_id or "").strip():
        _log(log, "join_clan: missing jwt or clan id", "warning")
        return False

    auth_uid = str(
        ad.get("auth_uid") or ad.get("uid") or ad.get("account_id") or ""
    ).strip()
    existing: dict[str, Any] = {}
    if auth_uid and db is not None:
        try:
            existing = db.get_account(auth_uid) or {}
        except Exception:
            existing = {}
    if int(existing.get("clan_joined") or 0) or auth_uid in _JOINED:
        return True

    chosen = str(region or "").strip().upper()
    observed = str(
        ad.get("region") or existing.get("region") or ""
    ).strip().upper()
    squad_id = str(
        ad.get("squad_id") or existing.get("squad_id") or "-"
    )
    region_mismatch = bool(observed and chosen and observed != chosen)
    if chosen:
        if region_mismatch:
            _log(
                log,
                f"[REGION] squad={squad_id} chosen={chosen} observed={observed} "
                "source=clan corrected", "warning",
            )
        for label, value in (
            ("server_region_hint", ad.get("server_region_hint")),
            ("jwt", None if observed else _region_from_jwt(jwt)),
        ):
            hint = str(value or "").strip().upper()
            if hint and hint != chosen:
                region_mismatch = True
                _log(
                    log,
                    f"[REGION] squad={squad_id} chosen={chosen} server_hint={hint} ignored",
                    "warning",
                )
        # The chosen squad region always wins; a stale ad label or a JWT hint
        # must never select a different client host for this request.
        ad["region"] = chosen
        region = chosen
    else:
        region = str(
            ad.get("region") or existing.get("region") or _region_from_jwt(jwt)
        ).upper()
    if region_mismatch:
        # A wrong-region server_url is as dangerous as a wrong region label.
        base = _region_url(region)
    else:
        base = str(ad.get("server_url") or _region_url(region)).rstrip("/")
    payload = None
    raw_request = _request_bytes(str(clan_id), with_garena=False)
    if raw_request is not None:
        try:
            payload = _encrypt(raw_request)
        except Exception as exc:
            _log(log, f"clan join payload failed: {exc}", "warning")
            return False
    if payload is None:
        return False

    headers = _session_headers(jwt, base, str(ad.get("release_version") or "OB55"))
    headers["X-Unity-Version"] = "2018.4.11f1"
    headers["Content-Type"] = "application/octet-stream"
    headers["Connection"] = "Keep-Alive"

    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    try:
        timeout = aiohttp.ClientTimeout(total=float(getattr(config, "HTTP_TIMEOUT", 15.0)))
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(
                f"{base}/RequestJoinClan",
                headers=headers,
                data=payload,
                ssl=ssl_ctx,
            ) as response:
                ok = response.status == 200
                if not ok:
                    _log(log, f"clan {clan_id}: join HTTP {response.status}", "warning")
                if ok:
                    _JOINED.add(auth_uid)
                    if auth_uid and db is not None:
                        try:
                            db.upsert_account(
                                auth_uid,
                                str(
                                    ad.get("squad_id")
                                    or existing.get("squad_id")
                                    or ""
                                ),
                                clan_joined=1,
                            )
                        except Exception as exc:
                            _log(log, f"clan dedupe write failed: {exc}", "warning")
                return ok
    except Exception as exc:
        _log(log, f"clan {clan_id}: join failed: {exc}", "warning")
        return False


# -------------------------------------------------------------- guild decoding
def _decode_guild_response(raw: bytes) -> Optional[dict[str, Any]]:
    """Decode a GuildInfoResponse, a bare GuildInfo or repeated MemberEntry."""
    for offset in RESPONSE_OFFSETS:
        if offset >= len(raw):
            continue
        fields = _decode_fields(raw[offset:])
        if not fields:
            continue
        if 1 in fields and fields[1]:
            first = fields[1][0]
            if isinstance(first, (dict, bytes, bytearray)):
                guild = _nested(first)
                if guild.get(1) or guild.get(2):
                    members = [
                        _nested(value)
                        for value in fields.get(2, [])
                        if isinstance(value, (dict, bytes, bytearray))
                    ]
                    return {"guild": guild, "members": members, "source": "generator"}
            # Repeated MemberEntry messages in field 1 (GetClanMembers shape).
            entries = [
                _nested(value)
                for value in fields[1]
                if isinstance(value, (dict, bytes, bytearray))
            ]
            if entries and any(1 in entry for entry in entries):
                return {"guild": {}, "members": entries, "source": "generator"}
            # Bare GuildInfo: field 1 is the numeric clan id.
            if _int(first, 0) and (fields.get(2) or fields.get(5)):
                return {"guild": fields, "members": [], "source": "generator"}
    return None


def _map_guild(guild: dict[str, Any], members: list[dict[str, Any]], source: str) -> dict[str, Any]:
    gid = _int(_first(guild, 1))
    captain = _int(_first(guild, 4))

    leader_basic: Optional[dict[str, Any]] = None
    for member in members:
        basic = _nested(_first(member, 1))
        if captain and _int(_first(basic, 1)) == captain:
            leader_basic = basic
            break
        # In some server builds the captain is role 3; keep it as a fallback.
        if leader_basic is None and _int(_first(member, 4)) == 3:
            leader_basic = basic
    if leader_basic is None and members:
        leader_basic = _nested(_first(members[0], 1))

    weekly = _int(_first(guild, 37))
    total = _int(_first(guild, 36))
    if not weekly:
        # FIX: MemberEntry field 10 is weeklyActivity (old code used 11).
        weekly = sum(_int(_first(member, 10)) for member in members)
    if not total:
        # FIX: MemberEntry field 11 is totalActivity (old code used 10).
        total = sum(_int(_first(member, 11)) for member in members)

    rank_score = _int(_first(leader_basic, 15)) if leader_basic else 0
    if not rank_score:
        rank_score = max(
            [_int(_first(_nested(_first(member, 1)), 15)) for member in members] or [0]
        )

    return {
        "clan_name": _text(_first(guild, 2)) or (f"Guild {gid}" if gid else ""),
        "guild_id": str(gid) if gid else "",
        "level": _int(_first(guild, 5)),
        "members": _int(_first(guild, 7)) or len(members),
        "max_members": _int(_first(guild, 6)),
        "honor_points": _int(_first(guild, 39)),
        "weekly_glory": weekly,
        "total_glory": total,
        "rank_score": rank_score,
        "leader_name": _text(_first(leader_basic, 3)) if leader_basic else "",
        "source": source or "generator",
    }


def _from_normalized(value: dict[str, Any]) -> dict[str, Any]:
    """Map guild_info_pb's normalized dict onto the contract's exact keys."""
    if "guild" in value or ("source" in value and "clan_name" not in value):
        return _map_guild(
            _nested(value.get("guild", {})),
            [_nested(m) for m in (value.get("members") or [])],
            str(value.get("source") or "generator"),
        )

    members = value.get("members") or []
    leader_name = str(value.get("leader_name") or "")
    if not leader_name:
        for member in members:
            if isinstance(member, dict) and member.get("nickname"):
                leader_name = str(member["nickname"])
                break
    rank_score = value.get("rank_score")
    if rank_score in (None, ""):
        rank_score = value.get("leader_br_points", 0)

    return {
        "clan_name": str(value.get("clan_name") or ""),
        "guild_id": str(value.get("guild_id") or value.get("clan_id") or ""),
        "level": _int(value.get("level", value.get("guild_level", 0))),
        "members": _int(value.get("members", value.get("current_members", len(members)))),
        "max_members": _int(value.get("max_members", 0)),
        "honor_points": _int(value.get("honor_points", 0)),
        "weekly_glory": _int(
            value.get("weekly_glory", value.get("weekly_activity", 0))
        ),
        "total_glory": _int(value.get("total_glory", value.get("score", 0))),
        "rank_score": _int(rank_score),
        "leader_name": leader_name,
        "source": str(value.get("source") or "infoClan"),
    }


def normalize_guild_info(raw: Any) -> dict[str, Any]:
    """Return the exact normalized key set required by the contract."""
    if isinstance(raw, dict):
        return _from_normalized(raw)
    if not isinstance(raw, (bytes, bytearray)):
        return _empty_info()

    data = bytes(raw)
    guild_info_pb = _optional_module(
        "squad_worker.protocol.pb.guild_info_pb",
        "squad_worker.protocol.guild_info_pb",
        "squad_worker.guild_info_pb",
        "guild_info_pb",
    )
    if guild_info_pb is not None and hasattr(guild_info_pb, "parse_and_normalize"):
        try:
            parsed = guild_info_pb.parse_and_normalize(data)
            if parsed:
                return _from_normalized(dict(parsed))
        except Exception:
            pass

    decoded = _decode_guild_response(data)
    if decoded:
        return _map_guild(
            decoded["guild"], decoded["members"], str(decoded.get("source") or "generator")
        )
    return _empty_info()


# ------------------------------------------------------------------- disk cache
def _cache_load() -> dict[str, dict]:
    global _CACHE, _CACHE_TIME
    now = time.time()
    if _CACHE and (now - _CACHE_TIME) < 5.0:
        return _CACHE
    path = str(config.GUILD_INFO_CACHE_FILE)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            loaded = json.load(handle)
        _CACHE = loaded if isinstance(loaded, dict) else {}
    except Exception:
        _CACHE = {}
    _CACHE_TIME = now
    return _CACHE


def _cache_save(cache: dict[str, dict]) -> None:
    global _CACHE, _CACHE_TIME
    path = str(config.GUILD_INFO_CACHE_FILE)
    tmp = f"{path}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as handle:
            json.dump(cache, handle, indent=2, ensure_ascii=False)
        os.replace(tmp, path)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except Exception:
            pass
    _CACHE = cache
    _CACHE_TIME = time.time()


# -------------------------------------------------------------- guild fetching
def _payload_variants(clan_id: str) -> list[bytes]:
    variants: list[bytes] = []
    raw = _request_bytes(str(clan_id), with_garena=True)
    if raw is not None:
        try:
            encrypted = _encrypt(raw)
            if encrypted not in variants:
                variants.append(encrypted)
        except Exception:
            pass
        if raw not in variants:
            variants.append(raw)
    return variants


async def _fetch_uncached(ad: dict, region: str, clan_id: str, log: Any = None) -> Optional[dict[str, Any]]:
    jwt = str(ad.get("token") or ad.get("access_token") or ad.get("jwt") or "")
    if not jwt:
        return None
    base = str(ad.get("server_url") or _region_url(region)).rstrip("/")
    variants = _payload_variants(clan_id)
    if not variants:
        return None
    headers = _session_headers(jwt, base, str(ad.get("release_version") or "OB55"))
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    timeout = aiohttp.ClientTimeout(total=float(getattr(config, "HTTP_TIMEOUT", 15.0)))
    try:
        async with aiohttp.ClientSession(timeout=timeout) as session:
            for path in GUILD_INFO_PATHS:
                for index, payload in enumerate(variants):
                    try:
                        async with session.post(
                            f"{base}{path}",
                            headers=headers,
                            data=payload,
                            ssl=ssl_ctx,
                        ) as response:
                            body = await response.read()
                            if response.status != 200:
                                _log(
                                    log,
                                    f"guild info {path} v{index}: HTTP {response.status}",
                                    "warning",
                                )
                                continue
                            info = normalize_guild_info(body)
                            if info.get("source") != "none":
                                return info
                            _log(
                                log,
                                f"guild info {path} v{index}: undecodable response",
                                "warning",
                            )
                    except Exception as exc:
                        _log(log, f"guild info {path} v{index}: {exc}", "warning")
    except Exception as exc:
        _log(log, f"guild info session failed: {exc}", "warning")
    return None


async def fetch_guild_info(ad: dict, region: str, clan_id: str, log: Any = None) -> dict[str, Any]:
    """Fetch and cache normalized guild info; stale data is returned on failure."""
    chosen = str(region or "").strip().upper()
    reg = chosen or str(ad.get("region") or "IND").strip().upper()
    observed = str(ad.get("region") or "").strip().upper()
    squad_id = str(ad.get("squad_id") or "-")
    mismatch = bool(chosen and observed and observed != chosen)
    if mismatch:
        _log(
            log,
            f"[REGION] squad={squad_id} chosen={chosen} observed={observed} "
            "source=guild_info corrected", "warning",
        )
    jwt = str(ad.get("token") or ad.get("access_token") or ad.get("jwt") or "")
    # A JWT lock_region/noti_region claim and a stale ad hint are both
    # non-authoritative: log them as ignored and never let either pick the
    # client host.  Non-JWT tokens yield no hint at all.
    hint = str(
        ad.get("server_region_hint") or _jwt_region_hint(jwt) or ""
    ).strip().upper()
    if chosen and hint and hint != chosen:
        mismatch = True
        _log(
            log,
            f"[REGION] squad={squad_id} chosen={chosen} server_hint={hint} ignored",
            "warning",
        )
    fetch_ad = dict(ad or {})
    if chosen:
        fetch_ad["region"] = chosen
    if mismatch:
        # Never reuse a wrong-region endpoint hinted by the account/JWT.
        fetch_ad.pop("server_url", None)
    gid = str(clan_id or "").strip()
    key = f"{reg}:{gid}"
    now = time.time()
    lock = _FETCH_LOCKS.setdefault(key, asyncio.Lock())

    async with lock:
        cache = _cache_load()
        entry = cache.get(key)
        cached = entry.get("data") if isinstance(entry, dict) else None
        age = now - float(entry.get("ts", 0) or 0) if isinstance(entry, dict) else 1e18
        if cached and age < GUILD_INFO_CACHE_TTL:
            return dict(cached)
        if now - _FAILURES.get(key, 0) < GUILD_INFO_FAIL_TTL:
            if cached:
                return dict(cached)
            return _empty_info()

        info = await _fetch_uncached(fetch_ad, reg, gid, log)
        if info and info.get("source") != "none":
            _FAILURES.pop(key, None)
            updated = dict(cache)
            updated[key] = {"data": info, "ts": time.time()}
            _cache_save(updated)
            return info

        _FAILURES[key] = time.time()
        if cached:
            return dict(cached)
        return _empty_info()

