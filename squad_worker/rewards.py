
"""End-of-match reward claims, glory measurement and profile refresh.

The match engines own the in-game UDP 407 result request.  This module makes the
matching lobby-side HTTP calls with the account's *real* JWT, measures the clan
glory delta against the stored baseline and records a ``match_results`` row.

Sibling modules are imported lazily so this file can be compiled and unit
tested while the other agents are still writing theirs.
"""
from __future__ import annotations

import asyncio
import importlib
import json
import ssl
import time
from typing import Any, Optional

import aiohttp

from . import config


# Captured from the client result screen (see canonical match API client).
CLAIM_ENDPOINTS = (
    "GetMatchmakingBlacklist",
    "GetPlayerHippoRankingInfo",
    "GetModeStatsConfig",
    "GetBRRankingInfo",
    "InitPlayerCSRankingInfo",
    "GetPlayerRankingInfo",
    "GetBM26SysRedDotInfo",
    "GetOccupationInfo",
)
PROFILE_PATH = "/GetPlayerPersonalShow"
RESPONSE_OFFSETS = (0, 64, 48, 32, 80)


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


def _module(*names: str):
    for name in names:
        try:
            return importlib.import_module(name)
        except Exception:
            continue
    return None


def _num(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


def _jwt(ad: dict) -> str:
    return str(
        ad.get("token")
        or ad.get("access_token")
        or ad.get("jwt")
        or ""
    ).strip()


def _auth_uid(ad: dict) -> str:
    return str(
        ad.get("auth_uid")
        or ad.get("uid")
        or ad.get("account_id")
        or ""
    ).strip()


def _baseline_key(ad: dict, result: dict) -> str:
    region = str(
        ad.get("region")
        or result.get("region")
        or "IND"
    ).upper()
    clan_id = str(
        ad.get("clan_id")
        or result.get("clan_id")
        or ""
    ).strip()
    return f"{region}:{clan_id}"


def _glory_value(source: dict) -> Optional[float]:
    """Prefer an explicit post-match value, then total/weekly clan glory."""
    for key in ("glory_after", "glory", "total_glory", "weekly_glory"):
        if source.get(key) not in (None, ""):
            return _num(source[key])
    return None


def compute_delta(baseline: Optional[dict], current: dict) -> dict:
    """Return ``{glory_before, glory_after, gained_glory, rank_score}``.

    A missing baseline is synthesised from *current*, so the first observation
    records the level without inventing a gain.  This function is pure: it never
    touches the database.
    """
    cur: dict[str, Any] = dict(current or {})
    base: dict[str, Any] = dict(baseline or {})

    after = _glory_value(cur)
    if after is None:
        after = 0.0
    rank_score = _num(cur.get("rank_score", cur.get("rank_points", 0)))

    if not base:
        base = {"glory": after, "rank_score": rank_score}

    before = _num(base.get("glory", base.get("glory_before", 0)))
    if cur.get("glory_before") not in (None, ""):
        before = _num(cur["glory_before"])

    return {
        "glory_before": before,
        "glory_after": after,
        "gained_glory": after - before,
        "rank_score": rank_score,
    }


def _encrypt_empty_payload() -> bytes:
    """The 16-byte AES block produced by encrypting an empty protobuf."""
    try:
        from .clan import _encrypt  # type: ignore

        return _encrypt(b"")
    except Exception:
        crypto = _module("squad_worker.protocol.crypto")
        if crypto is not None and hasattr(crypto, "encrypt_aes"):
            try:
                result = crypto.encrypt_aes(b"")
                if isinstance(result, str):
                    return bytes.fromhex(result)
                return bytes(result)
            except Exception:
                pass
        # Captured client payload; this is a fixed protocol constant, not a secret.
        return bytes.fromhex("1a725b2c56ec52ba7d09623454c0a003")


def _claim_headers(ad: dict, token: str) -> dict[str, str]:
    base = str(ad.get("server_url") or "").rstrip("/")
    host = base.replace("https://", "").replace("http://", "").split("/")[0]
    return {
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/x-www-form-urlencoded",
        "Host": host,
        "ReleaseVersion": str(ad.get("release_version") or "OB55"),
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "X-GA": "v1 1",
        "X-Unity-Version": "2018.4.12f1",
    }


async def _http_claim(ad: dict, log: Any = None) -> tuple[bool, int]:
    """Run the lobby claim sequence; returns ``(any_success, success_count)``."""
    token = _jwt(ad)
    if not token:
        _log(log, "reward claim skipped: no real JWT", "warning")
        return False, 0

    match_api = _module(
        "squad_worker.match_api", "match_api", "squad_worker.protocol.match_api"
    )
    if match_api is not None and callable(getattr(match_api, "claim_match_rewards", None)):
        try:
            set_base = getattr(match_api, "set_base_url", None)
            if callable(set_base) and ad.get("server_url"):
                set_base(str(ad["server_url"]))
            count = await asyncio.to_thread(
                match_api.claim_match_rewards, token, False
            )
            return bool(count), int(count or 0)
        except Exception as exc:
            _log(log, f"match_api claim failed: {exc}", "warning")

    # Fallback: make the same calls directly if no sibling match_api exists.
    base = str(ad.get("server_url") or "").rstrip("/")
    if not base:
        return False, 0
    payload = _encrypt_empty_payload()
    headers = _claim_headers(ad, token)
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    timeout = aiohttp.ClientTimeout(total=float(getattr(config, "HTTP_TIMEOUT", 15.0)))
    done = 0
    try:
        async with aiohttp.ClientSession(timeout=timeout) as session:
            for endpoint in CLAIM_ENDPOINTS:
                try:
                    async with session.post(
                        f"{base}/{endpoint}",
                        headers=headers,
                        data=payload,
                        ssl=ssl_ctx,
                    ) as response:
                        if 200 <= response.status < 300:
                            done += 1
                except Exception as exc:
                    _log(log, f"reward endpoint {endpoint}: {exc}", "warning")
    except Exception as exc:
        _log(log, f"reward claim session failed: {exc}", "warning")
    return done > 0, done


async def claim_match(ad: dict, match_result: dict, db: Any, log: Any = None) -> dict:
    """Claim HTTP rewards, measure glory and persist one ``match_results`` row."""
    result: dict[str, Any] = dict(match_result or {})
    key = _baseline_key(ad, result)

    baseline: Optional[dict] = None
    if hasattr(db, "get_baseline"):
        try:
            baseline = db.get_baseline(key)
        except Exception:
            baseline = None

    current: dict[str, Any] = dict(result)
    guild_info: Optional[dict] = None
    if _glory_value(result) is None:
        clan = _module("squad_worker.clan")
        if clan is not None and hasattr(clan, "fetch_guild_info"):
            try:
                guild_info = await clan.fetch_guild_info(
                    ad,
                    str(ad.get("region") or result.get("region") or "IND"),
                    str(ad.get("clan_id") or result.get("clan_id") or ""),
                    log=log,
                )
            except Exception as exc:
                _log(log, f"guild info for measurement failed: {exc}", "warning")
            if guild_info and guild_info.get("source") != "none":
                current.setdefault(
                    "glory_after", _glory_value(guild_info)
                )
                current.setdefault("rank_score", guild_info.get("rank_score", 0))

    if current.get("glory_after") is None:
        current.pop("glory_after", None)

    delta = compute_delta(baseline, current)
    http_ok, http_count = await _http_claim(ad, log)

    rewards: dict[str, Any] = {
        "udp_claim": bool(
            result.get("udp_claim")
            or result.get("claimed")
            or result.get("ok")
        ),
        "http_claim": http_ok,
        "http_endpoints_ok": http_count,
        "source": (guild_info or {}).get("source") or result.get("source") or "match",
    }

    if hasattr(db, "set_baseline") and _glory_value(current) is not None:
        try:
            db.set_baseline(key, delta["glory_after"], delta["rank_score"])
        except Exception as exc:
            _log(log, f"baseline write failed: {exc}", "warning")

    row_id = 0
    if hasattr(db, "add_match_result"):
        fields = dict(
            account_id=str(
                result.get("account_id")
                or ad.get("account_id")
                or _auth_uid(ad)
                or ""
            ),
            rank=result.get("rank"),
            glory_before=delta["glory_before"],
            glory_after=delta["glory_after"],
            gained_glory=delta["gained_glory"],
            rank_score=delta["rank_score"],
            rewards=json.dumps(rewards, ensure_ascii=False),
        )
        try:
            row_id = int(
                db.add_match_result(
                    str(result.get("squad_id") or ad.get("squad_id") or ""),
                    str(result.get("mode") or ad.get("mode") or "BR"),
                    **fields,
                )
                or 0
            )
        except Exception as exc:
            _log(log, f"match result write failed: {exc}", "warning")

    return {**delta, **rewards, "row_id": row_id, "baseline_key": key}


async def _post_player_show(ad: dict) -> Optional[bytes]:
    """Fetch the /GetPlayerPersonalShow protobuf used by refresh_account_profile."""
    token = _jwt(ad)
    account_id = ad.get("account_id")
    server = str(ad.get("server_url") or "").rstrip("/")
    if not (token and account_id and server):
        return None

    try:
        from .clan import _encrypt, _field_varint  # type: ignore

        payload = _encrypt(_field_varint(1, int(account_id)))
    except Exception:
        crypto = _module("squad_worker.protocol.crypto")
        if crypto is None or not hasattr(crypto, "create_proto"):
            return None
        try:
            proto = crypto.create_proto({"1": int(account_id)})
            payload = crypto.encrypt_aes(proto)
            if isinstance(payload, str):
                payload = bytes.fromhex(payload)
        except Exception:
            return None

    headers = _claim_headers(ad, token)
    headers["User-Agent"] = "UnityPlayer/2022.3.47f1"
    headers["X-Unity-Version"] = "2022.3.47f1"
    ssl_ctx = ssl.create_default_context()
    ssl_ctx.check_hostname = False
    ssl_ctx.verify_mode = ssl.CERT_NONE
    try:
        timeout = aiohttp.ClientTimeout(total=float(getattr(config, "HTTP_TIMEOUT", 15.0)))
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(
                f"{server}{PROFILE_PATH}",
                headers=headers,
                data=payload,
                ssl=ssl_ctx,
            ) as response:
                if response.status != 200:
                    return None
                return await response.read()
    except Exception:
        return None


def _decode_profile(raw: Optional[bytes]) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        from .clan import _decode_fields, _first, _int, _nested, _text  # type: ignore
    except Exception:
        return {}

    for offset in RESPONSE_OFFSETS:
        if offset >= len(raw):
            continue
        try:
            fields = _decode_fields(bytes(raw)[offset:])
            personal = _nested(_first(fields, 1))
            if not personal:
                continue
            level = _int(_first(personal, 6))
            exp = _int(_first(personal, 7))
            nickname = _text(_first(personal, 3))
            if level or exp or nickname:
                return {"level": level, "exp": exp, "nickname": nickname}
        except Exception:
            continue
    return {}


def _save_profile(ad: dict, profile: dict, db: Any) -> None:
    auth_uid = _auth_uid(ad) or str(ad.get("account_id") or "")
    if not auth_uid:
        return
    payload = {
        "auth_uid": auth_uid,
        "account_id": str(ad.get("account_id") or ""),
        "level": int(profile.get("level") or 0),
        "exp": int(profile.get("exp") or 0),
        "nickname": str(profile.get("nickname") or ""),
        "ts": time.time(),
    }
    try:
        if db is not None and hasattr(db, "set_setting"):
            db.set_setting(f"profile:{auth_uid}", json.dumps(payload, ensure_ascii=False))
    except Exception:
        pass

    token_cache = _module("squad_worker.token_cache", "token_cache")
    if token_cache is None:
        return
    try:
        cache = token_cache.TokenCache()
        entry = None
        if hasattr(cache, "peek"):
            entry = cache.peek(auth_uid)
        if entry is None and hasattr(cache, "get"):
            entry = cache.get(auth_uid)
        entry = dict(entry or {})
        entry.update(payload)
        cache.set(auth_uid, entry)
    except Exception:
        pass


async def refresh_profile(ad: dict, db: Any, log: Any = None) -> bool:
    """Fetch level/exp and persist them (accounts has no level/exp columns)."""
    try:
        raw = await _post_player_show(ad)
        profile = _decode_profile(raw)
        if not profile:
            _log(log, "profile refresh returned no level/exp", "warning")
            return False
        _save_profile(ad, profile, db)
        _log(
            log,
            f"profile refresh ok: level={profile.get('level')} exp={profile.get('exp')}",
            "info",
        )
        return True
    except Exception as exc:
        _log(log, f"profile refresh failed: {exc}", "warning")
        return False

