
"""Guest generation and token refresh for the Glory squad worker.

Ported from the working ``canonical CS client`` guest flow:
signed guest:register -> signed guest/token:grant -> MajorRegister ->
MajorLogin -> GetLoginData.  Refreshes reuse the saved guest credentials via
the CS Glory ``100067.connect.garena.com`` form grant and the *same* persisted
device identity; they never create another account.

The fixed CS Glory device profile is injected from
:class:`squad_worker.identity.DeviceIdentity`.  No account tokens or UIDs are
embedded here; every network wait is bounded by ``config.HTTP_TIMEOUT``.
"""
from __future__ import annotations

import asyncio
import base64
import copy
import errno
import hashlib
import json
import os
import random
import secrets
import socket
import ssl
import time
import uuid
from datetime import datetime
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import urlsplit

import aiohttp

from . import config
from .protocol import crypto, starconfig

# One semaphore shared by all login/generation calls in this process.
_LOGIN_SEMAPHORE = asyncio.Semaphore(max(1, int(config.LOGIN_SEMAPHORE_SIZE)))

# Provisioning delay after MajorRegister.  Exposed so tests / deployers can
# tune it without editing the flow.
MAJOR_REGISTER_PROVISION_DELAY = 3.0

REGION_LANG = {
    "ME": "ar", "IND": "hi", "ID": "id", "VN": "vi", "TH": "th", "BD": "bn",
    "PK": "ur", "TW": "zh", "RU": "ru", "SAC": "es", "BR": "pt", "NA": "pt",
    "SG": "pt", "US": "pt",
}

REGION_CITY = {
    "BD": ("Khulna", "D"),
    "IND": ("Mumbai", "MH"),
    "ID": ("Jakarta", "JK"),
    "ME": ("Riyadh", "RY"),
    "PK": ("Karachi", "SD"),
    "VN": ("Hanoi", "HN"),
    "TH": ("Bangkok", "BK"),
    "TW": ("Taipei", "TP"),
    "RU": ("Moscow", "MS"),
    "SAC": ("Santiago", "RM"),
    "BR": ("Sao Paulo", "SP"),
    "NA": ("Bogota", "DC"),
    "SG": ("Singapore", "SG"),
    "US": ("New York", "NY"),
}

LOGIN_URL = "https://loginbp.ppmainecoonghj.com"

# CS Glory's refresh grant host (plain form POST, Dalvik MSDK user-agent).
CS_CONNECT_TOKEN_URL = "https://100067.connect.garena.com/oauth/guest/token/grant"
# Kept as a compatibility alias for callers that imported the old name.
LEGACY_GOP_URL = CS_CONNECT_TOKEN_URL

# CS Glory pins one client everywhere (its ``FORCED_CLIENT_VERSION``); the
# old ``canonical client`` flow used starconfig's per-region versions and was
# being rejected/banned.  These are the values CS Glory sends on the wire.
FORCED_CLIENT_VERSION = "1.134.14"
FORCED_CLIENT_VERSION_CODE = "2019121269"
CS_DEFAULT_GOP_URL = "https://ffmconnect.ppmainecoonghj.com"

# CS Glory's guest credential convention.
CS_GUEST_PASSWORD = "YOUxFF__"

# Pacing/retries used by CS Glory's create_four_accounts loop.
CS_REGISTER_PACE_DELAY = 3.0
CS_REGISTER_ATTEMPTS = 5
CS_REGISTER_RETRY_DELAY = 5.0
CS_GRANT_PACE_DELAY = 2.0
CS_GRANT_ATTEMPTS = 5
CS_GRANT_RETRY_BASE = 2.0
CS_GRANT_RETRY_STEP = 1.5
CS_CONNECT_GRANT_ATTEMPTS = 5

# MSDK guest calls get their own connector/session (the CS Glory reference uses
# ``TCPConnector(resolver=ThreadedResolver())``); the threaded resolver fixes
# intermittent DNS failures against the live ``*.gop.garenanow.com`` hosts.
# Jio-style AAAA-only answers additionally require an IPv4-only connector.
MSDK_DNS_CACHE_TTL = max(30.0, float(config.MSDK_DNS_TTL))
MAX_MSDK_RETRY_DELAY = 5.0
GARENA_LIVE_GOP_URL = "https://ffmmsdk.live.gop.garenanow.com"

# These failures mean "this host/IP path is dead right now": move to the next
# GOP host immediately instead of spending the per-host attempt budget here.
_IMMEDIATE_ROTATE_KINDS = frozenset({"dns", "tls", "connect", "timeout"})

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

REGION_GOP_URL = {
    "BD": "https://ffmconnect.ppmainecoonghj.com",
    "IND": "https://ffmconnect.ppmainecoonghj.com",
    "ID": "https://ffmconnect.ggpolarbear.com",
    "ME": "https://ffmconnect.ggpolarbear.com",
    "PK": "https://ffmconnect.ggpolarbear.com",
    "VN": "https://ffmconnect.ggpolarbear.com",
    "TH": "https://ffmconnect.ggpolarbear.com",
    "TW": "https://ffmconnect.ggpolarbear.com",
    "RU": "https://ffmconnect.ggpolarbear.com",
    "SG": "https://ffmconnect.ggpolarbear.com",
    "SAC": "https://ffmconnect.us.freefiremobile.com",
    "BR": "https://ffmconnect.us.freefiremobile.com",
    "US": "https://ffmconnect.us.freefiremobile.com",
    "NA": "https://ffmconnect.us.freefiremobile.com",
}

GGRE_RAW = bytes.fromhex(
    "47475245010101006d020000b260ee08e1f86b4c57f9c70f86bba26ed5d1436bcf52e142db3249d905eded757764991ca31a8373cdd26eab91b80f3f1f6f262f4f10b895d7b6937ddba30a27197453890e9da49373f736c679b8254e2f8e1623e91084a5fdd5374fe478ff99e010834553fddeb0bec4018d142e49df9bb236675b67e852f92a43586f7a7d4d0d7a197a1d4da32714dab4d069ad53214e2c33b3877420a12459738c4c619cbd815fa878bbd104776bb3e1ac7818d5397b04a666ac57f682763ff2df31bc2f846ddc7904f3dce1bda0c4b01f9698e9166f98c84f92640abe3f6317834a42e5c12573b46842c1a6ea8fe6ca9c006dca48a2087e1f983dfb5692771e4a0b15b337ad669b1d08b40862b176bace5331b49a767375b1a8469012aa70a67b55fe71b72478201d0b3ac7269c064c960361e92ee7ba8a42cc6b582bf9b965fb388fa9172ad44c4b073ac23c02080a6bcd106b691ffdf4c7cf71e42f2063fcf196e9bddc5e85be1fe5048eb1b31b460efbb46d76195eef9904c4cba326f2e17ff51fec17dd965aa06dadd4ab07d6966e4a7c38e8afd66dfde56c872bb87516a8f7313c797e4d80e5ad4a5f7afad95c1e0449254adae052e71a3fb98399f93ab30848e0d23252dd45e6fd41bc5fa7303dfb846a8fd713a0032a0b0ae96dfba1bbe41d20abd8099e2cb7fccc329d25bd153029139ef05d090a5093ea557693c0a8d491395b8a23ca844b3887dd5dfc29ac06f4b9be87883a793211b973465e2644c4f5de02b8ab01571401203fc2740423826858cc6da0194c195d27aac4ec4b9d23d506c1501d06440aca3fc180926d75d4a004d3dff21eb4ea1e8c86e6c9627248eff953e1d192d5c8efc006a7e512388ef2ebdb72ee3ad42d719f28e8f994e12ebf4c79f2ffe3abd7408ccd2236a7b89b2606247a732c10c4"
)

# CS Glory ``get_payload()`` profile.  These values are deliberately byte-for-
# byte identical to the working CS Glory client; random profiles and the older
# ``canonical client`` profile were rejected/flagged by Garena.
_FIXED_DEVICE_EXTRAS = {
    "client_ip": "27.61.46.111",
    "device_type": "Handheld",
    "network_type": "CarrierDataNetwork",
    "carrier": "airtel",
    "network": "4G",
    "fingerprint": "7428b253defc164018c604a1ebbfebdf",
    "hot_update_url": (
        "https://dl-tata.freefireind.in/live/ABHotUpdates/|"
        "https://core-tata.freefireind.in/live/ABHotUpdates/|"
        "dff941d41e6e3a9e76f05ed71fdc8d87"
    ),
    "security_hash": "1.6168622e0868ddbd",
}

_IDENTITY_DEFAULTS: Dict[str, Any] = {
    "device_id": "",
    "gop_device_id": "",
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

# Field 94 from CS Glory's get_payload(); a fixed client attestation blob.
CS_CLIENT_ATTESTATION = (
    "KqsHT54jON6bxITmlrRyOrXWBqKqZ4BoqPzT/mhtriAfRt2dt7gC8pnAJfj11alcEUA5sD8BshSY"
    "QhxXT9RFmU6YzcI1FKK4MwxJcF4+kvelPD1H"
)

GUEST_NICKNAME_PREFIX = "YOUxFF"
GUEST_NICKNAME_DIGITS = 5

_SUPER_DIGITS = "⁰¹²³⁴⁵⁶⁷⁸⁹"
_MAJOR_OFFSETS = (64, 0, 48, 32, 80, 16, 128, 8, 96, 60, 56, 40, 24, 20, 12, 4)
_LOGIN_OFFSETS = (0, 64, 48, 32, 80, 16, 128, 8, 96, 112, 144, 160)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _emit(log: Any, message: str) -> None:
    """Accept a callable, a logger, an object with ``.log``, or nothing."""
    if log is None:
        return
    try:
        if callable(log):
            try:
                log(message)
            except TypeError:
                log(message, "info")
        elif hasattr(log, "log") and callable(log.log):
            log.log(message)
        elif hasattr(log, "info") and callable(log.info):
            log.info(message)
    except Exception:
        pass


def _region(value: Any) -> str:
    return str(value or "IND").strip().upper() or "IND"


def _normalise_identity(identity: Any) -> Dict[str, Any]:
    profile = copy.deepcopy(_IDENTITY_DEFAULTS)
    if isinstance(identity, dict):
        for key in _IDENTITY_DEFAULTS:
            if identity.get(key) not in (None, ""):
                profile[key] = identity[key]
    if not profile["device_id"]:
        profile["device_id"] = "Google|" + str(uuid.uuid4())
    if not profile["gop_device_id"]:
        profile["gop_device_id"] = "02-" + str(uuid.uuid4())
    return profile


def _region_from_jwt(token: Any) -> Optional[str]:
    if not isinstance(token, str) or token.count(".") < 2:
        return None
    segment = token.split(".")[1]
    segment += "=" * (-len(segment) % 4)
    try:
        payload = json.loads(base64.urlsafe_b64decode(segment.encode("ascii")))
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    value = payload.get("lock_region") or payload.get("noti_region")
    return _region(value) if value else None


def _generate_password() -> str:
    return hashlib.sha256(
        (str(uuid.uuid4()) + str(time.time()) + str(secrets.token_hex(8))).encode()
    ).hexdigest().upper()


def _generate_nickname() -> str:
    """CS Glory guest name, e.g. ``YOUxFF⁸⁷³⁸¹``."""
    return GUEST_NICKNAME_PREFIX + "".join(
        random.choice(_SUPER_DIGITS) for _ in range(GUEST_NICKNAME_DIGITS)
    )


def _field(data: Any, key: Any, default: Any = None) -> Any:
    """Read a field from our decoded protobuf shapes (int or string keys)."""
    if not isinstance(data, dict):
        return default
    value = data.get(key)
    if value is None:
        value = data.get(str(key))
    if value is None:
        return default
    if isinstance(value, dict) and "data" in value:
        return value["data"]
    return value


def _as_bytes(value: Any) -> Optional[bytes]:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        try:
            return bytes.fromhex(value)
        except ValueError:
            return None
    return None


def _utf8_wire_fields(fields: Dict[Any, Any]) -> Dict[Any, Any]:
    """Encode string fields as UTF-8 bytes before protobuf serialisation.

    ``canonical client/app.py`` encodes *every* protobuf string with
    ``str.encode()``.  ``protocol.crypto`` instead routes strings through
    ``_as_bytes()``, which hex-decodes any value made only of hex digits.
    Real requests contain digit-only ``open_id`` / ``client_version_code``
    values and hex-looking fingerprint fields, so that path silently changes
    the wire bytes and Garena rejects the request (surfacing as
    "MajorRegister failed").  Pre-encoding makes ``_as_bytes()`` a no-op and
    restores byte-for-byte parity with the working reference.
    """
    return {
        key: value.encode("utf-8") if isinstance(value, str) else value
        for key, value in fields.items()
    }


# ---------------------------------------------------------------------------
# Bounded HTTP helpers
# ---------------------------------------------------------------------------
def _ssl_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


async def _http_request(method: str, url: str, *, headers: Optional[dict] = None,
                        data: Any = None, attempts: int = 3, expect: str = "bytes",
                        return_status: bool = False) -> Any:
    """Small aiohttp wrapper with bounded retries using ``config.HTTP_TIMEOUT``."""
    for attempt in range(max(1, int(attempts))):
        try:
            timeout = aiohttp.ClientTimeout(total=max(1.0, float(config.HTTP_TIMEOUT)))
            async with aiohttp.ClientSession(timeout=timeout) as session:
                async with session.request(
                    method, url, headers=headers, data=data, ssl=_ssl_context()
                ) as response:
                    body = await response.read()
                    if response.status != 200 and not return_status:
                        if attempt + 1 < attempts:
                            await asyncio.sleep(0.4 * (2 ** attempt))
                            continue
                        return None

                    if expect == "json":
                        try:
                            parsed: Any = json.loads(body.decode("utf-8"))
                        except Exception:
                            parsed = None
                    else:
                        parsed = body

                    if return_status:
                        return response.status, parsed
                    return parsed
        except asyncio.CancelledError:
            raise
        except Exception:
            pass

        if attempt + 1 < attempts:
            await asyncio.sleep(0.4 * (2 ** attempt))
    return None


def _parse_gop_urls(value: Any) -> list[str]:
    """Normalise ``gop_url`` / ``gop_urls`` (str, ``;``-list or list) to hosts."""
    if isinstance(value, str):
        parts: Any = value.replace(",", ";").split(";")
    elif isinstance(value, (list, tuple)):
        parts = value
    else:
        return []
    hosts: list[str] = []
    for part in parts:
        host = str(part).strip().rstrip("/")
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def _gop_urls_from_cache() -> list[str]:
    """Read every GOP host saved by ver.php from the version cache."""
    try:
        with open(config.VERSION_FILE, "r", encoding="utf-8") as handle:
            cached = json.load(handle)
    except Exception:
        return []
    if not isinstance(cached, dict):
        return []
    hosts: list[str] = []
    # ``gop_urls`` is the full list written by our version_config(); older
    # caches only have the semicolon-separated ``gop_url`` and/or ``gop_1``.
    for key in ("gop_urls", "gop_url", "gop_1"):
        for host in _parse_gop_urls(cached.get(key)):
            if host not in hosts:
                hosts.append(host)
    return hosts


def _gop_hosts(primary: str) -> list[str]:
    """All ver.php GOP hosts, ``gop_1`` first, CS default last.

    ``primary`` is the ``gop_url`` returned by version_config() (the first
    ver.php host, or ``gop_1`` from cache).  Cached hosts are appended in order,
    then the live Garena MSDK host and finally the CS Glory default.  Duplicates
    are removed without changing that order.
    """
    hosts = _parse_gop_urls(primary)
    for host in _gop_urls_from_cache():
        if host not in hosts:
            hosts.append(host)
    for fallback in (GARENA_LIVE_GOP_URL, CS_DEFAULT_GOP_URL):
        if fallback not in hosts:
            hosts.append(fallback)
    return hosts or [CS_DEFAULT_GOP_URL]


# ---------------------------------------------------------------------------
# Version config (starconfig is the single source of truth for versions)
# ---------------------------------------------------------------------------
def _write_version_cache(region: str, release: str, login_url: str,
                         gops: list[str], app_version: str) -> None:
    """Persist every ver.php GOP host so later calls can rotate across them."""
    hosts = list(gops) or [CS_DEFAULT_GOP_URL]
    try:
        parent = os.path.dirname(os.path.abspath(config.VERSION_FILE))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(config.VERSION_FILE, "w", encoding="utf-8") as handle:
            json.dump({
                "region": _region(region),
                "latest_release_version": release,
                "remote_version": FORCED_CLIENT_VERSION,
                "server_url": login_url,
                "gop_1": hosts[0],
                "gop_url": ";".join(hosts),
                "gop_urls": hosts,
                "app_version": app_version,
            }, handle, indent=2)
    except Exception:
        pass


async def _fetch_version_config(region: str, *, attempts: int = 2
                                ) -> Optional[Tuple[str, str, str, str, str, list[str]]]:
    """One bounded ver.php fetch; returns six values including every GOP host.

    ``version_config()`` uses two attempts on a cold cache.  The MSDK failure
    recovery path calls this with ``attempts=1`` so a refresh can never turn
    into a long retry storm.
    """
    r = _region(region)
    release = starconfig.get_release_version()
    client = FORCED_CLIENT_VERSION
    app_version = FORCED_CLIENT_VERSION
    login_url = LOGIN_URL
    lang = REGION_LANG.get(r, "en")
    url = (
        "https://version.ggwhitehawk.com/live/ver.php"
        f"?version={client}&lang={lang}&device=android&channel=android"
        f"&appstore=googleplay&region={r}"
        "&whitelist_version=1.3.0&whitelist_sp_version=1.0.0"
    )
    payload = await _http_request("GET", url, attempts=attempts, expect="json")
    if not isinstance(payload, dict) or not payload.get("server_url"):
        return None

    login_url = str(payload["server_url"])
    release = str(payload.get("latest_release_version") or release)
    # ver.php normally returns ``gop_url`` as a ``;``-separated list; newer
    # responses use ``gop_urls``.  Keep every host so registration/grant can
    # rotate instead of giving up on a single dead IP.
    gops = _parse_gop_urls(payload.get("gop_urls") or payload.get("gop_url"))
    if not gops:
        gops = [CS_DEFAULT_GOP_URL]
    _write_version_cache(r, release, login_url, gops, app_version)
    return release, client, login_url, gops[0], app_version, gops


async def version_config(region: str = "IND") -> Tuple[str, str, str, str, str]:
    """Return ``(release, client, login_url, gop_url, app_version)``.

    CS Glory queries the same ver.php endpoint but pins the client version to
    ``FORCED_CLIENT_VERSION`` and takes ``latest_release_version`` / ``gop_url``
    from the response.  The on-disk cache only short-circuits the HTTP call; it
    can never reintroduce the old per-region starconfig versions.
    """
    r = _region(region)
    release = starconfig.get_release_version()
    client = FORCED_CLIENT_VERSION
    app_version = FORCED_CLIENT_VERSION
    login_url = LOGIN_URL
    gop_url = CS_DEFAULT_GOP_URL

    try:
        with open(config.VERSION_FILE, "r", encoding="utf-8") as handle:
            cached = json.load(handle)
        if isinstance(cached, dict):
            cached_region = _region(cached.get("region")) if cached.get("region") else ""
            if (not cached_region or cached_region == r) and cached.get("server_url"):
                release = str(cached.get("latest_release_version") or release)
                login_url = str(cached["server_url"])
                gop_url = str(cached.get("gop_1") or gop_url)
                return release, client, login_url, gop_url, app_version
    except Exception:
        pass

    fetched = await _fetch_version_config(r, attempts=2)
    if fetched:
        release, client, login_url, gop_url, app_version, _gops = fetched
    return release, client, login_url, gop_url, app_version


async def _refresh_version_config(region: str, log: Any = None
                                  ) -> Optional[Tuple[str, list[str]]]:
    """Force exactly one bounded ver.php re-fetch after total MSDK failure."""
    if not config.MSDK_REFRESH_VERSION_ON_FAIL:
        return None
    try:
        fetched = await _fetch_version_config(_region(region), attempts=1)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        _emit(log, f"[MSDK] ver.php refresh failed exc={type(exc).__name__}")
        return None
    if not fetched:
        _emit(log, "[MSDK] ver.php refresh failed status=n/a")
        return None
    gop_url, gops = fetched[3], fetched[5]
    _emit(log, f"[MSDK] ver.php refresh ok host={urlsplit(gop_url).netloc}")
    return gop_url, gops


# ---------------------------------------------------------------------------
# Guest register / token grant
# ---------------------------------------------------------------------------
def _msdk_headers(app_version: str, signed_payload: Optional[str] = None) -> Dict[str, str]:
    headers = {
        "User-Agent": (
            f"GarenaMSDK/4.0.44(SM-E135F ;Android 14;en;GB;app {app_version} 2019118525;)"
        ),
        "Accept": "application/json",
        "Content-Type": "application/json; charset=utf-8",
    }
    if signed_payload is not None:
        headers["Authorization"] = "Signature " + crypto.generate_signature(signed_payload)
    return headers


def _ip_family_mode() -> str:
    return "ipv4" if config.FORCE_IPV4 else "auto"


def _errno_text(exc: BaseException) -> str:
    value = getattr(exc, "errno", None)
    if isinstance(value, int):
        name = errno.errorcode.get(value, "E?")
        return f"{name}({value})"
    if value:
        return str(value)[:40]
    return "n/a"


def _exception_kind(exc: BaseException) -> str:
    """Classify any transport failure into the fixed MSDK failure taxonomy."""
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)):
        return "timeout"
    for name in ("ServerTimeoutError", "SocketTimeoutError", "ConnectionTimeoutError"):
        cls = getattr(aiohttp, name, None)
        if cls is not None and isinstance(exc, cls):
            return "timeout"

    # aiohttp renamed ClientConnectorDNSResolutionError to
    # ClientConnectorDNSError; accept both across installed versions.
    for name in ("ClientConnectorDNSError", "ClientConnectorDNSResolutionError"):
        cls = getattr(aiohttp, name, None)
        if cls is not None and isinstance(exc, cls):
            return "dns"
    if isinstance(exc, socket.gaierror):
        return "dns"

    tls_types: list[type[BaseException]] = [ssl.SSLError]
    for name in ("ClientConnectorCertificateError", "ClientConnectorSSLError",
                 "ClientSSLError", "ServerCertificateError"):
        cls = getattr(aiohttp, name, None)
        if cls is not None:
            tls_types.append(cls)
    if isinstance(exc, tuple(tls_types)):
        return "tls"

    connect_types: list[type[BaseException]] = [ConnectionError, OSError]
    for name in ("ClientConnectorError", "ClientConnectionError", "ClientOSError"):
        cls = getattr(aiohttp, name, None)
        if cls is not None:
            connect_types.append(cls)
    if isinstance(exc, tuple(connect_types)):
        return "connect"
    return "protocol"


def _parse_msdk_body(body: str) -> Tuple[Any, str]:
    """Extract only ``code``/``message`` from a response body (never the body)."""
    try:
        parsed = json.loads(body)
    except Exception:
        return "?", ""
    if not isinstance(parsed, dict):
        return "?", ""
    return parsed.get("code", "?"), str(parsed.get("message") or "")[:120]


def _redact_secrets(text: str, payload: str) -> str:
    """Remove any signed-payload secret accidentally echoed back by a server."""
    try:
        data = json.loads(payload)
    except Exception:
        return text
    if not isinstance(data, dict):
        return text
    for key in ("password", "access_token", "token", "client_secret", "secret"):
        value = data.get(key)
        if value:
            text = text.replace(str(value), "<redacted>")
    return text


def _record_msdk_failure(failure: Optional[dict], **values: Any) -> None:
    """Publish classification to the host-rotating caller (never a secret)."""
    if failure is None:
        return
    failure.clear()
    failure.update(values)


def _log_msdk_failure(*, log: Any, label: str, payload: str, kind: str,
                      host: str, elapsed_ms: int, errno_text_value: str,
                      exc_name: str, status: Any, code: Any, message: str) -> None:
    """One redacted log line with every field needed to diagnose Jio failures."""
    detail = (
        f"kind={kind} host={host} family={_ip_family_mode()} "
        f"elapsed_ms={elapsed_ms} errno={errno_text_value} exc={exc_name} "
        f"HTTP {status if status is not None else 'n/a'} "
        f"code={code} message={message or '-'}"
    )
    _emit(log, f"[MSDK] {label} failed {_redact_secrets(detail, payload)}")


async def _msdk_post(url: str, payload: str, headers: Dict[str, str], *,
                     log: Any = None, label: str = "MSDK", attempts: int = 1,
                     _failure: Optional[dict] = None) -> Optional[dict]:
    """Signed MSDK POST on a dedicated ThreadedResolver-backed aiohttp session.

    Mirrors CS Glory's ``register_account``/``grant_token``: a dedicated
    ``TCPConnector(resolver=ThreadedResolver(), ttl_dns_cache=...)``, optionally
    pinned to ``socket.AF_INET`` for Jio's IPv6-broken mobile gateways, and a
    hard ``config.HTTP_TIMEOUT`` bound on every wait.  ``_failure`` is an
    internal out-parameter used by the host rotator; it carries classification
    only, never the password, token or signature.
    """
    timeout = aiohttp.ClientTimeout(total=max(1.0, float(config.HTTP_TIMEOUT)))
    host = urlsplit(url).netloc
    total = max(1, int(attempts))
    for attempt in range(total):
        status: Any = None
        kind = "protocol"
        code: Any = "?"
        message = ""
        exc_name = "none"
        errno_text_value = "n/a"
        started = time.monotonic()
        try:
            connector_kwargs: Dict[str, Any] = {
                "resolver": aiohttp.ThreadedResolver(),
                "ttl_dns_cache": MSDK_DNS_CACHE_TTL,
            }
            if config.FORCE_IPV4:
                connector_kwargs["family"] = socket.AF_INET
            _proxy_url = config.MSDK_PROXY if config.MSDK_PROXY else None
            if _proxy_url and _proxy_url.startswith("socks"):
                try:
                    from aiohttp_socks import ProxyConnector
                    connector = ProxyConnector.from_url(_proxy_url, rdns=True, **connector_kwargs)
                except ImportError:
                    connector = aiohttp.TCPConnector(**connector_kwargs)
                    _proxy_url = None
            else:
                connector = aiohttp.TCPConnector(**connector_kwargs)
            _http_proxy = _proxy_url if (_proxy_url and not _proxy_url.startswith("socks")) else None
            async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
                async with session.post(
                    url, headers=headers, data=payload, ssl=False,
                    proxy=_http_proxy
                ) as response:
                    status = response.status
                    text = await response.text()
                    code, message = _parse_msdk_body(text)
                    if int(status) == 200:
                        try:
                            parsed: Any = json.loads(text)
                        except Exception:
                            parsed = None
                        if isinstance(parsed, dict) and parsed.get("code") == 0:
                            _record_msdk_failure(
                                _failure, ok=True, kind="ok", status=status,
                                code=code, message=message, exc=exc_name,
                                errno=errno_text_value, elapsed_ms=0,
                            )
                            return parsed
                        kind = "http" if isinstance(parsed, dict) else "protocol"
                    else:
                        kind = "http"
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            kind = _exception_kind(exc)
            exc_name = type(exc).__name__
            errno_text_value = _errno_text(exc)

        elapsed_ms = int(round((time.monotonic() - started) * 1000))
        _record_msdk_failure(
            _failure, ok=False, kind=kind, status=status, code=code,
            message=message, exc=exc_name, errno=errno_text_value,
            elapsed_ms=elapsed_ms,
        )
        _log_msdk_failure(
            log=log, label=label, payload=payload, kind=kind, host=host,
            elapsed_ms=elapsed_ms, errno_text_value=errno_text_value,
            exc_name=exc_name, status=status, code=code, message=message,
        )
        if attempt + 1 < total:
            await asyncio.sleep(
                min(MAX_MSDK_RETRY_DELAY, max(0.0, float(config.MSDK_BACKOFF)))
            )
    return None


def _msdk_host_attempts() -> int:
    """Bounded per-host attempts; 1 means always rotate on the next failure."""
    return max(1, min(5, int(config.MSDK_HOST_ATTEMPTS)))


async def _msdk_backoff() -> None:
    await asyncio.sleep(min(MAX_MSDK_RETRY_DELAY, max(0.0, float(config.MSDK_BACKOFF))))


async def _try_register_hosts(hosts: list[str], payload: str,
                              headers: Dict[str, str], log: Any,
                              *, refresh: bool = False) -> Optional[str]:
    """Cycle every host, bounded per host, until the registration budget ends."""
    per_host = _msdk_host_attempts()
    budget = max(len(hosts), CS_REGISTER_ATTEMPTS)
    used = {host: 0 for host in hosts}
    made = 0
    index = 0
    while made < budget and any(count < per_host for count in used.values()):
        host = hosts[index % len(hosts)]
        index += 1
        if used[host] >= per_host:
            continue
        failure: Dict[str, Any] = {}
        result = await _msdk_post(
            host + "/api/v2/oauth/guest:register", payload, headers, log=log,
            label="ver.php refresh register" if refresh else "guest register",
            attempts=1, _failure=failure,
        )
        made += 1
        used[host] += 1
        if isinstance(result, dict) and result.get("code") == 0:
            uid = (result.get("data") or {}).get("uid")
            if uid:
                return str(uid)
        if failure.get("kind") in _IMMEDIATE_ROTATE_KINDS:
            continue  # dead IP path: next host now, do not retry this one
        if used[host] < per_host and made < budget:
            await _msdk_backoff()
    return None


async def _guest_register(password: str, gop_url: str, app_version: str,
                          log: Any = None, *, region: str = "IND",
                          _allow_refresh: bool = True) -> Optional[str]:
    """CS Glory ``register_account``: signed compact JSON guest registration.

    Every ver.php GOP host is tried (``gop_1`` first, the live Garena host and
    the CS default last).  DNS/TLS/connect/timeout failures rotate to the next
    host immediately.  If the whole cached list fails, ver.php is re-fetched at
    most once and the fresh list is tried once before giving up.
    """
    payload = json.dumps(
        {"app_id": 100067, "client_type": 2, "password": password, "source": 2},
        separators=(",", ":"),
    )
    headers = _msdk_headers(app_version, payload)
    hosts = _gop_hosts(gop_url)
    uid = await _try_register_hosts(hosts, payload, headers, log)
    if uid:
        return uid

    if _allow_refresh and config.MSDK_REFRESH_VERSION_ON_FAIL:
        refreshed = await _refresh_version_config(region, log)
        if refreshed:
            _fresh_gop, fresh_hosts = refreshed
            fresh_full = list(fresh_hosts)
            for fallback in (GARENA_LIVE_GOP_URL, CS_DEFAULT_GOP_URL):
                if fallback not in fresh_full:
                    fresh_full.append(fallback)
            uid = await _try_register_hosts(fresh_full, payload, headers, log, refresh=True)
            if uid:
                return uid

    _emit(log, "[GENERATE] guest register failed")
    return None


def _grant_triplet(data: Any) -> Optional[Tuple[str, str, Any]]:
    if not isinstance(data, dict):
        return None
    open_id = data.get("open_id")
    access_token = data.get("access_token")
    platform = data.get("platform", data.get("main_active_platform", 4))
    if not open_id or not access_token:
        return None
    return str(open_id), str(access_token), platform


async def _try_signed_grant_hosts(hosts: list[str], payload: str,
                                  headers: Dict[str, str], log: Any,
                                  *, refresh: bool = False
                                  ) -> Optional[Tuple[str, str, Any]]:
    """Cycle every host and both endpoint spellings for guest/token:grant."""
    per_host = _msdk_host_attempts()
    # Count *host visits*, not individual paths: one visit tries both spellings.
    # CS_GRANT_ATTEMPTS keeps the original bounded CS Glory budget; per_host caps
    # how often a single dead host can consume that budget.
    budget = max(len(hosts), CS_GRANT_ATTEMPTS)
    used = {host: 0 for host in hosts}
    visits = 0
    index = 0
    label = "ver.php refresh grant" if refresh else "signed grant"
    paths = ("/api/v2/oauth/guest/token:grant", "/api/v2/oauth/guest:token:grant")
    while visits < budget and any(count < per_host for count in used.values()):
        host = hosts[index % len(hosts)]
        index += 1
        if used[host] >= per_host:
            continue
        rotate_now = False
        for path_index, path in enumerate(paths):
            failure: Dict[str, Any] = {}
            result = await _msdk_post(
                host + path, payload, headers, log=log, label=label,
                attempts=1, _failure=failure,
            )
            if isinstance(result, dict) and result.get("code") == 0:
                triplet = _grant_triplet(result.get("data"))
                if triplet:
                    return triplet
            if failure.get("kind") in _IMMEDIATE_ROTATE_KINDS:
                rotate_now = True
                break  # dead IP path: skip this host's other spelling
            if path_index + 1 < len(paths):
                await _msdk_backoff()
        used[host] += 1
        visits += 1
        if rotate_now:
            continue
        if used[host] < per_host and visits < budget:
            await _msdk_backoff()
    return None


async def _signed_grant(uid: Any, password: str, gop_url: str, app_version: str,
                        device_id: str, log: Any = None, *, region: str = "IND",
                        _allow_refresh: bool = True
                        ) -> Optional[Tuple[str, str, Any]]:
    """CS Glory ``grant_token``: signed JSON grant on every GOP host."""
    try:
        grant_uid: Any = int(uid)
    except (TypeError, ValueError):
        grant_uid = uid
    payload_dict = {
        "client_id": 100067,
        "client_secret": crypto.HEX_KEY,
        "client_type": 2,
        "device_id": device_id or ("02-" + str(uuid.uuid4())),
        "password": password,
        "response_type": "token",
        "uid": grant_uid,
    }
    payload = json.dumps(payload_dict, separators=(",", ":"))
    headers = _msdk_headers(app_version, payload)
    hosts = _gop_hosts(gop_url)
    triplet = await _try_signed_grant_hosts(hosts, payload, headers, log)
    if triplet:
        return triplet

    if _allow_refresh and config.MSDK_REFRESH_VERSION_ON_FAIL:
        refreshed = await _refresh_version_config(region, log)
        if refreshed:
            _fresh_gop, fresh_hosts = refreshed
            fresh_full = list(fresh_hosts)
            for fallback in (GARENA_LIVE_GOP_URL, CS_DEFAULT_GOP_URL):
                if fallback not in fresh_full:
                    fresh_full.append(fallback)
            triplet = await _try_signed_grant_hosts(
                fresh_full, payload, headers, log, refresh=True
            )
            if triplet:
                return triplet
    return None


async def _cs_connect_grant(uid: Any, password: str) -> Optional[Tuple[str, str, Any]]:
    """CS Glory ``get_access_token``: the saved-credential refresh grant.

    This endpoint never creates a guest account; it only exchanges the saved
    ``(uid, password)`` pair for a fresh token triplet.
    """
    headers = {
        "Host": "100067.connect.garena.com",
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 12; SM-G998B)",
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "gzip, deflate, br",
        "Connection": "close",
    }
    data = {
        "uid": str(uid),
        "password": str(password),
        "response_type": "token",
        "client_type": "2",
        "client_secret": crypto.HEX_KEY,
        "client_id": "100067",
    }
    for attempt in range(max(1, CS_CONNECT_GRANT_ATTEMPTS)):
        response = await _http_request(
            "POST", CS_CONNECT_TOKEN_URL, headers=headers, data=data,
            attempts=1, expect="json", return_status=True,
        )
        if isinstance(response, tuple):
            status, parsed = response
            if int(status) == 200:
                triplet = _grant_triplet(parsed)
                if triplet:
                    return triplet
            elif int(status) == 429:
                await asyncio.sleep(1.0)
                continue
        if attempt + 1 < CS_CONNECT_GRANT_ATTEMPTS:
            await asyncio.sleep(0.5)
    return None


async def _live_grant(uid: Any, password: str) -> Optional[Tuple[str, str, Any]]:
    """Backward-compatible alias for the CS Glory saved-credential grant."""
    return await _cs_connect_grant(uid, password)


async def _guest_token_grant(uid: Any, password: str, gop_url: str,
                             app_version: str, identity: dict, *,
                             prefer_live: bool = False, region: str = "IND",
                             log: Any = None) -> Optional[Tuple[str, str, Any]]:
    """Grant a guest token; never creates a guest account."""
    if prefer_live:
        result = await _cs_connect_grant(uid, password)
        if result:
            return result
        return await _signed_grant(
            uid, password, gop_url, app_version, identity.get("gop_device_id", ""),
            log, region=region,
        )

    result = await _signed_grant(
        uid, password, gop_url, app_version, identity.get("gop_device_id", ""),
        log, region=region,
    )
    if result:
        return result
    return await _cs_connect_grant(uid, password)


# ---------------------------------------------------------------------------
# Login payloads (MajorLogin / GetLoginData)
# ---------------------------------------------------------------------------
def _build_payloads(access_token: str, open_id: str, platform: Any,
                    client_version: str, lang_code: str, region: str,
                    identity: dict) -> Tuple[bytes, bytes]:
    """Build the CS Glory MajorLogin / GetLoginData protobuf pair.

    Field numbers and values mirror ``get_payload()`` from
    ``canonical CS client`` exactly.  ``region`` is still part of
    the signature for compatibility, but CS Glory pins fields 26 / 90 / 91 to
    its own IND + Coimbatore profile for every region.
    """
    _region(region)  # keep the compatibility contract of the signature
    extras = _FIXED_DEVICE_EXTRAS

    try:
        platform_int = int(platform)
    except (TypeError, ValueError):
        platform_int = 4

    major_login: Dict[str, Any] = {
        "3": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "4": "free fire",
        "5": 1,
        "7": str(client_version or FORCED_CLIENT_VERSION),
        "8": identity["system_software"],
        "9": extras["device_type"],
        "10": extras["carrier"],
        "11": extras["network_type"],
        "12": int(identity["screen_width"]),
        "13": int(identity["screen_height"]),
        "14": str(identity["screen_dpi"]),
        "15": identity["cpu_string"],
        "16": int(identity["memory"]),
        "17": identity["gpu"],
        "18": identity["opengl_string"],
        "19": identity["device_id"],
        "20": extras["client_ip"],
        "21": lang_code,
        "22": str(open_id),
        "23": str(platform),
        "24": extras["device_type"],
        "25": identity["client_device_string"],
        "26": "IND",
        "29": str(access_token),
        "30": 1,
        "41": extras["carrier"],
        "42": extras["network"],
        "57": extras["fingerprint"],
        "60": 108009,
        "61": 3859,
        "62": 5023,
        "64": 3987,
        "65": 108009,
        "66": 3987,
        "67": 108009,
        "70": 4,
        "73": 3,
        "74": identity["app_path"],
        "76": 3,
        "77": f"{identity['invite_code']}|{identity['install_path']}",
        "78": 3,
        "79": 2,
        "81": "64",
        "83": FORCED_CLIENT_VERSION_CODE,
        "85": 3,
        "86": "OpenGLES2",
        "87": 8191,
        "88": platform_int,
        "92": 9570,
        "93": "android",
        "94": CS_CLIENT_ATTESTATION,
        "95": 111207,
        "96": '{"cur_rate":null,"support_etc2":false}',
        "97": 1,
        "99": str(platform),
        "100": str(platform),
        "102": {},
        "104": 11921,
        "105": 1,
        "106": extras["hot_update_url"],
        "107": extras["security_hash"],
    }

    login_data = dict(major_login)
    login_data.update({
        "90": "Coimbatore",
        "91": "TN",
        "99": str(platform),
        "103": 1,
    })

    return (
        crypto.encrypt_aes(crypto.create_proto(_utf8_wire_fields(major_login))),
        crypto.encrypt_aes(crypto.create_proto(_utf8_wire_fields(login_data))),
    )


# ---------------------------------------------------------------------------
# MajorRegister / MajorLogin / GetLoginData
# ---------------------------------------------------------------------------
async def _major_register(release: str, access_token: str, open_id: str,
                          nickname: str, client_version: str, login_url: str,
                          lang_code: str) -> Optional[dict]:
    field14 = bytes(
        ord(char) ^ crypto.KEYSTREAM[index % len(crypto.KEYSTREAM)]
        for index, char in enumerate(open_id)
    )
    fields = {
        1: nickname,
        2: access_token,
        3: open_id,
        5: 102000007,
        6: 4,
        7: 1,
        13: 1,
        14: field14,
        15: lang_code,
        16: 2,
        20: client_version,
        21: 1,
        22: GGRE_RAW,
    }
    payload = crypto.encrypt_aes(crypto.encode_proto_std(_utf8_wire_fields(fields)))
    headers = {
        "Accept": "*/*",
        "Authorization": "Bearer ",
        "Content-Type": "application/x-www-form-urlencoded",
        "ReleaseVersion": str(release),
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "X-Unity-Version": "2018.4.12f1",
    }
    url = login_url.rstrip("/") + "/MajorRegister"
    content = await _http_request("POST", url, headers=headers, data=payload, attempts=2)
    if not content:
        return None

    for offset in (0, 64, 48, 32, 16):
        if offset >= len(content):
            continue
        decoded = crypto.decode_protobuf_2(content[offset:])
        if decoded and 3 in decoded:
            return {str(k): {"data": v} for k, v in decoded.items()}

    if len(content) % 16 == 0:
        try:
            plain = crypto.decrypt_aes(content)
            decoded = crypto.decode_protobuf_2(plain)
            if decoded and 3 in decoded:
                return {str(k): {"data": v} for k, v in decoded.items()}
        except Exception:
            pass
    return None


def _decode_candidate(content: bytes, offsets: Tuple[int, ...]) -> Tuple[Optional[dict], int]:
    best: Optional[dict] = None
    best_score = -1
    best_offset = 0
    for offset in offsets:
        if offset >= len(content):
            continue
        chunk = content[offset:]
        candidate = crypto.decode_protobuf_dict(chunk)
        if not candidate:
            simple = crypto.decode_protobuf_2(chunk)
            if simple:
                candidate = {
                    str(k): {"data": v} for k, v in simple.items()
                }
        if not candidate:
            continue

        keys = set(candidate)
        has_jwt = "8" in keys
        has_url = "10" in keys
        score = len(candidate) + (100 if has_jwt else 0) + (50 if has_url else 0)
        if score > best_score:
            best, best_score, best_offset = candidate, score, offset
            if has_jwt and has_url:
                break
    return best, best_offset


def _extract_key_iv(result: dict, raw: bytes, offset: int) -> Tuple[Optional[bytes], Optional[bytes]]:
    try:
        raw_fields = crypto.extract_raw_fields(raw[offset:])
        for key_field, iv_field in ((22, 23), (24, 25), (6, 7)):
            key = raw_fields.get(key_field)
            iv = raw_fields.get(iv_field)
            if len(key or b"") == 16 and len(iv or b"") == 16:
                return bytes(key), bytes(iv)
    except Exception:
        pass

    found: Dict[int, bytes] = {}
    for key, value in result.items():
        if str(key).startswith("__"):
            continue
        field_value = _field(result, key)
        candidate = _as_bytes(field_value)
        if candidate and len(candidate) == 16:
            try:
                found[int(key)] = candidate
            except (TypeError, ValueError):
                continue
    if len(found) < 2:
        return None, None
    for key_field, iv_field in ((22, 23), (24, 25), (6, 7)):
        if key_field in found and iv_field in found:
            return found[key_field], found[iv_field]
    ordered = sorted(found)
    return found[ordered[0]], found[ordered[1]]


async def _major_login(payload: bytes, login_url: str, release: str,
                       client_version: str) -> Optional[dict]:
    # CS Glory's major_login() header set: capitalised ReleaseVersion,
    # "Bearer " with a trailing space and a per-request X-GA-SV timestamp.
    headers = {
        "Accept": "*/*",
        "Authorization": "Bearer ",
        "Content-Type": "application/x-www-form-urlencoded",
        "ReleaseVersion": str(release),
        "User-Agent": (
            "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
        ),
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "X-Unity-Version": "2018.4.12f1",
    }
    url = login_url.rstrip("/") + "/MajorLogin"
    content = await _http_request("POST", url, headers=headers, data=payload, attempts=2)
    if not content:
        return None

    for marker in (b"Protection Bypass", b"Exploiting loopholes",
                   b"BR_AUTH_ABNORMAL_GAME_CLIENT"):
        if marker in content:
            return None

    best, offset = _decode_candidate(content, _MAJOR_OFFSETS)
    if not best or _field(best, 8) is None:
        return None

    best["__RAW_HEX__"] = content.hex()
    best["__OFFSET__"] = offset
    return best


async def _choose_region(region: str, jwt_token: str, login_url: str,
                         release: str) -> Optional[int]:
    payload = crypto.encrypt_aes(
        crypto.create_proto(_utf8_wire_fields({1: _region(region)}))
    )
    headers = {
        "Accept-Encoding": "gzip",
        "Authorization": f"Bearer {jwt_token}",
        "Connection": "Keep-Alive",
        "Content-Type": "application/x-www-form-urlencoded",
        "ReleaseVersion": str(release),
        "User-Agent": "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "X-Unity-Version": "2018.4.12f1",
    }
    url = login_url.rstrip("/") + "/ChooseRegion"
    response = await _http_request(
        "POST", url, headers=headers, data=payload, attempts=2, return_status=True
    )
    if isinstance(response, tuple):
        return int(response[0])
    return None


async def _get_login_data(payload: bytes, jwt_token: str, server_url: str,
                          release: str) -> Optional[dict]:
    headers = {
        "Accept": "*/*",
        "Authorization": f"Bearer {jwt_token}",
        "Content-Type": "application/x-www-form-urlencoded",
        "ReleaseVersion": str(release),
        "User-Agent": "UnityPlayer/2018.4.12f1",
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "X-Unity-Version": "2018.4.12f1",
    }
    url = server_url.rstrip("/") + "/GetLoginData"
    content = await _http_request("POST", url, headers=headers, data=payload, attempts=2)
    if not content:
        return None

    # CS Glory first looks for the offset carrying both address fields (14 and
    # 32), then falls back to any >= 3-field protobuf decode.
    for offset in _LOGIN_OFFSETS:
        if offset >= len(content):
            continue
        try:
            candidate = crypto.decode_protobuf_dict(content[offset:])
        except Exception:
            continue
        keys = set(candidate)
        if ((("14" in keys) and ("32" in keys)) or (14 in keys and 32 in keys)):
            return candidate
    for offset in _LOGIN_OFFSETS:
        if offset >= len(content):
            continue
        try:
            candidate = crypto.decode_protobuf_dict(content[offset:])
        except Exception:
            continue
        if len(candidate) >= 3:
            return candidate
    for offset in (0, 64, 48, 32, 80):
        if offset >= len(content):
            continue
        try:
            simple = crypto.decode_protobuf_2(content[offset:])
        except Exception:
            continue
        if simple and len(simple) >= 3:
            return {str(k): {"data": v} for k, v in simple.items()}
    decoded, _ = _decode_candidate(content, _LOGIN_OFFSETS)
    if decoded and len(decoded) >= 3:
        return decoded
    return None


def _build_result(*, auth_uid: Any, uid: Any, password: str, open_id: str,
                  access_token: str, token: str, server_url: str,
                  aes_ak: bytes, iv_i: bytes, functional_addrs: Any,
                  informational_addrs: Any, release_version: str,
                  client_version: str, login_payload_data: bytes,
                  account_id: Any, nickname: str, platform: Any,
                  server_time: Any, region: str,
                  server_region_hint: Optional[str] = None) -> Dict[str, Any]:
    """Return the CONTRACT.md key set plus the caller's authoritative region."""
    result: Dict[str, Any] = {
        "auth_uid": str(auth_uid),
        "uid": str(uid),
        "password": password,
        "open_id": open_id,
        "access_token": access_token,
        "token": token,
        "region": _region(region),
        "server_url": server_url,
        "aes_ak": aes_ak,
        "iv_i": iv_i,
        "functional_addrs": functional_addrs,
        "informational_addrs": informational_addrs,
        "release_version": release_version,
        "client_version": client_version,
        "login_payload_data": login_payload_data,
        "account_id": account_id,
        "nickname": nickname,
        "platform": str(platform),
        "server_time": server_time,
    }
    if server_region_hint and server_region_hint != result["region"]:
        result["server_region_hint"] = server_region_hint
    return result


async def _complete_login(*, credentials: dict, region: str, login_url: str,
                          release: str, client_version: str, identity: dict,
                          fallback_account_id: Any, fallback_nickname: str,
                          log: Any) -> Optional[dict]:
    """Run MajorLogin (with ChooseRegion recovery) and GetLoginData."""
    r = _region(region)
    lang = REGION_LANG.get(r, "en")

    major_result: Optional[dict] = None
    login_payload = b""
    for attempt in range(3):
        major_payload, login_payload = _build_payloads(
            credentials["access_token"], credentials["open_id"],
            credentials["platform"], client_version, lang, r, identity,
        )
        major_result = await _major_login(major_payload, login_url, release, client_version)
        if major_result:
            break
        if attempt < 2:
            await asyncio.sleep(0.5 * (2 ** attempt))

    if not major_result:
        _emit(log, "[LOGIN] MajorLogin failed")
        return None

    jwt_token = _field(major_result, 8)
    server_url = _field(major_result, 10)
    if not jwt_token:
        _emit(log, "[LOGIN] MajorLogin returned no JWT")
        return None

    # The JWT's lock_region/noti_region is a server hint, not an instruction to
    # move the account.  Callers (pipeline/gateway) must keep their requested
    # region even when Garena signs a token for a neighbouring region.
    server_region_hint = _region_from_jwt(str(jwt_token))
    if server_region_hint and server_region_hint != r:
        _emit(log, (
            f"[REGION] server hint={server_region_hint} requested={r} "
            "(non-authoritative; keeping requested region)"
        ))

    if not server_url:
        _emit(log, "[LOGIN] server_url missing, choosing region")
        status = await _choose_region(r, str(jwt_token), login_url, release)
        if status is None or not 200 <= int(status) < 300:
            _emit(log, "[LOGIN] ChooseRegion failed")
            return None
        await asyncio.sleep(1.0)
        for attempt in range(3):
            major_payload, login_payload = _build_payloads(
                credentials["access_token"], credentials["open_id"],
                credentials["platform"], client_version, lang, r, identity,
            )
            retry_result = await _major_login(
                major_payload, login_url, release, client_version
            )
            if retry_result and _field(retry_result, 10):
                major_result = retry_result
                server_url = _field(retry_result, 10)
                jwt_token = _field(retry_result, 8) or jwt_token
                break
            if attempt < 2:
                await asyncio.sleep(0.5 * (2 ** attempt))
        if not server_url:
            _emit(log, "[LOGIN] still no server_url after ChooseRegion")
            return None

    server_url = str(server_url).strip()
    raw = bytes.fromhex(major_result.get("__RAW_HEX__", ""))
    offset = int(major_result.get("__OFFSET__", 0) or 0)
    aes_ak, iv_i = _extract_key_iv(major_result, raw, offset)
    if not aes_ak or not iv_i:
        _emit(log, "[LOGIN] AES key/IV extraction failed")
        return None

    login_result = await _get_login_data(login_payload, str(jwt_token), server_url, release)
    if not login_result:
        _emit(log, "[LOGIN] GetLoginData failed")
        return None

    account_id = _field(major_result, 1, fallback_account_id)
    nickname = _field(login_result, 4, fallback_nickname) or fallback_nickname
    return _build_result(
        auth_uid=credentials["auth_uid"],
        uid=credentials["uid"],
        password=credentials["password"],
        open_id=credentials["open_id"],
        access_token=credentials["access_token"],
        token=str(jwt_token),
        server_url=server_url,
        aes_ak=aes_ak,
        iv_i=iv_i,
        functional_addrs=_field(login_result, 14),
        informational_addrs=_field(login_result, 32),
        release_version=release,
        client_version=client_version,
        login_payload_data=login_payload,
        account_id=account_id,
        nickname=str(nickname),
        platform=credentials["platform"],
        server_time=_field(major_result, 21),
        region=r,
        server_region_hint=server_region_hint,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
async def generate_account(region: str, identity: dict, log=None) -> dict | None:
    """Create a brand-new guest account and complete the first MajorLogin."""
    r = _region(region)
    profile = _normalise_identity(identity)

    async with _LOGIN_SEMAPHORE:
        try:
            release, client_version, login_url, gop_url, app_version = await version_config(r)
            lang = REGION_LANG.get(r, "en")

            # CS Glory pauses before registering and uses its fixed guest
            # password convention, retrying the register with its own pacing.
            password = (
                (identity.get("guest_password") if isinstance(identity, dict) else None)
                or CS_GUEST_PASSWORD
            )
            await asyncio.sleep(CS_REGISTER_PACE_DELAY)
            # _guest_register now owns host rotation and bounded retries.
            uid = await _guest_register(password, gop_url, app_version, log, region=r)
            if not uid:
                return None

            await asyncio.sleep(CS_GRANT_PACE_DELAY)
            grant = await _guest_token_grant(
                uid, password, gop_url, app_version, profile,
                prefer_live=False, region=r, log=log,
            )
            if not grant:
                _emit(log, "[GENERATE] token grant failed")
                return None
            open_id, access_token, platform = grant

            nickname = _generate_nickname()
            major_register = await _major_register(
                release, access_token, open_id, nickname,
                client_version, login_url, lang,
            )
            if not major_register:
                _emit(log, "[GENERATE] MajorRegister failed")
                return None

            await asyncio.sleep(MAJOR_REGISTER_PROVISION_DELAY)

            return await _complete_login(
                credentials={
                    "auth_uid": str(uid),
                    "uid": str(uid),
                    "password": password,
                    "open_id": open_id,
                    "access_token": access_token,
                    "platform": platform,
                },
                region=r,
                login_url=login_url,
                release=release,
                client_version=client_version,
                identity=profile,
                fallback_account_id=_field(major_register, 3),
                fallback_nickname=nickname,
                log=log,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _emit(log, f"[GENERATE] error: {type(exc).__name__}")
            return None


async def login_existing(account: dict, identity: dict, log=None) -> dict | None:
    """Refresh a saved guest account with CS Glory's form grant.

    Uses only the saved ``(uid, password)`` and the saved device profile; this
    function never calls guest:register and therefore can never create a
    second account.
    """
    if not isinstance(account, dict):
        return None

    uid = account.get("uid") or account.get("auth_uid")
    password = account.get("password")
    if not uid or not password:
        _emit(log, "[REFRESH] saved credentials missing")
        return None

    auth_uid = str(account.get("auth_uid") or uid)
    r = _region(
        account.get("region")
        or _region_from_jwt(account.get("token"))
        or "IND"
    )
    profile = _normalise_identity(identity)

    async with _LOGIN_SEMAPHORE:
        try:
            release, client_version, login_url, gop_url, app_version = await version_config(r)
            grant = await _guest_token_grant(
                uid, str(password), gop_url, app_version, profile,
                prefer_live=True, region=r, log=log,
            )
            if not grant:
                _emit(log, "[REFRESH] token grant failed")
                return None
            open_id, access_token, platform = grant

            result = await _complete_login(
                credentials={
                    "auth_uid": auth_uid,
                    "uid": str(uid),
                    "password": str(password),
                    "open_id": open_id,
                    "access_token": access_token,
                    "platform": platform,
                },
                region=r,
                login_url=login_url,
                release=release,
                client_version=client_version,
                identity=profile,
                fallback_account_id=account.get("account_id"),
                fallback_nickname=account.get("nickname") or f"Player_{uid}",
                log=log,
            )
            return result
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            _emit(log, f"[REFRESH] error: {type(exc).__name__}")
            return None

