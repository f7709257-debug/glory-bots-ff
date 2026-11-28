"""Environment-driven configuration for the bot.

Follows the pattern from environment configuration: env vars win, no interactive prompts,
so the same tree works on Docker / Railway / Pterodactyl / plain Linux.
"""
from __future__ import annotations

import math
import os
from pathlib import Path
from typing import Any, Optional


def env_str(name: str, default: str) -> str:
    value = os.environ.get(name)
    return default if value is None or value == "" else value


def env_int(name: str, default: int) -> int:
    try:
        return int(str(env_str(name, str(default))).strip())
    except Exception:
        return int(default)


def env_float(name: str, default: float) -> float:
    try:
        return float(str(env_str(name, str(default))).strip())
    except Exception:
        return float(default)


def env_positive_float(name: str, default: float) -> float:
    """Parse a finite, strictly positive float; bad values use the default."""
    try:
        result = float(str(env_str(name, str(default))).strip())
    except (TypeError, ValueError):
        return float(default)
    if not math.isfinite(result) or result <= 0:
        return float(default)
    return result


def env_bool(name: str, default: bool) -> bool:
    return str(env_str(name, "1" if default else "0")).strip().lower() in (
        "1", "true", "yes", "y", "on"
    )


def _parse_port(value: Any) -> Optional[int]:
    """Accept ``14520`` or ``host:14520``; reject junk/out-of-range values."""
    text = str(value or "").strip()
    if not text:
        return None
    if ":" in text:
        text = text.rsplit(":", 1)[1].strip()
    try:
        port = int(text)
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def env_port(*names: str, default: int = 8000) -> int:
    """First valid port wins.  WEB_PORT is checked before generic PaaS PORT."""
    for name in names:
        parsed = _parse_port(os.environ.get(name))
        if parsed is not None:
            return parsed
    return int(default)


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader; real environment variables always win."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for line in lines:
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        if text.startswith("export "):
            text = text[7:].strip()
        if "=" not in text:
            continue
        key, value = text.split("=", 1)
        key = key.strip()
        if not key or key in os.environ:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        os.environ[key] = value


ROOT = Path(__file__).resolve().parent.parent
_load_dotenv(ROOT / ".env")
DATA_DIR = Path(env_str("GLORY_DATA_DIR", str(ROOT / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)

DB_PATH = env_str("GLORY_DB", str(DATA_DIR / "state.db"))
TOKEN_FILE = env_str("GLORY_TOKEN_FILE", str(DATA_DIR / "token.json"))
DEVICE_FILE = env_str("GLORY_DEVICES_FILE", str(DATA_DIR / "devices.json"))
GUILD_INFO_CACHE_FILE = env_str("GLORY_GUILD_INFO_CACHE", str(DATA_DIR / "guild_info_cache.json"))
VERSION_FILE = env_str("GLORY_VERSION_FILE", str(DATA_DIR / "version.json"))
LOG_DIR = Path(env_str("GLORY_LOG_DIR", str(DATA_DIR / "logs")))
LOG_DIR.mkdir(parents=True, exist_ok=True)

WEB_HOST = env_str("WEB_HOST", "0.0.0.0")
# Users sometimes paste the public address (``78.154.103.8:14520``) into the
# port/host fields.  Strip any port from WEB_HOST and always bind the container
# wildcard so the PaaS proxy can reach the dashboard.
if ":" in WEB_HOST and not WEB_HOST.startswith("["):
    WEB_HOST = WEB_HOST.rsplit(":", 1)[0].strip() or "0.0.0.0"
if WEB_HOST not in ("0.0.0.0", "::", ""):
    WEB_HOST = "0.0.0.0"
# WEB_PORT explicitly wins over generic PORT, which Wispbyte/PaaS may inject
# as 8080.  Accept either ``14520`` or ``host:14520`` in either variable.
WEB_PORT = env_port("WEB_PORT", "PORT", default=8000)

# --- CPU / pacing budget -------------------------------------------------
# Trial run: global CPU capping is OPT-IN.  The dashboard setting is
# authoritative; this env flag is only used until that setting exists.
CPU_CAP_ENABLED = env_bool("GLORY_CPU_CAP_ENABLED", False)
CPU_CAP_PERCENT = env_float("GLORY_CPU_CAP_PERCENT", 10.0)
CPU_WARN_PERCENT = env_float("GLORY_CPU_WARN_PERCENT", 8.0)
CPU_SAMPLE_WINDOW = env_float("GLORY_CPU_SAMPLE_WINDOW", 10.0)

# Settings-table keys (read/written by /api/settings and db.get_setting).
CPU_CAP_ENABLED_KEY = "cpu_cap_enabled"
CPU_CAP_PERCENT_KEY = "cpu_cap_percent"
CPU_WARN_PERCENT_KEY = "cpu_warn_percent"
CPU_THROTTLE_KEY = "cpu_throttle"
CPU_CAP_ENABLED_DEFAULT = "0"
CPU_CAP_PERCENT_DEFAULT = "10"
CPU_WARN_PERCENT_DEFAULT = "8"
CPU_SETTING_DEFAULTS = {
    CPU_CAP_ENABLED_KEY: CPU_CAP_ENABLED_DEFAULT,
    CPU_CAP_PERCENT_KEY: CPU_CAP_PERCENT_DEFAULT,
    CPU_WARN_PERCENT_KEY: CPU_WARN_PERCENT_DEFAULT,
}

_TRUE_VALUES = frozenset({"1", "true", "yes", "y", "on"})


def setting_bool(value: Any, default: bool = False) -> bool:
    """Parse a settings-table value as a boolean flag."""
    if value is None:
        return bool(default)
    return str(value).strip().lower() in _TRUE_VALUES


def setting_float(value: Any, default: float) -> float:
    """Parse a settings-table percentage; invalid values use the default."""
    try:
        result = float(str(value).strip())
    except (TypeError, ValueError):
        return float(default)
    if not math.isfinite(result) or result < 0:
        return float(default)
    return result


def cpu_cap_enabled(db: Any) -> bool:
    """Whether the global CPU governor is enabled for *db* (dashboard wins)."""
    default = "1" if CPU_CAP_ENABLED else CPU_CAP_ENABLED_DEFAULT
    return setting_bool(db.get_setting(CPU_CAP_ENABLED_KEY, default), CPU_CAP_ENABLED)


def cpu_cap_percent(db: Any) -> float:
    """Current cap percentage from the settings table, re-read on every sample."""
    value = db.get_setting(CPU_CAP_PERCENT_KEY, CPU_CAP_PERCENT_DEFAULT)
    return setting_float(value, CPU_CAP_PERCENT)


def cpu_warn_percent(db: Any) -> float:
    """Current warning percentage from the settings table, re-read on every sample."""
    value = db.get_setting(CPU_WARN_PERCENT_KEY, CPU_WARN_PERCENT_DEFAULT)
    return setting_float(value, CPU_WARN_PERCENT)
MOVE_TICK_HZ = env_float("GLORY_MOVE_TICK_HZ", 4.5)
MOVE_TICK_JITTER = env_float("GLORY_MOVE_TICK_JITTER", 0.12)
MAX_ACTIVE_SQUADS = env_int("GLORY_MAX_ACTIVE_SQUADS", 2)
MAX_CONCURRENT_GENERATIONS = env_int("GLORY_MAX_CONCURRENT_GENERATIONS", 2)
LOGIN_SEMAPHORE_SIZE = env_int("GLORY_LOGIN_SEMAPHORE", 2)

# --- Squad / team --------------------------------------------------------
TEAM_SIZE = env_int("GLORY_TEAM_SIZE", 4)
PEER_WAIT_TIMEOUT = env_float("GLORY_PEER_WAIT_TIMEOUT", 30.0)
INVITE_TIMEOUT = env_float("GLORY_INVITE_TIMEOUT", 15.0)
TEAM_RETRY_LIMIT = env_int("GLORY_TEAM_RETRY_LIMIT", 2)
TEAM_SEND_TIMEOUT = env_float("GLORY_TEAM_SEND_TIMEOUT", 5.0)
PEER_RECONNECT_ATTEMPTS = env_int("GLORY_PEER_RECONNECT_ATTEMPTS", 2)
PEER_RECONNECT_DELAY = env_float("GLORY_PEER_RECONNECT_DELAY", 0.25)
PEER_POLL_INTERVAL = env_float("GLORY_PEER_POLL_INTERVAL", 0.1)
LIVENESS_POLL_INTERVAL = env_float("GLORY_LIVENESS_POLL_INTERVAL", 0.1)
GATEWAY_RECONNECT_ATTEMPTS = env_int("GLORY_GATEWAY_RECONNECT_ATTEMPTS", 3)
GATEWAY_RECONNECT_DELAY = env_float("GLORY_GATEWAY_RECONNECT_DELAY", 0.25)
MATCH_COOLDOWN_MIN = env_float("GLORY_MATCH_COOLDOWN_MIN", 8.0)
MATCH_COOLDOWN_MAX = env_float("GLORY_MATCH_COOLDOWN_MAX", 15.0)

# Canonical normal CS Glory (canonical CS client:78, 2720-2725, 2755-2760)
# re-sends READY + START on the same TCP socket every 90s while SEARCHING;
# match-found is an inbound 0300 frame, not a timeout.  There is no canonical
# confirm/refute or 180s match-found deadline.
CS_TEAM_START_RETRY = env_positive_float("GLORY_CS_TEAM_START_RETRY", 90.0)
# Local bounded safety wait used by the pipeline when no match-found frame has
# arrived.  Deployment policy: 5 minutes; on expiry the pipeline leaves the old
# team and forms a fresh one instead of pausing.  This is NOT a canonical value.
MATCH_SEARCH_TIMEOUT = env_positive_float("GLORY_MATCH_SEARCH_TIMEOUT", 300.0)
# Short pause between abandoning an unmatched team and issuing fresh invites.
MATCH_REFORM_DELAY = env_float("GLORY_MATCH_REFORM_DELAY", 3.0)
MATCH_RESULT_DELAY = env_float("GLORY_MATCH_RESULT_DELAY", 6.45)

BR_MATCH_MODE = env_int("GLORY_BR_MATCH_MODE", 2)
CS_MATCH_MODE = env_int("GLORY_CS_MATCH_MODE", 6)


def resolve_match_mode(game_mode: int) -> int:
    """Return the ranked ``match_mode`` for a numeric ``game_mode``."""
    try:
        mode = int(game_mode)
    except (TypeError, ValueError):
        return BR_MATCH_MODE
    return CS_MATCH_MODE if mode == 15 else BR_MATCH_MODE

# Repeated info/warning logs are shown once per stage / once per window.
LOG_RATE_LIMIT_SECONDS = env_float("GLORY_LOG_RATE_LIMIT_SECONDS", 10.0)

# --- Homer ---------------------------------------------------------------
# Garena OB44 blocks active skills during the CS purchase phase (~20s after
# the match starts).  OB43 reduced Senses Shockwave's cooldown from 90s to 60s.
# Keep the caster legal: first cast after the purchase phase, then one cast
# per real cooldown window (jitter is only a small spread around that window).
HOMOR_CS_START_DELAY = env_positive_float("GLORY_HOMOR_CS_START_DELAY", 20.0)
HOMOR_CS_INTERVAL = env_positive_float("GLORY_HOMOR_CS_INTERVAL", 60.0)
HOMOR_BR_INTERVAL = env_positive_float("GLORY_HOMOR_BR_INTERVAL", 4.0)
HOMOR_JITTER = env_float("GLORY_HOMOR_JITTER", 0.25)

# --- Token cache ---------------------------------------------------------
TOKEN_CACHE_TTL = env_float("GLORY_TOKEN_CACHE_TTL", 8 * 3600)
TOKEN_REFRESH_MARGIN = env_float("GLORY_TOKEN_REFRESH_MARGIN", 15 * 60)
TOKEN_REFRESH_CHECK_INTERVAL = env_float("GLORY_TOKEN_REFRESH_CHECK", 300.0)

# --- Protocol / networking ----------------------------------------------
TCP_READ_TIMEOUT = env_float("GLORY_TCP_READ_TIMEOUT", 0.5)
UDP_SOCKET_TIMEOUT = env_float("GLORY_UDP_SOCKET_TIMEOUT", 0.2)
HTTP_TIMEOUT = env_float("GLORY_HTTP_TIMEOUT", 20.0)
# Opt-in raw UDP frame logger for diagnosing failed 447 ACK / missing 2001.
# Off by default; when enabled, only the first N datagrams are logged as hex.
MATCH_UDP_DEBUG = env_bool("GLORY_MATCH_UDP_DEBUG", False)
MATCH_UDP_DEBUG_FRAMES = env_int("GLORY_MATCH_UDP_DEBUG_FRAMES", 12)

# MSDK guest register/grant networking.  Jio mobile WiFi intermittently hands
# out AAAA-only DNS answers and drops IPv6 connects, so IPv4 is forced by
# default on the dedicated aiohttp connector.  All values below are clamped so
# a bad environment cannot turn a bounded retry loop into a hang.
FORCE_IPV4 = env_bool("GLORY_FORCE_IPV4", True)
MSDK_PROXY = env_str("GLORY_PROXY", "")  # e.g. http://user:pass@host:port
MSDK_HOST_ATTEMPTS = max(1, min(env_int("GLORY_MSDK_HOST_ATTEMPTS", 2), 5))
MSDK_BACKOFF = max(0.0, min(env_float("GLORY_MSDK_BACKOFF", 0.5), 5.0))
MSDK_DNS_TTL = max(30.0, min(env_float("GLORY_MSDK_DNS_TTL", 300.0), 86400.0))
MSDK_REFRESH_VERSION_ON_FAIL = env_bool("GLORY_MSDK_REFRESH_VERSION_ON_FAIL", True)

# --- Dashboard -----------------------------------------------------------
UI_POLL_SECONDS = env_int("GLORY_UI_POLL_SECONDS", 8)
SESSION_TTL_SECONDS = env_int("GLORY_SESSION_TTL", 7 * 24 * 3600)
LOG_RETENTION = env_int("GLORY_LOG_RETENTION", 500)
