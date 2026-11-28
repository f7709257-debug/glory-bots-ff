
"""Atomic, corruption-safe on-disk token cache (standard library only)."""
from __future__ import annotations

import base64
import copy
import json
import logging
import os
import shutil
import threading
import time
from typing import Any, Dict, Optional

from . import config

_LOG = logging.getLogger(__name__)
_BYTES_MARKER = "__bytes_hex__"


# ---------------------------------------------------------------------------
# JSON helpers
# ---------------------------------------------------------------------------
def _encode_bytes(value: Any) -> Any:
    """Recursively wrap bytes as ``{"__bytes_hex__": hex}`` for JSON."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {_BYTES_MARKER: bytes(value).hex()}
    if isinstance(value, dict):
        return {str(k): _encode_bytes(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_encode_bytes(v) for v in value]
    return value


def _decode_bytes(value: Any) -> Any:
    """Inverse of :func:`_encode_bytes`; never mutates the cached object."""
    if isinstance(value, dict):
        if set(value) == {_BYTES_MARKER} and isinstance(value[_BYTES_MARKER], str):
            try:
                return bytes.fromhex(value[_BYTES_MARKER])
            except ValueError:
                return copy.deepcopy(value)
        return {k: _decode_bytes(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_decode_bytes(v) for v in value]
    return value


def _jwt_exp(token: Any) -> Optional[float]:
    """Read the ``exp`` claim without verifying the JWT signature."""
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
    exp = payload.get("exp")
    try:
        return float(exp) if exp is not None else None
    except (TypeError, ValueError):
        return None


def is_expired(entry: dict, margin: float = 0) -> bool:
    """True when ``entry`` should be refreshed.

    Expiry order: explicit ``jwt_exp``, ``expires_at``/``token_expires_at``,
    the JWT's own ``exp`` claim, then ``cached_at + config.TOKEN_CACHE_TTL``.
    ``margin`` treats tokens about to expire as expired.
    """
    if not isinstance(entry, dict):
        return True

    exp: Any = entry.get("jwt_exp")
    if exp is None:
        exp = entry.get("expires_at")
    if exp is None:
        exp = entry.get("token_expires_at")
    if exp is None:
        for key in ("token", "access_token"):
            exp = _jwt_exp(entry.get(key))
            if exp is not None:
                break

    if exp is None:
        cached = entry.get("cached_at")
        if cached is None:
            return True
        try:
            exp = float(cached) + float(config.TOKEN_CACHE_TTL)
        except (TypeError, ValueError):
            return True

    try:
        return time.time() + float(margin) >= float(exp)
    except (TypeError, ValueError):
        return True


# ---------------------------------------------------------------------------
# Cache
# ---------------------------------------------------------------------------
class TokenCache:
    """JSON cache keyed by ``auth_uid`` with a single backup file."""

    def __init__(self, path: str | None = None):
        self.path = str(path or config.TOKEN_FILE)
        self.tmp_path = self.path + ".tmp"
        self.bak_path = self.path + ".bak"
        self._lock = threading.RLock()
        parent = os.path.dirname(os.path.abspath(self.path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._entries: Dict[str, Dict[str, Any]] = self._load()

    # ------------------------------------------------------------------ public
    def get(self, auth_uid: str) -> dict | None:
        """Return a live entry, or ``None`` when missing/expired."""
        key = str(auth_uid)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None or is_expired(entry):
                return None
            return _decode_bytes(copy.deepcopy(entry))

    def peek(self, auth_uid: str) -> dict | None:
        """Return the entry even when expired (for refresh flows)."""
        key = str(auth_uid)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            return _decode_bytes(copy.deepcopy(entry))

    def all(self) -> dict[str, dict]:
        """Return all unexpired entries keyed by ``auth_uid``."""
        with self._lock:
            return {
                key: _decode_bytes(copy.deepcopy(entry))
                for key, entry in self._entries.items()
                if not is_expired(entry)
            }

    def set(self, auth_uid: str, data: dict) -> None:
        """Store ``data`` with timestamps and atomically replace the cache file."""
        key = str(auth_uid)
        if not isinstance(data, dict):
            raise TypeError("token cache entries must be dicts")

        entry = _encode_bytes(copy.deepcopy(data))
        entry["cached_at"] = time.time()
        for token_key in ("token", "access_token"):
            exp = _jwt_exp(entry.get(token_key))
            if exp is not None:
                entry["jwt_exp"] = exp
                break

        with self._lock:
            self._entries[key] = entry
            self._save()

    def invalidate(self, auth_uid: str) -> None:
        """Remove one entry; a no-op when it is not cached."""
        key = str(auth_uid)
        with self._lock:
            if key not in self._entries:
                return
            del self._entries[key]
            self._save()

    # ----------------------------------------------------------------- private
    def _load(self) -> Dict[str, Dict[str, Any]]:
        if not os.path.exists(self.path):
            return {}
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
            if not isinstance(data, dict):
                raise ValueError("token cache root must be a JSON object")
            return {str(k): v for k, v in data.items() if isinstance(v, dict)}
        except Exception as exc:
            corrupt_path = f"{self.path}.corrupt.{int(time.time() * 1000)}"
            try:
                os.replace(self.path, corrupt_path)
                _LOG.warning("quarantined corrupt token cache: %s", corrupt_path)
            except OSError:
                try:
                    shutil.copy2(self.path, corrupt_path)
                    os.unlink(self.path)
                    _LOG.warning("quarantined corrupt token cache: %s", corrupt_path)
                except OSError:
                    _LOG.warning("could not quarantine corrupt token cache: %s", exc)
            return {}

    def _save(self) -> None:
        payload = json.dumps(self._entries, indent=2, sort_keys=True).encode("utf-8")

        # Write the exact ``<path>.tmp`` name required by the contract.
        with open(self.tmp_path, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())

        had_backup = False
        if os.path.exists(self.path):
            os.replace(self.path, self.bak_path)  # keeps exactly one .bak
            had_backup = True

        try:
            os.replace(self.tmp_path, self.path)
        except Exception:
            if had_backup and os.path.exists(self.bak_path) and not os.path.exists(self.path):
                os.replace(self.bak_path, self.path)
            raise

