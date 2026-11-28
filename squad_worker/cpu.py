
"""Portable CPU sampling for squad workers and the control-plane governor.

``psutil`` is preferred when available, but it is optional: on Termux and
minimal Linux images it often fails to build. This module falls back to reading
``/proc/<pid>/stat``, which needs no native extension. The first sample for a
PID primes the delta counter and returns 0.0, matching psutil's behaviour.
"""
from __future__ import annotations

import os
import time
from typing import Optional

try:  # optional; do not make installation depend on a C extension
    import psutil  # type: ignore
except Exception:  # pragma: no cover - depends on the host
    psutil = None  # type: ignore

try:
    _CLK_TCK = int(os.sysconf("SC_CLK_TCK"))
except Exception:  # pragma: no cover
    _CLK_TCK = 100

_PRIOR: dict[int, tuple[float, int]] = {}


def cpu_count() -> int:
    try:
        return int(os.cpu_count() or 1)
    except Exception:  # pragma: no cover
        return 1


def pid_alive(pid: int) -> bool:
    """True when *pid* is a live, non-zombie process."""
    pid = int(pid or 0)
    if pid <= 0:
        return False
    if psutil is not None:
        try:
            proc = psutil.Process(pid)
            return proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except Exception:
        return False


def _proc_ticks(pid: int) -> Optional[int]:
    """Return utime+stime clock ticks for *pid*, or None if unreadable."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            raw = fh.read()
        # comm may contain spaces/parentheses; fields resume after final ')'.
        # Index 11 = utime (field 14), 12 = stime (field 15).
        tail = raw[raw.rfind(b")") + 2:].split()
        return int(tail[11]) + int(tail[12])
    except Exception:
        return None


def cpu_percent(pid: Optional[int] = None) -> float:
    """Percent of one core used by *pid* since the previous call.

    100 means one core fully busy. The first call for a PID primes the counter
    and returns 0.0.
    """
    pid = int(pid or os.getpid())
    if psutil is not None:
        try:
            return float(psutil.Process(pid).cpu_percent(interval=None))
        except Exception:
            pass  # fall back to /proc for this sample
    ticks = _proc_ticks(pid)
    if ticks is None:
        return 0.0
    now = time.monotonic()
    previous = _PRIOR.get(pid)
    _PRIOR[pid] = (now, ticks)
    if previous is None:
        return 0.0
    elapsed = now - previous[0]
    if elapsed <= 0:
        return 0.0
    delta = ticks - previous[1]
    if delta < 0:  # PID reuse
        return 0.0
    return round(delta / float(_CLK_TCK) / elapsed * 100.0, 2)


def prime(pid: Optional[int] = None) -> None:
    """Prime the delta counter so the next reading is meaningful."""
    cpu_percent(pid)


def forget(pid: int) -> None:
    _PRIOR.pop(int(pid), None)

