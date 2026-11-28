
"""Total CPU governor for all squad workers.

CPU capping is **opt-in** for the trial run: it stays off unless the dashboard
setting ``cpu_cap_enabled`` is "1".  When enabled, the governor samples live
worker PIDs once per second, re-reads ``cpu_cap_percent`` / ``cpu_warn_percent``
on every sample (no restart needed), warns above the warn percentage, and pauses
the newest squad only after CPU stays above the cap for
``config.CPU_SAMPLE_WINDOW`` seconds.  It never kills the dashboard.

When disabled it never pauses squads or raises ``cpu_throttle``, and it clears
any stale ``cpu_throttle`` left behind by an earlier enabled run.
"""
from __future__ import annotations

import asyncio
import time
from typing import Optional

from squad_worker import config
from squad_worker import cpu as cpuinfo


class CpuGovernor:
    """Background sampler that enforces the optional global CPU budget."""

    def __init__(self, supervisor, db) -> None:
        self.supervisor = supervisor
        self.db = db
        self._task: Optional[asyncio.Task] = None
        self._pids: set[int] = set()
        self._over_since: Optional[float] = None
        self._warned = False
        self._below_since: Optional[float] = None

    # ------------------------------------------------------------------ start
    def start(self) -> None:
        if self._task is None or self._task.done():
            # Clear a stale throttle at boot so a disabled governor cannot hold
            # squad starts back before the first sample runs.
            self._clear_stale_throttle()
            self._task = asyncio.get_running_loop().create_task(self._run())

    async def stop(self) -> None:
        if self._task is not None and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
        self._task = None

    # --------------------------------------------------------------- settings
    def _settings(self) -> tuple[bool, float, float]:
        """Read (enabled, cap_percent, warn_percent) fresh from the DB."""
        try:
            enabled = config.cpu_cap_enabled(self.db)
        except Exception:
            enabled = bool(config.CPU_CAP_ENABLED)
        try:
            cap = config.cpu_cap_percent(self.db)
        except Exception:
            cap = float(config.CPU_CAP_PERCENT)
        try:
            warn = config.cpu_warn_percent(self.db)
        except Exception:
            warn = float(config.CPU_WARN_PERCENT)
        return enabled, cap, warn

    def _clear_stale_throttle(self) -> None:
        """Remove an old cpu_throttle flag; never writes when nothing is stale."""
        try:
            raw = self.db.get_setting(config.CPU_THROTTLE_KEY, "0")
        except Exception:
            return
        if not config.setting_bool(raw):
            return
        try:
            self.db.set_setting(config.CPU_THROTTLE_KEY, "0")
            self._db_log("info", "CPU governor disabled; cleared stale cpu_throttle")
        except Exception:
            pass

    def _set_throttle(self, active: bool) -> None:
        try:
            self.db.set_setting(config.CPU_THROTTLE_KEY, "1" if active else "0")
        except Exception:
            pass

    # --------------------------------------------------------------- sampling
    def sample(self) -> dict[str, float]:
        """Return ``{squad_id: cpu_percent}`` for live children plus a total."""
        values: dict[str, float] = {}
        live_pids: set[int] = set()
        for squad_id, proc_handle in list(self.supervisor.processes.items()):
            pid = int(getattr(proc_handle, "pid", 0) or 0)
            if not pid:
                continue
            live_pids.add(pid)
            if not cpuinfo.pid_alive(pid):
                cpuinfo.forget(pid)
                continue
            try:
                values[str(squad_id)] = float(cpuinfo.cpu_percent(pid))
            except Exception:
                values[str(squad_id)] = 0.0
        for stale in self._pids - live_pids:
            cpuinfo.forget(stale)
        self._pids = live_pids
        values["total"] = sum(values.values())
        return values

    # ------------------------------------------------------------------- loop
    async def _run(self) -> None:
        # Prime the per-PID delta counters; the first reading is always 0.
        self.sample()
        await asyncio.sleep(1.0)
        while True:
            try:
                values = self.sample()
                for squad_id, cpu in values.items():
                    if squad_id == "total":
                        continue
                    try:
                        self.db.upsert_worker_status(str(squad_id), cpu_percent=round(cpu, 2))
                    except Exception:
                        pass
                await self._handle_total(float(values.get("total", 0.0)))
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # never let the governor kill the dashboard
                self._db_log("error", f"CPU governor sample failed: {exc}")
            await asyncio.sleep(1.0)

    async def _handle_total(self, total: float, now: Optional[float] = None) -> None:
        """Apply the current settings to one total-CPU sample.

        ``now`` is injectable for deterministic tests; production uses the
        monotonic clock.  Percentages and the on/off flag are read on every
        call, so dashboard changes take effect without a restart.
        """
        enabled, cap, warn = self._settings()
        if not enabled:
            self._over_since = None
            self._warned = False
            self._below_since = None
            self._clear_stale_throttle()
            return

        now = float(time.monotonic()) if now is None else float(now)
        window = float(config.CPU_SAMPLE_WINDOW)
        if total > cap:
            self._below_since = None
            if self._over_since is None:
                self._over_since = now
            if not self._warned:
                self._warned = True
                self._db_log("warn", f"CPU {total:.1f}% exceeds cap {cap:g}%")
                self._set_throttle(True)
            if now - self._over_since >= window:
                await self._pause_newest(total, cap)
                self._over_since = now
        elif total > warn:
            # Back inside the warning band: the cap breach is no longer sustained.
            self._over_since = None
            self._below_since = None
            if not self._warned:
                self._warned = True
                self._db_log("warn", f"CPU {total:.1f}% approaching cap {cap:g}%")
                self._set_throttle(True)
        else:
            self._over_since = None
            if self._warned:
                if self._below_since is None:
                    self._below_since = now
                elif now - self._below_since >= window:
                    self._warned = False
                    self._below_since = None
                    self._set_throttle(False)
                    self._db_log("info", f"CPU back to {total:.1f}%; throttle cleared")

    async def _pause_newest(self, total: float, cap: Optional[float] = None) -> None:
        if cap is None:
            cap = config.cpu_cap_percent(self.db)
        squads = self.db.list_squads()
        running = {
            str(s["id"]): s
            for s in squads
            if self.supervisor.is_running(str(s["id"]))
        }
        if not running:
            return
        newest = max(running.values(), key=lambda s: float(s.get("created_at") or 0))
        squad_id = str(newest["id"])
        self.supervisor.stop(squad_id)
        self.db.update_squad(
            squad_id,
            status="paused",
            error=f"Paused by CPU governor ({total:.1f}% > {cap:g}%)",
        )
        self._db_log("warn", f"CPU governor paused newest squad {squad_id}")

    def _db_log(self, level: str, message: str) -> None:
        try:
            self.db.add_log("", level, message)
        except Exception:
            pass

