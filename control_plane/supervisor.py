
"""Process supervisor for squad worker children.

The control plane keeps the authoritative desired state in SQLite and tracks the
live child processes in memory. Worker children are started through
``asyncio.create_subprocess_exec`` and receive stop/restart instructions through
the shared ``commands`` table as well as POSIX signals.
"""
from __future__ import annotations

import asyncio
import os
import sys
import time

from squad_worker import config
from squad_worker.db import Database

TERM_TIMEOUT = 10.0


class SquadSupervisor:
    """Start, stop, restart and reconcile squad worker subprocesses."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self.processes: dict[str, asyncio.subprocess.Process] = {}
        self.waiters: dict[str, asyncio.Task] = {}
        self.tasks: set[asyncio.Task] = set()
        self._expected_stop: set[str] = set()
        self._restart_pending: set[str] = set()
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------ helpers
    def _track(self, task: asyncio.Task) -> asyncio.Task:
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return task

    def _running(self, squad_id: str) -> bool:
        proc = self.processes.get(squad_id)
        return proc is not None and proc.returncode is None

    def active_count(self) -> int:
        return sum(1 for squad_id in list(self.processes) if self._running(squad_id))

    def is_running(self, squad_id: str) -> bool:
        return self._running(squad_id)

    def _loop(self) -> asyncio.AbstractEventLoop:
        try:
            return asyncio.get_running_loop()
        except RuntimeError as exc:  # pragma: no cover - API always has a loop
            raise RuntimeError("SquadSupervisor requires a running asyncio loop") from exc

    def _log(self, squad_id: str, level: str, message: str) -> None:
        try:
            self.db.add_log(squad_id, level, message)
        except Exception:
            pass

    # --------------------------------------------------------------- public API
    def start(self, squad_id: str) -> bool:
        """Schedule a worker launch. Returns False if it cannot be started."""
        squad = self.db.get_squad(str(squad_id))
        if not squad:
            self._log(str(squad_id), "error", "Cannot start missing squad")
            return False
        if not squad.get("enabled"):
            self._log(squad_id, "warn", "Cannot start disabled squad")
            return False
        if self._running(squad_id):
            return False
        if self.active_count() >= config.MAX_ACTIVE_SQUADS:
            self._log(
                squad_id,
                "warn",
                f"Active squad limit reached ({config.MAX_ACTIVE_SQUADS})",
            )
            return False
        try:
            # Throttling only means anything while the opt-in CPU cap is on.
            # A stale cpu_throttle from a previous run must not block starts
            # during the trial when capping is disabled.
            if config.cpu_cap_enabled(self.db) and config.setting_bool(
                self.db.get_setting(config.CPU_THROTTLE_KEY, "0")
            ):
                self._log(squad_id, "warn", "CPU governor throttling; new squads paused")
                return False
        except Exception:
            pass
        self._restart_pending.discard(squad_id)
        self.db.update_squad(squad_id, status="starting", error=None)
        self.upsert_status(squad_id, pid=0, error=None)
        self._log(squad_id, "info", "Starting squad worker")
        self._track(self._loop().create_task(self._launch(squad_id)))
        return True

    def stop(self, squad_id: str) -> bool:
        """Ask a worker to stop through the DB, then terminate it if necessary."""
        squad_id = str(squad_id)
        squad = self.db.get_squad(squad_id)
        if not squad:
            return False
        self.db.add_command(squad_id, "stop", {})
        self.db.update_squad(squad_id, status="paused")
        self._log(squad_id, "info", "Stop requested for squad worker")
        if not self._running(squad_id):
            self.upsert_status(squad_id, pid=0)
            return False
        self._expected_stop.add(squad_id)
        self._track(self._loop().create_task(self._terminate(squad_id)))
        return True

    def restart(self, squad_id: str) -> bool:
        """Restart a worker: command the old one, then launch a fresh process."""
        squad_id = str(squad_id)
        squad = self.db.get_squad(squad_id)
        if not squad or not squad.get("enabled"):
            return False
        self.db.add_command(squad_id, "restart", {})
        self._log(squad_id, "info", "Restart requested for squad worker")
        self._restart_pending.add(squad_id)
        if self._running(squad_id):
            self._expected_stop.add(squad_id)
            self._track(self._loop().create_task(self._terminate(squad_id)))
            return True
        self.db.update_squad(squad_id, status="starting", error=None)
        self._track(self._loop().create_task(self._launch(squad_id)))
        return True

    def reconcile(self) -> None:
        """Reconcile live children with the desired state in SQLite.

        Enabled idle/starting (and stale running) squads are started; workers for
        deleted or disabled squads are stopped. Safe to call at every boot.
        """
        squads = self.db.list_squads()
        known = {str(s["id"]) for s in squads}
        for squad_id in list(self.processes):
            if squad_id not in known or not self.db.get_squad(squad_id).get("enabled"):
                self.stop(squad_id)
        for squad in squads:
            squad_id = str(squad["id"])
            if not squad.get("enabled"):
                if self._running(squad_id):
                    self.stop(squad_id)
                continue
            status = str(squad.get("status") or "idle")
            if status in ("idle", "starting", "running") and not self._running(squad_id):
                self.start(squad_id)

    def upsert_status(self, squad_id: str, **fields) -> None:
        try:
            self.db.upsert_worker_status(squad_id, **fields)
        except Exception as exc:
            self._log(squad_id, "error", f"Worker status update failed: {exc}")

    async def shutdown(self) -> None:
        """Stop all children cleanly when the dashboard exits."""
        for squad_id in list(self.processes):
            if not self._running(squad_id):
                continue
            self._expected_stop.add(squad_id)
            try:
                self.db.add_command(squad_id, "stop", {})
            except Exception:
                pass
            await self._terminate(squad_id)
        for task in list(self.tasks):
            if task is not asyncio.current_task():
                task.cancel()
        if self.tasks:
            await asyncio.gather(*self.tasks, return_exceptions=True)
        self.tasks.clear()

    # -------------------------------------------------------------- internals
    async def _launch(self, squad_id: str) -> bool:
        async with self._lock:
            if self._running(squad_id):
                return False
            if self.active_count() >= config.MAX_ACTIVE_SQUADS:
                self._log(squad_id, "warn", "Active squad limit reached at launch")
                return False
            try:
                proc = await asyncio.create_subprocess_exec(
                    sys.executable,
                    "-m",
                    "squad_worker.main",
                    "--squad-id",
                    squad_id,
                    cwd=str(config.ROOT),
                    env=dict(os.environ),
                    stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
            except Exception as exc:
                self._log(squad_id, "error", f"Failed to launch worker: {exc}")
                self.db.update_squad(squad_id, status="error", error=str(exc)[:500])
                self.upsert_status(squad_id, pid=0, error=str(exc)[:500])
                return False
            self.processes[squad_id] = proc
            self.waiters[squad_id] = asyncio.create_task(proc.wait())
        self.upsert_status(
            squad_id, pid=proc.pid or 0, heartbeat=time.time(), error=None
        )
        self.db.update_squad(squad_id, status="starting", error=None)
        self._log(squad_id, "info", f"Worker started with pid {proc.pid}")
        self._track(asyncio.create_task(self._watch(squad_id, proc)))
        return True

    async def _terminate(self, squad_id: str) -> None:
        proc = self.processes.get(squad_id)
        waiter = self.waiters.get(squad_id)
        if proc is None or waiter is None or proc.returncode is not None:
            return
        try:
            proc.terminate()
        except ProcessLookupError:
            return
        try:
            await asyncio.wait_for(asyncio.shield(waiter), timeout=TERM_TIMEOUT)
        except asyncio.TimeoutError:
            self._log(squad_id, "warn", "Worker did not exit in 10s; killing it")
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(asyncio.shield(waiter), timeout=5.0)
            except Exception:
                self._log(squad_id, "error", "Worker could not be killed")

    async def _watch(self, squad_id: str, proc: asyncio.subprocess.Process) -> None:
        waiter = self.waiters.get(squad_id)
        if waiter is None:
            return
        try:
            returncode = await waiter
        except Exception as exc:  # pragma: no cover - defensive
            self._log(squad_id, "error", f"Worker wait failed: {exc}")
            returncode = -1
        async with self._lock:
            if self.processes.get(squad_id) is proc:
                self.processes.pop(squad_id, None)
            if self.waiters.get(squad_id) is waiter:
                self.waiters.pop(squad_id, None)
        self.upsert_status(squad_id, pid=0, heartbeat=0, error=None)
        squad = self.db.get_squad(squad_id)
        if not squad:
            self._log(squad_id, "info", "Worker exited after squad deletion")
            self._expected_stop.discard(squad_id)
            self._restart_pending.discard(squad_id)
            return
        restarting = squad_id in self._restart_pending
        expected = squad_id in self._expected_stop
        self._expected_stop.discard(squad_id)
        self._restart_pending.discard(squad_id)
        if restarting:
            self.db.update_squad(squad_id, status="starting", error=None)
            self._log(squad_id, "info", "Worker exited; relaunching after restart")
            self._track(self._loop().create_task(self._launch(squad_id)))
            return
        if expected or not squad.get("enabled"):
            self.db.update_squad(squad_id, status="paused" if squad.get("enabled") else "idle")
            self._log(squad_id, "info", f"Worker stopped (exit={returncode})")
            return
        if returncode == 0:
            # Preserve a deliberate pause/error state written by the pipeline.
            if squad.get("status") not in ("paused", "error"):
                self.db.update_squad(squad_id, status="idle", error=None)
            self._log(squad_id, "info", "Worker exited cleanly")
        else:
            error = f"worker exited with code {returncode}"
            self.db.update_squad(squad_id, status="error", error=error)
            self.upsert_status(squad_id, error=error)
            self._log(squad_id, "error", error)

