"""Squad worker entry point.

    python -m squad_worker.main --squad-id <id> [--once]

Loads the squad from the shared DB, runs :class:`SquadPipeline`, installs a
SIGTERM handler and writes a 5-second heartbeat with portable CPU usage.
"""
from __future__ import annotations

import argparse
import asyncio
import os
import signal
import sys
import time
from typing import Optional

from squad_worker import config
from squad_worker.cpu import cpu_percent, prime as prime_cpu
from squad_worker.db import Database
from squad_worker.pipeline import SquadPipeline


HEARTBEAT_INTERVAL = 5.0


async def _heartbeat(
    db: Database,
    squad_id: str,
    stop_event: asyncio.Event,
    pipeline: SquadPipeline,
) -> None:
    prime_cpu(os.getpid())

    while not stop_event.is_set():
        try:
            squad = db.get_squad(squad_id) or {}
            worker = db.get_worker_status(squad_id) or {}
            try:
                cpu = float(cpu_percent(os.getpid()))
            except Exception:
                cpu = 0.0
            db.upsert_worker_status(
                squad_id,
                pid=os.getpid(),
                heartbeat=time.time(),
                cpu_percent=round(cpu, 2),
                stage=str(squad.get("stage") or worker.get("stage") or ""),
                mode=str(squad.get("next_mode") or worker.get("mode") or ""),
                matches=int(worker.get("matches") or 0),
                error=squad.get("error") or worker.get("error") or None,
            )
        except Exception as exc:
            try:
                db.add_log(squad_id, "warning", f"heartbeat failed: {exc}")
            except Exception:
                pass

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=HEARTBEAT_INTERVAL)
            return
        except asyncio.TimeoutError:
            continue


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m squad_worker.main",
        description="Run one Glory squad worker process.",
    )
    parser.add_argument(
        "--squad-id",
        required=True,
        help="ID of the squad to run (must already exist in the database)",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single pipeline cycle and exit (for smoke tests)",
    )
    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    squad_id = str(args.squad_id).strip()
    if not squad_id:
        print("error: --squad-id must not be empty", file=sys.stderr)
        return 2

    db = Database()
    if db.get_squad(squad_id) is None:
        print(
            f"error: squad {squad_id!r} does not exist in {config.DB_PATH}",
            file=sys.stderr,
        )
        return 2

    pipeline = SquadPipeline(squad_id, db, log=None)
    stop_event = asyncio.Event()

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    def _handle_signal() -> None:
        stop_event.set()
        pipeline.request_stop()

    for signum in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(signum, _handle_signal)
        except (NotImplementedError, RuntimeError, ValueError):
            try:
                signal.signal(signum, lambda *_sig: _handle_signal())
            except Exception:
                pass

    async def _runner() -> None:
        heartbeat = asyncio.create_task(
            _heartbeat(db, squad_id, stop_event, pipeline)
        )
        try:
            if args.once:
                await pipeline.run_cycle()
            else:
                await pipeline.run(stop_event)
        except asyncio.CancelledError:
            pass
        finally:
            stop_event.set()
            pipeline.request_stop()
            heartbeat.cancel()
            try:
                await heartbeat
            except (asyncio.CancelledError, Exception):
                pass

    code = 0
    try:
        loop.run_until_complete(_runner())
    except KeyboardInterrupt:
        code = 130
    except Exception as exc:
        print(f"error: squad worker crashed: {exc}", file=sys.stderr)
        code = 1
    finally:
        try:
            loop.close()
        except Exception:
            pass
    return code


if __name__ == "__main__":
    raise SystemExit(main())
