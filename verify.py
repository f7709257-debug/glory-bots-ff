
"""Optional integration smoke check: build the app and call /api/ping in-process.

No external network is used; a temporary data directory is created and removed.
Run with ``python verify.py`` from the repository root.
"""
from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="glory-verify-") as tmp:
        os.environ.setdefault("GLORY_DATA_DIR", tmp)
        os.environ.setdefault("GLORY_DB", str(Path(tmp) / "state.db"))
        os.environ.setdefault("GLORY_TOKEN_FILE", str(Path(tmp) / "token.json"))

        import control_plane.main as main_module

        app = None
        for name in ("create_app", "build_app", "make_app", "get_app", "init_app"):
            factory = getattr(main_module, name, None)
            if callable(factory):
                app = factory()
                break
        if app is None:
            app = getattr(main_module, "app", None)
        if app is None:
            print("FAIL: control_plane.main exposes no app factory")
            return 1

        from aiohttp.test_utils import TestClient, TestServer

        async def _check():
            async with TestClient(TestServer(app)) as client:
                response = await client.get("/api/ping")
                body = await response.json()
                return response.status, body

        status, body = asyncio.run(_check())
        ok = status == 200 and (body.get("ok") is True or body.get("status") == "ok")
        print(f"{'OK' if ok else 'FAIL'}: GET /api/ping -> {status} {body}")
        return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

