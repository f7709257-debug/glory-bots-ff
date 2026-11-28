
"""Read-only live checks for the Glory control plane.

The script only issues GET requests (plus a short-lived SSE read) against a
running dashboard and prints a concise PASS/FAIL/BLOCKED report.  It never
logs in, changes configuration, touches the database, or starts a worker.

Usage::

    python live_check.py [--base http://127.0.0.1:8000] [--squad sq_...]

With no ``--base`` (and no ``GLORY_BASE_URL``), 127.0.0.1:8000 is tried first
and localhost:8000 is used as a fallback.  Authenticated endpoints are reported
as BLOCKED when they answer 401/403; no credential is guessed or submitted.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

DEFAULT_SQUAD = "sq_899af70c3705"
DEFAULT_BASES = ("http://127.0.0.1:8000", "http://localhost:8000")
HTML_MARKERS = ("Monitor", 'data-page="monitor"', 'id="sidebar"')
AUTH_STATUSES = frozenset({401, 403})
_PROJECT_DIR = Path(__file__).resolve().parent
_DIAGNOSE_PATH = str(_PROJECT_DIR / "diagnose.py")
_DIAGNOSE_PYCACHE = str(_PROJECT_DIR / ".diagnose_pycache")
_DIAGNOSE_PYTHONPATH = str(_PROJECT_DIR)

GetFunc = Callable[..., "HttpResult"]
StreamFunc = Callable[..., "StreamResult"]
DiagnoseFunc = Callable[[str], Tuple[str, int]]


@dataclass(frozen=True)
class HttpResult:
    status: Optional[int]
    body: bytes = b""
    headers: Mapping[str, str] = field(default_factory=dict)
    error: str = ""


@dataclass(frozen=True)
class StreamResult:
    status: Optional[int]
    frames: int = 0
    sample: str = ""
    error: str = ""


@dataclass(frozen=True)
class CheckResult:
    name: str
    state: str  # PASS | FAIL | BLOCKED | SKIP
    status: Optional[int]
    detail: str


# ------------------------------------------------------------------ HTTP client
def http_get(url: str, timeout: float = 5.0) -> HttpResult:
    """Issue a single GET; network/HTTP errors are returned, never raised."""
    request = urllib.request.Request(
        url,
        method="GET",
        headers={"Accept": "*/*", "User-Agent": "glory-live-check/1.0"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return HttpResult(
                int(response.status),
                response.read(),
                dict(response.headers.items()),
            )
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read()
        except Exception:
            body = b""
        return HttpResult(int(exc.code), body, dict(exc.headers or {}), str(exc.reason))
    except Exception as exc:
        return HttpResult(None, b"", {}, f"{type(exc).__name__}: {exc}")


def stream_frames(url: str, timeout: float = 3.0, max_bytes: int = 65536) -> StreamResult:
    """Connect briefly to an SSE endpoint and count ``data:`` frames."""
    request = urllib.request.Request(
        url,
        method="GET",
        headers={"Accept": "text/event-stream", "Cache-Control": "no-cache"},
    )
    deadline = time.monotonic() + max(0.1, timeout)
    chunks: List[bytes] = []
    total = 0
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = int(response.status)
            while total < max_bytes and time.monotonic() < deadline:
                try:
                    chunk = response.read1(4096) if hasattr(response, "read1") else response.read(4096)
                except (TimeoutError, OSError):
                    break  # expected when the stream stays open but idle
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if any(line.startswith(b"data:") for line in b"".join(chunks).splitlines()):
                    break
            text = b"".join(chunks).decode("utf-8", "replace")
            data_lines = [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
            return StreamResult(status, len(data_lines), data_lines[0][:120] if data_lines else "")
    except urllib.error.HTTPError as exc:
        return StreamResult(int(exc.code), 0, "", str(exc.reason))
    except Exception as exc:
        return StreamResult(None, 0, "", f"{type(exc).__name__}: {exc}")


# ------------------------------------------------------------------- formatting
def as_json(result: HttpResult) -> Optional[Dict[str, Any]]:
    try:
        value = json.loads(result.body.decode("utf-8", "replace"))
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


def as_text(result: HttpResult) -> str:
    return result.body.decode("utf-8", "replace")


def response_check(name: str, result: HttpResult) -> CheckResult:
    """Check a JSON endpoint whose contract is ``{"ok": true, ...}``."""
    if result.status in AUTH_STATUSES:
        return CheckResult(name, "BLOCKED", result.status, "auth required; no login attempted")
    if result.status is None:
        return CheckResult(name, "FAIL", None, f"unreachable: {result.error}")
    if result.status != 200:
        return CheckResult(name, "FAIL", result.status, f"HTTP {result.status}: {as_text(result)[:120]}")
    payload = as_json(result)
    if not payload or payload.get("ok") is not True:
        return CheckResult(name, "FAIL", 200, "JSON response missing ok=true")
    return CheckResult(name, "PASS", 200, "ok=true")


def html_check(result: HttpResult) -> CheckResult:
    name = "root HTML"
    if result.status in AUTH_STATUSES:
        return CheckResult(name, "BLOCKED", result.status, "auth required; no login attempted")
    if result.status is None:
        return CheckResult(name, "FAIL", None, f"unreachable: {result.error}")
    if result.status != 200:
        return CheckResult(name, "FAIL", result.status, f"HTTP {result.status}")
    text = as_text(result)
    missing = [marker for marker in HTML_MARKERS if marker not in text]
    if missing:
        return CheckResult(name, "FAIL", 200, "missing: " + ", ".join(missing))
    return CheckResult(name, "PASS", 200, "monitor markers present")


def sse_check(result: StreamResult) -> CheckResult:
    name = "stream (SSE)"
    if result.status in AUTH_STATUSES:
        return CheckResult(name, "BLOCKED", result.status, "auth required; no frames observable")
    if result.status is None:
        return CheckResult(name, "FAIL", None, f"unreachable: {result.error}")
    if result.status != 200:
        return CheckResult(name, "FAIL", result.status, f"HTTP {result.status}")
    if result.frames < 1:
        return CheckResult(name, "FAIL", 200, "no SSE data: frame within timeout")
    return CheckResult(name, "PASS", 200, f"{result.frames} frame(s); first={result.sample or '<empty>'}")


def diagnose_cli(squad: str, timeout: float = 90.0) -> Tuple[str, int]:
    """Run the existing read-only diagnostic CLI with the pinned test env."""
    env = os.environ.copy()
    env["PYTHONPYCACHEPREFIX"] = _DIAGNOSE_PYCACHE
    env["PYTHONPATH"] = _DIAGNOSE_PYTHONPATH
    command = [
        sys.executable, _DIAGNOSE_PATH,
        "--squad", squad, "--logs", "50",
    ]
    try:
        done = subprocess.run(
            command, cwd=str(_PROJECT_DIR), env=env, capture_output=True,
            text=True, timeout=timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        return f"diagnose timed out after {timeout:g}s", 1
    except OSError as exc:
        return f"diagnose could not start: {exc}", 1
    return done.stdout + done.stderr, int(done.returncode)


def diagnose_check(squad: str, text: str, returncode: int) -> CheckResult:
    name = "diagnose"
    if returncode != 0:
        return CheckResult(name, "FAIL", None, f"exit={returncode}: {text[:120]}")
    if "Glory diagnosis" not in text or f"=== Squad {squad} ===" not in text:
        return CheckResult(name, "FAIL", 0, "report missing expected sections")
    return CheckResult(name, "PASS", 0, "report generated")


# ------------------------------------------------------------------- orchestration
def resolve_base(get: GetFunc = http_get) -> Tuple[str, Optional[HttpResult]]:
    """Return the first reachable base URL and its /health probe result."""
    for base in DEFAULT_BASES:
        probe = get(base.rstrip("/") + "/health", timeout=3.0)
        if probe.status is not None:
            return base, probe
    return DEFAULT_BASES[0], None


def run_checks(
    base_url: str,
    squad: str = DEFAULT_SQUAD,
    *,
    get: GetFunc = http_get,
    stream: StreamFunc = stream_frames,
    diagnose: Optional[DiagnoseFunc] = None,
    health_result: Optional[HttpResult] = None,
    timeout: float = 5.0,
    stream_timeout: float = 3.0,
) -> Tuple[List[CheckResult], bool]:
    """Run every read-only check and return (results, reachable)."""
    base = base_url.rstrip("/")
    paths = {
        "health": "/health",
        "ping": "/api/ping",
        "squad status": f"/api/squads/{squad}/status",
        "squad monitor": f"/api/squads/{squad}/monitor",
        "squad events": f"/api/squads/{squad}/events?limit=10",
        "root HTML": "/",
    }
    responses = {name: get(base + path, timeout=timeout) for name, path in paths.items()}
    if health_result is not None:
        responses["health"] = health_result

    results = [
        response_check("health", responses["health"]),
        response_check("ping", responses["ping"]),
        response_check("squad status", responses["squad status"]),
        response_check("squad monitor", responses["squad monitor"]),
        response_check("squad events", responses["squad events"]),
        sse_check(stream(base + f"/api/squads/{squad}/stream", timeout=stream_timeout)),
        html_check(responses["root HTML"]),
    ]
    if diagnose is None:
        results.append(CheckResult("diagnose", "SKIP", None, "not requested"))
    else:
        text, code = diagnose(squad)
        results.append(diagnose_check(squad, text, code))
    reachable = responses["health"].status is not None
    return results, reachable


def format_report(
    results: List[CheckResult], base_url: str, squad: str, reachable: bool
) -> str:
    lines = [
        f"Glory live check (READ-ONLY) base={base_url} squad={squad}",
        f"SERVER: {'reachable' if reachable else 'UNREACHABLE'}",
    ]
    for item in results:
        status = "-" if item.status is None else str(item.status)
        lines.append(f"{item.name:<16} {item.state:<7} status={status:<4} {item.detail}")
    counts = {state: sum(1 for item in results if item.state == state)
              for state in ("PASS", "FAIL", "BLOCKED", "SKIP")}
    lines.append(
        "SUMMARY: {PASS} pass, {FAIL} fail, {BLOCKED} blocked, {SKIP} skip".format(**counts)
    )
    if any(item.state == "BLOCKED" for item in results):
        lines.append("NOTE: authenticated endpoints returned 401/403; no login was attempted.")
    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", default=os.environ.get("GLORY_BASE_URL"))
    parser.add_argument("--squad", default=DEFAULT_SQUAD)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--stream-timeout", type=float, default=3.0)
    parser.add_argument("--skip-diagnose", action="store_true")
    args = parser.parse_args(argv)

    if args.base:
        base, probe = args.base.rstrip("/"), None
    else:
        base, probe = resolve_base()

    results, reachable = run_checks(
        base,
        squad=args.squad,
        health_result=probe,
        timeout=args.timeout,
        stream_timeout=args.stream_timeout,
        diagnose=None if args.skip_diagnose else diagnose_cli,
    )
    print(format_report(results, base, args.squad, reachable))
    return 1 if (not reachable or any(r.state == "FAIL" for r in results)) else 0


if __name__ == "__main__":
    raise SystemExit(main())

