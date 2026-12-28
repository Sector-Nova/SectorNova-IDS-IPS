"""Manage optional local HTTP tunnels and report their externally reachable address."""
from datetime import datetime, timezone
import json
import logging
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import urlopen

import psutil

from backend.app.core.config import ROOT, settings

logger = logging.getLogger(__name__)
STATE_PATH = ROOT / "data" / "tunnel-state.json"
LOG_PATH = ROOT / "data" / "tunnel-manager.log"
CLOUDFLARE_URL = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.I)
NGROK_SUFFIXES = (".ngrok-free.app", ".ngrok-free.dev", ".ngrok.io")
_manager_lock = threading.RLock()
_manager_process: subprocess.Popen | None = None
_last_health_check = ""
_last_health_result: bool | None = None
_announced_url = ""
_observed_hostname = ""


def parse_cloudflare_url(output: str) -> str | None:
    match = CLOUDFLARE_URL.search(output)
    return match.group(0) if match else None


def parse_ngrok_url(payload: dict) -> str | None:
    for tunnel in payload.get("tunnels", []):
        public_url = tunnel.get("public_url", "")
        if not public_url.startswith("https://"):
            continue
        hostname = public_url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
        if hostname.lower().endswith(NGROK_SUFFIXES):
            return public_url.rstrip("/")
    return None


def _write_state(state: dict) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary = STATE_PATH.with_suffix(".tmp")
    temporary.write_text(json.dumps(state), encoding="utf-8")
    temporary.replace(STATE_PATH)


def _read_state() -> dict:
    try:
        value = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return value if isinstance(value, dict) else {}


def _process_matches_tunnel_runner(pid: int) -> bool:
    try:
        command = " ".join(psutil.Process(pid).cmdline()).lower()
    except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        return False
    return "backend.app.services.tunnel_manager" in command


def _tailscale_status() -> dict:
    executable = shutil.which("tailscale")
    if not executable:
        return {"running": False, "error": "tailscale CLI is not installed."}
    try:
        result = subprocess.run(
            [executable, "status", "--json"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"running": False, "error": str(exc)}
    if result.returncode:
        return {
            "running": False,
            "error": result.stderr.strip() or "Tailscale is not connected.",
        }
    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError:
        return {"running": False, "error": "tailscale returned invalid status JSON."}
    self_status = data.get("Self") or {}
    addresses = self_status.get("TailscaleIPs") or []
    ipv4 = next((address for address in addresses if "." in address), "")
    return {
        "running": data.get("BackendState") == "Running",
        "tailscale_ip": ipv4,
        "magic_dns": (self_status.get("DNSName") or "").rstrip("."),
        "error": "",
    }


def _normalize_hostname(value: str | None) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    candidate = urlsplit(text).hostname if "://" in text else urlsplit(f"//{text}").hostname
    return (candidate or "").strip().lower().rstrip(".")[:253]


def note_tunnel_hostname(hostname: str | None, via_tunnel: str | None = None) -> str:
    """Remember the hostname seen on requests that arrived through a tunnel.

    Direct/LAN requests are intentionally ignored so they can never overwrite
    the current public tunnel hostname.
    """
    global _observed_hostname
    via = (via_tunnel or "").strip().lower()
    if via not in {"cloudflare", "ngrok"}:
        return _observed_hostname
    normalized = _normalize_hostname(hostname)
    if normalized:
        _observed_hostname = normalized
    return _observed_hostname


def current_tunnel_hostname() -> str:
    """Return the active tunnel hostname without starting or changing a tunnel."""
    if _observed_hostname:
        return _observed_hostname
    state = _read_state()
    if state.get("mode") in {"cloudflare", "ngrok"}:
        candidate = _normalize_hostname(state.get("public_url"))
        if candidate:
            return candidate
    return _normalize_hostname(settings.public_access_url)


def public_access_status() -> dict:
    global _announced_url
    mode = settings.tunnel_mode
    result = {
        "mode": mode,
        "running": False,
        "public_url": "",
        "tailscale_ip": "",
        "magic_dns": "",
        "last_health_check": _last_health_check,
        "health_ok": _last_health_result,
        "error": "",
    }
    if mode == "direct":
        result["error"] = "No tunnel is configured (TUNNEL_MODE=direct)."
        return result
    if mode == "tailscale":
        result.update(_tailscale_status())
        if result["tailscale_ip"]:
            result["public_url"] = f"http://{result['tailscale_ip']}:8000"
        return result

    state = _read_state()
    pid = state.get("pid")
    running = isinstance(pid, int) and psutil.pid_exists(pid) and _process_matches_tunnel_runner(pid)
    if state.get("mode") == mode and running:
        result["running"] = True
        result["public_url"] = settings.public_access_url or state.get("public_url", "")
    elif settings.public_access_url:
        result["public_url"] = settings.public_access_url
        result["error"] = "Configured public URL; tunnel process is not confirmed running."
    else:
        result["error"] = "Tunnel is not running. Start it from this page or the tunnel script."
    if result["running"] and result["public_url"] and result["public_url"] != _announced_url:
        _announced_url = result["public_url"]
        logger.warning(
            "Public tunnel is ON. Anyone with the URL can reach the Academy: %s",
            _announced_url,
        )
    return result


def start_tunnel() -> dict:
    global _manager_process
    mode = settings.tunnel_mode
    if mode == "direct":
        raise RuntimeError("Set TUNNEL_MODE to cloudflare, ngrok, or tailscale first.")
    if mode == "tailscale":
        executable = shutil.which("tailscale")
        if not executable:
            raise RuntimeError("Install Tailscale and run scripts/setup_tailscale first.")
        result = subprocess.run(
            [executable, "up"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        if result.returncode:
            raise RuntimeError(
                result.stderr.strip()
                or result.stdout.strip()
                or "Tailscale could not connect; complete its interactive login first."
            )
        return public_access_status()

    with _manager_lock:
        if _manager_process and _manager_process.poll() is None:
            return public_access_status()
        current = public_access_status()
        if current["running"]:
            return current
        executable = "cloudflared" if mode == "cloudflare" else "ngrok"
        if not shutil.which(executable):
            raise RuntimeError(f"{executable} CLI is not installed or is not on PATH.")
        LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        log_file = LOG_PATH.open("a", encoding="utf-8")
        command = [
            sys.executable,
            "-m",
            "backend.app.services.tunnel_manager",
            "run",
            mode,
        ]
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        try:
            _manager_process = subprocess.Popen(
                command,
                cwd=ROOT,
                stdin=subprocess.DEVNULL,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                creationflags=flags,
            )
        except OSError:
            log_file.close()
            raise
        log_file.close()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        status = public_access_status()
        if status["running"] or (
            _manager_process and _manager_process.poll() is not None
        ):
            return status
        time.sleep(0.2)
    return public_access_status()


def stop_tunnel() -> dict:
    global _manager_process
    if settings.tunnel_mode == "tailscale":
        executable = shutil.which("tailscale")
        if not executable:
            raise RuntimeError("tailscale CLI is not installed.")
        result = subprocess.run(
            [executable, "down"], capture_output=True, text=True, timeout=15, check=False
        )
        if result.returncode:
            raise RuntimeError(result.stderr.strip() or "Tailscale could not disconnect.")
        return public_access_status()
    with _manager_lock:
        state = _read_state()
        pid = state.get("pid")
        if not isinstance(pid, int) or not _process_matches_tunnel_runner(pid):
            return public_access_status()
        try:
            process = psutil.Process(pid)
            process.terminate()
            process.wait(timeout=8)
        except psutil.NoSuchProcess:
            pass
        except (psutil.AccessDenied, psutil.TimeoutExpired, OSError) as exc:
            raise RuntimeError(f"Could not stop the tunnel process: {exc}") from exc
        if _manager_process and _manager_process.pid == pid:
            _manager_process = None
    return public_access_status()


def self_test_public_url() -> dict:
    global _last_health_check, _last_health_result
    status = public_access_status()
    public_url = status["public_url"]
    if not status["running"] or not public_url:
        _last_health_check = datetime.now(timezone.utc).isoformat()
        _last_health_result = False
        return {"ok": False, "detail": "No running tunnel URL is available."}
    expected_scheme = "http://" if status["mode"] == "tailscale" else "https://"
    if not public_url.startswith(expected_scheme):
        _last_health_check = datetime.now(timezone.utc).isoformat()
        _last_health_result = False
        return {
            "ok": False,
            "detail": f"Tunnel URL must use {expected_scheme.rstrip(':/').upper()}.",
        }
    try:
        with urlopen(f"{public_url}/api/health", timeout=8) as response:
            ok = response.status == 200
            _last_health_check = datetime.now(timezone.utc).isoformat()
            _last_health_result = ok
            return {
                "ok": ok,
                "detail": f"Public health endpoint returned HTTP {response.status}.",
            }
    except (OSError, URLError, TimeoutError) as exc:
        _last_health_check = datetime.now(timezone.utc).isoformat()
        _last_health_result = False
        return {"ok": False, "detail": f"Public URL self-test failed: {exc}"}


def _write_runner_state(mode: str, url: str) -> None:
    _write_state({
        "mode": mode,
        "pid": os.getpid(),
        "public_url": url,
        "updated_at": datetime.now(timezone.utc).isoformat(),
    })


def _run_cloudflare() -> None:
    executable = shutil.which("cloudflared")
    if not executable:
        raise RuntimeError("cloudflared CLI is not installed or is not on PATH.")
    command = (
        [executable, "tunnel", "run", settings.cloudflare_tunnel_name]
        if settings.cloudflare_tunnel_name
        else [
            executable,
            "tunnel",
            "--url",
            "http://127.0.0.1:8000",
            "--no-autoupdate",
        ]
    )
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    url = settings.public_access_url
    _write_runner_state("cloudflare", url)
    if url:
        print(f"Public URL: {url}", flush=True)

    def stop_child(*signal_args):
        if signal_args:
            logger.debug("Received tunnel shutdown signal %s.", signal_args[0])
        if process.poll() is None:
            process.terminate()

    signal.signal(signal.SIGTERM, stop_child)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, stop_child)
    assert process.stdout is not None
    for line in process.stdout:
        print(line, end="", flush=True)
        discovered = parse_cloudflare_url(line)
        if discovered:
            url = discovered
            _write_runner_state("cloudflare", url)
            print(f"Public URL: {url}", flush=True)
    return_code = process.wait()
    if return_code and return_code != -signal.SIGTERM:
        raise RuntimeError(f"cloudflared exited with code {return_code}.")


def _run_ngrok() -> None:
    executable = shutil.which("ngrok")
    if not executable:
        raise RuntimeError("ngrok CLI is not installed or is not on PATH.")
    process = subprocess.Popen(
        [executable, "http", "8000"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = settings.public_access_url
    _write_runner_state("ngrok", url)

    def stop_child(*signal_args):
        if signal_args:
            logger.debug("Received tunnel shutdown signal %s.", signal_args[0])
        if process.poll() is None:
            process.terminate()

    signal.signal(signal.SIGTERM, stop_child)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, stop_child)
    printed_url = ""
    while process.poll() is None:
        try:
            with urlopen("http://127.0.0.1:4040/api/tunnels", timeout=2) as response:
                payload = json.loads(response.read().decode("utf-8"))
            discovered = parse_ngrok_url(payload)
        except (OSError, URLError, json.JSONDecodeError, TimeoutError):
            discovered = None
        if discovered and discovered != printed_url:
            url = discovered
            printed_url = discovered
            _write_runner_state("ngrok", url)
            print(f"Public URL: {url}", flush=True)
        time.sleep(1)


def run_tunnel(mode: str) -> None:
    if mode == "cloudflare":
        _run_cloudflare()
    elif mode == "ngrok":
        _run_ngrok()
    else:
        raise RuntimeError("The tunnel runner supports only cloudflare and ngrok.")


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        print("Usage: python -m backend.app.services.tunnel_manager {cloudflare|ngrok|stop}")
        return 2
    if args[0] == "stop":
        stop_tunnel()
        return 0
    if args[0] in {"cloudflare", "ngrok"}:
        run_tunnel(args[0])
        return 0
    if args[0] == "run" and len(args) == 2:
        run_tunnel(args[1])
        return 0
    print("Unsupported tunnel command.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
        logger.error("%s", exc)
        print(f"Tunnel error: {exc}", file=sys.stderr, flush=True)
        raise SystemExit(1) from exc
