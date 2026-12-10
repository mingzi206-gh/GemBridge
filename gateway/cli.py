#!/usr/bin/env python3
"""
Unified CLI for GemBridge (`gembridge up`, `gembridge init`, `gembridge verify`, `gembridge status`, etc.).

Example:
  gembridge up --workspace /path/to/your/code --tunnel quick
  gembridge up --workspace /path/to/your/code --tunnel funnel
  gembridge up --workspace /path/to/your/code --tunnel none --read-only
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

GATEWAY_DIR = Path(__file__).resolve().parent
REPO_ROOT = GATEWAY_DIR.parent
if __package__ in (None, ""):
    _repo_root_str = str(REPO_ROOT)
    if _repo_root_str not in sys.path:
        sys.path.insert(0, _repo_root_str)
    from gateway import __version__ as _PKG_VERSION
    from gateway import config as cfg
    from gateway import doctor
    from gateway import mcp_server
    from gateway import mesh_detect
    from gateway import mesh_security
    from gateway import node_agent
    from gateway import node_registry
    from gateway import service as svc
else:
    from . import __version__ as _PKG_VERSION
    from . import config as cfg
    from . import doctor
    from . import mcp_server
    from . import mesh_detect
    from . import mesh_security
    from . import node_agent
    from . import node_registry
    from . import service as svc

IS_WIN = sys.platform == "win32"
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_TRYCF_RE = re.compile(r"https://[a-z0-9-]+\.trycloudflare\.com", re.IGNORECASE)
_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _kill_tree(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    if IS_WIN:
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
            return
        except (subprocess.TimeoutExpired, OSError):
            pass
        try:
            proc.kill()
        except OSError:
            pass
    else:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except OSError:
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass


def _probe_port_state(port: int) -> str:
    """Return 'free', 'gembridge', or 'other' for 127.0.0.1:<port>."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{port}/health", timeout=1.0) as resp:
            if resp.status == 200:
                body = resp.read(512).decode("utf-8", errors="replace")
                if "task-gateway" in body or "gembridge" in body.lower():
                    return "gembridge"
                return "other"
    except Exception:
        pass
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        if sock.connect_ex(("127.0.0.1", port)) == 0:
            return "other"
    return "free"


def _fetch_local_overview(port: int) -> dict | None:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://127.0.0.1:{port}/_local/api/overview", timeout=1.5) as resp:
            if resp.status == 200:
                return json.loads(resp.read().decode("utf-8", errors="replace"))
    except Exception:
        pass
    return None


def _resolve_tunnel_mode(requested: str) -> str:
    if requested != "auto":
        return requested
    if _is_tailscale_funnel_available():
        return "funnel"
    if shutil.which("cloudflared"):
        return "quick"
    if shutil.which("tailscale"):
        return "funnel"
    return "none"


def _start_tunnel(tunnel_mode: str, port: int) -> tuple[str, subprocess.Popen | None]:
    """Start requested HTTPS tunnel and return (public_url, child_proc_or_None)."""
    if tunnel_mode == "quick":
        cf_bin = shutil.which("cloudflared")
        if not cf_bin:
            print("[WARN] 'cloudflared' not found on PATH; running in local-only mode (--tunnel none).")
            return "", None
        cf_kwargs: dict[str, object] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
        }
        if not IS_WIN:
            cf_kwargs["start_new_session"] = True
        else:
            cf_kwargs["creationflags"] = CREATE_NO_WINDOW
        cf_proc = subprocess.Popen(
            [cf_bin, "tunnel", "--url", f"http://127.0.0.1:{port}", "--protocol", "http2"],
            **cf_kwargs,
        )
        url_found = threading.Event()
        found_holder = {"url": ""}

        def _watch_cf() -> None:
            assert cf_proc is not None and cf_proc.stdout is not None
            for raw_ln in cf_proc.stdout:
                line = raw_ln.decode("utf-8", errors="replace")
                m = _TRYCF_RE.search(line)
                if m and not found_holder["url"]:
                    found_holder["url"] = m.group(0).rstrip("/")
                    url_found.set()

        threading.Thread(target=_watch_cf, daemon=True).start()
        if url_found.wait(timeout=20.0):
            return found_holder["url"], cf_proc
        print("[WARN] Timed out waiting for trycloudflare.com URL (tunnel may still be connecting).")
        return "", cf_proc

    if tunnel_mode == "funnel":
        ts_bin = shutil.which("tailscale")
        if not ts_bin:
            print("[WARN] 'tailscale' not found on PATH; running in local-only mode.")
            return "", None
        res = subprocess.run(
            [ts_bin, "funnel", "--bg", str(port)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
        )
        combined = f"{res.stdout or ''}\n{res.stderr or ''}".strip()
        auth_url_m = re.search(r"https://login\.tailscale\.com/\S+", combined)
        if auth_url_m:
            print("[ACTION REQUIRED] Enable Tailscale Funnel once in your browser:")
            print(f"  {auth_url_m.group(0)}")
            print("Then re-run 'gembridge up' (or run with '--tunnel quick' using cloudflared).")
            return "", None
        if res.returncode != 0:
            first_err = next((ln.strip() for ln in combined.splitlines() if ln.strip()), f"exit {res.returncode}")
            print(f"[WARN] tailscale funnel failed ({first_err}); running in local-only mode.")
            return "", None
        return _detect_tailscale_url(), None

    return "", None


def _print_no_tunnel_hint() -> None:
    print("[TIP] No HTTPS tunnel detected (cloud AI clients like Gemini/Claude Web require HTTPS).")
    if IS_WIN:
        print("      Quick trial (no account): winget install Cloudflare.cloudflared")
    elif sys.platform == "darwin":
        print("      Quick trial (no account): brew install cloudflared")
    else:
        print("      Quick trial (no account): https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/")
    print("      Permanent HTTPS URL     : https://tailscale.com/download (then run: tailscale funnel --bg 8787)")


def _wait_health(port: int, timeout_s: float = 15.0) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + timeout_s
    url = f"http://127.0.0.1:{port}/health"
    while time.monotonic() < deadline:
        try:
            with opener.open(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def _detect_tailscale_url() -> str:
    ts = shutil.which("tailscale")
    if not ts:
        return ""
    try:
        proc = subprocess.run(
            [ts, "status", "--json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        if proc.returncode == 0:
            data = json.loads(proc.stdout)
            if str(data.get("BackendState") or "") not in ("", "Running"):
                return ""
            dns = ((data.get("Self") or {}).get("DNSName") or "").strip().rstrip(".")
            if dns and dns.endswith(".ts.net"):
                return f"https://{dns}"
    except Exception:
        pass
    return ""


def _is_tailscale_funnel_available() -> bool:
    """Return True if Tailscale is running with a .ts.net DNS name and Funnel is available/configured."""
    ts = shutil.which("tailscale")
    if not ts or not _detect_tailscale_url():
        return False
    try:
        proc = subprocess.run(
            [ts, "funnel", "status"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        combined = f"{proc.stdout}\n{proc.stderr}".lower()
        if proc.returncode == 0 and "not enabled" not in combined and "funnel is not" not in combined:
            return True
    except Exception:
        pass
    return False


def _copy_clipboard(secret: str) -> bool:
    try:
        if IS_WIN:
            subprocess.run(["clip"], input=secret.encode("ascii"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=5, creationflags=CREATE_NO_WINDOW)
            return True
        if sys.platform == "darwin" and shutil.which("pbcopy"):
            subprocess.run(["pbcopy"], input=secret.encode("utf-8"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=5)
            return True
        for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
            if shutil.which(cmd[0]):
                subprocess.run(cmd, input=secret.encode("utf-8"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=5)
                return True
    except Exception:
        return False
    return False


def _is_ephemeral_url(url: str) -> bool:
    try:
        host = (urllib.parse.urlparse((url or "").strip()).hostname or "").lower()
    except ValueError:
        return False
    return host == "trycloudflare.com" or host.endswith(".trycloudflare.com")


def _sync_runtime_public_url(port: int, token: str, public_url: str, *, persist: bool) -> bool:
    """Hot-sync live tunnel URL into the running gateway without touching UI CSRF."""
    if not token:
        return False
    payload = json.dumps({"public_url": public_url, "persist": bool(persist)}).encode("utf-8")
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/_local/api/runtime-url",
        data=payload,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    try:
        with _LOOPBACK_OPENER.open(req, timeout=3.0) as resp:
            return resp.status == 200
    except Exception:
        return False


def _sync_tunnel_after_start(
    port: int,
    token: str,
    env_file: Path,
    env_map: dict[str, str],
    tunnel_mode: str,
    public_url: str,
) -> None:
    """
    Sync live tunnel URL to the running gateway:
    - Persist TASK_GATEWAY_PUBLIC_URL ONLY for permanent Tailscale Funnel URLs.
    - NEVER persist ephemeral *.trycloudflare.com URLs into gateway.env.
    - Under --tunnel none, hot-clear stale *.trycloudflare.com URLs in runtime memory.
    """
    if public_url:
        is_funnel = (tunnel_mode == "funnel") and (not _is_ephemeral_url(public_url))
        synced = _sync_runtime_public_url(port, token, public_url, persist=is_funnel)
        if is_funnel and not synced and env_file.is_file():
            cfg.upsert_env_values(env_file, {"TASK_GATEWAY_PUBLIC_URL": public_url})
        return
    if tunnel_mode == "none":
        existing_pub = env_map.get("TASK_GATEWAY_PUBLIC_URL", "").strip()
        if existing_pub and _is_ephemeral_url(existing_pub):
            _sync_runtime_public_url(port, token, "", persist=False)


def _ensure_ripgreprc(home_dir: Path) -> None:
    rg_cfg = home_dir / ".ripgreprc"
    if not rg_cfg.exists():
        rg_cfg.write_text("--max-columns=2048\n--max-columns-preview\n", encoding="utf-8", newline="\n")


def _validate_home_dir(home_dir: Path) -> Path:
    resolved = home_dir.expanduser().resolve()
    if resolved == resolved.parent or resolved == Path.home().resolve():
        raise ValueError(
            f"Refusing to use filesystem root or user home directory ({resolved}) as control plane."
        )
    return resolved


def _validate_cli_workspace(
    raw_ws: str,
    home_dir: Path,
    *,
    allow_broad: bool = False,
    allow_self: bool = False,
) -> Path:
    ws = cfg.validate_workspace_path(
        raw_ws,
        allow_broad_roots=allow_broad,
        forbidden_dirs=(home_dir,),
        must_exist=True,
    )
    if (
        not allow_self
        and (REPO_ROOT / "init.py").is_file()
        and os.path.normcase(str(ws)) == os.path.normcase(str(REPO_ROOT.resolve()))
    ):
        raise ValueError(
            f"Target --workspace ({ws}) points to GemBridge itself. "
            "Pick one of your own code project folders (or pass --allow-self-workspace if intentional)."
        )
    return ws


def _write_pid_file(home_dir: Path, *, server_pid: int, port: int, tunnel_pid: int = 0) -> Path:
    state_dir = home_dir / "state"
    state_dir.mkdir(parents=True, exist_ok=True)
    pid_file = state_dir / "task_gateway.pid"
    payload = {
        "supervisor_pid": os.getpid(),
        "server_pid": int(server_pid),
        "port": int(port),
        "launcher": "cli_up",
        "tunnel_pid": int(tunnel_pid),
    }
    pid_file.write_text(json.dumps(payload), encoding="utf-8")
    return pid_file


def _cleanup_pid_file(pid_file: Path | None, *, expected_server_pid: int | None) -> None:
    if pid_file is None or not pid_file.exists():
        return
    try:
        data = json.loads(pid_file.read_text(encoding="utf-8"))
        if expected_server_pid is not None and int(data.get("server_pid") or 0) != int(expected_server_pid):
            return
    except Exception:
        pass
    try:
        pid_file.unlink(missing_ok=True)
    except OSError:
        pass


def _resolve_requested_profile(args: argparse.Namespace) -> str | None:
    if getattr(args, "read_only", False):
        return "readonly"
    if getattr(args, "standard", False):
        return "standard"
    if getattr(args, "allow_shell", False):
        return "power"
    return None


def _resolve_port(explicit_port: int, env_map: dict[str, str]) -> int:
    if explicit_port:
        return cfg.validate_port(explicit_port)
    raw = env_map.get("TASK_GATEWAY_PORT", "").strip()
    if raw:
        return cfg.validate_port(int(raw))
    return 8787


def _run_up(args: argparse.Namespace) -> int:
    try:
        home_dir = _validate_home_dir(Path(args.home) if args.home else cfg.resolve_home())
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 2
    if args.port:
        try:
            cfg.validate_port(args.port)
        except ValueError as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 2

    env_file = home_dir / "gateway.env"
    req_profile = _resolve_requested_profile(args)

    enter_setup = bool(getattr(args, "setup", False)) or (not env_file.is_file() and not args.workspace)

    if enter_setup:
        home_dir.mkdir(parents=True, exist_ok=True)
        for sub in ("state", "logs"):
            (home_dir / sub).mkdir(parents=True, exist_ok=True)
        cfg.tighten_file_acl(home_dir, is_dir=True)
        _ensure_ripgreprc(home_dir)
        env_map = cfg.parse_env_file(env_file) if env_file.is_file() else {}
        try:
            port = _resolve_port(args.port, env_map)
        except ValueError as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 2

        port_state = _probe_port_state(port)
        if port_state == "gembridge":
            print(f"[INFO] GemBridge is already running on http://127.0.0.1:{port}/ui")
            print("       Run 'gembridge ui' to open it, 'gembridge status' to inspect, 'gembridge stop' to stop, or pass '--port <other>'.")
            if getattr(args, "open_browser", False):
                webbrowser.open(f"http://127.0.0.1:{port}/ui")
            return 2
        if port_state == "other":
            sys.stderr.write(f"[ERROR] Port {port} on 127.0.0.1 is already in use by another process. Try --port {port + 1}.\n")
            return 2

        sub_env = os.environ.copy()
        if not env_file.is_file():
            for stale_k in (
                "TASK_GATEWAY_TOKEN",
                "TASK_GATEWAY_WORKSPACE_ROOT",
                "TASK_GATEWAY_EXTRA_ROOTS",
                "TASK_GATEWAY_PUBLIC_URL",
            ):
                sub_env.pop(stale_k, None)
        sub_env["LAGK_HOME"] = str(home_dir)
        sub_env["LAGK_ENV_FILE"] = str(env_file)
        sub_env["TASK_GATEWAY_PORT"] = str(port)
        sub_env["TASK_GATEWAY_ALLOW_SETUP_UI"] = "1"
        if getattr(args, "setup", False):
            sub_env["TASK_GATEWAY_SETUP_REQUIRED"] = "1"
        eff_prof = req_profile or "power"
        sub_env["TASK_GATEWAY_SECURITY_PROFILE"] = eff_prof
        sub_env["TASK_GATEWAY_ALLOW_SHELL"] = "1" if eff_prof == "power" else "0"
        sub_env["TASK_GATEWAY_READ_ONLY"] = "1" if eff_prof == "readonly" else "0"

        gw_kwargs: dict[str, object] = {
            "cwd": str(home_dir),
            "env": sub_env,
            "stdin": subprocess.DEVNULL,
        }
        if not IS_WIN:
            gw_kwargs["start_new_session"] = True
        else:
            gw_kwargs["creationflags"] = CREATE_NO_WINDOW

        gw_proc: subprocess.Popen | None = None
        cf_proc: subprocess.Popen | None = None
        pid_file: Path | None = None
        stop_evt = threading.Event()

        def _on_setup_signal(_signum: int, _frame: object) -> None:
            stop_evt.set()

        signal.signal(signal.SIGINT, _on_setup_signal)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _on_setup_signal)

        try:
            gw_proc = subprocess.Popen([sys.executable, str(GATEWAY_DIR / "task_gateway.py")], **gw_kwargs)
            pid_file = _write_pid_file(home_dir, server_pid=gw_proc.pid, port=port)
            if not _wait_health(port, timeout_s=15.0):
                sys.stderr.write(f"[ERROR] GemBridge setup server failed to become healthy on http://127.0.0.1:{port}/health\n")
                return 1
            print("=" * 64)
            print(f"  GemBridge v{_PKG_VERSION} - First-Run Setup Wizard")
            print("-" * 64)
            print(f"  Local Console  : http://127.0.0.1:{port}/ui")
            print("  Mode           : SETUP REQUIRED (loopback-only; tunnel starts after setup)")
            print("  Next Step      : Open /ui to choose your workspace & security profile.")
            print("=" * 64)
            if args.exit_after_ready:
                return 0
            if getattr(args, "open_browser", False):
                webbrowser.open(f"http://127.0.0.1:{port}/ui")
            print("Waiting for setup completion in /ui... (Press Ctrl+C to stop)")

            tunnel_started = False
            last_poll = 0.0
            while not stop_evt.is_set():
                if gw_proc.poll() is not None:
                    sys.stderr.write(f"[ERROR] task_gateway.py exited unexpectedly (rc={gw_proc.returncode}).\n")
                    return 1
                now_m = time.monotonic()
                if not tunnel_started and (now_m - last_poll) >= 1.0:
                    last_poll = now_m
                    ov = _fetch_local_overview(port)
                    if ov and ov.get("ok") and not ov.get("setup_required"):
                        tunnel_started = True
                        post_env = cfg.parse_env_file(env_file) if env_file.is_file() else {}
                        setup_tok = post_env.get("TASK_GATEWAY_TOKEN", "").strip()
                        t_mode = _resolve_tunnel_mode(args.tunnel)
                        pub_url, cf_proc = _start_tunnel(t_mode, port)
                        if cf_proc is not None:
                            _write_pid_file(home_dir, server_pid=gw_proc.pid, port=port, tunnel_pid=cf_proc.pid)
                        _sync_tunnel_after_start(port, setup_tok, env_file, post_env, t_mode, pub_url)
                        mcp_ep = f"{pub_url}/mcp" if pub_url else f"http://127.0.0.1:{port}/mcp"
                        print("")
                        print("=" * 64)
                        print(f"  GemBridge v{_PKG_VERSION} is LIVE")
                        print("-" * 64)
                        print(f"  MCP Endpoint   : {mcp_ep}")
                        print(f"  Local Console  : http://127.0.0.1:{port}/ui")
                        print(f"  Workspace      : {ov.get('workspace_root', '-')}")
                        print(f"  Mode           : {str(ov.get('security_profile', 'power')).upper()} ({ov.get('mcp_tools_count', 20)} MCP tools)")
                        print(f"  Token          : hidden in {env_file} (use 'gembridge pair', /ui, or 'gembridge token')")
                        print("=" * 64)
                        if args.tunnel == "auto" and t_mode == "none" and not pub_url:
                            _print_no_tunnel_hint()
                        print("Press Ctrl+C to stop GemBridge cleanly.")
                time.sleep(0.3)
            return 0
        finally:
            _kill_tree(cf_proc)
            _kill_tree(gw_proc)
            _cleanup_pid_file(pid_file, expected_server_pid=gw_proc.pid if gw_proc else None)

    if not env_file.is_file():
        init_port = args.port or 8787
        init_py = REPO_ROOT / "init.py"
        if init_py.is_file() and (REPO_ROOT / "templates").is_dir():
            init_cmd = [
                sys.executable,
                str(init_py),
                "--non-interactive",
                "--home",
                str(home_dir),
                "--workspace",
                str(Path(args.workspace).expanduser().resolve()),
                "--port",
                str(init_port),
            ]
            if args.allow_self_workspace:
                init_cmd.append("--allow-self-workspace")
            init_env = os.environ.copy()
            if getattr(args, "allow_broad_workspace", False):
                init_env["TASK_GATEWAY_ALLOW_BROAD_ROOTS"] = "1"
            res = subprocess.run(init_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=init_env)
            if res.returncode != 0:
                sys.stderr.write(res.stderr or res.stdout)
                return res.returncode
        else:
            cli_allow_broad = bool(getattr(args, "allow_broad_workspace", False))
            try:
                ws = _validate_cli_workspace(
                    args.workspace,
                    home_dir,
                    allow_broad=(cli_allow_broad or cfg.get_allow_broad_roots(home_dir)),
                    allow_self=bool(args.allow_self_workspace),
                )
            except ValueError as exc:
                sys.stderr.write(f"[ERROR] {exc}\n")
                return 2
            home_dir.mkdir(parents=True, exist_ok=True)
            for sub in ("state", "logs"):
                (home_dir / sub).mkdir(parents=True, exist_ok=True)
            cfg.tighten_file_acl(home_dir, is_dir=True)
            _ensure_ripgreprc(home_dir)
            init_prof = req_profile or "power"
            init_vals: dict[str, str | None] = {
                "TASK_GATEWAY_TOKEN": secrets.token_hex(32),
                "TASK_GATEWAY_PORT": str(init_port),
                "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                "TASK_GATEWAY_SECURITY_PROFILE": init_prof,
                "TASK_GATEWAY_ALLOW_SHELL": "1" if init_prof == "power" else "0",
                "TASK_GATEWAY_READ_ONLY": "1" if init_prof == "readonly" else "0",
                "LAGK_HOME": str(home_dir),
            }
            if cli_allow_broad:
                init_vals["TASK_GATEWAY_ALLOW_BROAD_ROOTS"] = "1"
            cfg.upsert_env_values(env_file, init_vals)

    home_dir.mkdir(parents=True, exist_ok=True)
    for sub in ("state", "logs"):
        (home_dir / sub).mkdir(parents=True, exist_ok=True)
    _ensure_ripgreprc(home_dir)

    env_map = cfg.parse_env_file(env_file)
    cli_allow_broad = bool(getattr(args, "allow_broad_workspace", False))
    allow_broad = cli_allow_broad or (
        os.environ.get("TASK_GATEWAY_ALLOW_BROAD_ROOTS", env_map.get("TASK_GATEWAY_ALLOW_BROAD_ROOTS", "0"))
        .strip()
        .lower()
        in ("1", "true", "yes", "on")
    )
    updates: dict[str, str | None] = {}
    if cli_allow_broad:
        updates["TASK_GATEWAY_ALLOW_BROAD_ROOTS"] = "1"
    if args.workspace:
        try:
            ws_path = _validate_cli_workspace(
                args.workspace,
                home_dir,
                allow_broad=allow_broad,
                allow_self=bool(args.allow_self_workspace),
            )
        except ValueError as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 2
        updates["TASK_GATEWAY_WORKSPACE_ROOT"] = str(ws_path)
    if args.port:
        updates["TASK_GATEWAY_PORT"] = str(args.port)
    if req_profile is not None:
        updates["TASK_GATEWAY_SECURITY_PROFILE"] = req_profile
        updates["TASK_GATEWAY_ALLOW_SHELL"] = "1" if req_profile == "power" else "0"
        updates["TASK_GATEWAY_READ_ONLY"] = "1" if req_profile == "readonly" else "0"
    elif "TASK_GATEWAY_SECURITY_PROFILE" not in env_map and "TASK_GATEWAY_READ_ONLY" not in env_map and "TASK_GATEWAY_ALLOW_SHELL" not in env_map:
        updates["TASK_GATEWAY_SECURITY_PROFILE"] = "power"
        updates["TASK_GATEWAY_ALLOW_SHELL"] = "1"
        updates["TASK_GATEWAY_READ_ONLY"] = "0"
    if args.extra_roots:
        updates["TASK_GATEWAY_EXTRA_ROOTS"] = args.extra_roots
    if updates:
        cfg.upsert_env_values(env_file, updates)
        env_map = cfg.parse_env_file(env_file)

    try:
        port = _resolve_port(args.port, env_map)
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 2
    ws_str = env_map.get("TASK_GATEWAY_WORKSPACE_ROOT", "")
    token = env_map.get("TASK_GATEWAY_TOKEN", "").strip()
    ok_tok, tok_err = cfg.validate_gateway_token(token)
    if not ok_tok:
        sys.stderr.write(f"[ERROR] {tok_err}\n")
        return 2

    if args.copy_token:
        copied = _copy_clipboard(token)
        print("[CLIPBOARD] TASK_GATEWAY_TOKEN copied to clipboard." if copied else "[WARN] Clipboard utility not available.")

    port_state = _probe_port_state(port)
    if port_state == "gembridge":
        print(f"[INFO] GemBridge is already running on http://127.0.0.1:{port}/ui")
        print("       Run 'gembridge ui' to open it, 'gembridge status' to inspect, 'gembridge stop' to stop, or pass '--port <other>'.")
        if getattr(args, "open_browser", False):
            webbrowser.open(f"http://127.0.0.1:{port}/ui")
        return 2
    if port_state == "other":
        sys.stderr.write(f"[ERROR] Port {port} on 127.0.0.1 is already in use by another process. Try --port {port + 1}.\n")
        return 2

    # Resolve tunnel mode: prefer stable Tailscale Funnel over ephemeral cloudflared when Funnel is available
    tunnel_mode = _resolve_tunnel_mode(args.tunnel)

    sub_env = os.environ.copy()
    sub_env["LAGK_HOME"] = str(home_dir)
    sub_env["LAGK_ENV_FILE"] = str(env_file)
    sub_env["TASK_GATEWAY_PORT"] = str(port)
    if req_profile is not None:
        sub_env["TASK_GATEWAY_SECURITY_PROFILE"] = req_profile
        sub_env["TASK_GATEWAY_ALLOW_SHELL"] = "1" if req_profile == "power" else "0"
        sub_env["TASK_GATEWAY_READ_ONLY"] = "1" if req_profile == "readonly" else "0"
    if args.extra_roots:
        sub_env["TASK_GATEWAY_EXTRA_ROOTS"] = args.extra_roots
    if cli_allow_broad:
        sub_env["TASK_GATEWAY_ALLOW_BROAD_ROOTS"] = "1"

    gw_kwargs: dict[str, object] = {
        "cwd": str(home_dir),
        "env": sub_env,
        "stdin": subprocess.DEVNULL,
    }
    if not IS_WIN:
        gw_kwargs["start_new_session"] = True
    else:
        gw_kwargs["creationflags"] = CREATE_NO_WINDOW

    gw_proc: subprocess.Popen | None = None
    cf_proc: subprocess.Popen | None = None
    pid_file: Path | None = None
    stop_evt = threading.Event()

    def _on_signal(_signum: int, _frame: object) -> None:
        stop_evt.set()

    signal.signal(signal.SIGINT, _on_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_signal)

    try:
        gw_proc = subprocess.Popen([sys.executable, str(GATEWAY_DIR / "task_gateway.py")], **gw_kwargs)
        pid_file = _write_pid_file(home_dir, server_pid=gw_proc.pid, port=port)
        if not _wait_health(port, timeout_s=15.0):
            sys.stderr.write(f"[ERROR] GemBridge failed to become healthy on http://127.0.0.1:{port}/health\n")
            return 1

        public_url, cf_proc = _start_tunnel(tunnel_mode, port)
        if cf_proc is not None:
            _write_pid_file(home_dir, server_pid=gw_proc.pid, port=port, tunnel_pid=cf_proc.pid)
        _sync_tunnel_after_start(port, token, env_file, env_map, tunnel_mode, public_url)

        prev_env_file = os.environ.get("LAGK_ENV_FILE")
        prev_home = os.environ.get("LAGK_HOME")
        try:
            os.environ["LAGK_HOME"] = str(home_dir)
            os.environ["LAGK_ENV_FILE"] = str(env_file)
            if req_profile is not None:
                eff_profile = req_profile
                read_only_eff = eff_profile == "readonly"
                allow_shell_eff = eff_profile == "power"
            else:
                eff_profile, allow_shell_eff, read_only_eff = cfg.get_security_profile(home_dir)
        finally:
            if prev_env_file is None:
                os.environ.pop("LAGK_ENV_FILE", None)
            else:
                os.environ["LAGK_ENV_FILE"] = prev_env_file
            if prev_home is None:
                os.environ.pop("LAGK_HOME", None)
            else:
                os.environ["LAGK_HOME"] = prev_home

        allow_desktop_eff = str(env_map.get("TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF", "0")).strip().lower() in (
            "1", "true", "yes", "on",
        )
        builtin_memory_eff = str(env_map.get("TASK_GATEWAY_BUILTIN_MEMORY", "1")).strip().lower() not in (
            "0", "false", "no", "off",
        )
        tools_cnt = len(
            mcp_server.list_effective_tool_names(
                allow_shell=allow_shell_eff,
                read_only=read_only_eff,
                allow_desktop_handoff=allow_desktop_eff,
                builtin_memory=builtin_memory_eff,
            )
        )
        mode_label = (
            f"READ-ONLY AUDIT ({tools_cnt} MCP tools)"
            if read_only_eff
            else (f"POWER MODE ({tools_cnt} MCP tools)" if allow_shell_eff else f"STANDARD SAFE ({tools_cnt} MCP tools)")
        )

        mcp_endpoint = f"{public_url}/mcp" if public_url else f"http://127.0.0.1:{port}/mcp"
        print("=" * 64)
        print(f"  GemBridge v{_PKG_VERSION} is LIVE")
        print("-" * 64)
        print(f"  MCP Endpoint   : {mcp_endpoint}")
        print(f"  Local Console  : http://127.0.0.1:{port}/ui")
        print(f"  Workspace      : {ws_str}")
        if env_map.get("TASK_GATEWAY_EXTRA_ROOTS"):
            print(f"  Extra Mounts   : {env_map['TASK_GATEWAY_EXTRA_ROOTS']}")
        print(f"  Mode           : {mode_label}")
        print(f"  Token          : hidden in {env_file} (use 'gembridge pair', /ui, --copy-token, or 'gembridge token')")
        print("=" * 64)
        if args.tunnel == "auto" and tunnel_mode == "none" and not public_url:
            _print_no_tunnel_hint()
        if args.exit_after_ready:
            return 0
        if getattr(args, "open_browser", False):
            webbrowser.open(f"http://127.0.0.1:{port}/ui")
        print("Press Ctrl+C to stop GemBridge cleanly.")

        while not stop_evt.is_set():
            if gw_proc.poll() is not None:
                sys.stderr.write(f"[ERROR] task_gateway.py exited unexpectedly (rc={gw_proc.returncode}).\n")
                return 1
            time.sleep(0.3)
        return 0
    finally:
        _kill_tree(cf_proc)
        _kill_tree(gw_proc)
        _cleanup_pid_file(pid_file, expected_server_pid=gw_proc.pid if gw_proc else None)


def _run_pair(args: argparse.Namespace) -> int:
    home_dir = Path(args.home).expanduser().resolve() if args.home else cfg.resolve_home()
    env_file = home_dir / "gateway.env"
    if not env_file.is_file():
        sys.stderr.write(f"[ERROR] Missing {env_file}. Run 'gembridge up' first.\n")
        return 1
    env_map = cfg.parse_env_file(env_file)
    try:
        port = _resolve_port(getattr(args, "port", 0), env_map)
    except ValueError as exc:
        sys.stderr.write(f"[ERROR] {exc}\n")
        return 2
    token = env_map.get("TASK_GATEWAY_TOKEN", "").strip()
    ok_tok, tok_err = cfg.validate_gateway_token(token)
    if not ok_tok:
        sys.stderr.write(f"[ERROR] {tok_err}\n")
        return 1

    url = f"http://127.0.0.1:{port}/_local/api/oauth/pairing-code"
    req = urllib.request.Request(
        url,
        data=b"{}",
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    try:
        with _LOOPBACK_OPENER.open(req, timeout=5.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:200]
        sys.stderr.write(f"[ERROR] Pairing code request failed (HTTP {exc.code}): {body}\n")
        return 1
    except Exception:
        sys.stderr.write(
            f"[ERROR] Could not reach GemBridge on http://127.0.0.1:{port}. "
            "Start it first with 'gembridge up'.\n"
        )
        return 1

    if getattr(args, "json", False):
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return 0
    code = data.get("code", "")
    ttl_sec = data.get("ttl_sec", 120)
    mcp_url = data.get("mcp_url") or f"http://127.0.0.1:{port}/mcp"
    print("=" * 64)
    print("  GemBridge One-Time OAuth Pairing Code")
    print("-" * 64)
    print(f"  Pairing Code   : {code}")
    print(f"  Valid For      : {ttl_sec}s (single-use; master token stays private)")
    print(f"  MCP Endpoint   : {mcp_url}")
    print("=" * 64)
    return 0


def _local_hub_api_call(
    home_dir: Path,
    port_override: int,
    method: str,
    path: str,
    payload: dict | None = None,
) -> tuple[bool, int, dict]:
    env_file = home_dir / "gateway.env"
    if not env_file.is_file():
        return False, 0, {}
    env_map = cfg.parse_env_file(env_file)
    port = _resolve_port(port_override, env_map)
    token = env_map.get("TASK_GATEWAY_TOKEN", "").strip()
    ok_tok, _ = cfg.validate_gateway_token(token)
    if not ok_tok:
        return False, 0, {}
    url = f"http://127.0.0.1:{port}{path}"
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with _LOOPBACK_OPENER.open(req, timeout=5.0) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return True, int(resp.status), json.loads(raw) if raw.strip() else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"ok": False, "error": raw[:200]}
        return True, int(exc.code), body
    except Exception:
        return False, 0, {}


def _run_node(args: argparse.Namespace) -> int:
    action = getattr(args, "node_action", "") or ""
    home_dir = Path(args.home).expanduser().resolve() if getattr(args, "home", "") else cfg.resolve_home()
    port_ov = int(getattr(args, "port", 0) or 0)
    as_json = bool(getattr(args, "json", False))

    if action == "pair":
        try:
            nid = mesh_security.validate_remote_node_id(args.node_id)
        except mesh_security.NodeValidationError as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 2
        payload = {"node_id": nid, "alias": getattr(args, "alias", "") or nid, "ttl_sec": int(getattr(args, "ttl", 120) or 120)}
        reached, st, data = _local_hub_api_call(home_dir, port_ov, "POST", "/_local/api/nodes/pair", payload)
        if reached:
            if st >= 400 or not data.get("ok"):
                sys.stderr.write(f"[ERROR] Hub node pair failed (HTTP {st}): {data.get('error', '')}\n")
                return 1
        else:
            reg = node_registry.NodeRegistry(home_dir / "state" / "nodes.db")
            try:
                data = {"ok": True, **reg.create_join_code(nid, alias=payload["alias"], ttl_sec=payload["ttl_sec"])}
            finally:
                reg.close()
        if as_json:
            print(json.dumps(data, ensure_ascii=False, indent=2))
            return 0
        print("=" * 64)
        print("  GemBridge Edge Node Pairing Code (128-bit, single-use)")
        print("-" * 64)
        print(f"  Node ID   : {data.get('node_id')}")
        print(f"  Alias     : {data.get('alias')}")
        print(f"  Join Code : {data.get('code')}")
        print(f"  TTL       : {data.get('ttl_sec', 120)}s (auto-revoked after 5 wrong guesses)")
        print("=" * 64)
        return 0

    if action == "join":
        state_store = node_agent.EdgeStateStore(home_dir / "state" / "edge_state.db")
        env_map = cfg.parse_env_file(home_dir / "gateway.env") if (home_dir / "gateway.env").is_file() else {}
        trusted_cidrs = mesh_security.parse_trusted_mesh_cidrs(
            os.environ.get("GEMBRIDGE_TRUSTED_MESH_CIDRS") or env_map.get("GEMBRIDGE_TRUSTED_MESH_CIDRS") or None
        )
        try:
            res = node_agent.join_hub(
                hub_url=args.hub_url,
                code=args.code,
                state_store=state_store,
                mesh_mode=getattr(args, "mesh", "auto") or "auto",
                mesh_iface=getattr(args, "mesh_iface", "") or "",
                mesh_port=int(getattr(args, "mesh_port", node_agent.DEFAULT_MESH_PORT) or node_agent.DEFAULT_MESH_PORT),
                profile=getattr(args, "profile", "power") or "power",
                allow_insecure_hub_http=bool(getattr(args, "allow_insecure_hub_http", False)),
                trusted_cidrs=trusted_cidrs,
            )
        except Exception as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 1
        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
            return 0
        print(f"[OK] Enrolled Edge node '{res['node_id']}' with Hub {res['hub_url']} (lease_epoch={res['lease_epoch']})")
        if res.get("mesh_endpoints"):
            print(f"     Advertised overlay endpoints: {', '.join(res['mesh_endpoints'])}")
        print("     Start this Edge node with: gembridge node up")
        return 0

    if action == "list":
        reached, st, data = _local_hub_api_call(home_dir, port_ov, "GET", "/_local/api/nodes")
        if reached and st == 200 and isinstance(data.get("nodes"), list):
            nodes = data["nodes"]
        else:
            reg = node_registry.NodeRegistry(home_dir / "state" / "nodes.db")
            try:
                nodes = reg.list_nodes(include_revoked=False)
            finally:
                reg.close()
        if as_json:
            print(json.dumps({"ok": True, "nodes": nodes}, ensure_ascii=False, indent=2))
            return 0
        if not nodes:
            print("No remote Edge nodes registered.")
            return 0
        for n in nodes:
            rtt = f"{n['probe_rtt_ms']}ms" if n.get("probe_rtt_ms") is not None else "-"
            print(
                f"  {n['node_id']:<18} status={n.get('status','offline'):<12} "
                f"transport={n.get('active_transport','reverse_sse'):<12} "
                f"profile={n.get('profile','power'):<8} rtt={rtt}"
            )
        return 0

    if action == "revoke":
        try:
            nid = mesh_security.validate_remote_node_id(args.node_id)
        except mesh_security.NodeValidationError as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 2
        reached, st, data = _local_hub_api_call(home_dir, port_ov, "POST", f"/_local/api/nodes/{nid}/revoke", {})
        if reached:
            ok = st == 200 and bool(data.get("ok"))
        else:
            reg = node_registry.NodeRegistry(home_dir / "state" / "nodes.db")
            try:
                ok = reg.revoke_node(nid)
            finally:
                reg.close()
            data = {"ok": ok, "node_id": nid}
        if not ok:
            sys.stderr.write(f"[ERROR] Could not revoke node '{nid}'\n")
            return 1
        if as_json:
            print(json.dumps(data, ensure_ascii=False, indent=2))
            return 0
        print(f"[OK] Revoked node '{nid}' (keys cleared and stream evicted).")
        return 0

    if action == "probe":
        target_nid = (getattr(args, "node_id", "") or "").strip()
        if target_nid:
            try:
                nid = mesh_security.validate_remote_node_id(target_nid)
            except mesh_security.NodeValidationError as exc:
                sys.stderr.write(f"[ERROR] {exc}\n")
                return 2
            reached, st, data = _local_hub_api_call(home_dir, port_ov, "POST", f"/_local/api/nodes/{nid}/probe", {})
            if not reached:
                sys.stderr.write("[ERROR] Hub is not running locally; start it with 'gembridge up' first.\n")
                return 1
            if as_json:
                print(json.dumps(data, ensure_ascii=False, indent=2))
            else:
                print(f"[PROBE] {nid}: {json.dumps(data, ensure_ascii=False)}")
            return 0 if (st == 200 and data.get("ok")) else 1

        cands = mesh_detect.detect_mesh_candidates(
            getattr(args, "mesh", "auto") or "auto",
            explicit_iface=getattr(args, "mesh_iface", "") or "",
        )
        out_cands = [
            {"ip": c.ip, "provider": c.provider, "iface": c.iface, "priority": c.priority}
            for c in cands
        ]
        if as_json:
            print(json.dumps({"ok": True, "candidates": out_cands}, ensure_ascii=False, indent=2))
            return 0
        if not out_cands:
            print("No encrypted overlay interfaces detected (will use reverse_sse fallback).")
            return 0
        for c in out_cands:
            print(f"  [{c['provider']}] {c['ip']} (iface={c['iface']})")
        return 0

    if action == "up":
        import asyncio as _asyncio
        import uvicorn as _uvicorn
        from . import task_gateway as _tg

        state_store = node_agent.EdgeStateStore(home_dir / "state" / "edge_state.db")
        st_cfg = state_store.load()
        if not st_cfg.get("node_id") or not st_cfg.get("master_secret") or not st_cfg.get("hub_url"):
            sys.stderr.write("[ERROR] Edge node is not enrolled yet. Run 'gembridge node join <hub_url> --code <CODE>' first.\n")
            return 1

        env_file = home_dir / "gateway.env"
        if not env_file.is_file():
            home_dir.mkdir(parents=True, exist_ok=True)
            cfg.tighten_file_acl(home_dir, is_dir=True)
            boot_ws = str(Path(args.workspace).expanduser().resolve()) if getattr(args, "workspace", "") else str(Path.cwd().resolve())
            cfg.upsert_env_values(
                env_file,
                {
                    "TASK_GATEWAY_TOKEN": secrets.token_hex(32),
                    "TASK_GATEWAY_WORKSPACE_ROOT": boot_ws,
                    "TASK_GATEWAY_PORT": str(port_ov or 8787),
                },
            )

        allow_insecure = bool(getattr(args, "allow_insecure_hub_http", False) or st_cfg.get("allow_insecure_hub_http"))
        env_overrides: dict[str, str] = {}
        if getattr(args, "workspace", ""):
            env_overrides["TASK_GATEWAY_WORKSPACE_ROOT"] = str(Path(args.workspace).expanduser().resolve())
        if port_ov:
            env_overrides["TASK_GATEWAY_PORT"] = str(port_ov)
        if getattr(args, "read_only", False):
            env_overrides["TASK_GATEWAY_SECURITY_PROFILE"] = "readonly"
        elif getattr(args, "standard", False):
            env_overrides["TASK_GATEWAY_SECURITY_PROFILE"] = "standard"

        local_app = _tg.create_app(home_dir=home_dir, env_overrides=env_overrides or None)
        ctx = local_app.state.ctx
        handlers = local_app.state.mcp_handlers
        edge_rt = node_agent.EdgeRuntime(ctx, handlers, state_store=state_store)
        ctx.edge_runtime = edge_rt

        try:
            mesh_security.validate_edge_hub_url(
                st_cfg["hub_url"],
                allow_insecure_hub_http=allow_insecure,
                trusted_cidrs=ctx.trusted_mesh_cidrs,
            )
        except mesh_security.NodeValidationError as exc:
            sys.stderr.write(f"[ERROR] {exc}\n")
            return 1

        mesh_mode = getattr(args, "mesh", "") or st_cfg.get("mesh_mode") or "auto"
        mesh_iface = getattr(args, "mesh_iface", "") or ""
        mesh_port = int(getattr(args, "mesh_port", 0) or st_cfg.get("mesh_port") or node_agent.DEFAULT_MESH_PORT)

        async def _serve_edge() -> None:
            loop = _asyncio.get_running_loop()
            mesh_srv = node_agent.ResilientMeshServer(
                edge_rt,
                mesh_mode=mesh_mode,
                mesh_iface=mesh_iface,
                mesh_port=mesh_port,
            )
            sse_cli = node_agent.ReverseSseClient(
                edge_rt,
                hub_url=st_cfg["hub_url"],
                allow_insecure_hub_http=allow_insecure,
                loop=loop,
            )
            await mesh_srv.start_background()
            sse_cli.start(loop=loop)
            local_cfg = _uvicorn.Config(
                local_app,
                host="127.0.0.1",
                port=ctx.bind_port,
                log_level="warning",
                access_log=False,
                limit_concurrency=ctx.limit_concurrency,
                timeout_keep_alive=30,
                timeout_graceful_shutdown=5,
            )
            local_srv = _uvicorn.Server(local_cfg)
            print(
                f"[GemBridge Edge] node_id={st_cfg['node_id']} local_ui=http://127.0.0.1:{ctx.bind_port}/ui "
                f"hub={st_cfg['hub_url']} mesh={mesh_mode}:{mesh_port}"
            )
            try:
                await local_srv.serve()
            finally:
                sse_cli.stop()
                await mesh_srv.stop()

        try:
            _asyncio.run(_serve_edge())
        except KeyboardInterrupt:
            pass
        return 0

    sys.stderr.write("[ERROR] Usage: gembridge node {pair, join, up, list, revoke, probe}\n")
    return 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gembridge", description="GemBridge unified CLI")
    parser.add_argument("-V", "--version", action="version", version=f"gembridge {_PKG_VERSION}")
    sub = parser.add_subparsers(dest="cmd")

    p_up = sub.add_parser("up", help="Start GemBridge (+ optional HTTPS tunnel) in one terminal")
    p_up.add_argument("--workspace", default="", help="Code workspace folder to expose (omit on first run to open /ui Setup Wizard)")
    p_up.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    p_up.add_argument("--port", type=int, default=0, help="Local loopback port (default: from gateway.env or 8787)")
    p_up.add_argument("--tunnel", choices=("auto", "quick", "funnel", "none"), default="auto", help="HTTPS tunnel mode (auto prefers Tailscale Funnel > cloudflared)")
    p_up.add_argument("--setup", action="store_true", help="Open loopback-only First-Run Setup Wizard at /ui (disables public tunnels)")
    p_up.add_argument("--allow-shell", action="store_true", help="Explicitly run in Power mode (default)")
    p_up.add_argument("--standard", "--strict", dest="standard", action="store_true", help="Run in Standard mode (allowlisted runners only, no arbitrary shell)")
    p_up.add_argument("--read-only", action="store_true", help="Run in strict Read-Only audit mode (zero writes, zero shell)")
    p_up.add_argument("--extra-roots", default="", help="Extra named mounts, e.g. 'docs:ro=/path/to/docs;libs=/path/to/libs'")
    p_up.add_argument("--copy-token", action="store_true", help="Copy TASK_GATEWAY_TOKEN to clipboard")
    p_up.add_argument("--open", dest="open_browser", action="store_true", help="Open Local Control Center (/ui) in default browser once ready")
    p_up.add_argument("--allow-self-workspace", dest="allow_self_workspace", action="store_true", help=argparse.SUPPRESS)
    p_up.add_argument("--allow-broad-workspace", dest="allow_broad_workspace", action="store_true", help=argparse.SUPPRESS)
    p_up.add_argument("--exit-after-ready", action="store_true", help=argparse.SUPPRESS)

    p_ui = sub.add_parser("ui", help="Open the Local Control Center (/ui) in your default browser")
    p_ui.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    p_ui.add_argument("--port", type=int, default=0, help="Override local port (default: from gateway.env or 8787)")

    p_pair = sub.add_parser("pair", help="Generate a 2-minute one-time OAuth pairing code (XXXX-XXXX)")
    p_pair.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    p_pair.add_argument("--port", type=int, default=0, help="Override local port (default: from gateway.env or 8787)")
    p_pair.add_argument("--json", action="store_true", help="Output pairing code metadata as JSON")

    p_doc = sub.add_parser("doctor", help="Diagnose local GemBridge installation, ACLs, port, tunnels, and state")
    p_doc.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    p_doc.add_argument("--json", action="store_true", help="Output structured diagnostic report as JSON")
    p_doc.add_argument("--live", action="store_true", help="Also probe configured public HTTPS /health endpoint")

    p_svc = sub.add_parser("service", help="Install, uninstall, inspect, or render an OS background service")
    p_svc.add_argument("action", choices=("install", "uninstall", "status", "render"), help="Service management action")
    p_svc.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    p_svc.add_argument("--task-name", default=svc.DEFAULT_TASK_NAME, help=f"Service / task name (default: {svc.DEFAULT_TASK_NAME})")
    p_svc.add_argument("--dry-run", action="store_true", help="Preview changes without modifying OS services")

    p_tok = sub.add_parser("token", help="Copy TASK_GATEWAY_TOKEN to clipboard without printing it")
    p_tok.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")

    p_node = sub.add_parser("node", help="Manage multi-device Edge nodes (pair, join, up, list, revoke, probe)")
    node_sub = p_node.add_subparsers(dest="node_action")

    pn_pair = node_sub.add_parser("pair", help="Mint a 128-bit single-use join code on Hub for an Edge node")
    pn_pair.add_argument("node_id", help="Strict node_id (^[a-z0-9][a-z0-9-]{0,31}$; not local/all/*)")
    pn_pair.add_argument("--alias", default="", help="Optional display alias")
    pn_pair.add_argument("--ttl", type=int, default=120, help="Code TTL in seconds (default 120)")
    pn_pair.add_argument("--home", default="", help="Control-plane home dir")
    pn_pair.add_argument("--port", type=int, default=0, help="Local Hub port override")
    pn_pair.add_argument("--json", action="store_true", help="Output JSON")

    pn_join = node_sub.add_parser("join", help="Enroll this Edge machine against a Hub using a join code")
    pn_join.add_argument("hub_url", help="Hub HTTPS URL (or http:// with --allow-insecure-hub-http on loopback/overlay)")
    pn_join.add_argument("--code", required=True, help="128-bit single-use join code from 'gembridge node pair'")
    pn_join.add_argument("--mesh", default="auto", help="Overlay mode: auto|easytier|tailscale|wireguard|<iface>|<ip>|off")
    pn_join.add_argument("--mesh-iface", default="", help="Explicit overlay interface name")
    pn_join.add_argument("--mesh-port", type=int, default=node_agent.DEFAULT_MESH_PORT, help="Edge overlay HTTP port (default 8788)")
    pn_join.add_argument("--profile", choices=("power", "standard", "readonly"), default="power", help="Edge security profile")
    pn_join.add_argument("--allow-insecure-hub-http", action="store_true", help="Allow http:// Hub URL strictly on loopback or trusted overlay CIDRs")
    pn_join.add_argument("--home", default="", help="Edge home dir")
    pn_join.add_argument("--json", action="store_true", help="Output JSON")

    pn_up = node_sub.add_parser("up", help="Start this enrolled Edge node (127.0.0.1 /ui + overlay Mesh + Reverse SSE)")
    pn_up.add_argument("--workspace", default="", help="Workspace folder override")
    pn_up.add_argument("--home", default="", help="Edge home dir")
    pn_up.add_argument("--port", type=int, default=0, help="Local 127.0.0.1 port override")
    pn_up.add_argument("--mesh", default="", help="Overlay mode override")
    pn_up.add_argument("--mesh-iface", default="", help="Explicit overlay interface name")
    pn_up.add_argument("--mesh-port", type=int, default=0, help="Edge overlay HTTP port override")
    pn_up.add_argument("--allow-insecure-hub-http", action="store_true", help="Allow http:// Hub URL on loopback/overlay")
    pn_up.add_argument("--standard", action="store_true", help="Run Edge in Standard profile")
    pn_up.add_argument("--read-only", action="store_true", help="Run Edge in Read-Only profile")

    pn_list = node_sub.add_parser("list", help="List registered remote Edge nodes on Hub")
    pn_list.add_argument("--home", default="", help="Hub home dir")
    pn_list.add_argument("--port", type=int, default=0, help="Local Hub port override")
    pn_list.add_argument("--json", action="store_true", help="Output JSON")

    pn_rev = node_sub.add_parser("revoke", help="Revoke a remote Edge node on Hub")
    pn_rev.add_argument("node_id", help="Node ID to revoke")
    pn_rev.add_argument("--home", default="", help="Hub home dir")
    pn_rev.add_argument("--port", type=int, default=0, help="Local Hub port override")
    pn_rev.add_argument("--json", action="store_true", help="Output JSON")

    pn_probe = node_sub.add_parser("probe", help="Probe local overlay NICs or trigger Hub mesh probe for a node")
    pn_probe.add_argument("node_id", nargs="?", default="", help="Optional remote node_id to probe from Hub")
    pn_probe.add_argument("--mesh", default="auto", help="Local overlay detection mode when node_id is omitted")
    pn_probe.add_argument("--mesh-iface", default="", help="Explicit overlay interface name")
    pn_probe.add_argument("--home", default="", help="Home dir")
    pn_probe.add_argument("--port", type=int, default=0, help="Local Hub port override")
    pn_probe.add_argument("--json", action="store_true", help="Output JSON")

    for passthrough in ("init", "verify", "status", "stop", "restart", "rotate-token"):
        p_pt = sub.add_parser(passthrough, help=f"Delegate to GemBridge {passthrough}", add_help=False)
        p_pt.add_argument("rest", nargs=argparse.REMAINDER)
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = _build_parser()

    raw_argv = list(sys.argv[1:] if argv is None else argv)
    passthrough_cmds = ("init", "verify", "status", "stop", "restart", "rotate-token")
    if raw_argv and raw_argv[0] in passthrough_cmds:
        cmd, rest = raw_argv[0], raw_argv[1:]
        if cmd == "init":
            script = REPO_ROOT / "init.py"
            if not script.is_file():
                sys.exit(
                    "[ERROR] init.py is only available from a GemBridge source checkout. "
                    "Use 'gembridge up --workspace <path>' to initialize and 'gembridge service install' to register a background service."
                )
            sys.exit(subprocess.call([sys.executable, str(script), *rest]))
        if cmd == "verify":
            script = REPO_ROOT / "verify.py"
            if not script.is_file():
                sys.exit(
                    "[ERROR] verify.py is only available from a GemBridge source checkout. "
                    "Run 'gembridge doctor' (or 'gembridge doctor --live') to diagnose your installation."
                )
            sys.exit(subprocess.call([sys.executable, str(script), *rest]))
        ctl = GATEWAY_DIR / "task_gateway_ctl.py"
        sys.exit(subprocess.call([sys.executable, str(ctl), cmd, *rest]))

    args = parser.parse_args(raw_argv)
    if args.cmd == "up":
        sys.exit(_run_up(args))
    if args.cmd == "ui":
        home_dir = Path(args.home).expanduser().resolve() if args.home else cfg.resolve_home()
        env_map = cfg.parse_env_file(home_dir / "gateway.env") if (home_dir / "gateway.env").is_file() else {}
        try:
            port = _resolve_port(args.port, env_map)
        except ValueError as exc:
            sys.exit(f"[ERROR] {exc}")
        url = f"http://127.0.0.1:{port}/ui"
        if _probe_port_state(port) != "gembridge":
            print(f"[WARN] GemBridge does not appear to be running on port {port}. Start it with: gembridge up")
        print(f"Opening {url}")
        webbrowser.open(url)
        sys.exit(0)
    if args.cmd == "pair":
        sys.exit(_run_pair(args))
    if args.cmd == "doctor":
        home_arg = Path(args.home).expanduser().resolve() if args.home else None
        sys.exit(doctor.run_doctor(home_arg, live=args.live, as_json=args.json))
    if args.cmd == "service":
        home_arg = Path(args.home).expanduser().resolve() if args.home else None
        sys.exit(
            svc.run_service_command(
                args.action,
                home_dir=home_arg,
                task_name=args.task_name,
                dry_run=args.dry_run,
            )
        )
    if args.cmd == "token":
        home_dir = Path(args.home).expanduser().resolve() if args.home else cfg.resolve_home()
        env_file = home_dir / "gateway.env"
        if not env_file.is_file():
            sys.exit(f"[ERROR] Missing {env_file}. Run 'gembridge up' first.")
        env_map = cfg.parse_env_file(env_file)
        tok = env_map.get("TASK_GATEWAY_TOKEN", "").strip()
        ok_tok, tok_err = cfg.validate_gateway_token(tok)
        if not ok_tok:
            sys.exit(f"[ERROR] {tok_err}")
        if _copy_clipboard(tok):
            print("[CLIPBOARD] TASK_GATEWAY_TOKEN copied to clipboard (secret hidden).")
            sys.exit(0)
        port = cfg.get_bind_port(home_dir)
        sys.exit(
            f"[ERROR] Clipboard utility not available. Open http://127.0.0.1:{port}/ui, "
            f"use 'gembridge pair', or read {env_file} privately."
        )
    if args.cmd == "node":
        sys.exit(_run_node(args))

    parser.print_help()
    sys.exit(0)


if __name__ == "__main__":
    main()
