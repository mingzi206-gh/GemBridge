#!/usr/bin/env python3
"""
Local Stdio MCP Aggregator Hub (`gateway/mcp_hub.py`) for GemBridge.

Zero third-party dependencies (Python 3.11+ stdlib only).

Capabilities:
- Hybrid lazy stdio MCP lifecycle (`_ServerRuntime`, `McpHub`): on-demand spawn, JSON-RPC 2.0
  newline framing (ignoring non-JSON stdout startup banners), per-server stdin lock, pending
  Future map, 32 KiB redacted stderr ring buffer, child `notifications/tools/list_changed`
  debounced refresh, crash circuit-breaker (3 crashes / 5m), and 600s idle reaper (unless
  `keep_alive=True`).
- Security guardrails: hard-stripped gateway secret env prefixes, recursive output & stderr
  redaction (gateway token + server env values >= 8 chars), 48KB/64KB bridged text output
  budget, 4 MiB media payload cap, and read-only / writes-paused gating (403 / 423 semantics).
- `direct` (`<server>__<tool>`, <= 64 chars) and `catalog` (`mcp_hub_search` + `mcp_hub_call`
  injected ONLY when >= 1 enabled server uses `catalog` mode) tool exposure modes.
- Discovery, presets, validation, and Windows `.cmd` shim resolution live in
  `gateway/mcp_discovery.py` and are re-exported here for full backward compatibility.
"""

from __future__ import annotations

import asyncio
import collections
from dataclasses import dataclass, field
import hashlib
import inspect
import json
import logging
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import threading
import time
from typing import Any, Callable, Iterable, Sequence

from . import config as cfg
from .mcp_discovery import (  # noqa: F401
    CHROME_CDP_HOST,
    CHROME_CDP_PORT,
    CHROME_CDP_PROBE_TIMEOUT_SEC,
    EXPOSED_TOOL_NAME_RE,
    HUB_CLIENT_NAME,
    HUB_CLIENT_VERSION,
    HUB_CONFIG_FILENAME,
    HUB_MCP_PROTOCOL_VERSION,
    MAX_BRIDGED_TEXT_CHARS,
    MAX_BRIDGED_TOTAL_TEXT_CHARS,
    MAX_CACHED_TOOLS_PER_SERVER,
    MAX_CMD_SHIM_READ_BYTES,
    MAX_DISCOVERY_FILE_BYTES,
    MAX_MEDIA_PAYLOAD_BYTES,
    NEVER_PASSTHROUGH_ENV_PREFIXES,
    RESERVED_SERVER_PREFIXES,
    SERVER_NAME_RE,
    VALID_MODES,
    _CMD_FORBIDDEN_CHARS_RE,
    _PRESET_ORDER,
    _WIN_DIRECT_EXE_RE,
    _WIN_NODE_EXEC_RE,
    _WIN_NODE_MODULES_JS_RE,
    _WIN_SET_RE,
    _WIN_VAR_REF_RE,
    _atomic_write_json,
    _build_preset_entry,
    _candidate_discovery_sources,
    _canonical_path_key,
    _config_fingerprint,
    _estimate_base64_decoded_bytes,
    _expand_batch_vars,
    _expand_config_vars,
    _extract_stdio_servers_from_doc,
    _is_bridged_tool_readonly,
    _is_symlink_or_junction,
    _load_discovery_doc,
    _load_json_lenient,
    _load_toml_safe,
    _locate_node_exe,
    _normalize_cached_tools,
    _normalize_server_entry,
    _probe_chrome_cdp,
    _resolve_hub_client_version,
    _resolve_windows_cmd_shim,
    _split_batch_tokens,
    _strip_jsonc,
    _tighten_file_acl,
    _truncate_bridged_text,
    build_preset_config,
    discover_local_configs,
    is_forbidden_env_key,
    list_presets,
    make_exposed_tool_name,
    resolve_launch_argv,
    sanitize_server_name,
    validate_server_name,
)

log = logging.getLogger("gembridge.mcp_hub")

# ---------------------------------------------------------------------------
# Runtime Constants & Default Process Helpers
# ---------------------------------------------------------------------------

SUBPROCESS_STREAM_LIMIT = 16 * 1024 * 1024  # 16 MiB asyncio StreamReader line limit
STDERR_RING_MAX_BYTES = 32 * 1024  # 32 KiB redacted stderr ring buffer
MAX_TOOLS_LIST_PAGES = 10
MIN_SECRET_REDACT_LEN = 8

DEFAULT_CALL_TIMEOUT_SEC = 300.0
DEFAULT_SYNC_GRACE_SEC = 40.0
MAX_HUB_CALL_TIMEOUT_SEC = 600.0
HUB_JOB_MAX_ITEMS = 100
HUB_JOB_RETENTION_SEC = 3600.0
MAX_CONCURRENT_HUB_JOBS = 16
DEFAULT_PROBE_TIMEOUT_SEC = 30.0
DEFAULT_INIT_TIMEOUT_SEC = 20.0
DEFAULT_IDLE_TIMEOUT_SEC = 600.0
DEFAULT_REAP_INTERVAL_SEC = 30.0
DEFAULT_GRACE_SHUTDOWN_SEC = 1.5
TOOLS_CHANGED_DEBOUNCE_SEC = 0.25

CRASH_WINDOW_SEC = 300.0  # 5 minutes
MAX_RESTARTS_PER_WINDOW = 3

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
CREATE_NEW_PROCESS_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)

_FALLBACK_SAFE_ENV_KEYS = frozenset(
    {
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "COMMONPROGRAMFILES",
        "USER",
        "USERNAME",
        "LOGNAME",
        "SHELL",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "TERM",
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "NODE_PATH",
        "NPM_CONFIG_CACHE",
        "UV_CACHE_DIR",
        "PIP_CACHE_DIR",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "NODE_EXTRA_CA_CERTS",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
        "ALL_PROXY",
    }
)


def _default_redact(text: str) -> str:
    if not text:
        return ""
    if callable(getattr(cfg, "redact_secrets", None)):
        try:
            return cfg.redact_secrets(text)
        except Exception:
            return text
    return text


def _default_safe_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if is_forbidden_env_key(ku):
            continue
        if ku in _FALLBACK_SAFE_ENV_KEYS:
            if ku in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY") and "@" in v:
                continue
            env[k] = v
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env["NoDefaultCurrentDirectoryInExePath"] = "1"
    return env


def _default_kill_tree(pid: int) -> None:
    if pid <= 0:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(pid)],
                capture_output=True,
                timeout=5,
                creationflags=CREATE_NO_WINDOW,
            )
        except Exception:
            pass
    else:
        try:
            os.killpg(os.getpgid(pid), signal.SIGKILL)
        except OSError:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Runtime State per Stdio Server
# ---------------------------------------------------------------------------


@dataclass
class _ServerRuntime:
    name: str
    write_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    lifecycle_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    loop: asyncio.AbstractEventLoop | None = None
    process: asyncio.subprocess.Process | None = None
    pid: int | None = None
    pending: dict[int, asyncio.Future[dict[str, Any]]] = field(default_factory=dict)
    next_id: int = 1
    stdout_task: asyncio.Task[None] | None = None
    stderr_task: asyncio.Task[None] | None = None
    tools_refresh_task: asyncio.Task[None] | None = None
    tools_refresh_pending: bool = False
    active_calls: int = 0
    stderr_lines: collections.deque[str] = field(default_factory=collections.deque)
    stderr_bytes: int = 0
    stderr_lock: threading.Lock = field(default_factory=threading.Lock)
    last_used: float = 0.0
    started_at: float | None = None
    last_probe_at: float | None = None
    last_error: str = ""
    restart_timestamps: collections.deque[float] = field(default_factory=collections.deque)
    circuit_open_until: float = 0.0
    initialized: bool = False
    stopping: bool = False
    generation: int = 0
    crash_recorded_gen: int = 0
    config_fp: str = ""
    server_info: dict[str, Any] = field(default_factory=dict)
    protocol_version: str = ""

    def append_stderr(self, redacted_text: str) -> None:
        if not redacted_text:
            return
        encoded_len = len(redacted_text.encode("utf-8", errors="replace"))
        with self.stderr_lock:
            if encoded_len >= STDERR_RING_MAX_BYTES:
                # Keep tail within ring budget
                tail = redacted_text.encode("utf-8", errors="replace")[-STDERR_RING_MAX_BYTES:].decode(
                    "utf-8", errors="replace"
                )
                self.stderr_lines.clear()
                self.stderr_lines.append(tail)
                self.stderr_bytes = len(tail.encode("utf-8", errors="replace"))
                return
            self.stderr_lines.append(redacted_text)
            self.stderr_bytes += encoded_len
            while self.stderr_bytes > STDERR_RING_MAX_BYTES and self.stderr_lines:
                oldest = self.stderr_lines.popleft()
                self.stderr_bytes -= len(oldest.encode("utf-8", errors="replace"))

    def get_stderr_tail(self) -> str:
        with self.stderr_lock:
            return "".join(self.stderr_lines)

    def is_running(self) -> bool:
        return self.process is not None and self.process.returncode is None


# ---------------------------------------------------------------------------
# Main Hub Class
# ---------------------------------------------------------------------------


@dataclass
class _HubJob:
    """In-memory async wrapper for long-running bridged MCP tool calls (`hub_*`)."""

    job_id: str
    server: str
    tool: str
    status: str = "running"  # running | succeeded | failed | cancelled
    created_at: float = field(default_factory=time.time)
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    result: dict[str, Any] | None = None
    error: str = ""
    done_event: asyncio.Event = field(default_factory=asyncio.Event)
    task: asyncio.Task[dict[str, Any]] | None = None


def _extract_mcp_result_text(result: dict[str, Any] | None) -> str:
    if not isinstance(result, dict):
        return ""
    parts: list[str] = []
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if isinstance(item, dict) and item.get("type") == "text" and isinstance(item.get("text"), str):
                parts.append(item["text"])
            elif isinstance(item, dict) and item.get("type") in ("image", "audio"):
                parts.append(f"[{item.get('type')} payload omitted in stdout; inspect job.result.content]")
    if parts:
        return "\n".join(parts)
    if "structuredContent" in result:
        return json.dumps(result["structuredContent"], ensure_ascii=False)
    return ""


class McpHub:
    """
    Hybrid lazy local stdio MCP Hub with owner-only persistence, multi-client discovery,
    safe Windows `.cmd` shim resolution, secret redaction, and direct/catalog exposure.
    """

    def __init__(
        self,
        home_dir: Path | None = None,
        *,
        workspace_root: Path | Callable[[], Path] | None = None,
        user_home: Path | None = None,
        safe_env_fn: Callable[[], dict[str, str]] | None = None,
        redact_fn: Callable[[str], str] | None = None,
        kill_tree_fn: Callable[[int], None] | None = None,
        on_tools_changed: Callable[[], Any] | None = None,
        call_timeout_sec: float = DEFAULT_CALL_TIMEOUT_SEC,
        sync_grace_sec: float | None = None,
        probe_timeout_sec: float = DEFAULT_PROBE_TIMEOUT_SEC,
        init_timeout_sec: float = DEFAULT_INIT_TIMEOUT_SEC,
        idle_timeout_sec: float = DEFAULT_IDLE_TIMEOUT_SEC,
        reap_interval_sec: float = DEFAULT_REAP_INTERVAL_SEC,
        grace_shutdown_sec: float = DEFAULT_GRACE_SHUTDOWN_SEC,
    ) -> None:
        if home_dir is None:
            if callable(getattr(cfg, "resolve_home", None)):
                try:
                    home_dir = cfg.resolve_home()
                except Exception:
                    home_dir = (Path.home() / ".local-agent-gateway").resolve()
            else:
                home_dir = (Path.home() / ".local-agent-gateway").resolve()

        self.home_dir = Path(home_dir).expanduser().resolve()
        self.config_path = self.home_dir / HUB_CONFIG_FILENAME
        self._workspace_root_src = workspace_root
        self._user_home = Path(user_home).expanduser().resolve() if user_home is not None else None
        self._safe_env_fn = safe_env_fn or _default_safe_env
        self._redact_fn = redact_fn or _default_redact
        self._kill_tree_fn = kill_tree_fn or _default_kill_tree
        self._on_tools_changed = on_tools_changed

        self.call_timeout_sec = max(1.0, float(call_timeout_sec))
        if sync_grace_sec is None:
            raw_grace = os.environ.get("TASK_GATEWAY_HUB_SYNC_GRACE_SEC", "").strip()
            try:
                eff_grace = float(raw_grace) if raw_grace else DEFAULT_SYNC_GRACE_SEC
            except ValueError:
                eff_grace = DEFAULT_SYNC_GRACE_SEC
        else:
            eff_grace = float(sync_grace_sec)
        self.sync_grace_sec = max(0.05, min(55.0, eff_grace))
        self.probe_timeout_sec = max(1.0, float(probe_timeout_sec))
        self.init_timeout_sec = max(1.0, float(init_timeout_sec))
        self.idle_timeout_sec = max(1.0, float(idle_timeout_sec))
        self.reap_interval_sec = max(0.05, float(reap_interval_sec))
        self.grace_shutdown_sec = max(0.1, float(grace_shutdown_sec))

        self._config_lock = threading.RLock()
        self._servers: dict[str, dict[str, Any]] = {}
        self._exposed_index: dict[str, tuple[str, str]] = {}
        self._reverse_exposed_index: dict[tuple[str, str], str] = {}
        self._tools_generation: int = 0
        self._prewarm_inflight: bool = False
        self._prewarm_task: asyncio.Task[Any] | None = None
        self._prewarm_attempted_at: dict[str, float] = {}
        self._prewarm_cooldown_sec: float = 300.0
        self._runtimes: dict[str, _ServerRuntime] = {}
        self._hub_jobs: dict[str, _HubJob] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        self._reaper_task: asyncio.Task[None] | None = None
        self._closed = False

        self._load_config()

    # -----------------------------------------------------------------------
    # Internal Configuration & Callback Utilities
    # -----------------------------------------------------------------------

    def bind_loop(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        """Bind the owning asyncio event loop for safe cross-thread shutdown scheduling."""
        if loop is not None:
            self._loop = loop
            return
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            pass

    def _capture_loop(self) -> asyncio.AbstractEventLoop | None:
        try:
            loop = asyncio.get_running_loop()
            self._loop = loop
            return loop
        except RuntimeError:
            return self._loop

    def _resolve_workspace_root(self) -> Path | None:
        src = self._workspace_root_src
        if src is None:
            return None
        try:
            val = src() if callable(src) else src
            return Path(val).expanduser().resolve()
        except Exception:
            return None

    def get_tools_generation(self) -> int:
        """Return monotonic counter incremented whenever exposed bridged tools or config change."""
        return self._tools_generation

    def _eligible_prewarm_servers_locked(self, now: float, cooldown_sec: float) -> list[str]:
        out: list[str] = []
        for name, entry in self._servers.items():
            if not entry.get("enabled", False) or entry.get("cached_tools"):
                continue
            last_try = self._prewarm_attempted_at.get(name)
            if last_try is not None and (now - last_try) < cooldown_sec:
                continue
            out.append(name)
        return out

    def start_background_prewarm(
        self,
        *,
        timeout_sec: float = 12.0,
        cooldown_sec: float | None = None,
    ) -> asyncio.Task[dict[str, Any]] | None:
        """Start a tracked background prewarm task on the running loop for cold enabled servers (lifespan startup)."""
        eff_cd = self._prewarm_cooldown_sec if cooldown_sec is None else max(0.0, float(cooldown_sec))
        now = time.monotonic()
        with self._config_lock:
            if self._closed or self._prewarm_inflight:
                return None
            if self._prewarm_task is not None and not self._prewarm_task.done():
                return self._prewarm_task
            if not self._eligible_prewarm_servers_locked(now, eff_cd):
                return None
        try:
            loop = asyncio.get_running_loop()
            self._loop = loop
        except RuntimeError:
            return None
        task: asyncio.Task[dict[str, Any]] = loop.create_task(
            self.prewarm_unprobed_servers(timeout_sec=timeout_sec, cooldown_sec=eff_cd),
            name="mcp-hub-prewarm",
        )
        self._prewarm_task = task

        def _cleanup(fut: asyncio.Task[dict[str, Any]]) -> None:
            if self._prewarm_task is fut:
                self._prewarm_task = None
            try:
                if not fut.cancelled():
                    fut.exception()
            except Exception:
                pass

        task.add_done_callback(_cleanup)
        return task

    def set_on_tools_changed(self, callback: Callable[[], Any] | None) -> None:
        """Register or clear the callback fired whenever bridged tool metadata changes."""
        self._on_tools_changed = callback

    def _emit_tools_changed(self) -> None:
        with self._config_lock:
            self._tools_generation += 1
        cb = self._on_tools_changed
        if cb is None:
            return
        try:
            res = cb()
            if inspect.isawaitable(res):
                try:
                    loop = asyncio.get_running_loop()
                    self._loop = loop
                    loop.create_task(res)
                except RuntimeError:
                    loop = self._loop
                    if loop is not None and not loop.is_closed() and loop.is_running():
                        try:
                            loop.call_soon_threadsafe(asyncio.ensure_future, res)
                        except RuntimeError:
                            if inspect.iscoroutine(res):
                                res.close()
                    elif inspect.iscoroutine(res):
                        res.close()
        except Exception as exc:
            log.warning("on_tools_changed callback error: %s", exc)

    def _load_config(self) -> None:
        with self._config_lock:
            self._servers = {}
            if self.config_path.is_file():
                try:
                    raw = json.loads(self.config_path.read_text(encoding="utf-8-sig", errors="replace"))
                    if isinstance(raw, dict) and isinstance(raw.get("servers"), dict):
                        for raw_name, raw_entry in raw["servers"].items():
                            if not isinstance(raw_entry, dict):
                                continue
                            try:
                                name = validate_server_name(str(raw_name))
                                entry = _normalize_server_entry(raw_entry, reject_forbidden_env=False)
                                self._servers[name] = entry
                            except ValueError as exc:
                                log.warning("Skipping invalid mcp_hub server %r: %s", raw_name, exc)
                except Exception as exc:
                    log.warning("Failed to load %s: %s", self.config_path, exc)
            self._rebuild_exposed_index_locked()

    def _save_config_locked(self) -> None:
        payload = {"servers": self._servers}
        _atomic_write_json(self.config_path, payload)
        self._rebuild_exposed_index_locked()

    def _rebuild_exposed_index_locked(self) -> None:
        index: dict[str, tuple[str, str]] = {}
        reverse: dict[tuple[str, str], str] = {}
        for name, cfg in self._servers.items():
            if not cfg.get("enabled", False) or cfg.get("mode") != "direct":
                continue
            for tool in cfg.get("cached_tools", []):
                raw_tname = str(tool.get("name") or "").strip()
                if not raw_tname:
                    continue
                exposed = make_exposed_tool_name(name, raw_tname)
                if exposed in index and index[exposed] != (name, raw_tname):
                    # Deterministic collision breaker
                    h = hashlib.sha256(f"{name}\0{raw_tname}\0dup".encode("utf-8")).hexdigest()[:8]
                    exposed = f"{exposed[: 64 - 1 - len(h)]}_{h}"
                index[exposed] = (name, raw_tname)
                reverse[(name, raw_tname)] = exposed
        self._exposed_index = index
        self._reverse_exposed_index = reverse
        self._tools_generation += 1
        stale_attempted = [n for n in self._prewarm_attempted_at if n not in self._servers]
        for n in stale_attempted:
            self._prewarm_attempted_at.pop(n, None)

    def _get_runtime(self, name: str) -> _ServerRuntime:
        rt = self._runtimes.get(name)
        if rt is None:
            rt = _ServerRuntime(name=name)
            self._runtimes[name] = rt
        return rt

    def _collect_secret_values(self, target_server: str | None = None) -> tuple[str, ...]:
        secrets_set: set[str] = set()
        _secret_key_hints = (
            "SECRET", "TOKEN", "KEY", "PASS", "PWD", "AUTH",
            "CREDENTIAL", "COOKIE", "SESSION", "PRIVATE", "SIGN",
        )
        _benign_keys = {
            "LOCALAPPDATA", "APPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
            "SYSTEMROOT", "WINDIR", "JAVA_HOME", "PYTHONUTF8", "PYTHONPATH",
            "PATH", "CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS", "NODE_ENV",
            "LANG", "LC_ALL", "TZ", "TEMP", "TMP", "HOME", "USERPROFILE",
        }
        with self._config_lock:
            entries = (
                [self._servers[target_server]]
                if (target_server and target_server in self._servers)
                else []
            )
            all_entries = list(self._servers.values())
        for entry in entries + all_entries:
            for k, val in entry.get("env", {}).items():
                if not isinstance(val, str) or len(val) < MIN_SECRET_REDACT_LEN:
                    continue
                ku = str(k).upper()
                is_secret_key = any(h in ku for h in _secret_key_hints)
                if not is_secret_key:
                    if ku in _benign_keys:
                        continue
                    vl = val.strip().lower()
                    if vl.startswith(("http://127.0.0.1", "https://127.0.0.1", "http://localhost", "https://localhost", "http://[::1]", "https://[::1]")):
                        continue
                    if (len(val) >= 3 and val[0].isalpha() and val[1] == ":" and val[2] in ("\\", "/")) or val.startswith(("/usr/", "/opt/", "/bin/", "/etc/", "/var/")):
                        continue
                secrets_set.add(val)
        return tuple(sorted(secrets_set, key=len, reverse=True))

    def _redact_text(self, text: str, extra_secrets: Sequence[str] = ()) -> str:
        if not text:
            return ""
        out = self._redact_fn(text)
        for sec in extra_secrets:
            if sec and len(sec) >= MIN_SECRET_REDACT_LEN and sec in out:
                out = out.replace(sec, "[REDACTED_SECRET]")
        return out

    def _redact_value(self, obj: Any, extra_secrets: Sequence[str] = ()) -> Any:
        if isinstance(obj, str):
            return self._redact_text(obj, extra_secrets)
        if isinstance(obj, list):
            return [self._redact_value(x, extra_secrets) for x in obj]
        if isinstance(obj, tuple):
            return [self._redact_value(x, extra_secrets) for x in obj]
        if isinstance(obj, dict):
            return {str(k): self._redact_value(v, extra_secrets) for k, v in obj.items()}
        return obj

    def _mask_server_entry(self, name: str, entry: dict[str, Any]) -> dict[str, Any]:
        """Return server metadata with masked env keys ONLY (never raw env values)."""
        rt = self._runtimes.get(name)
        now = time.monotonic()
        running = bool(rt and rt.is_running())
        circuit_open = bool(rt and now < rt.circuit_open_until)
        recent_restarts = 0
        if rt:
            recent_restarts = sum(1 for ts in rt.restart_timestamps if (now - ts) <= CRASH_WINDOW_SEC)

        if not entry.get("enabled", False):
            status = "disabled"
        elif running:
            status = "running"
        elif circuit_open:
            status = "circuit_open"
        elif rt and rt.last_error:
            status = "error"
        else:
            status = "stopped"

        cached_tools = entry.get("cached_tools", [])
        is_direct = entry.get("mode") == "direct"
        tools_summary = [
            {
                "name": str(t.get("name", "")),
                "exposed_name": (
                    self._reverse_exposed_index.get((name, str(t.get("name", ""))))
                    or make_exposed_tool_name(name, str(t.get("name", "")))
                )
                if is_direct
                else "",
                "description": str(t.get("description", ""))[:200],
                "read_only": _is_bridged_tool_readonly(entry, t),
            }
            for t in cached_tools
        ]
        return {
            "name": name,
            "command": entry["command"],
            "args": list(entry["args"]),
            "cwd": entry["cwd"],
            "env_keys": sorted(entry.get("env", {}).keys()),
            "enabled": bool(entry["enabled"]),
            "mode": entry["mode"],
            "read_only": bool(entry["read_only"]),
            "keep_alive": bool(entry["keep_alive"]),
            "status": status,
            "running": running,
            "pid": rt.pid if (rt and running) else None,
            "tool_count": len(cached_tools),
            "tools": tools_summary,
            "last_error": rt.last_error if rt else "",
            "stderr_tail": rt.get_stderr_tail() if rt else "",
            "last_probe_at": rt.last_probe_at if rt else None,
            "restart_count": recent_restarts,
            "circuit_open": circuit_open,
        }

    # -----------------------------------------------------------------------
    # Public Discovery & Config Management API
    # -----------------------------------------------------------------------

    def list_presets(self) -> list[dict[str, Any]]:
        """Return curated opt-in desktop/browser MCP presets annotated with local availability and already_added status."""
        with self._config_lock:
            existing_names = list(self._servers.keys())
        return list_presets(existing_names, env=self._safe_env_fn())

    def build_preset_config(
        self,
        preset_id: str,
        overrides: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build a validated opt-in server config dict for a curated preset ID (never auto-adds)."""
        return build_preset_config(preset_id, overrides=overrides, env=self._safe_env_fn())

    def discover_local_configs(
        self,
        existing_names: Iterable[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Discover local stdio MCP configs (metadata only, never raw env values)."""
        if existing_names is None:
            with self._config_lock:
                existing_names = list(self._servers.keys())
        return discover_local_configs(
            existing_names,
            workspace_root=self._resolve_workspace_root(),
            user_home=self._user_home,
            exclude_paths=(self.config_path,),
        )

    def _import_from_source_core(
        self,
        source_path: str | Path,
        names: Sequence[str] | None = None,
        *,
        default_mode: str = "auto",
        default_enabled: bool = True,
        default_read_only: bool = False,
        keep_alive: bool = False,
    ) -> tuple[dict[str, Any], list[str], list[str]]:
        raw_mode = str(default_mode or "auto").strip().lower()
        auto_catalog = raw_mode == "auto"
        mode = "direct" if auto_catalog else raw_mode
        if mode not in VALID_MODES:
            raise ValueError(f"Invalid default_mode {default_mode!r}: must be 'auto', 'direct', or 'catalog'")

        raw_path = Path(str(source_path)).expanduser()
        if _is_symlink_or_junction(raw_path) or not raw_path.is_file():
            raise ValueError("source_path does not exist or is not a regular file")

        target_key = _canonical_path_key(raw_path)
        ws_root = self._resolve_workspace_root()
        allowed_sources = _candidate_discovery_sources(
            workspace_root=ws_root,
            user_home=self._user_home,
            exclude_paths=(self.config_path,),
        )
        matched_path: Path | None = None
        matched_label = ""
        for label, cand_path in allowed_sources:
            if _canonical_path_key(cand_path) == target_key:
                matched_path = cand_path
                matched_label = label
                break
        if matched_path is None:
            raise ValueError("source_path is not a validated discovered local MCP config file")

        doc = _load_discovery_doc(matched_path)
        if not doc:
            raise ValueError(f"Failed to parse config file: {matched_path.name}")
        raw_servers = _extract_stdio_servers_from_doc(
            doc,
            workspace_root=ws_root,
            source_path=matched_path,
            user_home=self._user_home,
        )
        if not raw_servers:
            return (
                {"ok": True, "source": matched_label, "imported": [], "skipped": []},
                [],
                [],
            )

        requested = list(raw_servers.keys()) if names is None else [str(n).strip() for n in names if str(n).strip()]
        imported_names: list[str] = []
        skipped: list[dict[str, str]] = []
        changed_running: list[str] = []

        with self._config_lock:
            for src_name in requested:
                spec = raw_servers.get(src_name)
                if spec is None:
                    skipped.append({"name": src_name, "reason": "not found in source config"})
                    continue
                try:
                    hub_name = validate_server_name(src_name)
                except ValueError:
                    hub_name = sanitize_server_name(src_name)
                try:
                    prev = self._servers.get(hub_name)
                    entry = _normalize_server_entry(
                        {
                            "command": spec["command"],
                            "args": spec["args"],
                            "env": spec["env"],
                            "cwd": spec["cwd"],
                            "enabled": default_enabled,
                            "mode": mode,
                            "read_only": default_read_only,
                            "keep_alive": keep_alive,
                            "cached_tools": prev.get("cached_tools", []) if prev else [],
                        },
                        reject_forbidden_env=False,
                    )
                except ValueError as exc:
                    skipped.append({"name": src_name, "reason": str(exc)})
                    continue
                if prev is not None and _config_fingerprint(prev) != _config_fingerprint(entry):
                    changed_running.append(hub_name)
                self._servers[hub_name] = entry
                rt = self._runtimes.get(hub_name)
                if rt is not None:
                    rt.restart_timestamps.clear()
                    rt.circuit_open_until = 0.0
                    rt.last_error = ""
                imported_names.append(hub_name)

            if imported_names:
                self._save_config_locked()
            masked_imported = [self._mask_server_entry(n, self._servers[n]) for n in imported_names]

        res = {
            "ok": True,
            "source": matched_label,
            "auto_catalog": auto_catalog,
            "imported_names": imported_names,
            "imported": masked_imported,
            "skipped": skipped,
        }
        return res, imported_names, changed_running

    def import_from_source(
        self,
        source_path: str | Path,
        names: Sequence[str] | None = None,
        *,
        default_mode: str = "auto",
        default_enabled: bool = True,
        default_read_only: bool = False,
        keep_alive: bool = False,
    ) -> dict[str, Any]:
        """
        Server-side safe importer: validates `source_path` against discovered client configs,
        reads real command/args/env/cwd directly from disk, persists into `mcp_hub.json`,
        and returns masked metadata ONLY (never raw env values).
        """
        res, imported_names, changed_running = self._import_from_source_core(
            source_path,
            names,
            default_mode=default_mode,
            default_enabled=default_enabled,
            default_read_only=default_read_only,
            keep_alive=keep_alive,
        )
        for nm in changed_running:
            self._schedule_stop_runtime(nm)
        if imported_names:
            self._emit_tools_changed()
        return res

    async def import_from_source_async(
        self,
        source_path: str | Path,
        names: Sequence[str] | None = None,
        *,
        default_mode: str = "auto",
        default_enabled: bool = True,
        default_read_only: bool = False,
        keep_alive: bool = False,
    ) -> dict[str, Any]:
        """Async variant of `import_from_source` awaiting clean shutdown of modified running servers."""
        self._capture_loop()
        res, imported_names, changed_running = self._import_from_source_core(
            source_path,
            names,
            default_mode=default_mode,
            default_enabled=default_enabled,
            default_read_only=default_read_only,
            keep_alive=keep_alive,
        )
        if changed_running:
            await asyncio.gather(*(self.stop_server(nm) for nm in changed_running), return_exceptions=True)
            with self._config_lock:
                res["imported"] = [
                    self._mask_server_entry(n, self._servers[n])
                    for n in imported_names
                    if n in self._servers
                ]
        if imported_names:
            self._emit_tools_changed()
        return res

    def _upsert_server_core(
        self,
        name: str,
        *,
        command: str,
        args: Sequence[str] = (),
        env: dict[str, str] | None = None,
        cwd: str = "",
        enabled: bool = True,
        mode: str = "direct",
        read_only: bool = False,
        keep_alive: bool = False,
        preserve_existing_env: bool = True,
        remove_env_keys: Iterable[str] = (),
    ) -> tuple[str, dict[str, Any], bool]:
        hub_name = validate_server_name(name)
        need_stop = False
        with self._config_lock:
            prev = self._servers.get(hub_name)
            if env is None:
                merged_env = dict(prev["env"]) if (prev and preserve_existing_env) else {}
            else:
                if not isinstance(env, dict):
                    raise ValueError("'env' must be a dict of string key/values")
                merged_env = dict(prev["env"]) if (prev and preserve_existing_env) else {}
                for k, v in env.items():
                    merged_env[str(k)] = "" if v is None else str(v)
            for rk in remove_env_keys:
                merged_env.pop(str(rk), None)

            entry = _normalize_server_entry(
                {
                    "command": command,
                    "args": list(args),
                    "env": merged_env,
                    "cwd": cwd,
                    "enabled": enabled,
                    "mode": mode,
                    "read_only": read_only,
                    "keep_alive": keep_alive,
                    "cached_tools": prev.get("cached_tools", []) if prev else [],
                },
                reject_forbidden_env=True,
            )
            if prev is not None and (
                _config_fingerprint(prev) != _config_fingerprint(entry) or not entry["enabled"]
            ):
                need_stop = True
            self._servers[hub_name] = entry
            rt = self._runtimes.get(hub_name)
            if rt is not None:
                rt.restart_timestamps.clear()
                rt.circuit_open_until = 0.0
                rt.last_error = ""
            self._save_config_locked()
            masked = self._mask_server_entry(hub_name, entry)
        return hub_name, masked, need_stop

    def upsert_server(
        self,
        name: str,
        *,
        command: str,
        args: Sequence[str] = (),
        env: dict[str, str] | None = None,
        cwd: str = "",
        enabled: bool = True,
        mode: str = "direct",
        read_only: bool = False,
        keep_alive: bool = False,
        preserve_existing_env: bool = True,
        remove_env_keys: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Create or update a configured stdio MCP server atomically. Returns masked server info."""
        hub_name, masked, need_stop = self._upsert_server_core(
            name,
            command=command,
            args=args,
            env=env,
            cwd=cwd,
            enabled=enabled,
            mode=mode,
            read_only=read_only,
            keep_alive=keep_alive,
            preserve_existing_env=preserve_existing_env,
            remove_env_keys=remove_env_keys,
        )
        if need_stop:
            self._schedule_stop_runtime(hub_name)
        self._emit_tools_changed()
        return {"ok": True, "server": masked}

    async def upsert_server_async(
        self,
        name: str,
        *,
        command: str,
        args: Sequence[str] = (),
        env: dict[str, str] | None = None,
        cwd: str = "",
        enabled: bool = True,
        mode: str = "direct",
        read_only: bool = False,
        keep_alive: bool = False,
        preserve_existing_env: bool = True,
        remove_env_keys: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Async create/update awaiting clean stop when a running server's config or enabled state changes."""
        self._capture_loop()
        hub_name, masked, need_stop = self._upsert_server_core(
            name,
            command=command,
            args=args,
            env=env,
            cwd=cwd,
            enabled=enabled,
            mode=mode,
            read_only=read_only,
            keep_alive=keep_alive,
            preserve_existing_env=preserve_existing_env,
            remove_env_keys=remove_env_keys,
        )
        if need_stop:
            await self.stop_server(hub_name)
            with self._config_lock:
                if hub_name in self._servers:
                    masked = self._mask_server_entry(hub_name, self._servers[hub_name])
        self._emit_tools_changed()
        return {"ok": True, "server": masked}

    def _parse_upsert_json_payload(
        self,
        payload: dict[str, Any] | str,
    ) -> dict[str, Any]:
        if isinstance(payload, str):
            try:
                obj = json.loads(payload)
            except json.JSONDecodeError:
                obj = json.loads(_strip_jsonc(payload))
        else:
            obj = payload
        if not isinstance(obj, dict):
            raise ValueError("JSON payload must be an object")
        return obj

    def _expand_single_server_payload(
        self,
        obj: dict[str, Any],
    ) -> tuple[str, str, Any, Any, str]:
        ws_root = self._resolve_workspace_root()
        user_home = self._user_home
        raw_name = str(obj.get("name") or "").strip()
        if not raw_name:
            raise ValueError("Server 'name' is required")
        cmd_val = _expand_config_vars(
            str(obj.get("command") or ""),
            workspace_root=ws_root,
            user_home=user_home,
        )
        raw_args = obj.get("args", [])
        args_val = (
            [
                _expand_config_vars(a, workspace_root=ws_root, user_home=user_home)
                if isinstance(a, str)
                else a
                for a in raw_args
            ]
            if isinstance(raw_args, list)
            else raw_args
        )
        raw_env = obj.get("env") if "env" in obj else None
        if isinstance(raw_env, dict):
            env_val: Any = {
                k: (
                    _expand_config_vars(v, workspace_root=ws_root, user_home=user_home)
                    if isinstance(v, str)
                    else v
                )
                for k, v in raw_env.items()
            }
        else:
            env_val = raw_env
        cwd_val = _expand_config_vars(
            str(obj.get("cwd") or ""),
            workspace_root=ws_root,
            user_home=user_home,
        )
        return raw_name, cmd_val, args_val, env_val, cwd_val

    def upsert_from_json(
        self,
        payload: dict[str, Any] | str,
        *,
        default_mode: str = "direct",
        default_enabled: bool = True,
        default_read_only: bool = False,
    ) -> dict[str, Any]:
        """Upsert one or more servers from pasted `mcpServers`/`servers` JSON or a single server object."""
        obj = self._parse_upsert_json_payload(payload)
        ws_root = self._resolve_workspace_root()

        if isinstance(obj.get("mcpServers"), dict) or isinstance(obj.get("servers"), dict):
            extracted = _extract_stdio_servers_from_doc(
                obj,
                workspace_root=ws_root,
                user_home=self._user_home,
            )
            if not extracted:
                raise ValueError("No valid stdio MCP servers found in JSON (remote URL entries are not supported)")
            saved: list[dict[str, Any]] = []
            for raw_name, spec in extracted.items():
                hub_name = validate_server_name(raw_name)
                res = self.upsert_server(
                    hub_name,
                    command=spec["command"],
                    args=spec["args"],
                    env=spec["env"],
                    cwd=spec["cwd"],
                    enabled=default_enabled,
                    mode=default_mode,
                    read_only=default_read_only,
                    preserve_existing_env=False,
                )
                saved.append(res["server"])
            return {"ok": True, "servers": saved}

        # Single server object
        raw_name, cmd_val, args_val, env_val, cwd_val = self._expand_single_server_payload(obj)
        return self.upsert_server(
            raw_name,
            command=cmd_val,
            args=args_val,
            env=env_val,
            cwd=cwd_val,
            enabled=bool(obj.get("enabled", default_enabled)),
            mode=str(obj.get("mode") or default_mode),
            read_only=bool(obj.get("read_only", default_read_only)),
            keep_alive=bool(obj.get("keep_alive", False)),
            preserve_existing_env=bool(obj.get("preserve_existing_env", True)),
            remove_env_keys=obj.get("remove_env_keys", ()),
        )

    async def upsert_from_json_async(
        self,
        payload: dict[str, Any] | str,
        *,
        default_mode: str = "direct",
        default_enabled: bool = True,
        default_read_only: bool = False,
    ) -> dict[str, Any]:
        """Async variant of `upsert_from_json` awaiting clean stop of modified running servers."""
        self._capture_loop()
        obj = self._parse_upsert_json_payload(payload)
        ws_root = self._resolve_workspace_root()

        if isinstance(obj.get("mcpServers"), dict) or isinstance(obj.get("servers"), dict):
            extracted = _extract_stdio_servers_from_doc(
                obj,
                workspace_root=ws_root,
                user_home=self._user_home,
            )
            if not extracted:
                raise ValueError("No valid stdio MCP servers found in JSON (remote URL entries are not supported)")
            saved: list[dict[str, Any]] = []
            for raw_name, spec in extracted.items():
                hub_name = validate_server_name(raw_name)
                res = await self.upsert_server_async(
                    hub_name,
                    command=spec["command"],
                    args=spec["args"],
                    env=spec["env"],
                    cwd=spec["cwd"],
                    enabled=default_enabled,
                    mode=default_mode,
                    read_only=default_read_only,
                    preserve_existing_env=False,
                )
                saved.append(res["server"])
            return {"ok": True, "servers": saved}

        raw_name, cmd_val, args_val, env_val, cwd_val = self._expand_single_server_payload(obj)
        return await self.upsert_server_async(
            raw_name,
            command=cmd_val,
            args=args_val,
            env=env_val,
            cwd=cwd_val,
            enabled=bool(obj.get("enabled", default_enabled)),
            mode=str(obj.get("mode") or default_mode),
            read_only=bool(obj.get("read_only", default_read_only)),
            keep_alive=bool(obj.get("keep_alive", False)),
            preserve_existing_env=bool(obj.get("preserve_existing_env", True)),
            remove_env_keys=obj.get("remove_env_keys", ()),
        )

    def _toggle_server_core(
        self,
        name: str,
        *,
        enabled: bool | None = None,
        mode: str | None = None,
        read_only: bool | None = None,
        keep_alive: bool | None = None,
    ) -> tuple[str, dict[str, Any], bool]:
        hub_name = validate_server_name(name)
        need_stop = False
        with self._config_lock:
            entry = self._servers.get(hub_name)
            if entry is None:
                raise KeyError(f"Unknown MCP server: {hub_name}")
            if enabled is not None:
                entry["enabled"] = bool(enabled)
                if not entry["enabled"]:
                    need_stop = True
                else:
                    rt = self._runtimes.get(hub_name)
                    if rt is not None:
                        rt.restart_timestamps.clear()
                        rt.circuit_open_until = 0.0
            if mode is not None:
                m = str(mode).strip().lower()
                if m not in VALID_MODES:
                    raise ValueError(f"Invalid mode {mode!r}: must be 'direct' or 'catalog'")
                entry["mode"] = m
            if read_only is not None:
                entry["read_only"] = bool(read_only)
            if keep_alive is not None:
                entry["keep_alive"] = bool(keep_alive)
            self._save_config_locked()
            masked = self._mask_server_entry(hub_name, entry)
        return hub_name, masked, need_stop

    def toggle_server(
        self,
        name: str,
        *,
        enabled: bool | None = None,
        mode: str | None = None,
        read_only: bool | None = None,
        keep_alive: bool | None = None,
    ) -> dict[str, Any]:
        """Toggle server flags (`enabled`, `mode`, `read_only`, `keep_alive`) without touching env."""
        hub_name, masked, need_stop = self._toggle_server_core(
            name,
            enabled=enabled,
            mode=mode,
            read_only=read_only,
            keep_alive=keep_alive,
        )
        if need_stop:
            self._schedule_stop_runtime(hub_name)
        self._emit_tools_changed()
        return {"ok": True, "server": masked}

    async def toggle_server_async(
        self,
        name: str,
        *,
        enabled: bool | None = None,
        mode: str | None = None,
        read_only: bool | None = None,
        keep_alive: bool | None = None,
    ) -> dict[str, Any]:
        """Async toggle awaiting clean stop when a running server is disabled."""
        self._capture_loop()
        hub_name, masked, need_stop = self._toggle_server_core(
            name,
            enabled=enabled,
            mode=mode,
            read_only=read_only,
            keep_alive=keep_alive,
        )
        if need_stop:
            await self.stop_server(hub_name)
            with self._config_lock:
                if hub_name in self._servers:
                    masked = self._mask_server_entry(hub_name, self._servers[hub_name])
        self._emit_tools_changed()
        return {"ok": True, "server": masked}

    async def delete_server(self, name: str) -> dict[str, Any]:
        """Stop any running child process, delete server from `mcp_hub.json`, and notify listeners."""
        self._capture_loop()
        hub_name = validate_server_name(name)
        await self.stop_server(hub_name)
        with self._config_lock:
            if hub_name not in self._servers:
                raise KeyError(f"Unknown MCP server: {hub_name}")
            del self._servers[hub_name]
            self._runtimes.pop(hub_name, None)
            self._save_config_locked()
        self._emit_tools_changed()
        return {"ok": True, "deleted": hub_name}

    def optimize_modes(
        self,
        *,
        strategy: str = "smart",
        threshold: int = 5,
        max_direct_total: int = 10,
    ) -> dict[str, Any]:
        """Batch-optimize server modes (`smart`, `all_catalog`, or `all_direct`) to prevent cloud tool bloat."""
        strat = str(strategy or "smart").strip().lower()
        if strat not in ("smart", "all_catalog", "all_direct"):
            raise ValueError(f"Invalid optimize strategy {strategy!r}")
        lim = max(1, min(100, int(threshold)))
        budget = max(lim, min(100, int(max_direct_total)))
        changed: list[dict[str, Any]] = []
        with self._config_lock:
            enabled_items = [
                (name, entry, len(entry.get("cached_tools", [])))
                for name, entry in self._servers.items()
                if entry.get("enabled", False)
            ]
            # For smart mode, keep smallest servers direct up to `budget`, spill larger ones to catalog
            direct_used = 0
            order = sorted(enabled_items, key=lambda x: (x[2] == 0, x[2], x[0])) if strat == "smart" else enabled_items
            for name, entry, t_cnt in order:
                cur_mode = entry.get("mode", "direct")
                if strat == "all_catalog":
                    nxt = "catalog"
                elif strat == "all_direct":
                    nxt = "direct"
                else:
                    if t_cnt > lim or (t_cnt > 0 and direct_used + t_cnt > budget):
                        nxt = "catalog"
                    else:
                        nxt = "direct"
                        direct_used += t_cnt
                if nxt != cur_mode:
                    entry["mode"] = nxt
                    changed.append({"name": name, "from": cur_mode, "to": nxt, "tool_count": t_cnt})
            if changed:
                self._save_config_locked()
        if changed:
            self._emit_tools_changed()
        return {
            "ok": True,
            "strategy": strat,
            "threshold": lim,
            "max_direct_total": budget,
            "changed_count": len(changed),
            "changed": changed,
            "summary": self.get_ui_summary(),
        }

    def get_ui_summary(self) -> dict[str, Any]:
        """Return UI-safe summary (`servers` with masked env_keys only, plus exposed vs total tool counts)."""
        with self._config_lock:
            servers = [self._mask_server_entry(name, entry) for name, entry in self._servers.items()]
            total_bridged = sum(
                len(entry.get("cached_tools", []))
                for entry in self._servers.values()
                if entry.get("enabled", False)
            )
            direct_tools = sum(
                len(entry.get("cached_tools", []))
                for entry in self._servers.values()
                if entry.get("enabled", False) and entry.get("mode") == "direct"
            )
            enabled_count = sum(1 for entry in self._servers.values() if entry.get("enabled", False))
            catalog_count = sum(
                1
                for entry in self._servers.values()
                if entry.get("enabled", False) and entry.get("mode") == "catalog"
            )
            exposed_hub = direct_tools + (2 if catalog_count > 0 else 0)
        return {
            "servers": servers,
            "total_bridged_tools": total_bridged,
            "direct_tools": direct_tools,
            "exposed_hub_tools": exposed_hub,
            "enabled_servers": enabled_count,
            "catalog_servers": catalog_count,
        }

    _EXT_MEMORY_SERVER_RE = re.compile(
        r"(?:^|[-_])(memory|mem0|openmemory|magpie|zep|supermemory|graphiti|basic-memory)(?:$|[-_])",
        re.IGNORECASE,
    )
    _EXT_MEMORY_TOOL_NAMES = frozenset(
        {
            "memory_search",
            "memory_save",
            "memory_forget",
            "memory_context",
            "add_memory",
            "search_memory",
            "search_memories",
            "save_memory",
            "store_memory",
            "recall_memory",
            "create_entities",
            "read_graph",
            "search_nodes",
        }
    )

    def detect_external_memory_servers(self) -> list[str]:
        """Return sorted names of enabled external Hub MCP servers that provide persistent memory."""
        found: list[str] = []
        with self._config_lock:
            items = [(name, dict(entry)) for name, entry in self._servers.items()]
        for name, entry in items:
            if not entry.get("enabled", False):
                continue
            if self._EXT_MEMORY_SERVER_RE.search(name):
                found.append(name)
                continue
            tools = entry.get("cached_tools") or []
            if any(
                isinstance(t, dict) and str(t.get("name") or "").strip().lower() in self._EXT_MEMORY_TOOL_NAMES
                for t in tools
            ):
                found.append(name)
        return sorted(set(found))

    # -----------------------------------------------------------------------
    # Tool Namespacing & Exposure (`direct` vs `catalog`)
    # -----------------------------------------------------------------------

    def _has_enabled_catalog_server(self) -> bool:
        with self._config_lock:
            return any(
                entry.get("enabled", False) and entry.get("mode") == "catalog"
                for entry in self._servers.values()
            )

    def list_exposed_tools(self, *, read_only: bool = False) -> list[dict[str, Any]]:
        """
        Build MCP `tools/list` entries for enabled bridged servers:
        - `direct` mode: `<server>__<tool>` (<=64 chars, skips mutating tools when `read_only=True`,
          preserving collision naming identical to `_exposed_index`).
        - `catalog` mode: if >=1 enabled server uses `catalog`, appends ONLY 2 meta-tools
          (`mcp_hub_search` and `mcp_hub_call`); when 0 servers use `catalog`, injects 0 meta-tools.
        """
        tools: list[dict[str, Any]] = []
        used_names: set[str] = set()
        has_catalog = False

        with self._config_lock:
            snapshot = [(n, dict(cfg)) for n, cfg in self._servers.items()]
            rev_index = dict(self._reverse_exposed_index)

        for server_name, cfg in snapshot:
            if not cfg.get("enabled", False):
                continue
            if cfg.get("mode") == "catalog":
                has_catalog = True
                continue
            if cfg.get("mode") != "direct":
                continue

            for tdef in cfg.get("cached_tools", []):
                raw_tname = str(tdef.get("name") or "").strip()
                if not raw_tname:
                    continue
                # Resolve collision name BEFORE applying read_only filter so exposed names
                # always match `_exposed_index` identically regardless of `read_only`.
                exposed = rev_index.get((server_name, raw_tname))
                if not exposed:
                    exposed = make_exposed_tool_name(server_name, raw_tname)
                    if exposed in used_names:
                        h = hashlib.sha256(f"{server_name}\0{raw_tname}\0dup".encode("utf-8")).hexdigest()[:8]
                        exposed = f"{exposed[: 64 - 1 - len(h)]}_{h}"
                used_names.add(exposed)

                is_ro = _is_bridged_tool_readonly(cfg, tdef)
                if read_only and not is_ro:
                    continue

                desc = str(tdef.get("description") or "").strip()
                tagged_desc = f"[{server_name}] {desc}" if desc else f"[{server_name}] {raw_tname}"
                schema = tdef.get("inputSchema")
                if not isinstance(schema, dict):
                    schema = {"type": "object", "properties": {}}

                ann = dict(tdef.get("annotations")) if isinstance(tdef.get("annotations"), dict) else {}
                if cfg.get("read_only", False):
                    ann["readOnlyHint"] = True
                    ann["destructiveHint"] = False
                elif ann.get("readOnlyHint") is True:
                    # Normalize contradictory child annotations (some SDKs default destructiveHint=True).
                    ann["destructiveHint"] = False

                item: dict[str, Any] = {
                    "name": exposed,
                    "description": tagged_desc,
                    "inputSchema": schema,
                }
                if ann:
                    item["annotations"] = ann
                tools.append(item)

        if has_catalog:
            tools.append(
                {
                    "name": "mcp_hub_search",
                    "description": (
                        "Search bridged local MCP tools by keyword or server name. "
                        "Returns compact tool metadata (including required_args) by default; "
                        "pass include_schema=true to inspect full JSON inputSchema before calling mcp_hub_call."
                    ),
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "query": {
                                "type": "string",
                                "description": "Optional space-separated keywords to match against server, tool name, or description.",
                                "default": "",
                            },
                            "server": {
                                "type": "string",
                                "description": "Optional exact MCP server name filter.",
                                "default": "",
                            },
                            "limit": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 100,
                                "default": 25,
                            },
                            "include_schema": {
                                "type": "boolean",
                                "description": "When true, include full inputSchema for each matched tool (default false omits verbose schemas).",
                                "default": False,
                            },
                        },
                        "additionalProperties": False,
                    },
                    "annotations": {
                        "title": "Search Bridged MCP Tools",
                        "readOnlyHint": True,
                        "destructiveHint": False,
                        "idempotentHint": True,
                        "openWorldHint": False,
                    },
                }
            )
            tools.append(
                {
                    "name": "mcp_hub_call",
                    "description": (
                        "Invoke a bridged local MCP tool by server name, tool name, and arguments "
                        "(call mcp_hub_search first to inspect available tools and schemas)."
                    ),
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "server": {
                                "type": "string",
                                "description": "Configured MCP server name.",
                            },
                            "tool": {
                                "type": "string",
                                "description": "Original tool name exposed by that MCP server.",
                            },
                            "arguments": {
                                "type": "object",
                                "description": "Tool arguments object.",
                                "default": {},
                            },
                            "wait_sec": {
                                "type": "number",
                                "minimum": 0,
                                "maximum": 45,
                                "description": (
                                    "Optional sync wait budget (seconds, 0..45). Pass 0 to launch in background "
                                    "immediately and poll via job_status(job_id='hub_...', wait_sec=25)."
                                ),
                            },
                        },
                        "required": ["server", "tool"],
                        "additionalProperties": False,
                    },
                    "annotations": (
                        {
                            "title": "Call Bridged MCP Tool (Read-Only)",
                            "readOnlyHint": True,
                            "destructiveHint": False,
                            "idempotentHint": False,
                            "openWorldHint": True,
                        }
                        if read_only
                        else {
                            "title": "Call Bridged MCP Tool",
                            "readOnlyHint": False,
                            "destructiveHint": True,
                            "idempotentHint": False,
                            "openWorldHint": True,
                        }
                    ),
                }
            )

        return tools

    def estimate_all_direct_schema_chars(self, *, read_only: bool = False) -> int:
        """Estimate compact JSON schema size if all enabled Hub servers were exposed in direct mode."""
        direct_items: list[dict[str, Any]] = []
        with self._config_lock:
            for server_name in sorted(self._servers.keys()):
                cfg = self._servers[server_name]
                if not cfg.get("enabled", False):
                    continue
                for tdef in cfg.get("cached_tools", []):
                    if not isinstance(tdef, dict):
                        continue
                    raw_tname = str(tdef.get("name") or "").strip()
                    if not raw_tname:
                        continue
                    if read_only and not _is_bridged_tool_readonly(cfg, tdef):
                        continue
                    desc = str(tdef.get("description") or "").strip()
                    tagged_desc = f"[{server_name}] {desc}" if desc else f"[{server_name}] {raw_tname}"
                    schema = tdef.get("inputSchema")
                    if not isinstance(schema, dict):
                        schema = {"type": "object", "properties": {}}
                    item: dict[str, Any] = {
                        "name": make_exposed_tool_name(server_name, raw_tname),
                        "description": tagged_desc,
                        "inputSchema": schema,
                    }
                    ann = tdef.get("annotations")
                    if isinstance(ann, dict) and ann:
                        item["annotations"] = ann
                    direct_items.append(item)
        if not direct_items:
            return 0
        return len(json.dumps(direct_items, ensure_ascii=False, separators=(",", ":")))

    def search_tools(
        self,
        query: str = "",
        server: str = "",
        limit: int = 25,
        *,
        read_only: bool = False,
        include_schema: bool = False,
    ) -> dict[str, Any]:
        """
        Search enabled bridged tools across catalog and direct servers.

        When `include_schema=False` (default), omits verbose `inputSchema` and returns compact
        entries `{name, tool, server, mode, description, read_only, required_args}` (plus
        `exposed_name` for direct tools). When `include_schema=True`, includes full `inputSchema`.
        """
        q_norm = str(query or "").strip().lower()
        terms = [t for t in q_norm.split() if t]
        server_filter = str(server or "").strip()
        try:
            lim = max(1, min(100, int(limit)))
        except (TypeError, ValueError):
            lim = 25
        inc_schema = bool(include_schema)

        with self._config_lock:
            # Order catalog servers first, then direct servers
            ordered = sorted(
                self._servers.items(),
                key=lambda kv: (0 if kv[1].get("mode") == "catalog" else 1, kv[0]),
            )
            snapshot = [(n, dict(c)) for n, c in ordered]
            rev_index = dict(self._reverse_exposed_index)

        all_matches: list[dict[str, Any]] = []
        for srv_name, cfg in snapshot:
            if not cfg.get("enabled", False):
                continue
            if server_filter and srv_name != server_filter:
                continue
            for tdef in cfg.get("cached_tools", []):
                raw_tname = str(tdef.get("name") or "").strip()
                if not raw_tname:
                    continue
                is_ro = _is_bridged_tool_readonly(cfg, tdef)
                if read_only and not is_ro:
                    continue
                desc = str(tdef.get("description") or "")
                haystack = f"{srv_name} {raw_tname} {desc}".lower()
                if terms and not all(term in haystack for term in terms):
                    continue
                schema = tdef.get("inputSchema")
                if not isinstance(schema, dict):
                    schema = {"type": "object", "properties": {}}
                raw_req = schema.get("required")
                required_args = (
                    [str(r) for r in raw_req if isinstance(r, str)]
                    if isinstance(raw_req, list)
                    else []
                )
                disp_desc = desc
                if not inc_schema and len(disp_desc) > 200:
                    disp_desc = disp_desc[:197] + "..."
                entry: dict[str, Any] = {
                    "name": raw_tname,
                    "tool": raw_tname,
                    "server": srv_name,
                    "mode": cfg.get("mode", "direct"),
                    "read_only": is_ro,
                    "description": disp_desc,
                    "required_args": required_args,
                }
                if cfg.get("mode") == "direct":
                    entry["exposed_name"] = rev_index.get((srv_name, raw_tname)) or make_exposed_tool_name(
                        srv_name, raw_tname
                    )
                if inc_schema:
                    entry["inputSchema"] = schema
                all_matches.append(entry)

        returned = all_matches[:lim]
        return {
            "ok": True,
            "total_matches": len(all_matches),
            "returned": len(returned),
            "include_schema": inc_schema,
            "tools": returned,
        }

    def _search_catalog_tools(
        self,
        arguments: dict[str, Any],
        *,
        read_only: bool,
    ) -> dict[str, Any]:
        query = str(arguments.get("query") or "")
        server_filter = str(arguments.get("server") or "")
        try:
            limit = max(1, min(100, int(arguments.get("limit", 25))))
        except (TypeError, ValueError):
            limit = 25
        include_schema = bool(arguments.get("include_schema", False))
        data = self.search_tools(
            query,
            server=server_filter,
            limit=limit,
            read_only=read_only,
            include_schema=include_schema,
        )
        return {
            "content": [{"type": "text", "text": json.dumps(data, separators=(",", ":"), ensure_ascii=False)}],
            "structuredContent": data,
            "isError": False,
        }

    def is_bridged_tool_readonly(self, name: str, arguments: dict[str, Any] | None = None) -> bool:
        """
        Fail-closed read-only check for dynamically exposed Hub tools and Hub meta-tools.

        Returns True ONLY when the resolved enabled server + cached tool definition is explicitly
        confirmed read-only by `_is_bridged_tool_readonly(cfg, tool_def)` (or `mcp_hub_search`
        when at least one catalog server is enabled). Unknown, disabled, uncached, or mutating
        tools strictly return False.
        """
        tname = str(name or "").strip()
        if not tname:
            return False

        if tname == "mcp_hub_search":
            return self._has_enabled_catalog_server()

        with self._config_lock:
            if tname == "mcp_hub_call":
                has_cat = any(
                    bool(entry.get("enabled", False)) and entry.get("mode") == "catalog"
                    for entry in self._servers.values()
                )
                if not has_cat or not isinstance(arguments, dict):
                    return False
                srv_name = str(arguments.get("server") or "").strip()
                raw_tool = str(arguments.get("tool") or "").strip()
                if not srv_name or not raw_tool:
                    return False
            else:
                target = self._exposed_index.get(tname)
                if target is None:
                    return False
                srv_name, raw_tool = target

            cfg = self._servers.get(srv_name)
            if not isinstance(cfg, dict) or not cfg.get("enabled", False):
                return False
            tool_def = next(
                (t for t in cfg.get("cached_tools", []) if isinstance(t, dict) and str(t.get("name")) == raw_tool),
                None,
            )
            if tool_def is None:
                return False
            return bool(_is_bridged_tool_readonly(cfg, tool_def))

    async def handle_meta_or_bridged_call(
        self,
        name: str,
        arguments: dict[str, Any] | None = None,
        *,
        read_only: bool = False,
        writes_paused: bool = False,
    ) -> tuple[bool, dict[str, Any] | None]:
        """
        Dispatch `mcp_hub_search`, `mcp_hub_call`, or a `direct`-mode `<server>__<tool>`.

        Returns `(handled: bool, result_dict: dict | None)` where `result_dict` is ready for
        MCP `tools/call` (`{"content": [...], "structuredContent"?: ..., "isError"?: bool}`).
        """
        self._capture_loop()
        args = arguments if isinstance(arguments, dict) else {}

        if name == "mcp_hub_search":
            if not self._has_enabled_catalog_server():
                return False, None
            return True, self._search_catalog_tools(args, read_only=read_only)

        if name == "mcp_hub_call":
            if not self._has_enabled_catalog_server():
                return False, None
            srv = str(args.get("server") or "").strip()
            tool = str(args.get("tool") or "").strip()
            targs = args.get("arguments")
            if targs is None:
                targs = {}
            if not srv or not tool or not isinstance(targs, dict):
                return True, self._make_error_result(
                    400,
                    "mcp_hub_call requires non-empty string 'server', 'tool', and object 'arguments'",
                )
            wait_opt: float | None = None
            if "wait_sec" in args and args["wait_sec"] is not None:
                try:
                    w_val = float(args["wait_sec"])
                    if w_val != w_val or w_val < 0.0:
                        raise ValueError()
                    wait_opt = min(45.0, w_val)
                except (TypeError, ValueError):
                    return True, self._make_error_result(400, "'wait_sec' must be a number in 0..45")
            res = await self.call_tool(
                tool,
                targs,
                read_only=read_only,
                writes_paused=writes_paused,
                server_name=srv,
                wait_sec=wait_opt,
            )
            return True, res

        with self._config_lock:
            target = self._exposed_index.get(name)
        if target is None:
            return False, None

        srv_name, raw_tool = target
        res = await self.call_tool(
            raw_tool,
            args,
            read_only=read_only,
            writes_paused=writes_paused,
            server_name=srv_name,
        )
        return True, res

    # -----------------------------------------------------------------------
    # Subprocess Lifecycle, JSON-RPC Stdio Transport, & Guardrails
    # -----------------------------------------------------------------------

    def _build_child_env(self, server_cfg: dict[str, Any]) -> dict[str, str]:
        base = dict(self._safe_env_fn() or {})
        for k, v in server_cfg.get("env", {}).items():
            base[str(k)] = str(v)
        # HARD-STRIP forbidden gateway secret keys (case-insensitive)
        return {k: v for k, v in base.items() if not is_forbidden_env_key(k)}

    def _resolve_child_cwd(self, server_cfg: dict[str, Any]) -> str:
        raw_cwd = str(server_cfg.get("cwd") or "").strip()
        if raw_cwd:
            p = Path(raw_cwd).expanduser().resolve()
            if not p.is_dir():
                raise ValueError(f"Configured cwd does not exist or is not a directory: {raw_cwd}")
            return str(p)
        ws = self._resolve_workspace_root()
        if ws is not None and ws.is_dir():
            return str(ws)
        self.home_dir.mkdir(parents=True, exist_ok=True)
        return str(self.home_dir)

    def _ensure_reaper_running(self) -> None:
        if self._closed:
            return
        if self._reaper_task is not None and not self._reaper_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
            self._loop = loop
        except RuntimeError:
            return
        self._reaper_task = loop.create_task(self._idle_reaper_loop(), name="mcp-hub-idle-reaper")

    async def _idle_reaper_loop(self) -> None:
        try:
            while not self._closed:
                await asyncio.sleep(self.reap_interval_sec)
                now = time.monotonic()
                to_reap: list[str] = []
                with self._config_lock:
                    cfg_snapshot = {k: dict(v) for k, v in self._servers.items()}
                for name, rt in list(self._runtimes.items()):
                    if not rt.is_running():
                        continue
                    cfg = cfg_snapshot.get(name)
                    if cfg and cfg.get("keep_alive", False):
                        continue
                    if rt.pending or rt.active_calls > 0:
                        continue
                    if rt.last_used > 0 and (now - rt.last_used) >= self.idle_timeout_sec:
                        to_reap.append(name)
                for name in to_reap:
                    try:
                        await asyncio.shield(self._stop_if_idle(name))
                    except asyncio.CancelledError:
                        return
                    except Exception as exc:
                        log.debug("Idle reap failed for %s: %s", name, exc)
        except asyncio.CancelledError:
            return

    def _record_crash(self, rt: _ServerRuntime, gen: int, reason: str) -> None:
        if rt.stopping or rt.crash_recorded_gen >= gen:
            return
        rt.crash_recorded_gen = gen
        now = time.monotonic()
        extra_secrets = self._collect_secret_values(rt.name)
        redacted_reason = self._redact_text(reason, extra_secrets)
        rt.last_error = redacted_reason
        rt.restart_timestamps.append(now)
        while rt.restart_timestamps and (now - rt.restart_timestamps[0]) > CRASH_WINDOW_SEC:
            rt.restart_timestamps.popleft()
        if len(rt.restart_timestamps) >= MAX_RESTARTS_PER_WINDOW:
            rt.circuit_open_until = now + CRASH_WINDOW_SEC
            rt.last_error = (
                f"Circuit breaker open after {len(rt.restart_timestamps)} crashes in 5m: {redacted_reason}"
            )

    async def _stop_runtime_async(self, name: str) -> bool:
        """Internal async stop target used by cross-thread scheduling."""
        return await self.stop_server(name)

    def _schedule_stop_runtime(self, name: str) -> None:
        rt = self._runtimes.get(name)
        if rt is None or not (rt.is_running() or rt.stdout_task is not None or rt.stderr_task is not None):
            return

        cur_loop: asyncio.AbstractEventLoop | None = None
        try:
            cur_loop = asyncio.get_running_loop()
            if self._loop is None or self._loop.is_closed():
                self._loop = cur_loop
        except RuntimeError:
            cur_loop = None

        target_loop = rt.loop if (rt.loop is not None and not rt.loop.is_closed()) else self._loop
        if cur_loop is not None and (target_loop is None or target_loop is cur_loop):
            cur_loop.create_task(self._stop_runtime_async(name), name=f"mcp-hub-stop-{name}")
            return

        if target_loop is not None and not target_loop.is_closed() and target_loop.is_running():
            coro = self._stop_runtime_async(name)
            try:
                target_loop.call_soon_threadsafe(asyncio.ensure_future, coro)
                return
            except RuntimeError:
                coro.close()

        # Last-resort fallback when NO owning event loop is running (e.g., loop already closed):
        # NEVER touch asyncio StreamWriter (`proc.stdin.close()`) from a worker thread and
        # NEVER leave `rt.stopping = True` stuck. Only kill the OS process tree if a PID exists.
        pid = rt.pid
        if pid:
            try:
                self._kill_tree_fn(pid)
            except Exception:
                pass

    async def _terminate_process(self, rt: _ServerRuntime) -> None:
        """Close stdin (1.5s grace), then kill_tree_fn(pid) and reap tasks cleanly."""
        proc = rt.process
        pid = rt.pid
        stdout_task = rt.stdout_task
        stderr_task = rt.stderr_task
        refresh_task = rt.tools_refresh_task

        rt.stopping = True
        rt.initialized = False
        rt.tools_refresh_pending = False
        rt.process = None
        rt.pid = None
        rt.loop = None
        rt.stdout_task = None
        rt.stderr_task = None
        rt.tools_refresh_task = None

        try:
            # Fail any in-flight RPCs
            for req_id, fut in list(rt.pending.items()):
                if not fut.done():
                    fut.set_exception(RuntimeError(f"MCP server '{rt.name}' stopped"))
                rt.pending.pop(req_id, None)

            if proc is not None:
                if proc.stdin is not None and proc.returncode is None and not proc.stdin.is_closing():
                    try:
                        proc.stdin.close()
                    except Exception:
                        pass
                    try:
                        await asyncio.wait_for(proc.stdin.wait_closed(), timeout=0.3)
                    except Exception:
                        pass

                if proc.returncode is None:
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=self.grace_shutdown_sec)
                    except asyncio.TimeoutError:
                        if pid:
                            try:
                                await asyncio.to_thread(self._kill_tree_fn, pid)
                            except Exception:
                                pass
                        if proc.returncode is None:
                            try:
                                proc.kill()
                            except Exception:
                                pass
                        try:
                            await asyncio.wait_for(proc.wait(), timeout=2.0)
                        except Exception:
                            pass

            cur_task = asyncio.current_task()
            tasks_to_await: list[asyncio.Task[Any]] = []
            for task in (stdout_task, stderr_task, refresh_task):
                if task is None or task is cur_task:
                    continue
                if not task.done():
                    task.cancel()
                tasks_to_await.append(task)
            if tasks_to_await:
                await asyncio.gather(*tasks_to_await, return_exceptions=True)
        except asyncio.CancelledError:
            # Never leave a child process orphaned if shutdown itself is cancelled
            if proc is not None and proc.returncode is None:
                if pid:
                    try:
                        self._kill_tree_fn(pid)
                    except Exception:
                        pass
                if proc.returncode is None:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            raise
        finally:
            rt.stopping = False

    async def stop_server(self, name: str) -> bool:
        """Gracefully stop a running bridged MCP server (1.5s stdin grace, then kill_tree_fn)."""
        self._capture_loop()
        rt = self._runtimes.get(name)
        if rt is None:
            return False
        async with rt.lifecycle_lock:
            was_running = (
                rt.is_running()
                or rt.stdout_task is not None
                or rt.stderr_task is not None
                or rt.tools_refresh_task is not None
            )
            await self._terminate_process(rt)
            return was_running

    async def _stop_if_idle(self, name: str) -> bool:
        """Stop server ONLY if still idle with no pending/active RPCs, verified inside `lifecycle_lock`."""
        self._capture_loop()
        rt = self._runtimes.get(name)
        if rt is None:
            return False
        async with rt.lifecycle_lock:
            if not rt.is_running():
                return False
            with self._config_lock:
                cfg = self._servers.get(name)
                keep_alive = bool(cfg.get("keep_alive", False)) if cfg else False
            if keep_alive:
                return False
            if rt.pending or rt.active_calls > 0:
                return False
            now = time.monotonic()
            if rt.last_used <= 0 or (now - rt.last_used) < self.idle_timeout_sec:
                return False
            await self._terminate_process(rt)
            return True

    async def _stop_if_unused(self, name: str, *, expected_gen: int | None = None) -> bool:
        """Stop temporary probe server ONLY if no active/pending RPCs are in-flight, inside `lifecycle_lock`."""
        self._capture_loop()
        rt = self._runtimes.get(name)
        if rt is None:
            return False
        async with rt.lifecycle_lock:
            if expected_gen is not None and rt.generation != expected_gen:
                return False
            if not (rt.is_running() or rt.stdout_task is not None or rt.stderr_task is not None):
                return False
            with self._config_lock:
                cfg = self._servers.get(name)
                keep_alive = bool(cfg.get("keep_alive", False)) if cfg else False
            if keep_alive:
                return False
            if rt.pending or rt.active_calls > 0:
                return False
            await self._terminate_process(rt)
            return True

    async def close_all(self) -> None:
        """Shut down idle reaper, any prewarm task, and all running bridged child processes cleanly."""
        self._capture_loop()
        self._closed = True
        prewarm = self._prewarm_task
        self._prewarm_task = None
        if prewarm is not None and not prewarm.done():
            prewarm.cancel()
            await asyncio.gather(prewarm, return_exceptions=True)
        reaper = self._reaper_task
        self._reaper_task = None
        if reaper is not None and not reaper.done():
            reaper.cancel()
            await asyncio.gather(reaper, return_exceptions=True)

        running_tasks: list[asyncio.Task[Any]] = []
        for job in list(self._hub_jobs.values()):
            if job.task is not None and not job.task.done():
                job.status = "cancelled"
                job.finished_at = time.time()
                job.error = "Gateway shutting down"
                job.done_event.set()
                job.task.cancel()
                running_tasks.append(job.task)
        if running_tasks:
            await asyncio.gather(*running_tasks, return_exceptions=True)

        names = list(self._runtimes.keys())
        if names:
            await asyncio.gather(*(self.stop_server(n) for n in names), return_exceptions=True)

    async def _fetch_tools_list(
        self,
        rt: _ServerRuntime,
        *,
        timeout_sec: float,
    ) -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(MAX_TOOLS_LIST_PAGES):
            params: dict[str, Any] = {"cursor": cursor} if cursor else {}
            resp = await self._send_rpc(rt, "tools/list", params, timeout_sec=timeout_sec)
            if "error" in resp:
                err_obj = resp["error"]
                err_msg = err_obj.get("message", str(err_obj)) if isinstance(err_obj, dict) else str(err_obj)
                raise RuntimeError(f"tools/list error: {err_msg}")
            res = resp.get("result") if isinstance(resp.get("result"), dict) else {}
            batch = res.get("tools")
            if isinstance(batch, list):
                collected.extend(t for t in batch if isinstance(t, dict))
            next_cursor = res.get("nextCursor")
            if isinstance(next_cursor, str) and next_cursor.strip():
                cursor = next_cursor.strip()
            else:
                break
        extra_secrets = self._collect_secret_values(rt.name)
        redacted_tools = self._redact_value(collected, extra_secrets)
        return _normalize_cached_tools(redacted_tools)

    def _schedule_tools_refresh(self, rt: _ServerRuntime, gen: int) -> None:
        if self._closed or rt.stopping or rt.generation != gen:
            return
        rt.tools_refresh_pending = True
        if rt.tools_refresh_task is not None and not rt.tools_refresh_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
            self._loop = loop
        except RuntimeError:
            return
        rt.tools_refresh_task = loop.create_task(
            self._debounced_refresh_tools(rt, gen),
            name=f"mcp-hub-refresh-{rt.name}",
        )

    async def _debounced_refresh_tools(self, rt: _ServerRuntime, gen: int) -> None:
        try:
            while rt.tools_refresh_pending and not self._closed and not rt.stopping and rt.generation == gen:
                rt.tools_refresh_pending = False
                await asyncio.sleep(TOOLS_CHANGED_DEBOUNCE_SEC)
                if (
                    self._closed
                    or rt.stopping
                    or rt.generation != gen
                    or not rt.is_running()
                    or not rt.initialized
                ):
                    return
                normalized = await self._fetch_tools_list(rt, timeout_sec=self.probe_timeout_sec)
                if self._closed or rt.stopping or rt.generation != gen:
                    return
                updated = False
                with self._config_lock:
                    if rt.name in self._servers:
                        self._servers[rt.name]["cached_tools"] = normalized
                        self._save_config_locked()
                        rt.last_probe_at = time.time()
                        updated = True
                if updated:
                    self._emit_tools_changed()
        except asyncio.CancelledError:
            return
        except Exception as exc:
            log.debug("Debounced tools/list refresh failed for %s: %s", rt.name, exc)
        finally:
            if rt.tools_refresh_task is asyncio.current_task():
                rt.tools_refresh_task = None

    def _build_roots_list(self, server_name: str) -> list[dict[str, str]]:
        """Build MCP `roots/list` entries for a child stdio server (workspace root first, never plugin install cwd)."""
        root_path: Path | None = None
        ws = self._resolve_workspace_root()
        if ws is not None and ws.is_dir():
            root_path = ws.resolve(strict=False)
        if root_path is None:
            with self._config_lock:
                entry = self._servers.get(server_name)
                raw_cwd = str(entry.get("cwd") or "").strip() if isinstance(entry, dict) else ""
            if raw_cwd:
                cand = Path(raw_cwd).expanduser().resolve(strict=False)
                if cand.is_dir():
                    root_path = cand
        if root_path is None:
            root_path = self.home_dir.resolve(strict=False)
        try:
            uri = root_path.as_uri()
        except ValueError:
            return []
        return [{"uri": uri, "name": root_path.name or str(root_path)}]

    async def _stdout_reader(self, rt: _ServerRuntime, proc: asyncio.subprocess.Process, gen: int) -> None:
        assert proc.stdout is not None
        try:
            while True:
                try:
                    raw_line = await proc.stdout.readline()
                except ValueError as exc:
                    # Single pathological line exceeding 16 MiB limit; discard remainder safely
                    log.warning("Oversized stdout line from MCP server %s: %s", rt.name, exc)
                    continue
                if not raw_line:
                    break
                text = raw_line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError:
                    # Ignore non-JSON startup banners / debug lines cleanly
                    continue
                if not isinstance(msg, dict):
                    continue

                if "id" in msg and ("result" in msg or "error" in msg):
                    req_id = msg["id"]
                    fut = rt.pending.pop(req_id, None)
                    if fut is None and isinstance(req_id, str) and req_id.isdigit():
                        fut = rt.pending.pop(int(req_id), None)
                    if fut is not None and not fut.done():
                        fut.set_result(msg)
                elif "method" in msg and "id" in msg and msg.get("id") is not None:
                    # Polite handling of server-to-client JSON-RPC requests (e.g. ping)
                    method = str(msg.get("method") or "")
                    req_id = msg["id"]
                    if method == "ping":
                        reply: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "result": {}}
                    elif method == "roots/list":
                        reply = {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {"roots": self._build_roots_list(rt.name)},
                        }
                    else:
                        reply = {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32601, "message": f"Method not supported by hub: {method}"},
                        }
                    try:
                        await self._write_json_line(rt, proc, reply)
                    except Exception:
                        pass
                elif "method" in msg and ("id" not in msg or msg.get("id") is None):
                    # Server-to-client JSON-RPC notifications (e.g., notifications/tools/list_changed)
                    method = str(msg.get("method") or "")
                    if method == "notifications/tools/list_changed":
                        self._schedule_tools_refresh(rt, gen)
        except asyncio.CancelledError:
            return
        except Exception as exc:
            log.debug("stdout reader error for %s: %s", rt.name, exc)
        finally:
            if rt.generation == gen and not rt.stopping:
                rc: int | None = proc.returncode
                if rc is None:
                    try:
                        rc = await asyncio.wait_for(proc.wait(), timeout=1.0)
                    except Exception:
                        rc = proc.returncode
                if not rt.stopping and proc.returncode is None:
                    # Child closed stdout without exiting: kill process tree before clearing handle
                    if proc.pid:
                        try:
                            await asyncio.to_thread(self._kill_tree_fn, proc.pid)
                        except Exception:
                            pass
                    if proc.returncode is None:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                    try:
                        rc = await asyncio.wait_for(proc.wait(), timeout=2.0)
                    except Exception:
                        rc = proc.returncode
                if rt.generation == gen and not rt.stopping:
                    stderr_hint = rt.get_stderr_tail().strip()[-300:]
                    err_msg = f"MCP server '{rt.name}' exited unexpectedly (rc={rc})"
                    if stderr_hint:
                        err_msg += f": {stderr_hint}"
                    self._record_crash(rt, gen, err_msg)
                    rt.initialized = False
                    if rt.process is proc:
                        rt.process = None
                        rt.pid = None
                        rt.loop = None
                    for req_id, fut in list(rt.pending.items()):
                        if not fut.done():
                            fut.set_exception(RuntimeError(rt.last_error or err_msg))
                        rt.pending.pop(req_id, None)

    async def _stderr_reader(self, rt: _ServerRuntime, proc: asyncio.subprocess.Process) -> None:
        assert proc.stderr is not None
        pending_buf = ""
        try:
            while True:
                chunk = await proc.stderr.read(8192)
                if not chunk:
                    break
                text = pending_buf + chunk.decode("utf-8", errors="replace")
                if "\n" in text:
                    head, pending_buf = text.rsplit("\n", 1)
                    to_emit = head + "\n"
                elif len(text) >= 4096:
                    to_emit = text
                    pending_buf = ""
                else:
                    pending_buf = text
                    continue
                extra_secrets = self._collect_secret_values(rt.name)
                rt.append_stderr(self._redact_text(to_emit, extra_secrets))
            if pending_buf:
                extra_secrets = self._collect_secret_values(rt.name)
                rt.append_stderr(self._redact_text(pending_buf, extra_secrets))
        except asyncio.CancelledError:
            return
        except Exception:
            return

    async def _write_json_line(
        self,
        rt: _ServerRuntime,
        proc: asyncio.subprocess.Process,
        payload: dict[str, Any],
    ) -> None:
        if proc.stdin is None or proc.returncode is not None:
            raise RuntimeError(f"MCP server '{rt.name}' stdin is closed")
        line = (json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        async with rt.write_lock:
            if proc.stdin is None or proc.returncode is not None:
                raise RuntimeError(f"MCP server '{rt.name}' stdin is closed")
            proc.stdin.write(line)
            await proc.stdin.drain()

    async def _send_rpc(
        self,
        rt: _ServerRuntime,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout_sec: float,
    ) -> dict[str, Any]:
        proc = rt.process
        if proc is None or proc.returncode is not None:
            raise RuntimeError(f"MCP server '{rt.name}' is not running")

        loop = asyncio.get_running_loop()
        req_id = rt.next_id
        rt.next_id += 1
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        rt.pending[req_id] = fut

        msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params

        try:
            await self._write_json_line(rt, proc, msg)
            rt.last_used = time.monotonic()
            resp = await asyncio.wait_for(fut, timeout=timeout_sec)
            rt.last_used = time.monotonic()
            return resp
        except asyncio.TimeoutError:
            rt.pending.pop(req_id, None)
            # Best-effort MCP cancellation notification
            try:
                await self._write_json_line(
                    rt,
                    proc,
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": req_id, "reason": "Hub request timeout"},
                    },
                )
            except Exception:
                pass
            raise TimeoutError(f"MCP server '{rt.name}' method '{method}' timed out after {timeout_sec:.1f}s")
        except asyncio.CancelledError:
            rt.pending.pop(req_id, None)
            try:
                if proc.returncode is None and proc.stdin is not None:
                    cancel_line = (
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "method": "notifications/cancelled",
                                "params": {"requestId": req_id, "reason": "Hub job cancelled"},
                            },
                            separators=(",", ":"),
                            ensure_ascii=False,
                        ).encode("utf-8")
                        + b"\n"
                    )
                    proc.stdin.write(cancel_line)
            except Exception:
                pass
            raise
        except Exception:
            rt.pending.pop(req_id, None)
            raise

    async def _send_notification(
        self,
        rt: _ServerRuntime,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> None:
        proc = rt.process
        if proc is None or proc.returncode is not None:
            return
        msg: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        await self._write_json_line(rt, proc, msg)

    async def _ensure_started(
        self,
        name: str,
        *,
        allow_disabled: bool = False,
        reset_circuit: bool = False,
        init_timeout: float | None = None,
        acquire_call: bool = False,
    ) -> tuple[_ServerRuntime, dict[str, Any], bool]:
        """
        Ensure server is running & initialized.
        Returns `(runtime, server_cfg_snapshot, spawned_now)`.
        When `acquire_call=True`, increments `rt.active_calls` while holding `rt.lifecycle_lock`
        so concurrent idle reaping or probe teardown cannot stop the child before `_send_rpc`.
        """
        loop = asyncio.get_running_loop()
        self._loop = loop
        with self._config_lock:
            entry = self._servers.get(name)
            if entry is None:
                raise KeyError(f"Unknown MCP server: {name}")
            if not allow_disabled and not entry.get("enabled", False):
                raise PermissionError(f"MCP server '{name}' is disabled")
            cfg = dict(entry)
            cfg["args"] = list(entry["args"])
            cfg["env"] = dict(entry["env"])
            cfg["cached_tools"] = list(entry.get("cached_tools", []))
            fp = _config_fingerprint(cfg)

        rt = self._get_runtime(name)
        async with rt.lifecycle_lock:
            if reset_circuit:
                rt.restart_timestamps.clear()
                rt.circuit_open_until = 0.0

            if rt.is_running() and rt.initialized and rt.config_fp == fp:
                rt.last_used = time.monotonic()
                rt.loop = loop
                if acquire_call:
                    rt.active_calls += 1
                return rt, cfg, False

            if rt.is_running() or rt.stdout_task is not None or rt.stderr_task is not None:
                await self._terminate_process(rt)

            now = time.monotonic()
            while rt.restart_timestamps and (now - rt.restart_timestamps[0]) > CRASH_WINDOW_SEC:
                rt.restart_timestamps.popleft()
            if now < rt.circuit_open_until or len(rt.restart_timestamps) >= MAX_RESTARTS_PER_WINDOW:
                if rt.circuit_open_until <= now:
                    rt.circuit_open_until = now + CRASH_WINDOW_SEC
                raise RuntimeError(
                    f"MCP server '{name}' circuit breaker is open after {MAX_RESTARTS_PER_WINDOW} crashes in 5 minutes; "
                    "refresh or update the server configuration to reset."
                )

            # Gentle backoff after previous crashes
            if rt.restart_timestamps:
                backoff = min(1.5, 0.25 * (2 ** (len(rt.restart_timestamps) - 1)))
                await asyncio.sleep(backoff)

            child_env = self._build_child_env(cfg)
            cwd = self._resolve_child_cwd(cfg)
            argv = resolve_launch_argv(cfg["command"], cfg["args"], env=child_env)

            spawn_kwargs: dict[str, Any] = {
                "stdin": asyncio.subprocess.PIPE,
                "stdout": asyncio.subprocess.PIPE,
                "stderr": asyncio.subprocess.PIPE,
                "limit": SUBPROCESS_STREAM_LIMIT,
                "cwd": cwd,
                "env": child_env,
            }
            if os.name == "nt":
                spawn_kwargs["creationflags"] = CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP
            else:
                spawn_kwargs["start_new_session"] = True

            rt.generation += 1
            gen = rt.generation
            rt.stopping = False
            rt.initialized = False
            rt.config_fp = fp
            rt.last_error = ""

            try:
                proc = await asyncio.create_subprocess_exec(*argv, **spawn_kwargs)
            except Exception as exc:
                self._record_crash(rt, gen, f"Failed to spawn '{name}': {exc}")
                raise

            rt.process = proc
            rt.pid = proc.pid
            rt.loop = loop
            rt.started_at = time.time()
            rt.last_used = time.monotonic()

            rt.stdout_task = loop.create_task(self._stdout_reader(rt, proc, gen), name=f"mcp-hub-out-{name}")
            rt.stderr_task = loop.create_task(self._stderr_reader(rt, proc), name=f"mcp-hub-err-{name}")
            self._ensure_reaper_running()

            # MCP handshake: initialize -> notifications/initialized
            try:
                init_resp = await self._send_rpc(
                    rt,
                    "initialize",
                    {
                        "protocolVersion": HUB_MCP_PROTOCOL_VERSION,
                        "capabilities": {"roots": {"listChanged": False}},
                        "clientInfo": {"name": HUB_CLIENT_NAME, "version": HUB_CLIENT_VERSION},
                    },
                    timeout_sec=init_timeout or self.init_timeout_sec,
                )
                if "error" in init_resp:
                    err_obj = init_resp["error"]
                    err_msg = err_obj.get("message", str(err_obj)) if isinstance(err_obj, dict) else str(err_obj)
                    raise RuntimeError(f"MCP initialize error: {err_msg}")
                res = init_resp.get("result") if isinstance(init_resp.get("result"), dict) else {}
                rt.server_info = res.get("serverInfo") if isinstance(res.get("serverInfo"), dict) else {}
                rt.protocol_version = str(res.get("protocolVersion") or HUB_MCP_PROTOCOL_VERSION)
                await self._send_notification(rt, "notifications/initialized")
                rt.initialized = True
                rt.last_used = time.monotonic()
            except Exception as exc:
                self._record_crash(rt, gen, f"Handshake failed: {exc}")
                await self._terminate_process(rt)
                raise

            if acquire_call:
                rt.active_calls += 1
            return rt, cfg, True

    async def probe_server(
        self,
        name: str,
        *,
        timeout_sec: float | None = None,
        auto_catalog: bool = False,
        auto_catalog_threshold: int = 5,
    ) -> dict[str, Any]:
        """
        Probe a configured MCP server: spawn temporarily (or reuse running), send
        `initialize` + `notifications/initialized` + `tools/list`, cache tools/annotations
        in `mcp_hub.json`, and return redacted status metadata.
        """
        self._capture_loop()
        hub_name = validate_server_name(name)
        timeout = float(timeout_sec) if timeout_sec is not None else self.probe_timeout_sec
        spawned_now = False
        keep_alive = False
        rt: _ServerRuntime | None = None
        gen: int | None = None
        auto_switched = False

        try:
            rt, cfg, spawned_now = await self._ensure_started(
                hub_name,
                allow_disabled=True,
                reset_circuit=True,
                init_timeout=timeout,
            )
            gen = rt.generation
            keep_alive = bool(cfg.get("keep_alive", False))

            normalized = await self._fetch_tools_list(rt, timeout_sec=timeout)
            extra_secrets = self._collect_secret_values(hub_name)

            with self._config_lock:
                if hub_name not in self._servers:
                    raise KeyError(f"Server '{hub_name}' was deleted during probe")
                self._servers[hub_name]["cached_tools"] = normalized
                if auto_catalog and len(normalized) > max(1, int(auto_catalog_threshold)):
                    if self._servers[hub_name].get("mode") != "catalog":
                        self._servers[hub_name]["mode"] = "catalog"
                        auto_switched = True
                self._save_config_locked()
                rt.last_probe_at = time.time()
                rt.last_error = ""
                masked = self._mask_server_entry(hub_name, self._servers[hub_name])

            if spawned_now and not keep_alive:
                await self._stop_if_unused(hub_name, expected_gen=gen)
                with self._config_lock:
                    if hub_name in self._servers:
                        masked = self._mask_server_entry(hub_name, self._servers[hub_name])

            self._emit_tools_changed()
            return {
                "ok": True,
                "name": hub_name,
                "tool_count": len(normalized),
                "auto_switched_catalog": auto_switched,
                "server_info": self._redact_value(rt.server_info, extra_secrets),
                "server": masked,
            }
        except Exception as exc:
            extra_secrets = self._collect_secret_values(hub_name)
            err_text = self._redact_text(str(exc), extra_secrets)
            if rt is None:
                rt = self._runtimes.get(hub_name)
            if rt is not None:
                rt.last_error = err_text
            if spawned_now and not keep_alive:
                try:
                    await self._stop_if_unused(hub_name, expected_gen=gen)
                except Exception:
                    pass
            return {
                "ok": False,
                "name": hub_name,
                "error": err_text,
                "stderr_tail": rt.get_stderr_tail() if rt else "",
            }

    async def prewarm_unprobed_servers(
        self,
        *,
        timeout_sec: float = 12.0,
        cooldown_sec: float | None = None,
    ) -> dict[str, Any]:
        """Asynchronously pre-discover tool schemas for cold enabled servers with per-server cooldown."""
        self._capture_loop()
        eff_cd = self._prewarm_cooldown_sec if cooldown_sec is None else max(0.0, float(cooldown_sec))
        now = time.monotonic()
        with self._config_lock:
            if self._closed or self._prewarm_inflight:
                return {"ok": True, "prewarmed": 0, "inflight": self._prewarm_inflight}
            cold_names = self._eligible_prewarm_servers_locked(now, eff_cd)
            if not cold_names:
                return {"ok": True, "prewarmed": 0, "skipped_cached": True}
            for srv_name in cold_names:
                self._prewarm_attempted_at[srv_name] = now
            self._prewarm_inflight = True
        try:
            return await self.probe_servers(cold_names, concurrency=2, timeout_sec=timeout_sec)
        finally:
            with self._config_lock:
                self._prewarm_inflight = False

    async def probe_servers(
        self,
        names: Sequence[str] | None = None,
        *,
        concurrency: int = 4,
        auto_catalog: bool = False,
        auto_catalog_threshold: int = 5,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]:
        """Probe multiple configured MCP servers concurrently with bounded parallelism."""
        self._capture_loop()
        with self._config_lock:
            if names is None:
                target_names = [n for n, cfg in self._servers.items() if cfg.get("enabled", False)]
            else:
                target_names = [str(n) for n in names if str(n) in self._servers]
        sem = asyncio.Semaphore(max(1, min(8, int(concurrency))))

        async def _one(srv_name: str) -> dict[str, Any]:
            async with sem:
                return await self.probe_server(
                    srv_name,
                    timeout_sec=timeout_sec,
                    auto_catalog=auto_catalog,
                    auto_catalog_threshold=auto_catalog_threshold,
                )

        results = await asyncio.gather(*(_one(n) for n in target_names), return_exceptions=False) if target_names else []
        ok_cnt = sum(1 for r in results if r.get("ok"))
        return {
            "ok": True,
            "total": len(target_names),
            "succeeded": ok_cnt,
            "failed": len(target_names) - ok_cnt,
            "results": results,
            "summary": self.get_ui_summary(),
        }

    def _make_error_result(
        self,
        status: int,
        message: str,
        *,
        server: str = "",
        tool: str = "",
        code: int | None = None,
    ) -> dict[str, Any]:
        extra_secrets = self._collect_secret_values(server or None)
        payload: dict[str, Any] = {
            "ok": False,
            "status": status,
            "error": self._redact_text(message, extra_secrets),
        }
        if server:
            payload["server"] = server
        if tool:
            payload["tool"] = tool
        if code is not None:
            payload["code"] = code
        return {
            "content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"), ensure_ascii=False)}],
            "isError": True,
        }

    def _sanitize_tool_result(
        self,
        raw_result: Any,
        *,
        extra_secrets: Sequence[str],
    ) -> dict[str, Any]:
        total_text_used = 0

        def _cap_text(raw_text: str) -> str:
            nonlocal total_text_used
            remaining = MAX_BRIDGED_TOTAL_TEXT_CHARS - total_text_used
            budget = min(MAX_BRIDGED_TEXT_CHARS, max(0, remaining))
            capped = _truncate_bridged_text(raw_text, budget)
            total_text_used += len(capped)
            return capped

        if not isinstance(raw_result, dict):
            redacted = self._redact_value(raw_result, extra_secrets)
            text = (
                redacted
                if isinstance(redacted, str)
                else json.dumps(redacted, separators=(",", ":"), ensure_ascii=False)
            )
            return {"content": [{"type": "text", "text": _cap_text(text)}], "isError": False}

        is_err = bool(raw_result.get("isError", False))
        raw_content = raw_result.get("content")
        sanitized_content: list[dict[str, Any]] = []

        if isinstance(raw_content, list):
            for item in raw_content:
                if not isinstance(item, dict):
                    sanitized_content.append(
                        {"type": "text", "text": _cap_text(self._redact_text(str(item), extra_secrets))}
                    )
                    continue
                ctype = str(item.get("type") or "").strip().lower()
                if ctype in ("image", "audio"):
                    data_str = item.get("data")
                    if isinstance(data_str, str):
                        dec_bytes = _estimate_base64_decoded_bytes(data_str)
                        if dec_bytes > MAX_MEDIA_PAYLOAD_BYTES:
                            sanitized_content.append(
                                {
                                    "type": "text",
                                    "text": (
                                        f"[OMITTED {ctype} payload: {dec_bytes} bytes "
                                        f"exceeds 4 MiB hub media limit]"
                                    ),
                                }
                            )
                            continue
                    # Preserve binary base64 data while redacting metadata/mimeType strings
                    clean_media: dict[str, Any] = {}
                    for k, v in item.items():
                        if k == "data" and isinstance(v, str):
                            clean_media[k] = v
                        else:
                            clean_media[k] = self._redact_value(v, extra_secrets)
                    sanitized_content.append(clean_media)
                elif ctype == "resource" and isinstance(item.get("resource"), dict):
                    res_obj = dict(item["resource"])
                    blob_str = res_obj.get("blob")
                    if isinstance(blob_str, str):
                        dec_bytes = _estimate_base64_decoded_bytes(blob_str)
                        if dec_bytes > MAX_MEDIA_PAYLOAD_BYTES:
                            sanitized_content.append(
                                {
                                    "type": "text",
                                    "text": (
                                        f"[OMITTED resource blob payload: {dec_bytes} bytes "
                                        f"exceeds 4 MiB hub media limit]"
                                    ),
                                }
                            )
                            continue
                    clean_res: dict[str, Any] = {}
                    for rk, rv in res_obj.items():
                        clean_res[rk] = rv if (rk == "blob" and isinstance(rv, str)) else self._redact_value(rv, extra_secrets)
                    if isinstance(clean_res.get("text"), str):
                        clean_res["text"] = _cap_text(clean_res["text"])
                    clean_item = {
                        k: (clean_res if k == "resource" else self._redact_value(v, extra_secrets))
                        for k, v in item.items()
                    }
                    sanitized_content.append(clean_item)
                else:
                    clean_item = self._redact_value(item, extra_secrets)
                    if isinstance(clean_item, dict) and isinstance(clean_item.get("text"), str):
                        clean_item["text"] = _cap_text(clean_item["text"])
                    sanitized_content.append(clean_item)
        elif raw_content is not None:
            sanitized_content.append(
                {
                    "type": "text",
                    "text": _cap_text(
                        self._redact_text(
                            json.dumps(raw_content, separators=(",", ":"), ensure_ascii=False),
                            extra_secrets,
                        )
                    ),
                }
            )

        media_items = [
            b
            for b in sanitized_content
            if isinstance(b, dict) and str(b.get("type") or "").strip().lower() in ("image", "audio")
        ]
        has_text_block = any(
            isinstance(b, dict) and str(b.get("type") or "").strip().lower() == "text"
            for b in sanitized_content
        )
        if media_items and not has_text_block:
            media_parts: list[str] = []
            for m in media_items[:6]:
                mtype = str(m.get("type") or "media").strip().lower()
                mmime = str(m.get("mimeType") or m.get("mime_type") or "").strip()
                mdata = m.get("data")
                mbytes = _estimate_base64_decoded_bytes(mdata) if isinstance(mdata, str) else 0
                desc = mtype
                if mmime:
                    desc += f" ({mmime}"
                    if mbytes > 0:
                        desc += f", ~{mbytes} bytes"
                    desc += ")"
                elif mbytes > 0:
                    desc += f" (~{mbytes} bytes)"
                media_parts.append(desc)
            extra_cnt = len(media_items) - len(media_parts)
            summary = ", ".join(media_parts) + (f", +{extra_cnt} more" if extra_cnt > 0 else "")
            sanitized_content.insert(
                0,
                {
                    "type": "text",
                    "text": (
                        f"[GemBridge Hub] Returned {len(media_items)} non-text media block(s): {summary}. "
                        "If your MCP client strips image/audio blocks (e.g. Gemini Web), do not guess the content—"
                        "ask the user to paste it in chat or route through a vision-bridge MCP."
                    ),
                },
            )

        out: dict[str, Any] = {
            "content": sanitized_content,
            "isError": is_err,
        }
        if "structuredContent" in raw_result and raw_result["structuredContent"] is not None:
            redacted_sc = self._redact_value(raw_result["structuredContent"], extra_secrets)
            try:
                sc_len = len(json.dumps(redacted_sc, separators=(",", ":"), ensure_ascii=False))
            except Exception:
                sc_len = 0
            if sc_len > MAX_BRIDGED_TOTAL_TEXT_CHARS:
                out["structuredContent"] = {
                    "_truncated": True,
                    "notice": f"[truncated {sc_len - MAX_BRIDGED_TOTAL_TEXT_CHARS} chars by GemBridge Hub]",
                }
            else:
                out["structuredContent"] = redacted_sc
        return out

    @staticmethod
    def _is_stale_child_error(exc: BaseException) -> bool:
        """Return True when an error indicates a reused idle child died before/during stdin write or EOF."""
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, EOFError)):
            return True
        if isinstance(exc, OSError):
            if getattr(exc, "errno", None) in (22, 32, 104):
                return True
            if getattr(exc, "winerror", None) in (109, 232):
                return True
        if isinstance(exc, RuntimeError):
            msg = str(exc).lower()
            if any(
                tok in msg
                for tok in ("stdin is closed", "is not running", "exited unexpectedly", "broken pipe")
            ):
                return True
        return False

    def _prune_hub_jobs(self) -> None:
        now = time.time()
        expired = [
            jid
            for jid, j in self._hub_jobs.items()
            if j.status != "running" and j.finished_at is not None and (now - j.finished_at) > HUB_JOB_RETENTION_SEC
        ]
        for jid in expired:
            self._hub_jobs.pop(jid, None)
        if len(self._hub_jobs) > HUB_JOB_MAX_ITEMS:
            finished = sorted(
                (j for j in self._hub_jobs.values() if j.status != "running"),
                key=lambda x: x.finished_at or x.created_at,
            )
            excess = len(self._hub_jobs) - HUB_JOB_MAX_ITEMS
            for j in finished[:excess]:
                self._hub_jobs.pop(j.job_id, None)

    def _serialize_hub_job(self, job: _HubJob) -> dict[str, Any]:
        now = time.time()
        elapsed = round((job.finished_at or now) - job.started_at, 2)
        stdout_text = _extract_mcp_result_text(job.result) if job.result is not None else ""
        is_err = bool(job.result.get("isError", False)) if isinstance(job.result, dict) else (job.status in ("failed", "cancelled"))
        exit_code: int | None = None
        if job.status != "running":
            exit_code = 1 if (is_err or job.status in ("failed", "cancelled")) else 0
        payload: dict[str, Any] = {
            "job_id": job.job_id,
            "tool": f"hub:{job.server}/{job.tool}",
            "server": job.server,
            "bridged_tool": job.tool,
            "cwd": ".",
            "args": [],
            "status": job.status,
            "running_live": job.status == "running",
            "is_error": is_err,
            "exit_code": exit_code,
            "created_at": job.created_at,
            "started_at": job.started_at,
            "finished_at": job.finished_at,
            "elapsed_sec": elapsed,
            "stdout": stdout_text,
            "stderr": "",
            "truncated": False,
            "error": job.error or None,
        }
        # Avoid 2x payload duplication: text lives once in `stdout`; only attach non-text media
        # blocks or genuinely distinct structuredContent when present.
        if isinstance(job.result, dict):
            raw_content = job.result.get("content")
            if isinstance(raw_content, list):
                non_text = [
                    item
                    for item in raw_content
                    if isinstance(item, dict) and str(item.get("type") or "").strip().lower() != "text"
                ]
                if non_text:
                    payload["non_text_content"] = non_text
            sc = job.result.get("structuredContent")
            if sc is not None:
                try:
                    sc_compact = json.dumps(sc, separators=(",", ":"), ensure_ascii=False)
                except Exception:
                    sc_compact = ""
                stdout_norm = stdout_text.strip()
                is_dup = False
                if sc_compact and stdout_norm:
                    if sc_compact == stdout_norm:
                        is_dup = True
                    else:
                        try:
                            if json.loads(stdout_norm) == sc:
                                is_dup = True
                        except Exception:
                            pass
                if not is_dup:
                    payload["structured_content"] = sc
        return payload

    def list_hub_jobs(self, limit: int = 20) -> list[dict[str, Any]]:
        self._prune_hub_jobs()
        items = sorted(self._hub_jobs.values(), key=lambda j: j.created_at, reverse=True)[: max(1, min(100, int(limit)))]
        out: list[dict[str, Any]] = []
        for j in items:
            s = self._serialize_hub_job(j)
            out.append(
                {
                    "job_id": s["job_id"],
                    "tool": s["tool"],
                    "cwd": s["cwd"],
                    "status": s["status"],
                    "exit_code": s["exit_code"],
                    "created_at": s["created_at"],
                    "started_at": s["started_at"],
                    "finished_at": s["finished_at"],
                    "error": s["error"],
                }
            )
        return out

    async def get_hub_job(
        self,
        job_id: str,
        *,
        wait_sec: float = 0.0,
        disconnect_check: Callable[[], Any] | None = None,
    ) -> dict[str, Any] | None:
        self._prune_hub_jobs()
        job = self._hub_jobs.get(job_id)
        if job is None:
            return None
        if wait_sec > 0.0 and job.status == "running":
            deadline = time.monotonic() + min(25.0, float(wait_sec))
            while job.status == "running":
                rem = deadline - time.monotonic()
                if rem <= 0.0:
                    break
                if callable(disconnect_check):
                    try:
                        if await disconnect_check():
                            break
                    except Exception:
                        pass
                try:
                    await asyncio.wait_for(job.done_event.wait(), timeout=min(0.5, rem))
                except asyncio.TimeoutError:
                    continue
        return self._serialize_hub_job(job)

    async def cancel_hub_job(self, job_id: str) -> dict[str, Any] | None:
        self._prune_hub_jobs()
        job = self._hub_jobs.get(job_id)
        if job is None:
            return None
        if job.status != "running" or job.task is None or job.task.done():
            return {"ok": True, "job_id": job.job_id, "status": job.status, "already_finished": True}
        job.status = "cancelled"
        job.finished_at = time.time()
        job.error = "Cancelled by caller"
        job.done_event.set()
        job.task.cancel()
        try:
            await asyncio.wait_for(asyncio.gather(job.task, return_exceptions=True), timeout=1.0)
        except Exception:
            pass
        return {"ok": True, "job_id": job.job_id, "status": "cancelled"}

    async def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
        *,
        read_only: bool = False,
        writes_paused: bool = False,
        server_name: str | None = None,
        timeout_sec: float | None = None,
        wait_sec: float | None = None,
    ) -> dict[str, Any]:
        """
        Invoke a bridged MCP tool with lazy spawn, write/read-only gating, redaction,
        48KB/64KB text budget, media size cap, 1-shot stale-child retry, crash circuit-breaking,
        and transparent auto-async promotion when a slow tool exceeds `sync_grace_sec`.

        Accepts either:
        - `call_tool("srv__tool", args, read_only=..., writes_paused=...)` (exposed direct name), OR
        - `call_tool("tool", args, server_name="srv", read_only=..., writes_paused=...)`.
        """
        self._capture_loop()
        args = arguments if isinstance(arguments, dict) else {}
        resolved_server = (server_name or "").strip()
        raw_tool = (tool_name or "").strip()

        with self._config_lock:
            if not resolved_server:
                mapped = self._exposed_index.get(raw_tool)
                if mapped is None:
                    return self._make_error_result(404, f"Unknown bridged tool: {raw_tool}", tool=raw_tool)
                resolved_server, raw_tool = mapped

            cfg = self._servers.get(resolved_server)
            if cfg is None:
                return self._make_error_result(404, f"Unknown MCP server: {resolved_server}", server=resolved_server, tool=raw_tool)
            if not cfg.get("enabled", False):
                return self._make_error_result(403, f"MCP server '{resolved_server}' is disabled", server=resolved_server, tool=raw_tool)

            cfg_copy = dict(cfg)
            tool_def = next(
                (t for t in cfg.get("cached_tools", []) if str(t.get("name")) == raw_tool),
                None,
            )

        # Gate mutating calls BEFORE spawning a cold server
        if read_only or writes_paused:
            if not _is_bridged_tool_readonly(cfg_copy, tool_def):
                if read_only:
                    return self._make_error_result(
                        403,
                        f"Gateway is in read-only mode; bridged tool '{resolved_server}/{raw_tool}' is blocked",
                        server=resolved_server,
                        tool=raw_tool,
                    )
                return self._make_error_result(
                    423,
                    f"Writes are currently paused from the local console; bridged tool '{resolved_server}/{raw_tool}' is blocked",
                    server=resolved_server,
                    tool=raw_tool,
                )

        timeout = float(timeout_sec) if timeout_sec is not None else self.call_timeout_sec
        if timeout_sec is None and "timeout_sec" in args:
            try:
                arg_t = float(args["timeout_sec"])
                if arg_t == arg_t and 1.0 <= arg_t <= MAX_HUB_CALL_TIMEOUT_SEC:
                    timeout = max(timeout, min(MAX_HUB_CALL_TIMEOUT_SEC, arg_t + 30.0))
            except (TypeError, ValueError):
                pass
        extra_secrets = self._collect_secret_values(resolved_server)

        async def _execute_call() -> dict[str, Any]:
            resp: dict[str, Any] = {}
            for attempt in range(2):
                rt: _ServerRuntime | None = None
                spawned_now = False
                try:
                    rt, _, spawned_now = await self._ensure_started(resolved_server, acquire_call=True)
                    resp = await self._send_rpc(
                        rt,
                        "tools/call",
                        {"name": raw_tool, "arguments": args},
                        timeout_sec=timeout,
                    )
                    break
                except asyncio.CancelledError:
                    raise
                except TimeoutError as exc:
                    return self._make_error_result(504, str(exc), server=resolved_server, tool=raw_tool)
                except PermissionError as exc:
                    return self._make_error_result(403, str(exc), server=resolved_server, tool=raw_tool)
                except KeyError as exc:
                    return self._make_error_result(404, str(exc), server=resolved_server, tool=raw_tool)
                except Exception as exc:
                    can_retry = (
                        attempt == 0
                        and not spawned_now
                        and self._is_stale_child_error(exc)
                    )
                    if not can_retry:
                        return self._make_error_result(502, str(exc), server=resolved_server, tool=raw_tool)
                    log.info(
                        "Bridged MCP server '%s' stale idle child failed before response (%s); retrying once",
                        resolved_server,
                        exc,
                    )
                    if rt is not None:
                        rt.active_calls = max(0, rt.active_calls - 1)
                        rt = None
                    try:
                        await self.stop_server(resolved_server)
                    except Exception:
                        pass
                    continue
                finally:
                    if rt is not None:
                        rt.active_calls = max(0, rt.active_calls - 1)

            if "error" in resp:
                err_obj = resp["error"]
                if isinstance(err_obj, dict):
                    err_msg = str(err_obj.get("message") or err_obj)
                    err_code = err_obj.get("code") if isinstance(err_obj.get("code"), int) else None
                    if "data" in err_obj and err_obj["data"] is not None:
                        err_msg = f"{err_msg} ({err_obj['data']})"
                else:
                    err_msg = str(err_obj)
                    err_code = None
                return self._make_error_result(
                    502,
                    err_msg,
                    server=resolved_server,
                    tool=raw_tool,
                    code=err_code,
                )

            return self._sanitize_tool_result(resp.get("result"), extra_secrets=extra_secrets)

        # Determine whether auto-async promotion applies:
        # - Explicit `wait_sec` (0..45) always enables background promotion.
        # - Default path enables auto-promotion at `sync_grace_sec` ONLY when `sync_grace_sec < timeout`
        #   (preserving exact synchronous timeout semantics when callers/tests set a short `call_timeout_sec`).
        use_async_promotion = False
        eff_grace = self.sync_grace_sec
        if wait_sec is not None:
            use_async_promotion = True
            eff_grace = max(0.0, min(45.0, float(wait_sec)))
        elif self.sync_grace_sec < timeout:
            use_async_promotion = True
            eff_grace = self.sync_grace_sec

        if not use_async_promotion:
            return await _execute_call()

        self._prune_hub_jobs()
        running_cnt = sum(1 for j in self._hub_jobs.values() if j.status == "running")
        if running_cnt >= MAX_CONCURRENT_HUB_JOBS:
            return self._make_error_result(
                429,
                f"Too many concurrent background MCP Hub jobs ({MAX_CONCURRENT_HUB_JOBS}); poll or cancel an active hub_* job first",
                server=resolved_server,
                tool=raw_tool,
            )

        started_at = time.time()
        call_task: asyncio.Task[dict[str, Any]] = asyncio.create_task(
            _execute_call(),
            name=f"hub-call-{resolved_server}-{raw_tool}",
        )

        if eff_grace > 0.0:
            done, _ = await asyncio.wait({call_task}, timeout=eff_grace)
            if call_task in done:
                return call_task.result()

        # Still running past `eff_grace` (or explicit `wait_sec=0`): promote seamlessly without cancelling!
        job_id = f"hub_{secrets.token_hex(6)}"
        job = _HubJob(
            job_id=job_id,
            server=resolved_server,
            tool=raw_tool,
            status="running",
            created_at=started_at,
            started_at=started_at,
            task=call_task,
        )
        self._hub_jobs[job_id] = job

        def _on_job_done(fut: asyncio.Task[dict[str, Any]]) -> None:
            if job.status == "cancelled":
                job.done_event.set()
                return
            job.finished_at = time.time()
            try:
                res = fut.result()
                job.result = res
                if isinstance(res, dict) and res.get("isError"):
                    job.status = "failed"
                    txt = _extract_mcp_result_text(res)
                    job.error = txt[:240] if txt else "Bridged tool returned error"
                else:
                    job.status = "succeeded"
            except asyncio.CancelledError:
                job.status = "cancelled"
                job.error = job.error or "Cancelled"
            except Exception as exc:
                job.status = "failed"
                job.error = self._redact_text(str(exc), extra_secrets)[:240]
            finally:
                job.done_event.set()

        call_task.add_done_callback(_on_job_done)
        if call_task.done():
            return call_task.result()

        elapsed_now = round(time.time() - started_at, 2)
        promoted_payload: dict[str, Any] = {
            "ok": True,
            "status": "running",
            "promoted_to_async": True,
            "job_id": job_id,
            "server": resolved_server,
            "tool": raw_tool,
            "elapsed_sec": elapsed_now,
            "max_timeout_sec": round(timeout, 1),
            "hint": (
                f"Bridged MCP tool '{resolved_server}/{raw_tool}' is still running in background "
                f"(underlying call NOT cancelled). Poll job_status(job_id='{job_id}', wait_sec=25) "
                f"to retrieve the completed answer, or job_cancel(job_id='{job_id}') to stop it."
            ),
        }
        return {
            "content": [{"type": "text", "text": json.dumps(promoted_payload, separators=(",", ":"), ensure_ascii=False)}],
            "structuredContent": promoted_payload,
            "isError": False,
        }
