#!/usr/bin/env python3
"""
Isolated runtime context and configuration container for Task-Gateway.

Encapsulates all previously module-global state (paths, limits, RuntimeConfig,
OAuthStore, PersistentProcessManager, CheckpointStore, McpHub, MCPNotificationHub,
auth rate-limiter, write-pause gate, async job locks/events/semaphores, loggers)
so `create_app(home_dir=...)` can instantiate independent in-process ASGI apps
with zero import-time side effects.
"""

from __future__ import annotations

import asyncio
import collections
from contextlib import contextmanager
from dataclasses import dataclass, field
import logging
from logging.handlers import RotatingFileHandler
import os
from pathlib import Path
import secrets
import subprocess
import threading
import time
from typing import Any, Callable, Iterator, Sequence

from . import code_tools
from . import config as cfg
from . import mcp_hub
from . import mcp_server
from . import mesh_security
from . import runtime_extras
from . import vision_bridge

SCRIPT_DIR = Path(__file__).resolve().parent
BIND_HOST = "127.0.0.1"

MAX_REQUEST_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB streaming cap
MAX_READ_LINES = 800
MAX_READ_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB pre-check cap
MAX_IMAGE_READ_BYTES = 4 * 1024 * 1024  # 4 MiB image vision cap
DEFAULT_MAX_FILE_WRITE_BYTES = 2 * 1024 * 1024
MAX_FILE_PATCH_BYTES = 4 * 1024 * 1024  # 4 MiB surgical patch cap
MAX_SESSION_FILE_BYTES = 32 * 1024  # 32 KiB cap for session_sync --file
MAX_SHELL_COMMAND_CHARS = 8192
MAX_OUTPUT_CHARS = 32000
MAX_SYNC_TIMEOUT = 30
MAX_JOB_TIMEOUT = 600
MAX_CONCURRENT_JOBS = 3
MAX_CONCURRENT_SYNC = 6
DEFAULT_LIMIT_CONCURRENCY = 256
MAX_QUEUED_JOBS = 20
JOB_RETENTION_DAYS = 7
JOB_MAX_FINISHED_ROWS = 500

MAX_BATCH_READ_ITEMS = 10
MAX_BATCH_READ_TOTAL_LINES = 2000
MAX_OUTLINE_FILE_BYTES = 2 * 1024 * 1024
MAX_GLOB_RESULTS = 500
MAX_LOCAL_HTTP_BODY_BYTES = 32 * 1024
MAX_LIVE_JOB_BUF_BYTES = 128 * 1024
MAX_SYNC_PROC_BUF_BYTES = 256 * 1024
MAX_MULTI_PATCH_FILES = 20
MAX_RECURSIVE_DELETE_ENTRIES = 5000

MAX_PY_SEARCH_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB per-file scan cap for Python fallback
MAX_PY_SEARCH_FILES = 10000
MAX_PY_SEARCH_TIMEOUT_S = 15.0
MAX_PY_SEARCH_LINE_CHARS = 4096
MAX_PY_SEARCH_PREVIEW_CHARS = 2048
PY_SEARCH_SKIP_DIRS = frozenset(
    {
        ".git",
        ".worktrees",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        ".next",
        ".nuxt",
        ".tox",
    }
)

AUTH_WINDOW_S = 300.0
AUTH_MAX_FAILS = 10
AUTH_MAX_TRACKED_IPS = 1024
AUTH_RECOVERY_COOLDOWN_S = 2.0
AUTH_GLOBAL_RECOVERY_MAX_PER_SEC = 5


class RuntimeConfig:
    """Thread-safe live gateway configuration mutated via loopback /ui hot-reload."""

    def __init__(
        self,
        *,
        workspace_root: Path,
        extra_mounts: list[dict[str, Any]],
        security_profile: str,
        allow_shell: bool,
        read_only: bool,
        allow_broad_roots: bool = False,
        allow_desktop_handoff: bool = False,
        allow_clipboard_read: bool = False,
        builtin_memory_enabled: bool = True,
        vision_provider: str = "off",
        vision_base_url: str = "",
        vision_model: str = "",
        vision_api_key: str = "",
        vision_auto: bool = True,
        public_url: str,
        setup_required: bool,
        api_token: str,
        on_update: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._workspace_root = workspace_root
        self._extra_mounts = [dict(m) for m in extra_mounts]
        self._extra_roots: dict[str, Path] = {m["alias"]: m["path"] for m in self._extra_mounts}
        self._mount_modes: dict[str, str] = {m["alias"]: str(m.get("mode", "rw")) for m in self._extra_mounts}
        self._security_profile = security_profile
        self._allow_shell = allow_shell
        self._read_only = read_only
        self._allow_broad_roots = bool(allow_broad_roots)
        self._allow_desktop_handoff = bool(allow_desktop_handoff)
        self._allow_clipboard_read = bool(allow_clipboard_read)
        self._builtin_memory_enabled = bool(builtin_memory_enabled)
        self._vision_provider = vision_bridge.normalize_vision_provider(vision_provider)
        self._vision_base_url = vision_bridge.validate_vision_base_url(vision_base_url)
        self._vision_model = vision_bridge.validate_vision_model(vision_model)
        self._vision_api_key = vision_bridge.validate_vision_api_key(vision_api_key)
        self._vision_auto = bool(vision_auto)
        self._public_url = public_url
        self._setup_required = setup_required
        self._api_token = api_token
        self._on_update = on_update

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "workspace_root": self._workspace_root,
                "extra_mounts": [dict(m) for m in self._extra_mounts],
                "extra_roots": dict(self._extra_roots),
                "mount_modes": dict(self._mount_modes),
                "security_profile": self._security_profile,
                "allow_shell": self._allow_shell,
                "read_only": self._read_only,
                "allow_broad_roots": self._allow_broad_roots,
                "allow_desktop_handoff": self._allow_desktop_handoff,
                "allow_clipboard_read": self._allow_clipboard_read,
                "builtin_memory_enabled": self._builtin_memory_enabled,
                "vision_provider": self._vision_provider,
                "vision_base_url": self._vision_base_url,
                "vision_model": self._vision_model,
                "vision_has_api_key": bool(self._vision_api_key),
                "vision_auto": self._vision_auto,
                "public_url": self._public_url,
                "setup_required": self._setup_required,
                "api_token": self._api_token,
            }

    def get_workspace_root(self) -> Path:
        with self._lock:
            return self._workspace_root

    def get_extra_mounts(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(m) for m in self._extra_mounts]

    def get_extra_roots(self) -> dict[str, Path]:
        with self._lock:
            return dict(self._extra_roots)

    def get_mount_modes(self) -> dict[str, str]:
        with self._lock:
            return dict(self._mount_modes)

    def get_security_profile(self) -> str:
        with self._lock:
            return self._security_profile

    def is_allow_shell(self) -> bool:
        with self._lock:
            return self._allow_shell

    def is_read_only(self) -> bool:
        with self._lock:
            return self._read_only

    def get_public_url(self) -> str:
        with self._lock:
            return self._public_url

    def is_setup_required(self) -> bool:
        with self._lock:
            return self._setup_required

    def get_api_token(self) -> str:
        with self._lock:
            return self._api_token

    def is_allow_broad_roots(self) -> bool:
        with self._lock:
            return self._allow_broad_roots

    def is_allow_desktop_handoff(self) -> bool:
        with self._lock:
            return self._allow_desktop_handoff

    def is_allow_clipboard_read(self) -> bool:
        with self._lock:
            return self._allow_clipboard_read

    def is_builtin_memory_enabled(self) -> bool:
        with self._lock:
            return self._builtin_memory_enabled

    def get_vision_api_key(self) -> str:
        with self._lock:
            return self._vision_api_key

    def get_vision_config(self) -> dict[str, Any]:
        with self._lock:
            return {
                "provider": self._vision_provider,
                "base_url": self._vision_base_url,
                "model": self._vision_model,
                "api_key": self._vision_api_key,
                "auto": self._vision_auto,
            }

    def apply_update(
        self,
        *,
        workspace_root: Path | None = None,
        extra_mounts: list[dict[str, Any]] | None = None,
        security_profile: str | None = None,
        allow_broad_roots: bool | None = None,
        allow_desktop_handoff: bool | None = None,
        allow_clipboard_read: bool | None = None,
        builtin_memory_enabled: bool | None = None,
        vision_provider: str | None = None,
        vision_base_url: str | None = None,
        vision_model: str | None = None,
        vision_api_key: str | None = None,
        vision_auto: bool | None = None,
        public_url: str | None = None,
        setup_required: bool | None = None,
        api_token: str | None = None,
    ) -> tuple[dict[str, Any], bool]:
        """Atomically update live runtime config. Returns `(new_snapshot, profile_or_setup_changed)`."""
        with self._lock:
            prev_profile = self._security_profile
            prev_setup = self._setup_required
            prev_desktop = self._allow_desktop_handoff
            prev_builtin_memory = self._builtin_memory_enabled
            if workspace_root is not None:
                self._workspace_root = workspace_root
            if extra_mounts is not None:
                self._extra_mounts = [dict(m) for m in extra_mounts]
                self._extra_roots = {m["alias"]: m["path"] for m in self._extra_mounts}
                self._mount_modes = {m["alias"]: str(m.get("mode", "rw")) for m in self._extra_mounts}
            if security_profile is not None:
                prof = security_profile.strip().lower()
                if prof in ("read_only", "read-only"):
                    prof = "readonly"
                if prof not in ("power", "standard", "readonly"):
                    raise ValueError(f"Invalid security_profile: {security_profile!r}")
                self._security_profile = prof
                self._read_only = prof == "readonly"
                self._allow_shell = prof == "power"
            if allow_broad_roots is not None:
                self._allow_broad_roots = bool(allow_broad_roots)
            if allow_desktop_handoff is not None:
                self._allow_desktop_handoff = bool(allow_desktop_handoff)
            if allow_clipboard_read is not None:
                self._allow_clipboard_read = bool(allow_clipboard_read)
            if builtin_memory_enabled is not None:
                self._builtin_memory_enabled = bool(builtin_memory_enabled)
            if vision_provider is not None:
                self._vision_provider = vision_bridge.normalize_vision_provider(vision_provider, strict=True)
            if vision_base_url is not None:
                self._vision_base_url = vision_bridge.validate_vision_base_url(vision_base_url, strict=True)
            if vision_model is not None:
                self._vision_model = vision_bridge.validate_vision_model(vision_model, strict=True)
            if vision_api_key is not None:
                self._vision_api_key = vision_bridge.validate_vision_api_key(vision_api_key, strict=True)
            if vision_auto is not None:
                self._vision_auto = bool(vision_auto)
            if public_url is not None:
                self._public_url = public_url.strip()
            if api_token is not None:
                self._api_token = api_token
            if setup_required is not None:
                self._setup_required = bool(setup_required)
            changed_tools = (
                (self._security_profile != prev_profile)
                or (self._setup_required != prev_setup)
                or (self._allow_desktop_handoff != prev_desktop)
                or (self._builtin_memory_enabled != prev_builtin_memory)
            )
            snap = self.snapshot()
        if callable(self._on_update):
            self._on_update(snap)
        return snap, changed_tools


@dataclass
class GatewayContext:
    """Self-contained per-instance runtime state for a Task-Gateway Starlette app."""

    script_dir: Path
    home_dir: Path
    env_file: Path
    state_dir: Path
    log_dir: Path
    bin_dir: Path
    jobs_db: Path
    oauth_db: Path
    memory_db: Path
    collab_db: Path
    audit_log: Path

    bind_host: str
    bind_port: int

    runtime: RuntimeConfig
    log: logging.Logger
    audit_logger: logging.Logger
    oauth_store: Any
    notify_hub: Any
    checkpoints: Any
    procs: Any
    mcp_hub: Any
    memory: Any
    collab: Any

    max_request_body_bytes: int = MAX_REQUEST_BODY_BYTES
    max_read_lines: int = MAX_READ_LINES
    max_read_file_bytes: int = MAX_READ_FILE_BYTES
    max_image_read_bytes: int = MAX_IMAGE_READ_BYTES
    max_file_write_bytes: int = DEFAULT_MAX_FILE_WRITE_BYTES
    max_file_patch_bytes: int = MAX_FILE_PATCH_BYTES
    max_session_file_bytes: int = MAX_SESSION_FILE_BYTES
    max_shell_command_chars: int = MAX_SHELL_COMMAND_CHARS
    max_output_chars: int = MAX_OUTPUT_CHARS
    max_sync_timeout: int = MAX_SYNC_TIMEOUT
    max_job_timeout: int = MAX_JOB_TIMEOUT
    max_concurrent_jobs: int = MAX_CONCURRENT_JOBS
    max_concurrent_sync: int = MAX_CONCURRENT_SYNC
    max_queued_jobs: int = MAX_QUEUED_JOBS
    job_retention_days: int = JOB_RETENTION_DAYS
    job_max_finished_rows: int = JOB_MAX_FINISHED_ROWS

    trusted_proxy_hops: int = 1
    limit_concurrency: int = DEFAULT_LIMIT_CONCURRENCY
    protect_subdir_governance: bool = False
    allow_setup_ui: bool = False
    search_engine_pref: str = "auto"
    env_passthrough_keys: set[str] = field(default_factory=set)

    # Multi-device mesh security & state (Phase 1A/1B)
    nodes_db: Path | None = None
    edge_state_db: Path | None = None
    node_registry: Any = None
    node_broker: Any = None
    static_token_allowed_nodes: tuple[str, ...] = ("local",)
    static_token_global_write: bool = False
    static_token_wildcard_warning: bool = False
    trusted_mesh_cidrs: tuple[Any, ...] = field(
        default_factory=lambda: mesh_security.parse_trusted_mesh_cidrs(None)
    )
    node_reconnect_grace_sec: float = 20.0
    remote_mcp_hub_allowlist: frozenset[str] = field(default_factory=frozenset)
    remote_rpc_paused: bool = False

    max_batch_read_items: int = MAX_BATCH_READ_ITEMS
    max_batch_read_total_lines: int = MAX_BATCH_READ_TOTAL_LINES
    max_outline_file_bytes: int = MAX_OUTLINE_FILE_BYTES
    max_glob_results: int = MAX_GLOB_RESULTS
    max_local_http_body_bytes: int = MAX_LOCAL_HTTP_BODY_BYTES
    max_live_job_buf_bytes: int = MAX_LIVE_JOB_BUF_BYTES
    max_sync_proc_buf_bytes: int = MAX_SYNC_PROC_BUF_BYTES
    max_multi_patch_files: int = MAX_MULTI_PATCH_FILES
    max_recursive_delete_entries: int = MAX_RECURSIVE_DELETE_ENTRIES

    shutdown_event: asyncio.Event = field(default_factory=asyncio.Event)

    write_state_lock: threading.Lock = field(default_factory=threading.Lock)
    writes_paused: bool = False

    path_locks: tuple[threading.Lock, ...] = field(
        default_factory=lambda: tuple(threading.Lock() for _ in range(64))
    )
    recent_writes_lock: threading.Lock = field(default_factory=threading.Lock)
    recent_writes: collections.OrderedDict[str, tuple[str, str, float]] = field(
        default_factory=collections.OrderedDict
    )

    auth_fails: collections.OrderedDict[str, collections.deque[float]] = field(
        default_factory=collections.OrderedDict
    )
    auth_recovery_last: collections.OrderedDict[str, float] = field(
        default_factory=collections.OrderedDict
    )
    global_recovery_checks: collections.deque[float] = field(default_factory=collections.deque)
    auth_lock: threading.Lock = field(default_factory=threading.Lock)

    running_procs: dict[str, subprocess.Popen] = field(default_factory=dict)
    job_events: dict[str, threading.Event] = field(default_factory=dict)
    jobs_lock: threading.Lock = field(default_factory=threading.Lock)
    job_semaphore: threading.Semaphore = field(
        default_factory=lambda: threading.Semaphore(MAX_CONCURRENT_JOBS)
    )
    _sync_semaphore: asyncio.Semaphore | None = field(default=None, repr=False)
    _sync_semaphore_loop: Any = field(default=None, repr=False)

    ui_config_lock: threading.Lock = field(default_factory=threading.Lock)
    local_ui_csrf: str = ""
    _logger_names: tuple[str, str] = field(default=("", ""), repr=False)

    def get_workspace_root(self) -> Path:
        return self.runtime.get_workspace_root()

    def redact(self, text: str) -> str:
        cur_tok = self.runtime.get_api_token()
        cur_vkey = self.runtime.get_vision_api_key()
        extras: list[str] = []
        if cur_tok:
            extras.append(cur_tok)
        if cur_vkey and len(cur_vkey) >= 8:
            extras.append(cur_vkey)
        return cfg.redact_secrets(text, tuple(extras))

    def is_writes_paused(self) -> bool:
        with self.write_state_lock:
            return self.writes_paused

    def set_writes_paused(self, paused: bool) -> bool:
        with self.write_state_lock:
            self.writes_paused = bool(paused)
            return self.writes_paused

    @contextmanager
    def acquire_path_locks(self, paths: Sequence[Path]) -> Iterator[None]:
        """Acquire striped 64-slot path locks in ascending index order to prevent AB-BA deadlocks."""
        n_locks = len(self.path_locks)
        indices = sorted({hash(os.path.normcase(str(p))) % n_locks for p in paths})
        acquired: list[threading.Lock] = []
        try:
            for idx in indices:
                lk = self.path_locks[idx]
                lk.acquire()
                acquired.append(lk)
            yield
        finally:
            for lk in reversed(acquired):
                lk.release()

    def _display_recent_write_path(self, p: Path) -> str:
        ws = self.get_workspace_root()
        rp = p.resolve(strict=False)
        try:
            rel = rp.relative_to(ws).as_posix()
            return rel if rel else "."
        except ValueError:
            pass
        for al, root in self.runtime.get_extra_roots().items():
            try:
                rel = rp.relative_to(root.resolve(strict=False)).as_posix()
                return f"@{al}/{rel}" if rel and rel != "." else f"@{al}"
            except ValueError:
                continue
        return p.name or str(p)

    def check_and_record_recent_write(
        self,
        paths: Sequence[Path],
        principal_id: str,
        author: str,
        window_sec: float = 120.0,
    ) -> list[dict[str, Any]]:
        """Warn on recent cross-principal writes within `window_sec`, then update bounded 256-entry LRU."""
        now = time.time()
        pid = str(principal_id or "")
        auth = str(author or "")
        warnings: list[dict[str, Any]] = []
        seen_keys: set[str] = set()
        with self.recent_writes_lock:
            for p in paths:
                key = os.path.normcase(str(p))
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                prev = self.recent_writes.get(key)
                if prev is not None:
                    prev_pid, prev_author, prev_ts = prev
                    age = now - prev_ts
                    if prev_pid != pid and 0.0 <= age <= window_sec:
                        warnings.append(
                            {
                                "path": self._display_recent_write_path(p) if isinstance(p, Path) else str(p),
                                "last_author": prev_author,
                                "last_principal_id": prev_pid,
                                "seconds_ago": round(age, 1),
                            }
                        )
                self.recent_writes[key] = (pid, auth, now)
                self.recent_writes.move_to_end(key)
            while len(self.recent_writes) > 256:
                self.recent_writes.popitem(last=False)
        return warnings

    def get_sync_semaphore(self) -> asyncio.Semaphore:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if self._sync_semaphore is None or (loop is not None and self._sync_semaphore_loop is not loop):
            self._sync_semaphore = asyncio.Semaphore(self.max_concurrent_sync)
            self._sync_semaphore_loop = loop
        return self._sync_semaphore

    def flush_and_close_log_handles(self) -> None:
        """Close underlying log file streams (releasing OS locks on Windows; handlers re-open on next write)."""
        for logger in (self.log, self.audit_logger):
            for handler in list(logger.handlers):
                try:
                    handler.flush()
                    handler.close()
                except Exception:
                    pass

    def close_loggers(self) -> None:
        """Close and detach per-context logging handlers and release logger registry entries."""
        for logger in (self.log, self.audit_logger):
            for handler in list(logger.handlers):
                try:
                    handler.flush()
                    handler.close()
                except Exception:
                    pass
                try:
                    logger.removeHandler(handler)
                except Exception:
                    pass
        for name in self._logger_names:
            if name:
                logging.Logger.manager.loggerDict.pop(name, None)


def _make_setting_reader(
    *,
    explicit_home: bool,
    env_file_map: dict[str, str],
    env_overrides: dict[str, str] | None,
) -> Callable[[str, str], str]:
    overrides = {str(k): str(v) for k, v in (env_overrides or {}).items()}

    def _get(key: str, default: str = "") -> str:
        if key in overrides:
            return overrides[key].strip()
        if explicit_home:
            fv = env_file_map.get(key)
            if fv is not None and fv.strip() != "":
                return fv.strip()
            ev = os.environ.get(key)
            if ev is not None and ev.strip() != "":
                return ev.strip()
            return default
        ev = os.environ.get(key)
        if ev is not None and ev.strip() != "":
            return ev.strip()
        fv = env_file_map.get(key)
        if fv is not None and fv.strip() != "":
            return fv.strip()
        return default

    return _get


def _resolve_context_security_profile(
    *,
    explicit_home: bool,
    env_file_map: dict[str, str],
    env_overrides: dict[str, str] | None,
) -> tuple[str, bool, bool]:
    if env_overrides:
        ov_res = cfg._resolve_profile_tier({str(k): str(v) for k, v in env_overrides.items()})
        if ov_res is not None:
            return ov_res
    if explicit_home:
        file_res = cfg._resolve_profile_tier(env_file_map)
        if file_res is not None:
            return file_res
        proc_tier = {
            "TASK_GATEWAY_SECURITY_PROFILE": os.environ.get("TASK_GATEWAY_SECURITY_PROFILE", ""),
            "TASK_GATEWAY_READ_ONLY": os.environ.get("TASK_GATEWAY_READ_ONLY", ""),
            "TASK_GATEWAY_ALLOW_SHELL": os.environ.get("TASK_GATEWAY_ALLOW_SHELL", ""),
        }
        proc_res = cfg._resolve_profile_tier(proc_tier)
        if proc_res is not None:
            return proc_res
        return "power", True, False
    return cfg.get_security_profile(env_map=env_file_map)


def _create_isolated_loggers(log_dir: Path, audit_log: Path) -> tuple[logging.Logger, logging.Logger, tuple[str, str]]:
    ctx_tag = secrets.token_hex(6)
    main_name = f"task-gateway.{ctx_tag}"
    audit_name = f"task-gateway-audit.{ctx_tag}"

    main_log = logging.getLogger(main_name)
    main_log.setLevel(logging.INFO)
    main_log.propagate = False
    fh = RotatingFileHandler(
        log_dir / "task_gateway.log",
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
        delay=True,
    )
    fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
    main_log.addHandler(fh)

    audit_log_inst = logging.getLogger(audit_name)
    audit_log_inst.setLevel(logging.INFO)
    audit_log_inst.propagate = False
    afh = RotatingFileHandler(
        audit_log,
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
        delay=True,
    )
    afh.setFormatter(logging.Formatter("%(message)s"))
    audit_log_inst.addHandler(afh)

    return main_log, audit_log_inst, (main_name, audit_name)


def init_context(
    home_dir: Path | str | None = None,
    *,
    env_overrides: dict[str, str] | None = None,
    on_runtime_update: Callable[[dict[str, Any]], None] | None = None,
) -> GatewayContext:
    """Instantiate a completely isolated GatewayContext bound to `home_dir`."""
    # Deferred sibling imports to keep module import graph strictly acyclic.
    from . import collab_store
    from . import exec_policy
    from . import file_ops
    from . import jobs_store
    from . import memory_store
    from . import node_registry
    from . import node_router

    explicit_home = home_dir is not None
    resolved_home = (
        Path(home_dir).expanduser().resolve()
        if explicit_home
        else cfg.resolve_home()
    )
    if env_overrides and env_overrides.get("LAGK_ENV_FILE", "").strip():
        env_file = Path(env_overrides["LAGK_ENV_FILE"]).expanduser().resolve()
    elif explicit_home:
        env_file = resolved_home / "gateway.env"
    else:
        env_file = cfg.resolve_env_file(resolved_home)

    state_dir = resolved_home / "state"
    log_dir = resolved_home / "logs"
    bin_dir = resolved_home / "bin"
    jobs_db = state_dir / "task_jobs.db"
    oauth_db = state_dir / "oauth.db"
    memory_db = state_dir / "memory.db"
    collab_db = state_dir / "collab.db"
    nodes_db = state_dir / "nodes.db"
    edge_state_db = state_dir / "edge_state.db"
    audit_log = log_dir / "task_gateway_audit.jsonl"

    state_dir.mkdir(parents=True, exist_ok=True)
    log_dir.mkdir(parents=True, exist_ok=True)

    env_file_map = cfg.parse_env_file(env_file)
    get_setting = _make_setting_reader(
        explicit_home=explicit_home,
        env_file_map=env_file_map,
        env_overrides=env_overrides,
    )

    def _get_int(key: str, default: int, lo: int, hi: int) -> int:
        try:
            val = int(get_setting(key, str(default)))
            return max(lo, min(hi, val))
        except ValueError:
            return default

    def _get_bool(key: str, default: bool = False) -> bool:
        raw = get_setting(key, "1" if default else "").strip().lower()
        return raw in ("1", "true", "yes", "on")

    try:
        raw_port = int(get_setting("TASK_GATEWAY_PORT", "8787"))
        bind_port = raw_port if 1024 <= raw_port <= 65535 else 8787
    except ValueError:
        bind_port = 8787

    max_file_write_bytes = _get_int(
        "TASK_GATEWAY_MAX_WRITE_BYTES",
        DEFAULT_MAX_FILE_WRITE_BYTES,
        1024,
        4 * 1024 * 1024,
    )
    trusted_proxy_hops = _get_int("TASK_GATEWAY_TRUSTED_PROXY_HOPS", 1, 0, 10)
    sse_max_global = _get_int(
        "TASK_GATEWAY_SSE_MAX_GLOBAL",
        mcp_server.SSE_MAX_GLOBAL_STREAMS,
        4,
        256,
    )
    sse_max_per_session = _get_int(
        "TASK_GATEWAY_SSE_MAX_PER_SESSION",
        mcp_server.SSE_MAX_SESSION_STREAMS,
        1,
        32,
    )
    limit_concurrency = _get_int(
        "TASK_GATEWAY_LIMIT_CONCURRENCY",
        DEFAULT_LIMIT_CONCURRENCY,
        64,
        1024,
    )
    protect_subdir_governance = _get_bool("TASK_GATEWAY_PROTECT_SUBDIR_GOVERNANCE", False)
    allow_setup_ui = _get_bool("TASK_GATEWAY_ALLOW_SETUP_UI", False)

    search_engine_pref = get_setting("TASK_GATEWAY_SEARCH_ENGINE", "auto").strip().lower()
    if search_engine_pref not in ("auto", "rg", "python"):
        search_engine_pref = "auto"

    tok = get_setting("TASK_GATEWAY_TOKEN", "")
    ok_tok, reason = cfg.validate_gateway_token(tok)
    if ok_tok:
        init_token = tok
        init_setup_required = allow_setup_ui and _get_bool("TASK_GATEWAY_SETUP_REQUIRED", False)
    elif allow_setup_ui and not tok.strip():
        init_token = ""
        init_setup_required = True
    else:
        raise RuntimeError(f"{reason} (checked {env_file})")

    init_profile, init_allow_shell, init_read_only = _resolve_context_security_profile(
        explicit_home=explicit_home,
        env_file_map=env_file_map,
        env_overrides=env_overrides,
    )
    init_allow_broad_roots = _get_bool("TASK_GATEWAY_ALLOW_BROAD_ROOTS", False)
    init_allow_desktop_handoff = _get_bool("TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF", False)
    init_allow_clipboard_read = _get_bool("TASK_GATEWAY_ALLOW_CLIPBOARD_READ", False)
    raw_builtin_memory = get_setting("TASK_GATEWAY_BUILTIN_MEMORY", "1").strip().lower()
    init_builtin_memory_enabled = raw_builtin_memory not in ("0", "false", "off", "no")
    init_vision_provider = vision_bridge.normalize_vision_provider(get_setting("TASK_GATEWAY_VISION_PROVIDER", "off"))
    init_vision_base_url = vision_bridge.validate_vision_base_url(get_setting("TASK_GATEWAY_VISION_BASE_URL", ""))
    init_vision_model = vision_bridge.validate_vision_model(get_setting("TASK_GATEWAY_VISION_MODEL", ""))
    init_vision_api_key = vision_bridge.validate_vision_api_key(get_setting("TASK_GATEWAY_VISION_API_KEY", ""))
    raw_vision_auto = get_setting("TASK_GATEWAY_VISION_AUTO", "1").strip().lower()
    init_vision_auto = raw_vision_auto not in ("0", "false", "off", "no")

    ws_raw = get_setting("TASK_GATEWAY_WORKSPACE_ROOT", "") or get_setting("LSM_WORKSPACE_ROOT", "")
    init_workspace = Path(ws_raw).expanduser().resolve() if ws_raw else Path.cwd().resolve()

    raw_extra_mounts = get_setting("TASK_GATEWAY_EXTRA_ROOTS", "")
    init_extra_mounts = cfg.parse_extra_mounts(
        raw_extra_mounts,
        forbidden_dirs=(resolved_home,),
        allow_broad_roots=init_allow_broad_roots,
    )
    init_public_url = get_setting("TASK_GATEWAY_PUBLIC_URL", "").strip()
    env_passthrough_keys = exec_policy.parse_env_passthrough_raw(
        get_setting("TASK_GATEWAY_ENV_PASSTHROUGH", "")
    )

    runtime = RuntimeConfig(
        workspace_root=init_workspace,
        extra_mounts=init_extra_mounts,
        security_profile=init_profile,
        allow_shell=init_allow_shell,
        read_only=init_read_only,
        allow_broad_roots=init_allow_broad_roots,
        allow_desktop_handoff=init_allow_desktop_handoff,
        allow_clipboard_read=init_allow_clipboard_read,
        builtin_memory_enabled=init_builtin_memory_enabled,
        vision_provider=init_vision_provider,
        vision_base_url=init_vision_base_url,
        vision_model=init_vision_model,
        vision_api_key=init_vision_api_key,
        vision_auto=init_vision_auto,
        public_url=init_public_url,
        setup_required=init_setup_required,
        api_token=init_token,
        on_update=on_runtime_update,
    )

    main_log, audit_log_inst, logger_names = _create_isolated_loggers(log_dir, audit_log)
    oauth_store = mcp_server.OAuthStore(oauth_db, runtime.get_api_token())
    notify_hub = mcp_server.MCPNotificationHub(max_global=sse_max_global, max_per_session=sse_max_per_session)

    raw_static_allowed = get_setting("TASK_GATEWAY_ALLOWED_NODES", "")
    static_token_allowed_nodes = mesh_security.parse_allowed_nodes_value(
        raw_static_allowed,
        default_local=True,
    )
    static_token_global_write = _get_bool("TASK_GATEWAY_GLOBAL_WRITE", False)
    static_token_wildcard_warning = "*" in static_token_allowed_nodes
    if static_token_wildcard_warning:
        main_log.warning(
            "SECURITY WARNING: TASK_GATEWAY_ALLOWED_NODES includes '*' — static TASK_GATEWAY_TOKEN can access ALL nodes."
        )
    raw_mesh_cidrs = get_setting("GEMBRIDGE_TRUSTED_MESH_CIDRS", "")
    trusted_mesh_cidrs = mesh_security.parse_trusted_mesh_cidrs(raw_mesh_cidrs or None)
    try:
        node_reconnect_grace_sec = max(
            0.0,
            min(300.0, float(get_setting("GEMBRIDGE_NODE_RECONNECT_GRACE_SEC", "20"))),
        )
    except ValueError:
        node_reconnect_grace_sec = 20.0
    raw_remote_hub_allow = get_setting("GEMBRIDGE_REMOTE_MCP_HUB_ALLOWLIST", "")
    remote_mcp_hub_allowlist = frozenset(
        item.strip().lower() for item in raw_remote_hub_allow.replace(";", ",").split(",") if item.strip()
    )

    ctx = GatewayContext(
        script_dir=SCRIPT_DIR,
        home_dir=resolved_home,
        env_file=env_file,
        state_dir=state_dir,
        log_dir=log_dir,
        bin_dir=bin_dir,
        jobs_db=jobs_db,
        oauth_db=oauth_db,
        memory_db=memory_db,
        collab_db=collab_db,
        audit_log=audit_log,
        bind_host=BIND_HOST,
        bind_port=bind_port,
        runtime=runtime,
        log=main_log,
        audit_logger=audit_log_inst,
        oauth_store=oauth_store,
        notify_hub=notify_hub,
        checkpoints=None,
        procs=None,
        mcp_hub=None,
        memory=None,
        collab=None,
        max_file_write_bytes=max_file_write_bytes,
        trusted_proxy_hops=trusted_proxy_hops,
        limit_concurrency=limit_concurrency,
        protect_subdir_governance=protect_subdir_governance,
        allow_setup_ui=allow_setup_ui,
        search_engine_pref=search_engine_pref,
        env_passthrough_keys=env_passthrough_keys,
        nodes_db=nodes_db,
        edge_state_db=edge_state_db,
        static_token_allowed_nodes=static_token_allowed_nodes,
        static_token_global_write=static_token_global_write,
        static_token_wildcard_warning=static_token_wildcard_warning,
        trusted_mesh_cidrs=trusted_mesh_cidrs,
        node_reconnect_grace_sec=node_reconnect_grace_sec,
        remote_mcp_hub_allowlist=remote_mcp_hub_allowlist,
        _logger_names=logger_names,
    )

    ctx.checkpoints = runtime_extras.CheckpointStore(
        ctx.state_dir,
        redact_fn=ctx.redact,
        path_validator=lambda target: file_ops._checkpoint_path_validator(ctx, target),
        sensitive_filter=lambda target: file_ops._checkpoint_sensitive_filter(ctx, target),
    )
    ctx.procs = runtime_extras.PersistentProcessManager(
        max_procs=5,
        kill_tree_fn=exec_policy._kill_proc_tree,
        env_fn=lambda base_root=None: exec_policy._safe_subprocess_env(
            ctx, for_internal_tool=False, base_root=base_root
        ),
        redact_fn=ctx.redact,
        clean_fn=code_tools.clean_terminal_output,
    )
    ctx.mcp_hub = mcp_hub.McpHub(
        ctx.home_dir,
        workspace_root=ctx.get_workspace_root,
        safe_env_fn=lambda: exec_policy._safe_subprocess_env(ctx, for_internal_tool=False),
        redact_fn=ctx.redact,
        kill_tree_fn=exec_policy._kill_proc_tree,
        on_tools_changed=ctx.notify_hub.notify_tools_changed,
    )

    def _extra_secrets_fn() -> list[str]:
        cur_tok = ctx.runtime.get_api_token()
        return [cur_tok] if cur_tok else []

    ctx.memory = memory_store.MemoryStore(
        memory_db,
        redact_fn=ctx.redact,
        extra_secrets_fn=_extra_secrets_fn,
    )
    ctx.collab = collab_store.CollabStore(
        collab_db,
        redact_fn=ctx.redact,
        extra_secrets_fn=_extra_secrets_fn,
    )
    ctx.node_registry = node_registry.NodeRegistry(nodes_db)
    ctx.node_broker = node_router.NodeBroker(
        ctx.node_registry,
        trusted_mesh_cidrs=ctx.trusted_mesh_cidrs,
        reconnect_grace_sec=ctx.node_reconnect_grace_sec,
    )

    jobs_store._init_jobs_db(ctx)
    return ctx
