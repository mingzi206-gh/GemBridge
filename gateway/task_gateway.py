#!/usr/bin/env python3
"""
Hardened Local Task REST Gateway (127.0.0.1:8787) for Tailscale Funnel + Cloud Agents.

Factory entry point & backward-compatible facade:
- Zero import-time side effects: `create_app(home_dir=..., env_overrides=...)` instantiates
  a completely isolated `GatewayContext` + `Starlette` ASGI app (`app.state.ctx = ctx`).
- Module-level `app` and legacy globals are lazily initialized via PEP 562 `__getattr__`
  for `uvicorn gateway.task_gateway:app` and direct `main()` callers.

Security & UX guarantees:
- Binds strictly to 127.0.0.1:<TASK_GATEWAY_PORT> (never 0.0.0.0).
- Every /v1/* and /jobs* endpoint (and /health when Authorization is supplied) requires
  Authorization: Bearer <TASK_GATEWAY_TOKEN> (strong non-placeholder token gate,
  constant-time compare, rightmost XFF validation, bounded 1024-key LRU rate limiter
  with zero-lockout 1/2s throttled valid-token recovery).
- Workspace guardrails under TASK_GATEWAY_WORKSPACE_ROOT: rejects NUL bytes, trailing
  dots/spaces, NTFS ADS colons, pre-resolve symlinks/junctions, hardlinks (st_nlink > 1),
  .git internals, sensitive filenames/paths, and root governance files.
- Structured allowlisted tools with subcommand/flag hardening, OS+toolchain env allowlist,
  safe PATH-only binary resolution, split sync/async concurrency pools with process-tree
  termination, streaming body/file limits, state-tracked secret redaction, and actionable hints.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import functools
import importlib
from pathlib import Path
import sys
import threading
from typing import Any

# Support direct script invocation (`python gateway/task_gateway.py`) as a real `gateway`
# package member without bare `sys.path.insert(0, str(SCRIPT_DIR))` module duplication.
if __package__ in (None, ""):
    _repo_root = str(Path(__file__).resolve().parent.parent)
    if _repo_root not in sys.path:
        sys.path.insert(0, _repo_root)
    importlib.import_module("gateway")
    __package__ = "gateway"

from starlette.applications import Starlette
from starlette.middleware import Middleware

from . import config as cfg
from . import exec_policy
from . import file_ops
from . import jobs_store
from . import mcp_server
from . import node_router
from . import rest_routes
from . import security
from . import ui_bridge
from .context import (
    AUTH_GLOBAL_RECOVERY_MAX_PER_SEC,
    AUTH_MAX_FAILS,
    AUTH_MAX_TRACKED_IPS,
    AUTH_RECOVERY_COOLDOWN_S,
    AUTH_WINDOW_S,
    BIND_HOST,
    DEFAULT_MAX_FILE_WRITE_BYTES,
    JOB_MAX_FINISHED_ROWS,
    JOB_RETENTION_DAYS,
    MAX_BATCH_READ_ITEMS,
    MAX_BATCH_READ_TOTAL_LINES,
    MAX_CONCURRENT_JOBS,
    MAX_CONCURRENT_SYNC,
    MAX_FILE_PATCH_BYTES,
    MAX_GLOB_RESULTS,
    MAX_IMAGE_READ_BYTES,
    MAX_JOB_TIMEOUT,
    MAX_LIVE_JOB_BUF_BYTES,
    MAX_LOCAL_HTTP_BODY_BYTES,
    MAX_MULTI_PATCH_FILES,
    MAX_OUTLINE_FILE_BYTES,
    MAX_OUTPUT_CHARS,
    MAX_PY_SEARCH_FILE_BYTES,
    MAX_PY_SEARCH_FILES,
    MAX_PY_SEARCH_LINE_CHARS,
    MAX_PY_SEARCH_PREVIEW_CHARS,
    MAX_PY_SEARCH_TIMEOUT_S,
    MAX_QUEUED_JOBS,
    MAX_READ_FILE_BYTES,
    MAX_READ_LINES,
    MAX_RECURSIVE_DELETE_ENTRIES,
    MAX_REQUEST_BODY_BYTES,
    MAX_SESSION_FILE_BYTES,
    MAX_SHELL_COMMAND_CHARS,
    MAX_SYNC_PROC_BUF_BYTES,
    MAX_SYNC_TIMEOUT,
    PY_SEARCH_SKIP_DIRS,
    SCRIPT_DIR,
    GatewayContext,
    RuntimeConfig,
    init_context,
)
from .exec_policy import (
    ALLOWED_ENV_KEYS,
    GIT_ALLOWED_SUBCOMMANDS,
    GIT_FORBIDDEN_LONG_FLAGS,
    GIT_PROTECTED_PUSH_BRANCHES,
    GIT_SENSITIVE_ADD_EXCLUDES,
    GIT_VALUE_SKIP_BY_SUBCMD,
    NEVER_PASSTHROUGH_PREFIXES,
    NPM_BUN_ALLOWED_SCRIPTS,
    PROXY_ENV_KEYS,
    SECRET_ENV_SUBSTRINGS,
    _append_bounded_bytes,
    _decode_bytes,
    _is_git_ref_protected_branch,
    _is_pure_sleep_command,
    _is_tool_call_readonly,
    _kill_proc_tree,
    _run_sync_proc,
    _truncate,
)
from .file_ops import (
    _PatchPlanError,
    _atomic_write_bytes,
    _decode_file_preserving_meta,
    _detect_image_mime,
    _parse_image_dimensions,
    _detect_shell_dialect_for_bin,
    _encode_file_preserving_meta,
    _expand_simple_braces,
    _extract_rg_match_path,
    _infer_service_from_process,
    _matches_search_glob,
    _stream_read_file_slice,
    _win_pid_to_image_map,
)
from .rest_routes import build_rest_routes
from .security import (
    ALWAYS_WRITE_PROTECTED_ROOT_FILES,
    DENIED_DIR_NAMES,
    DENIED_NAME_GLOBS,
    DENIED_REL_SUBPATHS,
    SAFE_SOURCE_CODE_EXTS,
    SECRET_CONFIG_EXTS,
    SECRET_CONFIG_GLOBS,
    STANDARD_WRITE_PROTECTED_ROOT_FILES,
    SUBDIR_GOVERNANCE_NAMES,
    SUBDIR_GOVERNANCE_SUBPATHS,
    WRITE_PROTECTED_ROOT_FILES,
    BodyTooLargeError,
    GatewayPermissionError,
    _SetupGateMiddleware,
    _extract_bearer_token,
    _is_link_or_junction,
    _is_os_protected_system_path,
    _normalize_ip,
    _read_json_body,
    _validate_raw_path_hygiene,
)
from .ui_bridge import _extract_local_ui_csrf, build_ui_bridge

_DEFAULT_LOCK = threading.Lock()
_DEFAULT_APP: Starlette | None = None
_DEFAULT_CTX: GatewayContext | None = None
_DEFAULT_HANDLERS: dict[str, Any] = {}


def create_app(
    home_dir: Path | str | None = None,
    *,
    env_overrides: dict[str, str] | None = None,
) -> Starlette:
    """
    Create a self-contained Task-Gateway Starlette ASGI application bound to an isolated
    `GatewayContext` (attached at `app.state.ctx`). Safe to call multiple times in-process.
    """
    ctx = init_context(home_dir=home_dir, env_overrides=env_overrides)
    rest_routes_list, mcp_handlers = build_rest_routes(ctx)
    ui_routes_list = build_ui_bridge(ctx)
    hub_node_routes = node_router.build_hub_node_routes(ctx)

    mcp_oauth_routes = mcp_server.build_mcp_and_oauth_routes(
        oauth_store=ctx.oauth_store,
        workspace_root=ctx.runtime.get_workspace_root(),
        public_url_configured=ctx.runtime.get_public_url(),
        bind_port=ctx.bind_port,
        trusted_proxy_hops=ctx.trusted_proxy_hops,
        api_token=ctx.runtime.get_api_token,
        check_auth=functools.partial(security._check_auth, ctx),
        check_auth_async=functools.partial(security._check_auth_async, ctx),
        record_auth_failure=functools.partial(security._record_auth_failure, ctx),
        is_ip_rate_limited=functools.partial(security._is_ip_rate_limited, ctx),
        client_ip=functools.partial(security._client_ip, ctx),
        audit_event=functools.partial(security.audit_event, ctx),
        max_body_bytes=ctx.max_request_body_bytes,
        allow_shell=ctx.runtime.is_allow_shell(),
        read_only=ctx.runtime.is_read_only(),
        get_runtime_state=functools.partial(ui_bridge._get_mcp_runtime_state, ctx),
        get_capability_state=functools.partial(ui_bridge._get_mcp_capability_state, ctx),
        mcp_hub=ctx.mcp_hub,
        shutdown_event=ctx.shutdown_event,
        notification_hub=ctx.notify_hub,
        handlers=mcp_handlers,
        node_registry=ctx.node_registry,
        node_broker=ctx.node_broker,
    )

    @asynccontextmanager
    async def _lifespan(_app: Starlette):
        ctx.shutdown_event.clear()
        bind_loop = getattr(ctx.mcp_hub, "bind_loop", None)
        if callable(bind_loop):
            bind_loop(asyncio.get_running_loop())
        if ctx.node_registry is not None:
            if ctx.node_registry.has_registered_remote_nodes():
                node_router.assert_single_worker_hub()
            ctx.node_registry.start_background_flush()
        start_prewarm_fn = getattr(ctx.mcp_hub, "start_background_prewarm", None)
        prewarm_task = start_prewarm_fn() if callable(start_prewarm_fn) else None
        try:
            yield
        finally:
            ctx.shutdown_event.set()
            if prewarm_task is not None and not prewarm_task.done():
                prewarm_task.cancel()
                try:
                    await prewarm_task
                except (asyncio.CancelledError, Exception):
                    pass
            ctx.notify_hub.close_all()
            if ctx.node_broker is not None:
                await ctx.node_broker.close()
            if ctx.node_registry is not None:
                await asyncio.to_thread(ctx.node_registry.close)
            await asyncio.to_thread(ctx.procs.close_all)
            await ctx.mcp_hub.close_all()
            with ctx.jobs_lock:
                running_jobs = list(ctx.running_procs.values())
                ctx.running_procs.clear()
            for p in running_jobs:
                if p.poll() is None:
                    await asyncio.to_thread(exec_policy._kill_proc_tree, p.pid)
            if ctx.memory is not None:
                await asyncio.to_thread(ctx.memory.close)
            if ctx.collab is not None:
                await asyncio.to_thread(ctx.collab.close)
            ctx.flush_and_close_log_handles()

    routes = [*rest_routes_list, *mcp_oauth_routes, *ui_routes_list, *hub_node_routes]
    starlette_app = Starlette(
        debug=False,
        routes=routes,
        lifespan=_lifespan,
        middleware=[Middleware(_SetupGateMiddleware, ctx=ctx)],
    )
    starlette_app.state.ctx = ctx
    starlette_app.state.mcp_handlers = mcp_handlers
    return starlette_app


def _get_default_app() -> Starlette:
    global _DEFAULT_APP, _DEFAULT_CTX, _DEFAULT_HANDLERS
    with _DEFAULT_LOCK:
        if _DEFAULT_APP is None:
            _DEFAULT_APP = create_app()
            _DEFAULT_CTX = _DEFAULT_APP.state.ctx
            _DEFAULT_HANDLERS = {
                r.endpoint.__name__: r.endpoint
                for r in _DEFAULT_APP.routes
                if hasattr(r, "endpoint") and getattr(r.endpoint, "__name__", "").startswith("handle_")
            }
        return _DEFAULT_APP


def _get_default_ctx() -> GatewayContext:
    _get_default_app()
    assert _DEFAULT_CTX is not None
    return _DEFAULT_CTX


def get_workspace_root(ctx: GatewayContext | None = None) -> Path:
    return (ctx or _get_default_ctx()).get_workspace_root()


def redact(text: str, ctx: GatewayContext | None = None) -> str:
    if ctx is not None:
        return ctx.redact(text)
    if _DEFAULT_CTX is not None:
        return _DEFAULT_CTX.redact(text)
    return cfg.redact_secrets(text)


def audit_event(
    client_ip: str,
    method: str,
    path: str,
    status: int,
    detail: dict[str, Any] | None = None,
    *,
    ctx: GatewayContext | None = None,
) -> None:
    security.audit_event(ctx or _get_default_ctx(), client_ip, method, path, status, detail)


def resolve_workspace_path_with_root(
    raw_path: str,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
    ctx: GatewayContext | None = None,
) -> tuple[Path, str, Path, str]:
    return security.resolve_workspace_path_with_root(
        ctx or _get_default_ctx(),
        raw_path,
        for_write=for_write,
        must_exist=must_exist,
        reject_links=reject_links,
    )


def resolve_workspace_path(
    raw_path: str,
    *,
    for_write: bool = False,
    must_exist: bool = False,
    reject_links: bool = False,
    ctx: GatewayContext | None = None,
) -> tuple[Path, str]:
    return security.resolve_workspace_path(
        ctx or _get_default_ctx(),
        raw_path,
        for_write=for_write,
        must_exist=must_exist,
        reject_links=reject_links,
    )


_LAZY_CTX_ATTRS: dict[str, str] = {
    "HOME_DIR": "home_dir",
    "ENV_FILE": "env_file",
    "STATE_DIR": "state_dir",
    "LOG_DIR": "log_dir",
    "BIN_DIR": "bin_dir",
    "JOBS_DB": "jobs_db",
    "OAUTH_DB": "oauth_db",
    "MEMORY_DB": "memory_db",
    "COLLAB_DB": "collab_db",
    "AUDIT_LOG": "audit_log",
    "BIND_PORT": "bind_port",
    "RUNTIME": "runtime",
    "OAUTH_STORE": "oauth_store",
    "NOTIFY_HUB": "notify_hub",
    "CHECKPOINTS": "checkpoints",
    "PROCS": "procs",
    "MCP_HUB": "mcp_hub",
    "MEMORY": "memory",
    "COLLAB": "collab",
    "SHUTDOWN_EVENT": "shutdown_event",
    "MAX_FILE_WRITE_BYTES": "max_file_write_bytes",
    "TRUSTED_PROXY_HOPS": "trusted_proxy_hops",
    "PROTECT_SUBDIR_GOVERNANCE": "protect_subdir_governance",
    "ALLOW_SETUP_UI": "allow_setup_ui",
    "SEARCH_ENGINE_PREF": "search_engine_pref",
    "ENV_PASSTHROUGH_KEYS": "env_passthrough_keys",
    "log": "log",
}


def __getattr__(name: str) -> Any:
    if name == "app":
        return _get_default_app()
    if name in _LAZY_CTX_ATTRS:
        return getattr(_get_default_ctx(), _LAZY_CTX_ATTRS[name])
    if name == "WORKSPACE_ROOT":
        return _get_default_ctx().runtime.get_workspace_root()
    if name == "EXTRA_ROOTS":
        return _get_default_ctx().runtime.get_extra_roots()
    if name == "PUBLIC_URL_CONFIGURED":
        return _get_default_ctx().runtime.get_public_url()
    if name == "READ_ONLY":
        return _get_default_ctx().runtime.is_read_only()
    if name == "ALLOW_SHELL":
        return _get_default_ctx().runtime.is_allow_shell()
    if name == "API_TOKEN":
        return _get_default_ctx().runtime.get_api_token()
    if name.startswith("handle_"):
        _get_default_app()
        if name in _DEFAULT_HANDLERS:
            return _DEFAULT_HANDLERS[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def main() -> None:
    import uvicorn

    default_app = _get_default_app()
    ctx: GatewayContext = default_app.state.ctx
    ctx.log.info(
        "Starting Task Gateway on http://%s:%d (workspace=%s, profile=%s, setup_required=%s)",
        ctx.bind_host,
        ctx.bind_port,
        ctx.runtime.get_workspace_root(),
        ctx.runtime.get_security_profile(),
        ctx.runtime.is_setup_required(),
    )
    uvicorn.run(
        default_app,
        host=ctx.bind_host,
        port=ctx.bind_port,
        log_level="warning",
        access_log=False,
        limit_concurrency=ctx.limit_concurrency,
        timeout_keep_alive=30,
        timeout_graceful_shutdown=5,
    )


if __name__ == "__main__":
    main()
