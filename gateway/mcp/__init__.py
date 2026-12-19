"""Per-app MCPServerRuntime container and MCP + OAuth Starlette route builder."""

from __future__ import annotations

import asyncio
import collections
from pathlib import Path
import threading
import time
from typing import TYPE_CHECKING, Any, Awaitable, Callable

if TYPE_CHECKING:
    import concurrent.futures

from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from ..oauth_server import (
    PROFILE_RANK,
    RESERVED_ALIASES,
    OAuthStore,
    _preflight_handler,
    build_oauth_routes,
    run_in_control_executor,
)
from .schemas import list_effective_tool_names, normalize_disabled_toolsets
from .transport import (
    MAX_ISSUED_SESSIONS,
    MAX_SESSION_CLIENT_NAMES,
    MCPNotificationHub,
    _SAFE_CLIENT_HDR_RE,
    _SAFE_SESSION_ID_RE,
    _SERVER_ISSUED_SESSION_ID_RE,
    extract_token_fp,
    handle_mcp_delete as _handle_mcp_delete,
    handle_mcp_get as _handle_mcp_get,
    handle_mcp_post as _handle_mcp_post,
)


class MCPServerRuntime:
    """Isolated per-app runtime state for a single MCP Streamable HTTP server instance."""

    def __init__(
        self,
        *,
        oauth_store: OAuthStore,
        workspace_root: Path,
        public_url_configured: str,
        bind_port: int,
        trusted_proxy_hops: int,
        api_token: str | Callable[[], str],
        check_auth: Callable[[Request], tuple[bool, JSONResponse | None]],
        check_auth_async: Callable[[Request], Awaitable[tuple[bool, JSONResponse | None]]] | None = None,
        record_auth_failure: Callable[[str], None],
        is_ip_rate_limited: Callable[[str], bool],
        client_ip: Callable[[Request], str],
        audit_event: Callable[[str, str, str, int, dict[str, Any] | None], None],
        max_body_bytes: int,
        handlers: dict[str, Callable[[Request], Awaitable[Response]]],
        allowed_tools: tuple[str, ...] | None = None,
        allow_shell: bool = False,
        read_only: bool = False,
        get_runtime_state: Callable[[], dict[str, Any]] | None = None,
        get_capability_state: Callable[[], dict[str, Any]] | None = None,
        mcp_hub: Any | None = None,
        instance_id: str = "",
        shutdown_event: asyncio.Event | None = None,
        notification_hub: MCPNotificationHub | None = None,
        on_tool_result: Callable[..., None] | None = None,
        on_session_end: Callable[[str | None, str], None] | None = None,
        on_principal_revoke: Callable[[str | None], None] | None = None,
        control_executor: concurrent.futures.Executor | None = None,
    ) -> None:
        self.oauth_store = oauth_store
        self.notify_hub = notification_hub or MCPNotificationHub()
        self.workspace_root = workspace_root
        self.public_url_configured = public_url_configured
        self.bind_port = bind_port
        self.trusted_proxy_hops = trusted_proxy_hops
        self.api_token = api_token
        self.check_auth = check_auth
        self.check_auth_async = check_auth_async
        self.record_auth_failure = record_auth_failure
        self.is_ip_rate_limited = is_ip_rate_limited
        self.client_ip = client_ip
        self.audit_event = audit_event
        self.max_body_bytes = max_body_bytes
        self.handlers = handlers
        self.allowed_tools = allowed_tools
        self.allow_shell = allow_shell
        self.read_only = read_only
        self.get_runtime_state = get_runtime_state
        self.get_capability_state = get_capability_state
        self.mcp_hub = mcp_hub
        self.instance_id = str(instance_id or "").strip()
        self.shutdown_event = shutdown_event
        self.on_tool_result = on_tool_result
        self.on_session_end = on_session_end
        self.on_principal_revoke = on_principal_revoke
        self._control_executor = control_executor

        self._issued_sessions_lock = threading.Lock()
        self._issued_sessions: collections.OrderedDict[str, float] = collections.OrderedDict()
        self._tools_cache_lock = threading.Lock()
        self._tools_list_cache: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
        self._schema_saved_cache_lock = threading.Lock()
        self._schema_saved_cache: dict[tuple[Any, ...], int] = {}
        self._write_sems_lock = threading.Lock()
        self._write_sems: collections.OrderedDict[tuple[str, str], tuple[int, asyncio.Semaphore, Any]] = collections.OrderedDict()
        self._session_clients_lock = threading.Lock()
        self._session_clients: collections.OrderedDict[tuple[str, str], str] = collections.OrderedDict()
        self._session_client_info: collections.OrderedDict[tuple[str, str], str] = collections.OrderedDict()
        self._unauth_audit_lock = threading.Lock()
        self._unauth_audit_last: dict[str, float] = {}
        self._unauth_delete_rate_lock = threading.Lock()
        self._unauth_delete_hits: dict[str, collections.deque[float]] = {}
        self._unauth_delete_audit_lock = threading.Lock()
        self._unauth_delete_audit_last: dict[str, float] = {}

    def on_hub_tools_changed(self) -> int:
        with self._tools_cache_lock:
            self._tools_list_cache.clear()
        return self.notify_hub.notify_tools_changed()

    def get_write_semaphore(self, scope_key: str, lane: str, limit: int) -> asyncio.Semaphore:
        """Return a per-(session, lane) bounded asyncio.Semaphore with safe idle-only LRU pruning."""
        safe_limit = max(1, min(16, int(limit)))
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        key = (str(scope_key or "default"), str(lane or "fs"))
        with self._write_sems_lock:
            hit = self._write_sems.get(key)
            if hit is not None and hit[0] == safe_limit and hit[2] is loop:
                self._write_sems.move_to_end(key)
                return hit[1]
            sem = asyncio.Semaphore(safe_limit)
            self._write_sems[key] = (safe_limit, sem, loop)
            self._write_sems.move_to_end(key)
            if len(self._write_sems) > MAX_SESSION_CLIENT_NAMES:
                evict_keys: list[tuple[str, str]] = []
                excess = len(self._write_sems) - MAX_SESSION_CLIENT_NAMES
                for k, (lim, s, _lp) in self._write_sems.items():
                    if k == key:
                        continue
                    waiters = getattr(s, "_waiters", None)
                    if getattr(s, "_value", 0) >= lim and not waiters:
                        evict_keys.append(k)
                        if len(evict_keys) >= excess:
                            break
                for k in evict_keys:
                    self._write_sems.pop(k, None)
            return sem

    def _prune_write_sems_by_prefix(self, prefix: str) -> None:
        with self._write_sems_lock:
            stale = [k for k in self._write_sems if k[0].startswith(prefix)]
            for k in stale:
                self._write_sems.pop(k, None)

    def _prune_idle_write_sems_by_sid(self, session_id: str) -> None:
        suffix = f":sid:{session_id}"
        with self._write_sems_lock:
            stale = [
                k
                for k, (lim, s, _lp) in self._write_sems.items()
                if k[0].endswith(suffix)
                and getattr(s, "_value", 0) >= lim
                and not getattr(s, "_waiters", None)
            ]
            for k in stale:
                self._write_sems.pop(k, None)

    def on_oauth_revoke(self, family_id: str | None = None) -> None:
        fid = str(family_id or "").strip()
        if fid:
            self.notify_hub.close_family(fid)
            p_key = f"oauth:{fid}"
            with self._session_clients_lock:
                stale = [k for k in self._session_clients if k[0] == p_key]
                for k in stale:
                    self._session_clients.pop(k, None)
                stale_info = [k for k in self._session_client_info if k[0] == p_key]
                for k in stale_info:
                    self._session_client_info.pop(k, None)
            self._prune_write_sems_by_prefix(f"{p_key}:")
            if callable(self.on_principal_revoke):
                try:
                    self.on_principal_revoke(p_key)
                except Exception:
                    pass
            return
        self.notify_hub.close_all()
        with self._issued_sessions_lock:
            self._issued_sessions.clear()
        with self._session_clients_lock:
            self._session_clients.clear()
            self._session_client_info.clear()
        with self._write_sems_lock:
            self._write_sems.clear()
        if callable(self.on_principal_revoke):
            try:
                self.on_principal_revoke(None)
            except Exception:
                pass

    def notify_session_ended(self, principal_key: str | None, session_id: str) -> None:
        if callable(self.on_session_end) and session_id:
            try:
                self.on_session_end(principal_key, session_id)
            except Exception:
                pass

    def bind_callbacks(self) -> None:
        if self.mcp_hub is not None:
            setter = getattr(self.mcp_hub, "set_on_tools_changed", None)
            if callable(setter):
                setter(self.on_hub_tools_changed)
            elif hasattr(self.mcp_hub, "on_tools_changed"):
                try:
                    setattr(self.mcp_hub, "on_tools_changed", self.on_hub_tools_changed)
                except Exception:
                    pass
        add_revoke_cb = getattr(self.oauth_store, "add_on_revoke_callback", None)
        if callable(add_revoke_cb):
            add_revoke_cb(self.on_oauth_revoke)

    def remember_issued_session(self, session_id: str) -> None:
        if not session_id or not _SERVER_ISSUED_SESSION_ID_RE.match(session_id):
            return
        with self._issued_sessions_lock:
            self._issued_sessions[session_id] = time.monotonic()
            self._issued_sessions.move_to_end(session_id)
            while len(self._issued_sessions) > MAX_ISSUED_SESSIONS:
                self._issued_sessions.popitem(last=False)

    def consume_issued_session(self, session_id: str) -> bool:
        if not session_id:
            return False
        with self._issued_sessions_lock:
            return self._issued_sessions.pop(session_id, None) is not None

    @staticmethod
    def _session_client_principal_key(request: Request) -> str:
        ident = getattr(getattr(request, "state", None), "caller_identity", None)
        pid = str(getattr(ident, "principal_id", "") or "")
        if pid.startswith("oauth:") and pid != "oauth:unknown":
            return pid
        return extract_token_fp(request)

    def attach_session_client_name(self, request: Request) -> None:
        raw_sid = (request.headers.get("mcp-session-id") or "").strip()
        if not raw_sid or not _SAFE_SESSION_ID_RE.match(raw_sid):
            return
        pk = self._session_client_principal_key(request)
        if not pk:
            return
        key = (pk, raw_sid)
        with self._session_clients_lock:
            cname = self._session_clients.get(key)
            if cname:
                self._session_clients.move_to_end(key)
            cinfo_name = self._session_client_info.get(key)
            if cinfo_name:
                self._session_client_info.move_to_end(key)
        if hasattr(request, "state"):
            if cname:
                request.state.mcp_session_client_name = cname
            if cinfo_name:
                request.state.mcp_session_client_info_name = cinfo_name

    def remember_session_client_name(self, request: Request, session_id: str, params: dict[str, Any]) -> None:
        if not session_id or not _SAFE_SESSION_ID_RE.match(session_id):
            return
        cinfo = params.get("clientInfo")
        if not isinstance(cinfo, dict):
            return
        cleaned = " ".join(str(cinfo.get("name") or "").split())
        raw_cname = "".join(ch for ch in cleaned if ord(ch) >= 32 and ord(ch) != 127).strip()[:120]
        if not raw_cname:
            return
        pk = self._session_client_principal_key(request)
        if not pk:
            return
        key = (pk, session_id)
        safe_author = bool(_SAFE_CLIENT_HDR_RE.match(raw_cname) and raw_cname.lower() not in RESERVED_ALIASES)
        with self._session_clients_lock:
            self._session_client_info[key] = raw_cname
            self._session_client_info.move_to_end(key)
            while len(self._session_client_info) > MAX_SESSION_CLIENT_NAMES:
                self._session_client_info.popitem(last=False)
            if safe_author:
                self._session_clients[key] = raw_cname
                self._session_clients.move_to_end(key)
                while len(self._session_clients) > MAX_SESSION_CLIENT_NAMES:
                    self._session_clients.popitem(last=False)
        if hasattr(request, "state"):
            request.state.mcp_session_client_info_name = raw_cname
            if safe_author:
                request.state.mcp_session_client_name = raw_cname

    def forget_session_client_name(self, request: Request, session_id: str) -> None:
        if not session_id:
            return
        pk = self._session_client_principal_key(request)
        if not pk:
            return
        with self._session_clients_lock:
            self._session_clients.pop((pk, session_id), None)
            self._session_client_info.pop((pk, session_id), None)
        self._prune_idle_write_sems_by_sid(session_id)

    def forget_session_by_id(self, session_id: str) -> None:
        if not session_id:
            return
        with self._session_clients_lock:
            stale_keys = [k for k in self._session_clients if k[1] == session_id]
            for k in stale_keys:
                self._session_clients.pop(k, None)
            stale_info_keys = [k for k in self._session_client_info if k[1] == session_id]
            for k in stale_info_keys:
                self._session_client_info.pop(k, None)
        self._prune_idle_write_sems_by_sid(session_id)

    async def run_in_fast_executor(self, fn: Callable[..., Any], *args: Any) -> Any:
        return await run_in_control_executor(fn, *args, executor=self._control_executor)

    async def run_check_auth(self, request: Request) -> tuple[bool, JSONResponse | None]:
        if self.check_auth_async is not None:
            return await self.check_auth_async(request)
        return await self.run_in_fast_executor(self.check_auth, request)

    def normalize_state_dict(self, raw: dict[str, Any]) -> dict[str, Any]:
        eff_ws_raw = raw.get("workspace_root", self.workspace_root)
        eff_ws = eff_ws_raw if isinstance(eff_ws_raw, Path) else Path(str(eff_ws_raw))
        eff_pub = str(
            raw["public_url"]
            if "public_url" in raw
            else raw.get("public_url_configured", self.public_url_configured)
        )
        eff_ro = bool(raw.get("read_only", self.read_only))
        eff_shell = False if eff_ro else bool(raw.get("allow_shell", self.allow_shell))
        raw_sp = str(raw.get("security_profile") or "").strip().lower()
        eff_sec_profile = (
            raw_sp
            if raw_sp in PROFILE_RANK
            else ("readonly" if eff_ro else ("power" if eff_shell else "standard"))
        )
        eff_desktop = False if eff_ro else bool(raw.get("allow_desktop_handoff", False))
        eff_clipboard_read = False if (eff_ro or not eff_desktop) else bool(raw.get("allow_clipboard_read", False))
        eff_paused = bool(raw.get("writes_paused", False))
        eff_allowed = raw.get("allowed_tools", self.allowed_tools)
        eff_setup = bool(raw.get("setup_required", False))
        eff_builtin_memory = bool(raw.get("builtin_memory_enabled", True))
        eff_disabled_toolsets = normalize_disabled_toolsets(raw.get("disabled_toolsets"))
        if not eff_builtin_memory and "memory" not in eff_disabled_toolsets:
            eff_disabled_toolsets = normalize_disabled_toolsets((*eff_disabled_toolsets, "memory"))
        elif "memory" in eff_disabled_toolsets:
            eff_builtin_memory = False
        return {
            "workspace_root": eff_ws,
            "public_url": eff_pub,
            "allow_shell": eff_shell,
            "allow_desktop_handoff": eff_desktop,
            "allow_clipboard_read": eff_clipboard_read,
            "read_only": eff_ro,
            "security_profile": eff_sec_profile,
            "writes_paused": eff_paused,
            "allowed_tools": eff_allowed,
            "setup_required": eff_setup,
            "builtin_memory_enabled": eff_builtin_memory,
            "disabled_toolsets": eff_disabled_toolsets,
            "mcp_readonly_hints_all": bool(raw.get("mcp_readonly_hints_all", False)),
            "hub_only": bool(raw.get("hub_only", False)),
            "external_memory_servers": raw.get("external_memory_servers"),
            "mount_aliases": raw.get("mount_aliases"),
            "hub_summary": raw.get("hub_summary"),
            "handoff_beacon": raw.get("handoff_beacon"),
            "shell_dialect": raw.get("shell_dialect"),
            "desktop_clis": raw.get("desktop_clis"),
            "is_broad_workspace": bool(raw.get("is_broad_workspace", False)),
            "max_read_lines": int(raw.get("max_read_lines") or 800),
            "max_batch_read_total_lines": int(raw.get("max_batch_read_total_lines") or 2000),
            "max_output_chars": int(raw.get("max_output_chars") or 32000),
        }

    def runtime_state(self) -> dict[str, Any]:
        raw: dict[str, Any] = {}
        if self.get_runtime_state is not None:
            try:
                res = self.get_runtime_state()
                if isinstance(res, dict):
                    raw = res
            except Exception:
                raw = {}
        return self.normalize_state_dict(raw)

    def capability_state(self) -> dict[str, Any]:
        if self.get_capability_state is None:
            return self.runtime_state()
        raw: dict[str, Any] = {}
        try:
            res = self.get_capability_state()
            if isinstance(res, dict):
                raw = res
        except Exception:
            raw = {}
        return self.normalize_state_dict(raw)

    def hub_cache_token(self) -> Any:
        if self.mcp_hub is None:
            return None
        gen_fn = getattr(self.mcp_hub, "get_tools_generation", None)
        return int(gen_fn()) if callable(gen_fn) else None


def build_mcp_and_oauth_routes(
    *,
    oauth_store: OAuthStore,
    workspace_root: Path,
    public_url_configured: str,
    bind_port: int,
    trusted_proxy_hops: int,
    api_token: str | Callable[[], str],
    check_auth: Callable[[Request], tuple[bool, JSONResponse | None]],
    check_auth_async: Callable[[Request], Awaitable[tuple[bool, JSONResponse | None]]] | None = None,
    record_auth_failure: Callable[[str], None],
    is_ip_rate_limited: Callable[[str], bool],
    record_oauth_auth_failure: Callable[[str], None] | None = None,
    is_oauth_ip_rate_limited: Callable[[str], bool] | None = None,
    clear_auth_failures: Callable[[str], None] | None = None,
    client_ip: Callable[[Request], str],
    audit_event: Callable[[str, str, str, int, dict[str, Any] | None], None],
    max_body_bytes: int,
    handlers: dict[str, Callable[[Request], Awaitable[Response]]],
    allowed_tools: tuple[str, ...] | None = None,
    allow_shell: bool = False,
    read_only: bool = False,
    get_runtime_state: Callable[[], dict[str, Any]] | None = None,
    get_capability_state: Callable[[], dict[str, Any]] | None = None,
    mcp_hub: Any | None = None,
    instance_id: str = "",
    shutdown_event: asyncio.Event | None = None,
    notification_hub: MCPNotificationHub | None = None,
    on_tool_result: Callable[..., None] | None = None,
    on_session_end: Callable[[str | None, str], None] | None = None,
    on_principal_revoke: Callable[[str | None], None] | None = None,
    control_executor: concurrent.futures.Executor | None = None,
) -> list[Route]:
    """Build Starlette routes for RFC 9728 / RFC 8414 / OAuth 2.1 PKCE / DCR + MCP Streamable HTTP & SSE."""
    rt = MCPServerRuntime(
        oauth_store=oauth_store,
        workspace_root=workspace_root,
        public_url_configured=public_url_configured,
        bind_port=bind_port,
        trusted_proxy_hops=trusted_proxy_hops,
        api_token=api_token,
        check_auth=check_auth,
        check_auth_async=check_auth_async,
        record_auth_failure=record_auth_failure,
        is_ip_rate_limited=is_ip_rate_limited,
        client_ip=client_ip,
        audit_event=audit_event,
        max_body_bytes=max_body_bytes,
        handlers=handlers,
        allowed_tools=allowed_tools,
        allow_shell=allow_shell,
        read_only=read_only,
        get_runtime_state=get_runtime_state,
        get_capability_state=get_capability_state,
        mcp_hub=mcp_hub,
        instance_id=instance_id,
        shutdown_event=shutdown_event,
        notification_hub=notification_hub,
        on_tool_result=on_tool_result,
        on_session_end=on_session_end,
        on_principal_revoke=on_principal_revoke,
        control_executor=control_executor,
    )
    rt.bind_callbacks()

    async def handle_mcp_post(request: Request) -> Response:
        if hasattr(request, "state"):
            request.state.mcp_endpoint_path = "/mcp"
        return await _handle_mcp_post(rt, request)

    async def handle_mcp_get(request: Request) -> Response:
        if hasattr(request, "state"):
            request.state.mcp_endpoint_path = "/mcp"
        return await _handle_mcp_get(rt, request)

    async def handle_mcp_delete(request: Request) -> Response:
        if hasattr(request, "state"):
            request.state.mcp_endpoint_path = "/mcp"
        return await _handle_mcp_delete(rt, request)

    async def handle_mcp_ro_post(request: Request) -> Response:
        if hasattr(request, "state"):
            request.state.endpoint_profile_cap = "readonly"
            request.state.mcp_endpoint_path = "/mcp/ro"
        return await _handle_mcp_post(rt, request)

    async def handle_mcp_ro_get(request: Request) -> Response:
        if hasattr(request, "state"):
            request.state.endpoint_profile_cap = "readonly"
            request.state.mcp_endpoint_path = "/mcp/ro"
        return await _handle_mcp_get(rt, request)

    async def handle_mcp_ro_delete(request: Request) -> Response:
        if hasattr(request, "state"):
            request.state.endpoint_profile_cap = "readonly"
            request.state.mcp_endpoint_path = "/mcp/ro"
        return await _handle_mcp_delete(rt, request)

    oauth_routes = build_oauth_routes(
        oauth_store=oauth_store,
        workspace_root=workspace_root,
        public_url_configured=public_url_configured,
        bind_port=bind_port,
        trusted_proxy_hops=trusted_proxy_hops,
        api_token=api_token,
        record_auth_failure=record_auth_failure,
        is_ip_rate_limited=is_ip_rate_limited,
        record_oauth_auth_failure=record_oauth_auth_failure,
        is_oauth_ip_rate_limited=is_oauth_ip_rate_limited,
        clear_auth_failures=clear_auth_failures,
        client_ip=client_ip,
        audit_event=audit_event,
        allow_shell=allow_shell,
        read_only=read_only,
        get_runtime_state=rt.capability_state,
        tool_count_fn=lambda sh, ro, desk: len(
            list_effective_tool_names(
                allow_shell=sh,
                read_only=ro,
                allow_desktop_handoff=desk,
                builtin_memory=bool(rt.capability_state().get("builtin_memory_enabled", True)),
                disabled_toolsets=tuple(rt.capability_state().get("disabled_toolsets") or ()),
                hub_only=bool(rt.capability_state().get("hub_only", False)),
            )
        ),
        control_executor=control_executor,
    )
    mcp_routes = [
        Route("/mcp", handle_mcp_post, methods=["POST"]),
        Route("/mcp", handle_mcp_get, methods=["GET", "HEAD"]),
        Route("/mcp", handle_mcp_delete, methods=["DELETE"]),
        Route("/mcp", _preflight_handler("POST, GET, HEAD, DELETE, OPTIONS"), methods=["OPTIONS"]),
        Route("/mcp/ro", handle_mcp_ro_post, methods=["POST"]),
        Route("/mcp/ro", handle_mcp_ro_get, methods=["GET", "HEAD"]),
        Route("/mcp/ro", handle_mcp_ro_delete, methods=["DELETE"]),
        Route("/mcp/ro", _preflight_handler("POST, GET, HEAD, DELETE, OPTIONS"), methods=["OPTIONS"]),
    ]
    return [*oauth_routes, *mcp_routes]
