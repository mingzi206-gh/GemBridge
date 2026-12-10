#!/usr/bin/env python3
"""
Edge Node Execution Runtime, Resilient Overlay Mesh Server, and Zero-Dep Reverse SSE Client.

Architecture guarantees:
- Single `GatewayContext` + Dual Starlette App + Dual `uvicorn.Server`:
  - Local App (`/ui` + `/mcp`, owning lifespan & OS signals) stays strictly on `127.0.0.1`.
  - Mesh App exposes ONLY `/internal/node/ping` and `/internal/node/rpc` on the detected
    encrypted overlay IP via a separate `uvicorn.Server` with signals & lifespan disabled,
    invoking in-process tool handlers directly against the shared `ctx`.
  - Resilient Mesh Bind: `EADDRNOTAVAIL` / `WSAEADDRNOTAVAIL` never crashes Edge; it degrades
    cleanly to `reverse_sse` and retries binding in the background with exponential backoff.
- Local Security Authority:
  - Enforces Edge's own `security_profile`, `writes_paused`, `/ui` Remote Kill Switch,
    `resolve_workspace_path(..., reject_links=True)`, `ctx.acquire_path_locks`,
    disk-persisted `min_valid_lease_epoch`, `rpc_id` LRU+TTL idempotency dedup,
    Default-Deny remote `mcp_hub_call` (`remote_mcp_hub_allowlist`), `CheckpointStore`,
    atomic `os.replace`, `audit_event`, and `ctx.redact`.
- Pure-stdlib Reverse SSE Client (`http.client` `timeout=40s`, bounded `ThreadPoolExecutor`,
  per-worker `threading.local()` Keep-Alive reply pool with `RemoteDisconnected` retry,
  `application/octet-stream` binary support, mandatory HTTPS unless `--allow-insecure-hub-http`).
"""

from __future__ import annotations

import asyncio
import base64
import collections
from concurrent.futures import ThreadPoolExecutor
import errno
import http.client
import json
import os
from pathlib import Path
import platform
import socket
import sqlite3
import ssl
import threading
import time
from typing import Any, Awaitable, Callable, Sequence
from urllib.parse import urlencode, urlsplit

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from . import config as cfg
from . import exec_policy
from . import jobs_store
from . import mesh_detect
from . import mesh_security
from . import office_ops
from . import security

DEFAULT_MESH_PORT = 8788
REVERSE_SSE_SOCKET_TIMEOUT_S = 40.0
REVERSE_REPLY_POOL_WORKERS = 6
HEARTBEAT_INTERVAL_S = 20.0
IDEMPOTENCY_TTL_S = 300.0
IDEMPOTENCY_MAX_ENTRIES = 512

_MUTATING_TOOLS = frozenset(
    {
        "files_patch",
        "files_write",
        "files_move",
        "files_delete",
        "office_write",
        "checkpoints_manage",
        "job_submit",
        "job_cancel",
        "shell_exec",
        "proc_manage",
        "desktop_handoff",
    }
)


def _is_edge_tool_mutating(tool_name: str, arguments: dict[str, Any]) -> bool:
    if tool_name == "exec_tool":
        t = str(arguments.get("tool") or "").strip().lower()
        raw_args = arguments.get("args")
        args_list = [str(x) for x in raw_args] if isinstance(raw_args, list) else []
        return not exec_policy._is_tool_call_readonly(t, args_list)
    if tool_name == "checkpoints_manage":
        return str(arguments.get("action") or "").strip().lower() == "restore"
    if tool_name == "proc_manage":
        return str(arguments.get("action") or "").strip().lower() not in ("list", "read")
    if tool_name == "local_http_check":
        return str(arguments.get("method") or "GET").strip().upper() not in ("GET", "HEAD")
    return tool_name in _MUTATING_TOOLS


# ---------------------------------------------------------------------------
# Disk-Persisted Edge State (survives Edge restarts: min_valid_lease_epoch)
# ---------------------------------------------------------------------------

class EdgeStateStore:
    """SQLite WAL persistence for Edge credentials, min_valid_lease_epoch, and Kill Switch."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_db(self) -> None:
        with self._lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS edge_config (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        node_id TEXT NOT NULL DEFAULT '',
                        alias TEXT NOT NULL DEFAULT '',
                        hub_url TEXT NOT NULL DEFAULT '',
                        master_secret TEXT NOT NULL DEFAULT '',
                        min_valid_lease_epoch INTEGER NOT NULL DEFAULT 1,
                        remote_rpc_paused INTEGER NOT NULL DEFAULT 0,
                        allow_insecure_hub_http INTEGER NOT NULL DEFAULT 0,
                        mesh_mode TEXT NOT NULL DEFAULT 'auto',
                        mesh_port INTEGER NOT NULL DEFAULT 8788,
                        updated_at REAL NOT NULL DEFAULT 0
                    );
                    INSERT OR IGNORE INTO edge_config (id, updated_at) VALUES (1, 0);
                    """
                )
                conn.commit()
            finally:
                conn.close()
        try:
            cfg.tighten_file_acl(self.db_path)
        except Exception:
            if os.name != "nt":
                try:
                    os.chmod(self.db_path, 0o600)
                except OSError:
                    pass

    def load(self) -> dict[str, Any]:
        with self._lock:
            conn = self._connect()
            try:
                row = conn.execute("SELECT * FROM edge_config WHERE id = 1").fetchone()
            finally:
                conn.close()
        if not row:
            return {
                "node_id": "",
                "alias": "",
                "hub_url": "",
                "master_secret": "",
                "min_valid_lease_epoch": 1,
                "remote_rpc_paused": False,
                "allow_insecure_hub_http": False,
                "mesh_mode": "auto",
                "mesh_port": DEFAULT_MESH_PORT,
            }
        return {
            "node_id": str(row["node_id"] or ""),
            "alias": str(row["alias"] or ""),
            "hub_url": str(row["hub_url"] or ""),
            "master_secret": str(row["master_secret"] or ""),
            "min_valid_lease_epoch": max(1, int(row["min_valid_lease_epoch"] or 1)),
            "remote_rpc_paused": bool(int(row["remote_rpc_paused"] or 0)),
            "allow_insecure_hub_http": bool(int(row["allow_insecure_hub_http"] or 0)),
            "mesh_mode": str(row["mesh_mode"] or "auto"),
            "mesh_port": int(row["mesh_port"] or DEFAULT_MESH_PORT),
        }

    def save_enrollment(
        self,
        *,
        node_id: str,
        alias: str,
        hub_url: str,
        master_secret: str,
        lease_epoch: int,
        allow_insecure_hub_http: bool = False,
        mesh_mode: str = "auto",
        mesh_port: int = DEFAULT_MESH_PORT,
    ) -> dict[str, Any]:
        nid = mesh_security.validate_remote_node_id(node_id)
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute("SELECT min_valid_lease_epoch FROM edge_config WHERE id = 1").fetchone()
                prev_epoch = int(cur["min_valid_lease_epoch"] or 1) if cur else 1
                next_epoch = max(prev_epoch, int(lease_epoch or 1))
                conn.execute(
                    """
                    UPDATE edge_config SET
                        node_id=?, alias=?, hub_url=?, master_secret=?,
                        min_valid_lease_epoch=?, allow_insecure_hub_http=?,
                        mesh_mode=?, mesh_port=?, updated_at=?
                    WHERE id = 1
                    """,
                    (
                        nid,
                        str(alias or nid)[:48],
                        str(hub_url).strip().rstrip("/"),
                        str(master_secret),
                        next_epoch,
                        1 if allow_insecure_hub_http else 0,
                        str(mesh_mode or "auto"),
                        int(mesh_port or DEFAULT_MESH_PORT),
                        now,
                    ),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        return self.load()

    def bump_min_valid_lease_epoch(self, new_epoch: int) -> int:
        """Persist monotonically non-decreasing min_valid_lease_epoch to disk."""
        target = max(1, int(new_epoch))
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute("SELECT min_valid_lease_epoch FROM edge_config WHERE id = 1").fetchone()
                cur = int(row["min_valid_lease_epoch"] or 1) if row else 1
                eff = max(cur, target)
                if eff > cur:
                    conn.execute(
                        "UPDATE edge_config SET min_valid_lease_epoch=?, updated_at=? WHERE id = 1",
                        (eff, now),
                    )
                conn.commit()
                return eff
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def set_remote_rpc_paused(self, paused: bool) -> bool:
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute(
                    "UPDATE edge_config SET remote_rpc_paused=?, updated_at=? WHERE id = 1",
                    (1 if paused else 0, now),
                )
                conn.commit()
            finally:
                conn.close()
        return bool(paused)

    def revoke_local_secret(self) -> None:
        """Edge-side Kill Switch: wipe persisted master_secret and bump lease epoch."""
        now = time.time()
        with self._lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute("SELECT min_valid_lease_epoch FROM edge_config WHERE id = 1").fetchone()
                cur = int(row["min_valid_lease_epoch"] or 1) if row else 1
                conn.execute(
                    """
                    UPDATE edge_config SET
                        master_secret='', remote_rpc_paused=1,
                        min_valid_lease_epoch=?, updated_at=?
                    WHERE id = 1
                    """,
                    (cur + 1, now),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()


# ---------------------------------------------------------------------------
# rpc_id Idempotency Table (Prevents Failover Double-Execution)
# ---------------------------------------------------------------------------

class RpcIdempotencyTable:
    """Thread-safe bounded LRU+TTL table coalescing duplicate rpc_id deliveries."""

    def __init__(self, *, ttl_sec: float = IDEMPOTENCY_TTL_S, max_entries: int = IDEMPOTENCY_MAX_ENTRIES) -> None:
        self._ttl = max(10.0, float(ttl_sec))
        self._max = max(32, int(max_entries))
        self._lock = threading.Lock()
        self._done: collections.OrderedDict[str, tuple[float, int, dict[str, Any], bytes | None]] = collections.OrderedDict()
        self._inflight: dict[str, threading.Event] = {}

    def _prune_locked(self, now: float) -> None:
        while self._done:
            first_k = next(iter(self._done))
            if self._done[first_k][0] < now:
                self._done.popitem(last=False)
            else:
                break
        while len(self._done) > self._max:
            self._done.popitem(last=False)

    def begin(self, rpc_id: str) -> tuple[str, Any]:
        """
        Check rpc_id state:
        - `("hit", (status, payload, raw_bin))` if already finished
        - `("wait", threading.Event)` if currently executing elsewhere
        - `("run", threading.Event)` if this caller owns execution
        """
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            hit = self._done.get(rpc_id)
            if hit is not None and hit[0] >= now:
                self._done.move_to_end(rpc_id)
                return "hit", (hit[1], dict(hit[2]), hit[3])
            ev = self._inflight.get(rpc_id)
            if ev is not None:
                return "wait", ev
            ev = threading.Event()
            self._inflight[rpc_id] = ev
            return "run", ev

    def finish(self, rpc_id: str, status_code: int, payload: dict[str, Any], raw_bytes: bytes | None = None) -> None:
        now = time.monotonic()
        with self._lock:
            self._done[rpc_id] = (now + self._ttl, int(status_code), dict(payload), raw_bytes)
            self._done.move_to_end(rpc_id)
            self._prune_locked(now)
            ev = self._inflight.pop(rpc_id, None)
        if ev is not None:
            ev.set()

    def abort(self, rpc_id: str) -> None:
        with self._lock:
            ev = self._inflight.pop(rpc_id, None)
        if ev is not None:
            ev.set()

    def get_done(self, rpc_id: str) -> tuple[int, dict[str, Any], bytes | None] | None:
        now = time.monotonic()
        with self._lock:
            hit = self._done.get(rpc_id)
            if hit is not None and hit[0] >= now:
                return hit[1], dict(hit[2]), hit[3]
        return None


# ---------------------------------------------------------------------------
# EdgeRuntime (Single ctx, Direct In-Process Tool Dispatch, Local Authority)
# ---------------------------------------------------------------------------

class EdgeRuntime:
    """In-process Edge execution engine sharing a single GatewayContext with Local App."""

    def __init__(
        self,
        ctx: Any,
        handlers: dict[str, Callable[[Request], Awaitable[Response]]],
        *,
        state_store: EdgeStateStore | None = None,
    ) -> None:
        self.ctx = ctx
        self.handlers = handlers
        self.state_store = state_store or EdgeStateStore(
            ctx.edge_state_db or (ctx.state_dir / "edge_state.db")
        )
        self.nonce_cache = mesh_security.NonceReplayCache()
        self.idempotency = RpcIdempotencyTable()
        self._lock = threading.RLock()
        self._advertised_mesh_urls: list[str] = []
        self._bound_mesh_url: str = ""
        self._conn_gen: str = ""
        self._state_cache: dict[str, Any] = self.state_store.load()
        self._subkeys: tuple[bytes, bytes] | None = None
        self._refresh_keys_locked()
        # Synchronize persisted remote kill switch with ctx
        self.ctx.remote_rpc_paused = bool(self._state_cache.get("remote_rpc_paused", False))

    def _refresh_keys_locked(self) -> None:
        nid = str(self._state_cache.get("node_id") or "")
        sec = str(self._state_cache.get("master_secret") or "")
        if nid and sec and mesh_security.is_valid_remote_node_id(nid):
            self._subkeys = mesh_security.derive_node_subkeys(sec, nid)
        else:
            self._subkeys = None

    def reload_state(self) -> dict[str, Any]:
        with self._lock:
            self._state_cache = self.state_store.load()
            self._refresh_keys_locked()
            self.ctx.remote_rpc_paused = bool(self._state_cache.get("remote_rpc_paused", False))
            return dict(self._state_cache)

    def get_node_id(self) -> str:
        with self._lock:
            return str(self._state_cache.get("node_id") or "")

    def get_subkeys(self) -> tuple[bytes, bytes] | None:
        with self._lock:
            return self._subkeys

    def get_min_valid_lease_epoch(self) -> int:
        with self._lock:
            return int(self._state_cache.get("min_valid_lease_epoch") or 1)

    def sync_min_valid_lease_epoch(self, epoch: int) -> int:
        eff = self.state_store.bump_min_valid_lease_epoch(epoch)
        with self._lock:
            self._state_cache["min_valid_lease_epoch"] = eff
        return eff

    def set_remote_rpc_paused(self, paused: bool) -> bool:
        val = self.state_store.set_remote_rpc_paused(paused)
        with self._lock:
            self._state_cache["remote_rpc_paused"] = val
            self.ctx.remote_rpc_paused = val
        return val

    def kill_switch_revoke(self) -> None:
        """Local /ui Remote Kill Switch: wipe secret, pause remote RPCs, bump lease epoch."""
        self.state_store.revoke_local_secret()
        self.reload_state()

    def set_advertised_mesh_urls(self, urls: Sequence[str], *, bound_url: str = "") -> None:
        with self._lock:
            self._advertised_mesh_urls = [str(u) for u in urls if isinstance(u, str) and u.strip()]
            self._bound_mesh_url = bound_url

    def get_advertised_mesh_urls(self) -> list[str]:
        with self._lock:
            return list(self._advertised_mesh_urls)

    def get_bound_mesh_url(self) -> str:
        with self._lock:
            return self._bound_mesh_url

    def get_capabilities_snapshot(self) -> dict[str, Any]:
        return {
            "os": platform.system().lower(),
            "shell_dialect": "powershell" if os.name == "nt" else "bash",
            "path_sep": os.sep,
            "profile": self.ctx.runtime.get_security_profile(),
            "writes_paused": self.ctx.is_writes_paused(),
            "remote_rpc_paused": bool(self.ctx.remote_rpc_paused),
            "office_read": office_ops.has_office_read_support(),
            "office_write": office_ops.has_office_write_support(),
            "remote_mcp_hub_allowlist": sorted(self.ctx.remote_mcp_hub_allowlist),
        }

    def build_job_reconcile_payload(self) -> dict[str, Any]:
        """Collect active/recent local jobs so Hub can reconcile remote job state on reconnect."""
        jobs: list[dict[str, Any]] = []
        try:
            rows = jobs_store._db_exec(
                self.ctx,
                "SELECT job_id, tool, status, created_at, finished_at FROM jobs ORDER BY created_at DESC LIMIT 50",
                fetch="all",
            )
            for r in rows or []:
                jobs.append(
                    {
                        "job_id": str(r["job_id"]),
                        "tool": str(r["tool"]),
                        "status": str(r["status"]),
                        "created_at": float(r["created_at"] or 0.0),
                        "finished_at": float(r["finished_at"]) if r["finished_at"] is not None else None,
                    }
                )
        except Exception:
            pass
        if self.ctx.mcp_hub is not None and callable(getattr(self.ctx.mcp_hub, "list_hub_jobs", None)):
            try:
                for hj in self.ctx.mcp_hub.list_hub_jobs(limit=25):
                    if isinstance(hj, dict):
                        jobs.append(dict(hj))
            except Exception:
                pass
        return {
            "node_id": self.get_node_id(),
            "jobs": jobs,
            "min_valid_lease_epoch": self.get_min_valid_lease_epoch(),
        }

    async def _dispatch_local_handler(
        self,
        handler_key: str,
        method: str,
        path: str,
        *,
        caller_meta: dict[str, Any],
        query_params: dict[str, Any] | None = None,
        path_params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if handler_key not in self.handlers:
            return 404, {"ok": False, "error": f"Handler {handler_key!r} not registered on Edge node"}

        body_bytes = json.dumps(json_body, ensure_ascii=False).encode("utf-8") if json_body is not None else b""
        sent = False

        async def _recv() -> dict[str, Any]:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        # Authenticate synthetic in-process request with Edge's own token so handler's auth check passes
        # while attaching the forwarded remote CallerIdentity for audit_event attribution!
        edge_tok = self.ctx.runtime.get_api_token()
        headers: list[tuple[bytes, bytes]] = []
        if edge_tok:
            headers.append((b"authorization", f"Bearer {edge_tok}".encode("latin-1")))
        if json_body is not None:
            headers.append((b"content-type", b"application/json"))
            headers.append((b"content-length", str(len(body_bytes)).encode("ascii")))

        subject = str(caller_meta.get("subject") or "hub:remote")
        author = str(caller_meta.get("author") or subject)[:48]
        auth_type = str(caller_meta.get("auth_type") or "oauth")
        ident = security.CallerIdentity(
            auth_kind=auth_type,
            principal_id=subject,
            author=author,
            trust="agent",
            allowed_nodes=("local", self.get_node_id() or "local"),
            global_write=False,
        )
        qs = urlencode({k: str(v) for k, v in (query_params or {}).items()}).encode("ascii")
        scope: dict[str, Any] = {
            "type": "http",
            "http_version": "1.1",
            "method": method,
            "path": path,
            "raw_path": path.encode("utf-8"),
            "query_string": qs,
            "headers": headers,
            "client": ("127.0.0.1", 0),
            "server": ("127.0.0.1", self.ctx.bind_port),
            "scheme": "http",
            "path_params": path_params or {},
            "_gembridge_inproc_remote_identity": ident,
        }
        req = Request(scope, _recv)
        security._attach_caller_identity(req, ident)

        resp = await self.handlers[handler_key](req)
        raw = bytes(resp.body)
        try:
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                parsed = {"value": parsed}
        except Exception:
            parsed = {"raw": raw.decode("utf-8", errors="replace")}
        return resp.status_code, parsed

    def _validate_lease_epoch_under_path_locks(self, tool_name: str, arguments: dict[str, Any], lease_epoch: int) -> tuple[bool, str]:
        """
        Enforce disk-persisted `min_valid_lease_epoch` inside `ctx.acquire_path_locks`
        after canonical `resolve_workspace_path(..., reject_links=True)` for mutating file tools.
        """
        if not _is_edge_tool_mutating(tool_name, arguments):
            return True, ""
        min_epoch = self.get_min_valid_lease_epoch()
        if int(lease_epoch) < min_epoch:
            return False, f"Stale lease_epoch {lease_epoch} < min_valid_lease_epoch {min_epoch}"

        paths_to_lock: list[Path] = []
        raw_paths: list[str] = []
        for key in ("path", "src", "dst", "source", "destination"):
            val = arguments.get(key)
            if isinstance(val, str) and val.strip():
                raw_paths.append(val.strip())
        if isinstance(arguments.get("files"), list):
            for entry in arguments["files"][:20]:
                if isinstance(entry, dict) and isinstance(entry.get("path"), str) and entry["path"].strip():
                    raw_paths.append(entry["path"].strip())

        for rp in raw_paths:
            try:
                resolved, _ = security.resolve_workspace_path(self.ctx, rp, for_write=True, reject_links=True)
                paths_to_lock.append(resolved)
            except Exception:
                # Let the actual tool handler return its canonical path error
                continue

        if paths_to_lock:
            with self.ctx.acquire_path_locks(paths_to_lock):
                cur_min = self.get_min_valid_lease_epoch()
                if int(lease_epoch) < cur_min:
                    return False, f"Stale lease_epoch {lease_epoch} < min_valid_lease_epoch {cur_min}"
        return True, ""

    async def _execute_tool_inner(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        caller_meta: dict[str, Any],
        lease_epoch: int,
        prefer_binary: bool = False,
    ) -> tuple[int, dict[str, Any], bytes | None]:
        # 1. Edge local Kill Switch check
        if self.ctx.remote_rpc_paused:
            security.audit_event(
                self.ctx,
                "hub",
                "RPC",
                f"/internal/node/rpc/{tool_name}",
                423,
                {"reason": "edge_remote_rpc_paused", "caller": caller_meta.get("subject", "")},
            )
            return 423, {"ok": False, "error": "Remote RPCs are paused on this Edge node via local /ui Kill Switch"}, None

        # 2. Disk-persisted min_valid_lease_epoch check (checked under path locks for mutating tools)
        ok_ep, ep_err = self._validate_lease_epoch_under_path_locks(tool_name, arguments, lease_epoch)
        if not ok_ep:
            security.audit_event(
                self.ctx,
                "hub",
                "RPC",
                f"/internal/node/rpc/{tool_name}",
                409,
                {"reason": "stale_lease_epoch", "caller": caller_meta.get("subject", "")},
            )
            return 409, {"ok": False, "error": ep_err}, None

        # 3. Default-Deny remote mcp_hub_call unless explicitly allowlisted on Edge
        if tool_name == "mcp_hub_call":
            srv = str(arguments.get("server") or "").strip().lower()
            if not srv or srv not in self.ctx.remote_mcp_hub_allowlist:
                security.audit_event(
                    self.ctx,
                    "hub",
                    "RPC",
                    "/internal/node/rpc/mcp_hub_call",
                    403,
                    {"reason": "remote_mcp_hub_denied", "server": srv, "caller": caller_meta.get("subject", "")},
                )
                return (
                    403,
                    {
                        "ok": False,
                        "error": f"Remote mcp_hub_call to server {srv!r} is denied by default on Edge node",
                        "hint": "Add the server name to GEMBRIDGE_REMOTE_MCP_HUB_ALLOWLIST on this Edge node to opt in.",
                    },
                    None,
                )
            if self.ctx.mcp_hub is None:
                return 404, {"ok": False, "error": "Local MCP Hub not enabled on Edge node"}, None
            tool_nm = str(arguments.get("tool") or "").strip()
            tool_args = arguments.get("arguments") if isinstance(arguments.get("arguments"), dict) else {}
            wait_sec = arguments.get("wait_sec")
            call_kwargs: dict[str, Any] = {
                "server_name": srv,
                "read_only": self.ctx.runtime.is_read_only(),
                "writes_paused": self.ctx.is_writes_paused(),
            }
            if wait_sec is not None:
                call_kwargs["wait_sec"] = float(wait_sec)
            res = await self.ctx.mcp_hub.call_tool(tool_nm, tool_args, **call_kwargs)
            security.audit_event(
                self.ctx,
                "hub",
                "RPC",
                "/internal/node/rpc/mcp_hub_call",
                200,
                {"server": srv, "tool": tool_nm, "caller": caller_meta.get("subject", "")},
            )
            return 200, res if isinstance(res, dict) else {"ok": True, "result": res}, None

        if tool_name == "mcp_hub_search":
            if self.ctx.mcp_hub is None:
                return 200, {"ok": True, "tools": [], "servers": []}, None
            res = self.ctx.mcp_hub.search_tools(
                query=str(arguments.get("query") or ""),
                server=str(arguments.get("server") or ""),
                limit=int(arguments.get("limit") or 10),
                include_schema=bool(arguments.get("include_schema", False)),
                read_only=self.ctx.runtime.is_read_only(),
            )
            return 200, res if isinstance(res, dict) else {"ok": True, "tools": []}, None

        # 4. Edge local profile gate for mutating/shell/office/desktop tools
        eff_ro = self.ctx.runtime.is_read_only()
        eff_shell = self.ctx.runtime.is_allow_shell() and not eff_ro
        eff_desktop = self.ctx.runtime.is_allow_desktop_handoff() and not eff_ro
        is_mut = _is_edge_tool_mutating(tool_name, arguments)
        if is_mut and eff_ro:
            security.audit_event(
                self.ctx,
                "hub",
                "RPC",
                f"/internal/node/rpc/{tool_name}",
                403,
                {"reason": "edge_read_only", "caller": caller_meta.get("subject", "")},
            )
            return 403, {"ok": False, "error": "Edge node is in read-only mode (security_profile=readonly)"}, None
        if is_mut and self.ctx.is_writes_paused():
            security.audit_event(
                self.ctx,
                "hub",
                "RPC",
                f"/internal/node/rpc/{tool_name}",
                423,
                {"reason": "edge_writes_paused", "caller": caller_meta.get("subject", "")},
            )
            return 423, {"ok": False, "error": "Writes are currently paused on this Edge node (/ui)"}, None

        # 5. Strip `node` key before invoking Edge's local REST handler
        clean_args = {k: v for k, v in arguments.items() if k != "node"}

        if tool_name == "workspace_spec":
            qp: dict[str, Any] = {"caller": "mcp"}
            raw_inc = clean_args.get("include")
            if isinstance(raw_inc, list):
                qp["include"] = ",".join(str(x).strip() for x in raw_inc if str(x).strip())
            elif isinstance(raw_inc, str) and raw_inc.strip():
                qp["include"] = raw_inc.strip()
            if clean_args.get("tree_max_entries") is not None:
                qp["tree_max_entries"] = clean_args["tree_max_entries"]
            if clean_args.get("project"):
                qp["project"] = str(clean_args["project"]).strip()
            st, data = await self._dispatch_local_handler("spec", "GET", "/v1/spec", caller_meta=caller_meta, query_params=qp)
        elif tool_name == "files_list":
            qp = {k: clean_args[k] for k in ("path", "depth") if k in clean_args}
            st, data = await self._dispatch_local_handler("files_list", "GET", "/v1/files/list", caller_meta=caller_meta, query_params=qp)
        elif tool_name == "files_glob":
            st, data = await self._dispatch_local_handler("files_glob", "POST", "/v1/files/glob", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "files_search":
            st, data = await self._dispatch_local_handler("files_search", "POST", "/v1/files/search", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "files_search_batch":
            st, data = await self._dispatch_local_handler("files_search_batch", "POST", "/v1/files/search_batch", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "files_outline":
            st, data = await self._dispatch_local_handler("files_outline", "POST", "/v1/files/outline", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "files_read":
            st, data = await self._dispatch_local_handler("files_read", "POST", "/v1/files/read", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "files_read_batch":
            st, data = await self._dispatch_local_handler("files_read_batch", "POST", "/v1/files/read_batch", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "files_read_image":
            st, data = await self._dispatch_local_handler("files_read_image", "POST", "/v1/files/read_image", caller_meta=caller_meta, json_body=clean_args)
            if prefer_binary and st < 400 and isinstance(data.get("data_base64"), str):
                raw_bin = base64.b64decode(data["data_base64"])
                meta = {k: v for k, v in data.items() if k != "data_base64"}
                meta = security._redact_obj(self.ctx, meta)
                security.audit_event(self.ctx, "hub", "RPC", "/internal/node/rpc/files_read_image", st, {"caller": caller_meta.get("subject", ""), "binary": True})
                return st, meta, raw_bin
            # Redact metadata ONLY (skip raw data_base64 blob to avoid regex CPU stall!)
            if isinstance(data.get("data_base64"), str):
                b64_blob = data["data_base64"]
                redacted = security._redact_obj(self.ctx, {k: v for k, v in data.items() if k != "data_base64"})
                redacted["data_base64"] = b64_blob
                security.audit_event(self.ctx, "hub", "RPC", "/internal/node/rpc/files_read_image", st, {"caller": caller_meta.get("subject", "")})
                return st, redacted, None
            return st, security._redact_obj(self.ctx, data), None
        elif tool_name == "files_patch":
            if "files" in clean_args and "files_patch_multi" in self.handlers:
                st, data = await self._dispatch_local_handler("files_patch_multi", "POST", "/v1/files/patch_multi", caller_meta=caller_meta, json_body=clean_args)
            else:
                st, data = await self._dispatch_local_handler("files_patch", "POST", "/v1/files/patch", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "files_write":
            st, data = await self._dispatch_local_handler("files_write", "POST", "/v1/files/write", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "files_move":
            st, data = await self._dispatch_local_handler("files_move", "POST", "/v1/files/move", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "files_delete":
            st, data = await self._dispatch_local_handler("files_delete", "POST", "/v1/files/delete", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "local_http_check":
            st, data = await self._dispatch_local_handler("local_http", "POST", "/v1/net/local_http", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "shell_exec":
            if not eff_shell:
                return 403, {"ok": False, "error": "Shell execution is disabled on Edge node"}, None
            st, data = await self._dispatch_local_handler("shell", "POST", "/v1/shell", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "proc_manage":
            if not eff_shell:
                return 403, {"ok": False, "error": "Persistent process management is disabled on Edge node"}, None
            st, data = await self._dispatch_local_handler("procs_manage", "POST", "/v1/procs/manage", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "desktop_handoff":
            if not eff_desktop:
                return 403, {"ok": False, "error": "Desktop handoff is disabled on Edge node"}, None
            st, data = await self._dispatch_local_handler("desktop_handoff", "POST", "/v1/desktop/handoff", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "office_read":
            if not office_ops.has_office_read_support():
                return 400, {"ok": False, "error": "Optional Office/PDF dependencies are not installed on Edge node"}, None
            st, data = await self._dispatch_local_handler("office_read", "POST", "/v1/office/read", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "office_write":
            if not office_ops.has_office_write_support():
                return 400, {"ok": False, "error": "Optional Office write dependencies are not installed on Edge node"}, None
            st, data = await self._dispatch_local_handler("office_write", "POST", "/v1/office/write", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "exec_tool":
            st, data = await self._dispatch_local_handler("exec", "POST", "/v1/exec", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "job_submit":
            st, data = await self._dispatch_local_handler("jobs_create", "POST", "/jobs", caller_meta=caller_meta, json_body=clean_args)
        elif tool_name == "job_status":
            jid = str(clean_args.get("job_id") or "").strip()
            qp = {}
            for k in ("wait_sec", "tail_chars", "stdout_offset", "stderr_offset", "max_compact_chars"):
                if k in clean_args and clean_args[k] is not None:
                    qp[k] = clean_args[k]
            if "compact" in clean_args and clean_args["compact"] is not None:
                qp["compact"] = "1" if clean_args["compact"] else "0"
            st, data = await self._dispatch_local_handler("jobs_get", "GET", f"/jobs/{jid}", caller_meta=caller_meta, path_params={"job_id": jid}, query_params=qp)
        elif tool_name == "job_cancel":
            jid = str(clean_args.get("job_id") or "").strip()
            st, data = await self._dispatch_local_handler("jobs_cancel", "POST", f"/jobs/{jid}/cancel", caller_meta=caller_meta, path_params={"job_id": jid})
        elif tool_name == "job_list":
            qp = {k: clean_args[k] for k in ("limit", "status") if k in clean_args}
            st, data = await self._dispatch_local_handler("jobs_list", "GET", "/jobs", caller_meta=caller_meta, query_params=qp)
        elif tool_name == "checkpoints_manage":
            act = str(clean_args.get("action") or "").strip().lower()
            if act == "list":
                lim = max(1, min(100, int(clean_args.get("limit", 20) or 20)))
                st, data = await self._dispatch_local_handler(
                    "checkpoints_list", "GET", "/v1/checkpoints", caller_meta=caller_meta, query_params={"limit": lim}
                )
            elif act == "diff":
                cp_id = str(clean_args.get("cp_id") or "").strip()
                if not cp_id:
                    return 400, {"ok": False, "error": "cp_id is required for action='diff'"}, None
                st, data = await self._dispatch_local_handler(
                    "checkpoints_diff", "GET", f"/v1/checkpoints/{cp_id}/diff", caller_meta=caller_meta, path_params={"cp_id": cp_id}
                )
            elif act == "restore":
                cp_id = str(clean_args.get("cp_id") or "").strip()
                if not cp_id:
                    return 400, {"ok": False, "error": "cp_id is required for action='restore'"}, None
                st, data = await self._dispatch_local_handler(
                    "checkpoints_restore", "POST", f"/v1/checkpoints/{cp_id}/restore", caller_meta=caller_meta, path_params={"cp_id": cp_id}
                )
            else:
                return 400, {"ok": False, "error": f"Invalid checkpoints_manage action: {act!r}"}, None
        else:
            return 404, {"ok": False, "error": f"Unknown remote tool: {tool_name}"}, None

        # Always redact all text fields before egress from Edge!
        safe_data = security._redact_obj(self.ctx, data)
        security.audit_event(
            self.ctx,
            "hub",
            "RPC",
            f"/internal/node/rpc/{tool_name}",
            st,
            {"caller": caller_meta.get("subject", "")},
        )
        return st, safe_data, None

    async def execute_rpc(
        self,
        *,
        rpc_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        caller_meta: dict[str, Any],
        lease_epoch: int = 1,
        prefer_binary: bool = False,
    ) -> tuple[int, dict[str, Any], bytes | None]:
        """Execute an RPC with rpc_id idempotency deduplication (safe across transport failover)."""
        rid = str(rpc_id or "").strip()
        if not rid:
            return await self._execute_tool_inner(
                tool_name, arguments, caller_meta=caller_meta, lease_epoch=lease_epoch, prefer_binary=prefer_binary
            )

        mode, payload_or_ev = self.idempotency.begin(rid)
        if mode == "hit":
            return payload_or_ev
        if mode == "wait":
            await asyncio.to_thread(payload_or_ev.wait, 30.0)
            done = self.idempotency.get_done(rid)
            if done is not None:
                return done
            # Previous attempt aborted; run now
            return await self.execute_rpc(
                rpc_id=rid,
                tool_name=tool_name,
                arguments=arguments,
                caller_meta=caller_meta,
                lease_epoch=lease_epoch,
                prefer_binary=prefer_binary,
            )

        try:
            res = await self._execute_tool_inner(
                tool_name,
                arguments,
                caller_meta=caller_meta,
                lease_epoch=lease_epoch,
                prefer_binary=prefer_binary,
            )
            self.idempotency.finish(rid, res[0], res[1], res[2])
            return res
        except Exception:
            self.idempotency.abort(rid)
            raise


# ---------------------------------------------------------------------------
# Edge Overlay-Only Mesh Starlette App (/internal/node/ping & /internal/node/rpc)
# ---------------------------------------------------------------------------

def build_edge_mesh_app(edge_runtime: EdgeRuntime) -> Starlette:
    """
    Build the minimal Starlette app bound strictly to the Edge Node's encrypted overlay IP.
    Exposes ONLY `/internal/node/ping` (zero-token Challenge-Response) and `/internal/node/rpc`.
    """

    async def handle_ping(request: Request) -> Response:
        nonce = (request.query_params.get("nonce") or "").strip()
        keys = edge_runtime.get_subkeys()
        nid = edge_runtime.get_node_id()
        if not keys or not nid:
            return JSONResponse({"ok": False, "error": "Edge node not enrolled"}, status_code=503)
        k_n2h, _ = keys
        bound_url = edge_runtime.get_bound_mesh_url()
        advertised_urls = set(edge_runtime.get_advertised_mesh_urls())
        if bound_url:
            advertised_urls.add(bound_url)
        req_adv = (request.headers.get("x-gembridge-advertised-url") or "").strip()
        if not advertised_urls:
            return JSONResponse({"ok": False, "error": "Mesh endpoint not bound"}, status_code=503)
        if req_adv:
            if req_adv not in advertised_urls:
                return JSONResponse({"ok": False, "error": "Untrusted advertised URL"}, status_code=400)
            adv_url = req_adv
        else:
            adv_url = bound_url or next(iter(advertised_urls))
        try:
            proof = mesh_security.compute_ping_proof(
                k_node_to_hub=k_n2h,
                node_id=nid,
                nonce=nonce,
                advertised_url=adv_url,
            )
        except ValueError as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        return JSONResponse(
            {
                "ok": True,
                "node_id": nid,
                "nonce": nonce,
                "advertised_url": adv_url,
                "proof": proof,
            },
            status_code=200,
            headers={"Cache-Control": "no-store"},
        )

    async def handle_rpc(request: Request) -> Response:
        raw_body = await request.body()
        if len(raw_body) > edge_runtime.ctx.max_request_body_bytes:
            return JSONResponse({"ok": False, "error": "RPC body exceeds size limit"}, status_code=413)
        keys = edge_runtime.get_subkeys()
        nid = edge_runtime.get_node_id()
        if not keys or not nid:
            return JSONResponse({"ok": False, "error": "Edge node not enrolled"}, status_code=503)
        _, k_h2n = keys
        ok, reason = mesh_security.verify_mesh_request(
            subkey=k_h2n,
            direction=mesh_security.DIRECTION_HUB_TO_NODE,
            method="POST",
            path=request.url.path,
            headers=request.headers,
            body=raw_body,
            expected_node_id=nid,
            nonce_cache=edge_runtime.nonce_cache,
        )
        if not ok:
            return JSONResponse({"ok": False, "error": f"Unauthorized ({reason})"}, status_code=401)
        try:
            req_obj = json.loads(raw_body.decode("utf-8"))
            if not isinstance(req_obj, dict):
                raise ValueError("RPC body must be a JSON object")
        except Exception as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        rpc_id = str(req_obj.get("rpc_id") or "").strip()
        tool_name = str(req_obj.get("tool") or "").strip()
        arguments = req_obj.get("arguments") if isinstance(req_obj.get("arguments"), dict) else {}
        caller_meta = req_obj.get("caller") if isinstance(req_obj.get("caller"), dict) else {}
        lease_epoch = int(req_obj.get("lease_epoch") or 1)
        prefer_bin = tool_name == "files_read_image"

        st, payload, raw_bin = await edge_runtime.execute_rpc(
            rpc_id=rpc_id,
            tool_name=tool_name,
            arguments=arguments,
            caller_meta=caller_meta,
            lease_epoch=lease_epoch,
            prefer_binary=prefer_bin,
        )
        if raw_bin is not None:
            meta_json = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
            if len(meta_json) <= 6144:
                return Response(
                    content=raw_bin,
                    status_code=st,
                    media_type="application/octet-stream",
                    headers={"X-GemBridge-Meta": meta_json, "Cache-Control": "no-store"},
                )
            fallback = dict(payload)
            fallback["data_base64"] = base64.b64encode(raw_bin).decode("ascii")
            return JSONResponse(fallback, status_code=st, headers={"Cache-Control": "no-store"})
        return JSONResponse(payload, status_code=st, headers={"Cache-Control": "no-store"})

    return Starlette(
        debug=False,
        routes=[
            Route("/internal/node/ping", handle_ping, methods=["GET"]),
            Route("/internal/node/rpc", handle_rpc, methods=["POST"]),
        ],
    )


# ---------------------------------------------------------------------------
# Resilient Dual uvicorn.Server for Mesh App (Never Crashes on EADDRNOTAVAIL)
# ---------------------------------------------------------------------------

def _is_bind_unavailable_error(exc: OSError) -> bool:
    err_no = getattr(exc, "errno", None)
    win_err = getattr(exc, "winerror", None)
    return err_no in (errno.EADDRNOTAVAIL, errno.EADDRINUSE, errno.ENETDOWN, errno.ENETUNREACH) or win_err in (
        10049,  # WSAEADDRNOTAVAIL
        10048,  # WSAEADDRINUSE
        10050,  # WSAENETDOWN
    )


class ResilientMeshServer:
    """
    Runs the Edge Mesh Starlette App inside a separate `uvicorn.Server` with signals & lifespan
    disabled. If the overlay NIC is missing or drops (`EADDRNOTAVAIL`), degrades cleanly without
    crashing and retries with exponential backoff.
    """

    def __init__(
        self,
        edge_runtime: EdgeRuntime,
        *,
        mesh_mode: str = "auto",
        mesh_iface: str = "",
        mesh_port: int = DEFAULT_MESH_PORT,
        explicit_bind_ip: str = "",
        retry_initial_sec: float = 2.0,
        retry_max_sec: float = 60.0,
    ) -> None:
        self.edge_runtime = edge_runtime
        self.mesh_mode = mesh_mode
        self.mesh_iface = mesh_iface
        self.mesh_port = int(mesh_port)
        self.explicit_bind_ip = explicit_bind_ip.strip()
        self.retry_initial_sec = max(0.05, float(retry_initial_sec))
        self.retry_max_sec = max(self.retry_initial_sec, float(retry_max_sec))
        self.mesh_app = build_edge_mesh_app(edge_runtime)

        self.bound_url: str = ""
        self.bound_ip: str = ""
        self.last_error: str = ""
        self._server: Any = None
        self._stop_event = asyncio.Event()
        self._task: asyncio.Task[Any] | None = None

    def _resolve_bind_ip(self) -> tuple[str, str]:
        if self.explicit_bind_ip:
            return self.explicit_bind_ip, "explicit"
        cands = mesh_detect.detect_mesh_candidates(
            self.mesh_mode,
            explicit_iface=self.mesh_iface,
        )
        if not cands:
            return "", ""
        return cands[0].ip, cands[0].provider

    @staticmethod
    def _prebind_socket(bind_ip: str, port: int) -> socket.socket:
        family = socket.AF_INET6 if ":" in bind_ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((bind_ip, port))
            sock.listen(128)
            sock.setblocking(False)
            return sock
        except OSError:
            sock.close()
            raise

    async def start_background(self) -> None:
        if self.mesh_mode.lower() in ("off", "none", "0", "false") and not self.explicit_bind_ip:
            return
        self._stop_event.clear()
        self._task = asyncio.create_task(self._supervise_loop())

    async def _supervise_loop(self) -> None:
        import uvicorn

        backoff = self.retry_initial_sec
        while not self._stop_event.is_set():
            bind_ip, _prov = await asyncio.to_thread(self._resolve_bind_ip)
            if not bind_ip:
                self.bound_ip = ""
                self.bound_url = ""
                self.edge_runtime.set_advertised_mesh_urls([], bound_url="")
                self.last_error = "No overlay interface ready; operating via reverse_sse"
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=backoff)
                except asyncio.TimeoutError:
                    pass
                backoff = min(self.retry_max_sec, backoff * 2.0)
                continue

            try:
                sock = self._prebind_socket(bind_ip, self.mesh_port)
            except OSError as exc:
                self.bound_ip = ""
                self.bound_url = ""
                self.edge_runtime.set_advertised_mesh_urls([], bound_url="")
                self.last_error = f"Mesh bind failed on {bind_ip}:{self.mesh_port}: {exc}"
                self.edge_runtime.ctx.log.warning(
                    "ResilientMeshServer bind failed (%s); degrading cleanly to reverse_sse and retrying in %.1fs",
                    self.last_error,
                    backoff,
                )
                if not _is_bind_unavailable_error(exc):
                    self.edge_runtime.ctx.log.warning("Unexpected mesh bind OSError: %s", exc)
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=backoff)
                except asyncio.TimeoutError:
                    pass
                backoff = min(self.retry_max_sec, backoff * 2.0)
                continue

            host_fmt = f"[{bind_ip}]" if ":" in bind_ip else bind_ip
            actual_port = int(sock.getsockname()[1])
            self.bound_ip = bind_ip
            self.bound_url = f"http://{host_fmt}:{actual_port}"
            self.last_error = ""
            self.edge_runtime.set_advertised_mesh_urls([self.bound_url], bound_url=self.bound_url)
            backoff = self.retry_initial_sec

            config = uvicorn.Config(
                self.mesh_app,
                host=bind_ip,
                port=actual_port,
                lifespan="off",
                access_log=False,
                log_level="warning",
                timeout_keep_alive=30,
            )
            server = uvicorn.Server(config)
            server.install_signal_handlers = lambda: None  # Never hijack Local App signals
            self._server = server
            try:
                await server.serve(sockets=[sock])
            except Exception as exc:
                self.last_error = str(exc)
                self.edge_runtime.ctx.log.warning("ResilientMeshServer stopped with error: %s", exc)
            finally:
                self._server = None
                try:
                    sock.close()
                except Exception:
                    pass
                self.bound_ip = ""
                self.bound_url = ""
                self.edge_runtime.set_advertised_mesh_urls([], bound_url="")

            if not self._stop_event.is_set():
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=backoff)
                except asyncio.TimeoutError:
                    pass
                backoff = min(self.retry_max_sec, backoff * 2.0)

    async def stop(self) -> None:
        self._stop_event.set()
        srv = self._server
        if srv is not None:
            srv.should_exit = True
        if self._task is not None:
            try:
                await asyncio.wait_for(self._task, timeout=5.0)
            except Exception:
                self._task.cancel()
            self._task = None


# ---------------------------------------------------------------------------
# Pure-Stdlib Reverse SSE Client + threading.local() Keep-Alive Reply Pool
# ---------------------------------------------------------------------------

def _open_http_conn(hub_url: str, *, timeout: float) -> tuple[http.client.HTTPConnection, str]:
    parts = urlsplit(hub_url)
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    port = parts.port or (443 if scheme == "https" else 80)
    base_path = parts.path.rstrip("/")
    if scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host,
            port,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    return conn, base_path


class ReverseSseClient:
    """
    Zero-dep stdlib Reverse SSE client connecting Edge -> Hub (`/internal/nodes/stream`),
    dispatching `rpc_call` to a bounded `ThreadPoolExecutor`, and posting `accepted`/`progress`/`final`
    replies over a per-worker `threading.local()` Keep-Alive `http.client` connection pool.
    """

    def __init__(
        self,
        edge_runtime: EdgeRuntime,
        *,
        hub_url: str,
        allow_insecure_hub_http: bool = False,
        loop: asyncio.AbstractEventLoop | None = None,
        socket_timeout_sec: float = REVERSE_SSE_SOCKET_TIMEOUT_S,
        heartbeat_interval_sec: float = HEARTBEAT_INTERVAL_S,
        max_workers: int = REVERSE_REPLY_POOL_WORKERS,
    ) -> None:
        self.edge_runtime = edge_runtime
        self.hub_url = mesh_security.validate_edge_hub_url(
            hub_url,
            allow_insecure_hub_http=allow_insecure_hub_http,
            trusted_cidrs=edge_runtime.ctx.trusted_mesh_cidrs,
        )
        self.allow_insecure_hub_http = bool(allow_insecure_hub_http)
        self._loop = loop
        self.socket_timeout_sec = max(5.0, float(socket_timeout_sec))
        self.heartbeat_interval_sec = max(2.0, float(heartbeat_interval_sec))

        self._stop_event = threading.Event()
        self._reader_thread: threading.Thread | None = None
        self._hb_thread: threading.Thread | None = None
        self._pool = ThreadPoolExecutor(max_workers=max(1, int(max_workers)), thread_name_prefix="gembridge-edge-rpc")
        self._tls = threading.local()
        self._active_conn_gen = ""
        self._conn_lock = threading.Lock()
        self._sse_conn: http.client.HTTPConnection | None = None
        self._open_worker_conns: set[http.client.HTTPConnection] = set()

    def start(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        if loop is not None:
            self._loop = loop
        self._stop_event.clear()
        self._reader_thread = threading.Thread(
            target=self._reader_loop,
            name="gembridge-edge-sse-reader",
            daemon=True,
        )
        self._hb_thread = threading.Thread(
            target=self._heartbeat_loop,
            name="gembridge-edge-heartbeat",
            daemon=True,
        )
        self._reader_thread.start()
        self._hb_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        with self._conn_lock:
            c = self._sse_conn
            self._sse_conn = None
            worker_conns = list(self._open_worker_conns)
            self._open_worker_conns.clear()
        if c is not None:
            try:
                c.close()
            except Exception:
                pass
        for wc in worker_conns:
            try:
                wc.close()
            except Exception:
                pass
        self._pool.shutdown(wait=False, cancel_futures=True)
        if self._reader_thread is not None and self._reader_thread.is_alive():
            self._reader_thread.join(timeout=3.0)
        if self._hb_thread is not None and self._hb_thread.is_alive():
            self._hb_thread.join(timeout=2.0)

    def _get_worker_conn(self) -> tuple[http.client.HTTPConnection, str]:
        pair = getattr(self._tls, "conn_pair", None)
        if pair is None:
            pair = _open_http_conn(self.hub_url, timeout=15.0)
            self._tls.conn_pair = pair
            with self._conn_lock:
                self._open_worker_conns.add(pair[0])
        return pair

    def _reset_worker_conn(self) -> None:
        pair = getattr(self._tls, "conn_pair", None)
        if pair is not None:
            with self._conn_lock:
                self._open_worker_conns.discard(pair[0])
            try:
                pair[0].close()
            except Exception:
                pass
            self._tls.conn_pair = None

    def _post_signed_keepalive(
        self,
        subpath: str,
        body: bytes,
        *,
        content_type: str = "application/json",
        extra_headers: dict[str, str] | None = None,
        meta_header: str = "",
    ) -> tuple[int, bytes]:
        keys = self.edge_runtime.get_subkeys()
        nid = self.edge_runtime.get_node_id()
        if not keys or not nid:
            return 401, b""
        k_n2h, _ = keys

        for attempt in range(2):
            conn, base_path = self._get_worker_conn()
            full_path = f"{base_path}{subpath}"
            hdrs = mesh_security.sign_mesh_request(
                subkey=k_n2h,
                direction=mesh_security.DIRECTION_NODE_TO_HUB,
                method="POST",
                path=full_path,
                node_id=nid,
                body=body,
                meta_header=meta_header,
            )
            hdrs["Content-Type"] = content_type
            hdrs["Connection"] = "keep-alive"
            if extra_headers:
                hdrs.update(extra_headers)
            try:
                conn.request("POST", full_path, body=body, headers=hdrs)
                resp = conn.getresponse()
                data = resp.read()
                if resp.will_close:
                    self._reset_worker_conn()
                return int(resp.status), data
            except (http.client.RemoteDisconnected, http.client.CannotSendRequest, ConnectionResetError, BrokenPipeError, OSError):
                self._reset_worker_conn()
                if attempt == 0:
                    continue
                raise
        return 503, b""

    def _send_reply(
        self,
        *,
        conn_gen: str,
        rpc_id: str,
        kind: str,
        status_code: int = 200,
        payload: dict[str, Any] | None = None,
        raw_bin: bytes | None = None,
        seq: int = 0,
    ) -> None:
        envelope: dict[str, Any] = {
            "conn_gen": conn_gen,
            "rpc_id": rpc_id,
            "kind": kind,
            "status_code": int(status_code),
            "seq": int(seq),
            "payload": payload or {},
        }
        if raw_bin is not None:
            meta_json = json.dumps(envelope, ensure_ascii=True, separators=(",", ":"))
            if len(meta_json) <= 6144:
                self._post_signed_keepalive(
                    "/internal/nodes/reply",
                    raw_bin,
                    content_type="application/octet-stream",
                    extra_headers={"X-GemBridge-Reply-Meta": meta_json},
                    meta_header=meta_json,
                )
                return
            envelope = dict(envelope)
            pay_copy = dict(envelope.get("payload") or {})
            pay_copy["data_base64"] = base64.b64encode(raw_bin).decode("ascii")
            envelope["payload"] = pay_copy
        body = json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self._post_signed_keepalive("/internal/nodes/reply", body, content_type="application/json")

    def _handle_rpc_event(self, event_obj: dict[str, Any]) -> None:
        rpc_id = str(event_obj.get("rpc_id") or "").strip()
        conn_gen = str(event_obj.get("conn_gen") or self._active_conn_gen).strip()
        tool_name = str(event_obj.get("tool") or "").strip()
        arguments = event_obj.get("arguments") if isinstance(event_obj.get("arguments"), dict) else {}
        caller_meta = event_obj.get("caller") if isinstance(event_obj.get("caller"), dict) else {}
        lease_epoch = int(event_obj.get("lease_epoch") or 1)
        if not rpc_id or not tool_name:
            return

        # 1. Immediate `accepted` ACK (< 2s contract)
        try:
            self._send_reply(conn_gen=conn_gen, rpc_id=rpc_id, kind="accepted")
        except Exception:
            return

        # 2. Execute tool in-process on Edge's event loop
        prefer_bin = tool_name == "files_read_image"
        try:
            coro = self.edge_runtime.execute_rpc(
                rpc_id=rpc_id,
                tool_name=tool_name,
                arguments=arguments,
                caller_meta=caller_meta,
                lease_epoch=lease_epoch,
                prefer_binary=prefer_bin,
            )
            if self._loop is not None and self._loop.is_running():
                fut = asyncio.run_coroutine_threadsafe(coro, self._loop)
                st, payload, raw_bin = fut.result(timeout=60.0)
            else:
                st, payload, raw_bin = asyncio.run(coro)
        except Exception as exc:
            st, payload, raw_bin = 500, {"ok": False, "error": f"Edge execution error: {exc}"}, None

        # 3. Post `final` reply over Keep-Alive pool
        try:
            self._send_reply(
                conn_gen=conn_gen,
                rpc_id=rpc_id,
                kind="final",
                status_code=st,
                payload=payload,
                raw_bin=raw_bin,
            )
        except Exception:
            pass

    def _reader_loop(self) -> None:
        backoff = 1.0
        while not self._stop_event.is_set():
            keys = self.edge_runtime.get_subkeys()
            nid = self.edge_runtime.get_node_id()
            if not keys or not nid:
                self._stop_event.wait(2.0)
                continue
            k_n2h, _ = keys
            conn: http.client.HTTPConnection | None = None
            try:
                conn, base_path = _open_http_conn(self.hub_url, timeout=self.socket_timeout_sec)
                with self._conn_lock:
                    self._sse_conn = conn
                full_path = f"{base_path}/internal/nodes/stream"
                hdrs = mesh_security.sign_mesh_request(
                    subkey=k_n2h,
                    direction=mesh_security.DIRECTION_NODE_TO_HUB,
                    method="GET",
                    path=full_path,
                    node_id=nid,
                    body=b"",
                )
                hdrs["Accept"] = "text/event-stream"
                conn.request("GET", full_path, headers=hdrs)
                resp = conn.getresponse()
                if resp.status != 200:
                    resp.read()
                    raise RuntimeError(f"Hub stream returned HTTP {resp.status}")

                backoff = 1.0
                event_name = "message"
                data_lines: list[str] = []
                while not self._stop_event.is_set():
                    raw_line = resp.readline()
                    if not raw_line:
                        break
                    line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                    if not line:
                        if data_lines:
                            raw_data = "\n".join(data_lines)
                            try:
                                obj = json.loads(raw_data)
                            except Exception:
                                obj = None
                            if isinstance(obj, dict):
                                ev_type = str(obj.get("type") or event_name)
                                if ev_type == "hello":
                                    self._active_conn_gen = str(obj.get("conn_gen") or "")
                                    if obj.get("lease_epoch"):
                                        self.edge_runtime.sync_min_valid_lease_epoch(int(obj["lease_epoch"]))
                                    # Reconcile local jobs with Hub after reconnect
                                    reconcile = self.edge_runtime.build_job_reconcile_payload()
                                    self._pool.submit(
                                        self._send_reply,
                                        conn_gen=self._active_conn_gen,
                                        rpc_id="reconcile",
                                        kind="job_reconcile",
                                        payload=reconcile,
                                    )
                                elif ev_type == "rpc_call":
                                    self._pool.submit(self._handle_rpc_event, obj)
                        event_name = "message"
                        data_lines.clear()
                        continue
                    if line.startswith(":"):
                        continue
                    if line.startswith("event:"):
                        event_name = line[6:].strip()
                    elif line.startswith("data:"):
                        data_lines.append(line[5:].lstrip())
            except Exception:
                pass
            finally:
                with self._conn_lock:
                    if self._sse_conn is conn:
                        self._sse_conn = None
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
            if not self._stop_event.is_set():
                self._stop_event.wait(backoff)
                backoff = min(30.0, backoff * 2.0)

    def _heartbeat_loop(self) -> None:
        while not self._stop_event.wait(self.heartbeat_interval_sec):
            if not self.edge_runtime.get_subkeys():
                continue
            caps = self.edge_runtime.get_capabilities_snapshot()
            payload = {
                "os": caps["os"],
                "shell_dialect": caps["shell_dialect"],
                "path_sep": caps["path_sep"],
                "profile": caps["profile"],
                "writes_paused": caps["writes_paused"],
                "capabilities": caps,
                "mesh_endpoints": self.edge_runtime.get_advertised_mesh_urls(),
            }
            try:
                body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                st, raw = self._post_signed_keepalive("/internal/nodes/heartbeat", body)
                if st == 200 and raw:
                    obj = json.loads(raw.decode("utf-8"))
                    if isinstance(obj, dict) and obj.get("lease_epoch"):
                        self.edge_runtime.sync_min_valid_lease_epoch(int(obj["lease_epoch"]))
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Edge Enrollment Helper (`gembridge node join`)
# ---------------------------------------------------------------------------

def join_hub(
    *,
    hub_url: str,
    code: str,
    state_store: EdgeStateStore,
    mesh_mode: str = "auto",
    mesh_iface: str = "",
    mesh_port: int = DEFAULT_MESH_PORT,
    profile: str = "power",
    allow_insecure_hub_http: bool = False,
    trusted_cidrs: Sequence[Any] | None = None,
) -> dict[str, Any]:
    """Enroll this Edge node against a Hub using a 128-bit single-use join code."""
    clean_hub = mesh_security.validate_edge_hub_url(
        hub_url,
        allow_insecure_hub_http=allow_insecure_hub_http,
        trusted_cidrs=trusted_cidrs,
    )
    cands = mesh_detect.detect_mesh_candidates(mesh_mode, explicit_iface=mesh_iface)
    mesh_endpoints = [c.endpoint_url(mesh_port, scheme="http") for c in cands[:4]]

    body_obj = {
        "code": str(code or "").strip(),
        "os": platform.system().lower(),
        "shell_dialect": "powershell" if os.name == "nt" else "bash",
        "path_sep": os.sep,
        "profile": profile,
        "writes_paused": False,
        "capabilities": {
            "office_read": office_ops.has_office_read_support(),
            "office_write": office_ops.has_office_write_support(),
        },
        "mesh_endpoints": mesh_endpoints,
        "transport_pref": "reverse_sse" if mesh_mode.lower() in ("off", "none") else "auto",
    }
    body = json.dumps(body_obj, ensure_ascii=False).encode("utf-8")
    conn, base_path = _open_http_conn(clean_hub, timeout=15.0)
    try:
        conn.request(
            "POST",
            f"{base_path}/internal/nodes/join",
            body=body,
            headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
        )
        resp = conn.getresponse()
        raw = resp.read()
        data = json.loads(raw.decode("utf-8")) if raw else {}
        if resp.status != 200 or not isinstance(data, dict) or not data.get("ok"):
            raise RuntimeError(str(data.get("error") or f"Hub join failed with HTTP {resp.status}"))
    finally:
        conn.close()

    state_store.save_enrollment(
        node_id=str(data["node_id"]),
        alias=str(data.get("alias") or data["node_id"]),
        hub_url=clean_hub,
        master_secret=str(data["node_master_secret"]),
        lease_epoch=int(data.get("lease_epoch") or 1),
        allow_insecure_hub_http=allow_insecure_hub_http,
        mesh_mode=mesh_mode,
        mesh_port=mesh_port,
    )
    # Never echo node_master_secret in return summary
    return {
        "ok": True,
        "node_id": str(data["node_id"]),
        "alias": str(data.get("alias") or data["node_id"]),
        "hub_url": clean_hub,
        "lease_epoch": int(data.get("lease_epoch") or 1),
        "mesh_endpoints": mesh_endpoints,
    }
