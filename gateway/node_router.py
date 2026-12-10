#!/usr/bin/env python3
"""
Hub-side Multi-Device Dual-Mode Transport & NodeBroker (`gateway/node_router.py`).

Architecture guarantees:
- Strictly Python 3.11+ stdlib + Starlette (zero new dependencies).
- Non-blocking pure-stdlib `asyncio.open_connection` HTTP/1.1 Keep-Alive pool (max 6 conns/node,
  `allow_redirects=False`) for Direct Mesh RPCs and background 1.5s probes — never touches
  Python's default `asyncio.to_thread` threadpool.
- Anti-deadlock ASGI concurrency budget (`DEFAULT_LIMIT_CONCURRENCY = 256`):
  - `MAX_MCP_REMOTE_INFLIGHT = 32` + `MAX_MCP_REMOTE_QUEUE = 32` (fast-fail `503` beyond 64).
  - Hard-reserves `>= 96` ASGI slots for `/internal/nodes/*` control plane.
  - `MAX_NODE_CONCURRENT_RPC = 6`, `MAX_LARGE_PAYLOAD_RPC = 4`.
  - Asserts `uvicorn workers == 1` when multi-node Hub mode is active.
- Background probe hysteresis: 1 transport failure immediately degrades to `reverse_sse`;
  promotion back requires 2 consecutive probe successes + 30s cooldown.
- Boot-safe `conn_gen` CAS eviction on `GET /internal/nodes/stream` and `(node_id, conn_gen, rpc_id)`
  validation + 2s `accepted` ACK + 500ms-throttled `progress` forwarding on `POST /internal/nodes/reply`.
"""

from __future__ import annotations

import asyncio
import base64
import collections
from dataclasses import dataclass, field
import json
import os
import secrets
import ssl
import threading
import time
from typing import Any, Awaitable, Callable, Sequence
from urllib.parse import urlsplit

from starlette.requests import Request
from starlette.responses import JSONResponse, Response, StreamingResponse
from starlette.routing import Route

from . import mesh_security
from . import security
from .node_registry import NodeRegistry

# Anti-deadlock concurrency constants (within DEFAULT_LIMIT_CONCURRENCY = 256)
MAX_MCP_REMOTE_INFLIGHT = 32
MAX_MCP_REMOTE_QUEUE = 32
CONTROL_PLANE_RESERVED_SLOTS = 96
MAX_NODE_CONCURRENT_RPC = 6
MAX_LARGE_PAYLOAD_RPC = 4

# Transport & hysteresis tuning
MESH_PROBE_TIMEOUT_S = 1.5
PROMOTE_CONSECUTIVE_SUCCESSES = 2
PROMOTE_COOLDOWN_S = 30.0
REVERSE_SSE_HEARTBEAT_S = 15.0
REVERSE_ACCEPT_ACK_TIMEOUT_S = 2.0
DEFAULT_RPC_TIMEOUT_S = 45.0
PROGRESS_THROTTLE_S = 0.5
MAX_MESH_RESPONSE_BYTES = 8 * 1024 * 1024  # 8 MiB cap (supports 4 MiB image + overhead)

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_LARGE_PAYLOAD_TOOLS = frozenset({"files_read_image"})


class RemoteTransportError(RuntimeError):
    """Raised when a remote node transport attempt fails."""

    def __init__(self, message: str, *, status_code: int = 502, retryable: bool = True) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable


class RemoteCapacityExceededError(RemoteTransportError):
    """Immediate 503 fast-fail when remote MCP inflight+queue exceeds 64 slots."""

    def __init__(self, message: str = "Hub remote MCP capacity exceeded; retry shortly") -> None:
        super().__init__(message, status_code=503, retryable=True)


def assert_single_worker_hub(workers: int | None = None) -> None:
    """Hard-assert uvicorn workers == 1 when Hub multi-node mode is active."""
    if workers is not None and int(workers) != 1:
        raise RuntimeError(f"GemBridge Hub multi-node mode requires uvicorn workers == 1 (got {workers})")
    raw_wc = os.environ.get("WEB_CONCURRENCY", "").strip()
    if raw_wc:
        try:
            if int(raw_wc) != 1:
                raise RuntimeError(
                    f"GemBridge Hub multi-node mode requires WEB_CONCURRENCY == 1 (got {raw_wc})"
                )
        except ValueError:
            pass


# ---------------------------------------------------------------------------
# Pure-Stdlib Async HTTP/1.1 Keep-Alive Pool (Zero to_thread Blocking)
# ---------------------------------------------------------------------------

@dataclass
class _PooledConn:
    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    last_used: float = field(default_factory=time.monotonic)

    def is_closing(self) -> bool:
        return self.writer.is_closing() or self.reader.at_eof()


@dataclass
class Http11Response:
    status: int
    headers: dict[str, str]
    body: bytes


class AsyncHttp11Pool:
    """
    Lightweight pure-stdlib async HTTP/1.1 Keep-Alive client pool using `asyncio.open_connection`.
    Strictly enforces `allow_redirects=False`, bounded body size, and max 6 idle sockets per host.
    """

    def __init__(
        self,
        *,
        max_per_host: int = MAX_NODE_CONCURRENT_RPC,
        idle_ttl_sec: float = 25.0,
        max_response_bytes: int = MAX_MESH_RESPONSE_BYTES,
    ) -> None:
        self.max_per_host = max(1, int(max_per_host))
        self.idle_ttl_sec = max(1.0, float(idle_ttl_sec))
        self.max_response_bytes = max(4096, int(max_response_bytes))
        self._pools: dict[tuple[str, str, int], collections.deque[_PooledConn]] = {}
        self._closed = False

    async def close(self) -> None:
        self._closed = True
        for dq in list(self._pools.values()):
            while dq:
                pc = dq.popleft()
                try:
                    pc.writer.close()
                except Exception:
                    pass
        self._pools.clear()

    def _borrow(self, key: tuple[str, str, int]) -> _PooledConn | None:
        dq = self._pools.get(key)
        if not dq:
            return None
        now = time.monotonic()
        while dq:
            pc = dq.pop()
            if pc.is_closing() or (now - pc.last_used) > self.idle_ttl_sec:
                try:
                    pc.writer.close()
                except Exception:
                    pass
                continue
            return pc
        return None

    def _release(self, key: tuple[str, str, int], pc: _PooledConn) -> None:
        if self._closed or pc.is_closing():
            try:
                pc.writer.close()
            except Exception:
                pass
            return
        dq = self._pools.setdefault(key, collections.deque())
        pc.last_used = time.monotonic()
        dq.append(pc)
        while len(dq) > self.max_per_host:
            old = dq.popleft()
            try:
                old.writer.close()
            except Exception:
                pass

    async def _open(self, scheme: str, host: str, port: int, timeout: float) -> _PooledConn:
        ssl_ctx = ssl.create_default_context() if scheme == "https" else None
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port, ssl=ssl_ctx, limit=1024 * 1024),
            timeout=timeout,
        )
        return _PooledConn(reader=reader, writer=writer)

    async def _read_response(self, reader: asyncio.StreamReader, deadline: float) -> tuple[Http11Response, bool]:
        def _rem() -> float:
            r = deadline - time.monotonic()
            if r <= 0:
                raise asyncio.TimeoutError("HTTP/1.1 mesh response exceeded deadline")
            return r

        async def _readline() -> bytes:
            return await asyncio.wait_for(reader.readline(), timeout=_rem())

        async def _readexactly(n: int) -> bytes:
            return await asyncio.wait_for(reader.readexactly(n), timeout=_rem())

        status_line = await _readline()
        if not status_line:
            raise EOFError("Connection closed before HTTP status line")
        parts = status_line.decode("latin-1", errors="replace").strip().split(" ", 2)
        if len(parts) < 2 or not parts[0].upper().startswith("HTTP/"):
            raise RemoteTransportError("Malformed HTTP response status line")
        try:
            status = int(parts[1])
        except ValueError as exc:
            raise RemoteTransportError("Invalid HTTP status code") from exc

        headers: dict[str, str] = {}
        header_count = 0
        while True:
            line = await _readline()
            if not line or line in (b"\r\n", b"\n"):
                break
            header_count += 1
            if header_count > 128:
                raise RemoteTransportError("Too many HTTP response headers")
            raw_hdr = line.decode("latin-1", errors="replace").rstrip("\r\n")
            if ":" in raw_hdr:
                k, v = raw_hdr.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        # Mandatory SSRF protection: allow_redirects=False
        if status in _REDIRECT_STATUSES:
            raise RemoteTransportError(
                f"Blocked HTTP redirect ({status}) from mesh endpoint (allow_redirects=False)",
                status_code=502,
                retryable=False,
            )

        conn_hdr = headers.get("connection", "").lower()
        keep_alive = conn_hdr != "close"

        te = headers.get("transfer-encoding", "").lower()
        body_buf = bytearray()
        if "chunked" in te:
            while True:
                size_line = await _readline()
                if not size_line:
                    raise EOFError("Unexpected EOF in chunked body")
                size_str = size_line.decode("ascii", errors="replace").split(";", 1)[0].strip()
                chunk_size = int(size_str, 16)
                if chunk_size == 0:
                    # Consume trailing CRLF / optional trailers
                    while True:
                        tr = await _readline()
                        if not tr or tr in (b"\r\n", b"\n"):
                            break
                    break
                if len(body_buf) + chunk_size > self.max_response_bytes:
                    raise RemoteTransportError("Mesh response body exceeds size cap", status_code=502, retryable=False)
                chunk = await _readexactly(chunk_size)
                body_buf.extend(chunk)
                await _readexactly(2)  # CRLF
        elif "content-length" in headers:
            cl = int(headers["content-length"])
            if cl < 0 or cl > self.max_response_bytes:
                raise RemoteTransportError("Mesh response Content-Length exceeds cap", status_code=502, retryable=False)
            if cl > 0:
                body_buf.extend(await _readexactly(cl))
        else:
            keep_alive = False
            while True:
                chunk = await asyncio.wait_for(reader.read(65536), timeout=_rem())
                if not chunk:
                    break
                if len(body_buf) + len(chunk) > self.max_response_bytes:
                    raise RemoteTransportError("Mesh response body exceeds cap", status_code=502, retryable=False)
                body_buf.extend(chunk)

        return Http11Response(status=status, headers=headers, body=bytes(body_buf)), keep_alive

    async def request(
        self,
        method: str,
        base_url: str,
        path_and_query: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes = b"",
        timeout: float = 10.0,
    ) -> Http11Response:
        """Send an HTTP/1.1 request over the Keep-Alive pool with allow_redirects=False."""
        parts = urlsplit(base_url)
        scheme = parts.scheme.lower()
        host = parts.hostname or ""
        port = parts.port or (443 if scheme == "https" else 80)
        if not host:
            raise RemoteTransportError("Missing host in base_url", retryable=False)

        key = (scheme, host, port)
        host_hdr = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        req_headers: dict[str, str] = {
            "Host": host_hdr,
            "Connection": "keep-alive",
            "User-Agent": "GemBridge-Hub/1.0",
            "Content-Length": str(len(body)),
        }
        if headers:
            req_headers.update(headers)

        req_lines = [f"{method.upper()} {path_and_query} HTTP/1.1"]
        for k, v in req_headers.items():
            if "\r" in str(k) or "\n" in str(k) or "\r" in str(v) or "\n" in str(v):
                raise RemoteTransportError("Invalid CRLF in HTTP header", retryable=False)
            req_lines.append(f"{k}: {v}")
        raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1") + body

        deadline = time.monotonic() + max(0.1, float(timeout))
        last_exc: Exception | None = None
        for attempt in range(2):
            rem_open = deadline - time.monotonic()
            if rem_open <= 0:
                raise RemoteTransportError("HTTP/1.1 mesh transport timed out")
            reused = False
            pc = self._borrow(key)
            if pc is not None:
                reused = True
            else:
                try:
                    pc = await self._open(scheme, host, port, timeout=min(rem_open, 5.0))
                except Exception as exc:
                    raise RemoteTransportError(f"Failed to connect to {base_url}: {exc}") from exc

            try:
                rem_write = deadline - time.monotonic()
                if rem_write <= 0:
                    raise asyncio.TimeoutError("HTTP/1.1 write deadline expired")
                pc.writer.write(raw_req)
                await asyncio.wait_for(pc.writer.drain(), timeout=rem_write)
                resp, keep_alive = await self._read_response(pc.reader, deadline)
                if keep_alive:
                    self._release(key, pc)
                else:
                    try:
                        pc.writer.close()
                    except Exception:
                        pass
                return resp
            except RemoteTransportError:
                try:
                    pc.writer.close()
                except Exception:
                    pass
                raise
            except (EOFError, ConnectionResetError, BrokenPipeError, OSError) as exc:
                try:
                    pc.writer.close()
                except Exception:
                    pass
                last_exc = exc
                if reused and attempt == 0:
                    continue
                raise RemoteTransportError(f"HTTP/1.1 mesh transport error: {exc}") from exc
            except Exception as exc:
                try:
                    pc.writer.close()
                except Exception:
                    pass
                raise RemoteTransportError(f"HTTP/1.1 mesh transport failed: {exc}") from exc

        raise RemoteTransportError(f"HTTP/1.1 mesh transport failed: {last_exc}")


# ---------------------------------------------------------------------------
# Active Reverse SSE Connection & Pending RPC Tracking
# ---------------------------------------------------------------------------

@dataclass
class _NodeStreamConn:
    node_id: str
    conn_gen: str
    queue: asyncio.Queue[str | None]
    loop: asyncio.AbstractEventLoop
    connected_at: float = field(default_factory=time.monotonic)


@dataclass
class _PendingRpc:
    rpc_id: str
    node_id: str
    conn_gen: str
    accepted_event: asyncio.Event
    final_future: asyncio.Future[tuple[int, dict[str, Any], bytes | None]]
    on_progress: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None
    last_progress_seq: int = -1
    last_progress_emit_mono: float = 0.0


@dataclass
class _MeshProbeState:
    consecutive_successes: int = 0
    last_degrade_mono: float = 0.0
    ever_degraded: bool = False
    verified_url: str = ""
    verified_provider: str = ""
    last_probe_mono: float = 0.0
    probe_inflight: bool = False


# ---------------------------------------------------------------------------
# NodeTransport Abstraction & NodeBroker
# ---------------------------------------------------------------------------

class NodeTransport:
    """Abstract base interface for Hub -> Node RPC execution."""

    async def invoke(
        self,
        node_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        rpc_id: str,
        caller_meta: dict[str, Any],
        timeout_sec: float = DEFAULT_RPC_TIMEOUT_S,
        on_progress: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        raise NotImplementedError


class LocalTransport(NodeTransport):
    """In-process dispatch to the Hub's local GatewayContext."""

    def __init__(
        self,
        local_dispatcher: Callable[[str, dict[str, Any], dict[str, Any]], Awaitable[tuple[int, dict[str, Any]]]] | None = None,
    ) -> None:
        self._local_dispatcher = local_dispatcher

    async def invoke(
        self,
        node_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        rpc_id: str,
        caller_meta: dict[str, Any],
        timeout_sec: float = DEFAULT_RPC_TIMEOUT_S,
        on_progress: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        if self._local_dispatcher is None:
            return 500, {"ok": False, "error": "Local dispatcher not configured"}
        return await self._local_dispatcher(tool_name, arguments, caller_meta)


class DirectMeshHttpTransport(NodeTransport):
    """Direct encrypted overlay HTTP/1.1 Keep-Alive transport signed with k_hub_to_node."""

    def __init__(self, broker: NodeBroker) -> None:
        self.broker = broker

    async def invoke(
        self,
        node_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        rpc_id: str,
        caller_meta: dict[str, Any],
        timeout_sec: float = DEFAULT_RPC_TIMEOUT_S,
        on_progress: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        node = self.broker.registry.get_node(node_id)
        if not node:
            raise RemoteTransportError("Node not registered", status_code=404, retryable=False)
        mesh_url = str(node.get("active_mesh_url") or "").strip()
        if not mesh_url:
            raise RemoteTransportError("No verified mesh endpoint", status_code=502, retryable=True)
        # Re-validate SSRF guard defensively before dialing.
        mesh_security.validate_mesh_endpoint(
            mesh_url,
            trusted_cidrs=self.broker.trusted_mesh_cidrs,
            allow_loopback_for_test=self.broker.allow_loopback_mesh_for_test,
        )
        keys = self.broker.registry.get_node_keys(node_id)
        if keys is None:
            raise RemoteTransportError("Node keys unavailable or revoked", status_code=403, retryable=False)
        _, k_h2n = keys

        payload_obj = {
            "rpc_id": rpc_id,
            "tool": tool_name,
            "arguments": arguments,
            "caller": caller_meta,
            "lease_epoch": int(node.get("lease_epoch") or 1),
        }
        body = json.dumps(payload_obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        path = "/internal/node/rpc"
        sig_hdrs = mesh_security.sign_mesh_request(
            subkey=k_h2n,
            direction=mesh_security.DIRECTION_HUB_TO_NODE,
            method="POST",
            path=path,
            node_id=node_id,
            body=body,
        )
        sig_hdrs["Content-Type"] = "application/json"

        resp = await self.broker.http_pool.request(
            "POST",
            mesh_url,
            path,
            headers=sig_hdrs,
            body=body,
            timeout=timeout_sec,
        )
        ctype = resp.headers.get("content-type", "").lower()
        if "application/octet-stream" in ctype:
            meta_raw = resp.headers.get("x-gembridge-meta", "{}")
            try:
                meta = json.loads(meta_raw)
                if not isinstance(meta, dict):
                    meta = {}
            except Exception:
                meta = {}
            meta["data_base64"] = base64.b64encode(resp.body).decode("ascii")
            meta.setdefault("ok", resp.status < 400)
            return resp.status, meta

        try:
            parsed = json.loads(resp.body.decode("utf-8"))
            if not isinstance(parsed, dict):
                parsed = {"ok": resp.status < 400, "value": parsed}
        except Exception:
            parsed = {"ok": False, "error": resp.body.decode("utf-8", errors="replace")[:500]}
        return resp.status, parsed


class ReverseSseTransport(NodeTransport):
    """Zero-dep NAT-traversing Reverse SSE + HTTP POST reply transport."""

    def __init__(self, broker: NodeBroker) -> None:
        self.broker = broker

    async def invoke(
        self,
        node_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        rpc_id: str,
        caller_meta: dict[str, Any],
        timeout_sec: float = DEFAULT_RPC_TIMEOUT_S,
        on_progress: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        conn = self.broker.get_active_stream(node_id)
        if conn is None:
            raise RemoteTransportError("Target node reverse SSE stream is offline", status_code=503, retryable=False)
        node = self.broker.registry.get_node(node_id)
        lease_epoch = int(node.get("lease_epoch") or 1) if node else 1

        loop = asyncio.get_running_loop()
        pending = _PendingRpc(
            rpc_id=rpc_id,
            node_id=node_id,
            conn_gen=conn.conn_gen,
            accepted_event=asyncio.Event(),
            final_future=loop.create_future(),
            on_progress=on_progress,
        )
        self.broker.register_pending_rpc(pending)
        try:
            frame_obj = {
                "type": "rpc_call",
                "rpc_id": rpc_id,
                "conn_gen": conn.conn_gen,
                "tool": tool_name,
                "arguments": arguments,
                "caller": caller_meta,
                "lease_epoch": lease_epoch,
            }
            sse_data = f"event: rpc_call\ndata: {json.dumps(frame_obj, ensure_ascii=False, separators=(',', ':'))}\n\n"
            try:
                conn.queue.put_nowait(sse_data)
            except asyncio.QueueFull as exc:
                raise RemoteTransportError("Node reverse SSE queue full", status_code=503, retryable=True) from exc

            # Wait up to 2s for fast `accepted` ACK (or immediate final result)
            ack_task = asyncio.create_task(pending.accepted_event.wait())
            done, _ = await asyncio.wait(
                {ack_task, pending.final_future},
                timeout=self.broker.accept_ack_timeout_sec,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if not ack_task.done():
                ack_task.cancel()
                try:
                    await ack_task
                except BaseException:
                    pass
            if not done:
                raise RemoteTransportError(
                    "Edge node did not acknowledge RPC within 2s",
                    status_code=504,
                    retryable=True,
                )

            if pending.final_future.done():
                status_code, payload, raw_bin = pending.final_future.result()
            else:
                status_code, payload, raw_bin = await asyncio.wait_for(pending.final_future, timeout=timeout_sec)

            if raw_bin is not None:
                payload = dict(payload)
                payload["data_base64"] = base64.b64encode(raw_bin).decode("ascii")
            return status_code, payload
        finally:
            self.broker.unregister_pending_rpc(rpc_id)


class AutoTransport(NodeTransport):
    """Mesh-First dual-mode transport with immediate degrade & hysteresis re-promotion."""

    def __init__(self, broker: NodeBroker) -> None:
        self.broker = broker
        self.direct = DirectMeshHttpTransport(broker)
        self.reverse = ReverseSseTransport(broker)

    async def invoke(
        self,
        node_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        rpc_id: str,
        caller_meta: dict[str, Any],
        timeout_sec: float = DEFAULT_RPC_TIMEOUT_S,
        on_progress: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        node = self.broker.registry.get_node(node_id)
        if not node:
            raise RemoteTransportError("Node not found", status_code=404, retryable=False)

        tpref = str(node.get("transport_pref") or "auto").lower()
        use_direct = (
            tpref != "reverse_sse"
            and node.get("active_transport") == "direct_mesh"
            and bool(node.get("active_mesh_url"))
        )
        if use_direct:
            try:
                return await self.direct.invoke(
                    node_id,
                    tool_name,
                    arguments,
                    rpc_id=rpc_id,
                    caller_meta=caller_meta,
                    timeout_sec=timeout_sec,
                    on_progress=on_progress,
                )
            except RemoteTransportError as exc:
                if tpref == "direct_mesh" or not exc.retryable:
                    raise
                # Immediate 1-failure degrade to reverse_sse; keep same rpc_id for Edge idempotency!
                self.broker.record_direct_mesh_failure(node_id)
                if self.broker.get_active_stream(node_id) is None:
                    raise
                return await self.reverse.invoke(
                    node_id,
                    tool_name,
                    arguments,
                    rpc_id=rpc_id,
                    caller_meta=caller_meta,
                    timeout_sec=timeout_sec,
                    on_progress=on_progress,
                )

        # Trigger non-blocking background probe if node has mesh_endpoints and prefers auto/direct
        if tpref != "reverse_sse" and node.get("mesh_endpoints"):
            self.broker.schedule_background_probe(node_id)

        return await self.reverse.invoke(
            node_id,
            tool_name,
            arguments,
            rpc_id=rpc_id,
            caller_meta=caller_meta,
            timeout_sec=timeout_sec,
            on_progress=on_progress,
        )


class NodeBroker:
    """Central Hub multi-node broker managing streams, probes, failover, and concurrency caps."""

    def __init__(
        self,
        registry: NodeRegistry,
        *,
        trusted_mesh_cidrs: Sequence[Any] | None = None,
        reconnect_grace_sec: float = 20.0,
        promote_cooldown_sec: float = PROMOTE_COOLDOWN_S,
        accept_ack_timeout_sec: float = REVERSE_ACCEPT_ACK_TIMEOUT_S,
        on_topology_changed: Callable[[], None] | None = None,
        allow_loopback_mesh_for_test: bool = False,
    ) -> None:
        self.registry = registry
        self.trusted_mesh_cidrs = (
            mesh_security.parse_trusted_mesh_cidrs(None)
            if trusted_mesh_cidrs is None
            else tuple(trusted_mesh_cidrs)
        )
        self.reconnect_grace_sec = max(0.0, float(reconnect_grace_sec))
        self.promote_cooldown_sec = max(0.0, float(promote_cooldown_sec))
        self.accept_ack_timeout_sec = max(0.1, float(accept_ack_timeout_sec))
        self.on_topology_changed = on_topology_changed
        self.allow_loopback_mesh_for_test = bool(allow_loopback_mesh_for_test)

        self.nonce_cache = mesh_security.NonceReplayCache()
        self.http_pool = AsyncHttp11Pool(max_per_host=MAX_NODE_CONCURRENT_RPC)
        self.transport = AutoTransport(self)

        # Concurrency & anti-deadlock accounting
        self._cap_lock = threading.Lock()
        self._remote_waiting_and_inflight = 0
        self._remote_inflight_sem: asyncio.Semaphore | None = None
        self._large_payload_sem: asyncio.Semaphore | None = None
        self._node_sems: dict[str, asyncio.Semaphore] = {}
        self._sem_loop: Any = None

        # Active streams, pending RPCs, probe states, reconnect timers
        self._state_lock = threading.Lock()
        self._streams: dict[str, _NodeStreamConn] = {}
        self._pending: dict[str, _PendingRpc] = {}
        self._probe_states: dict[str, _MeshProbeState] = {}
        self._reconnect_timers: dict[str, asyncio.TimerHandle] = {}
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._reconciled_jobs: dict[str, list[dict[str, Any]]] = {}

    def _ensure_loop_sems(self) -> tuple[asyncio.Semaphore, asyncio.Semaphore]:
        loop = asyncio.get_running_loop()
        if self._sem_loop is not loop or self._remote_inflight_sem is None or self._large_payload_sem is None:
            self._sem_loop = loop
            self._remote_inflight_sem = asyncio.Semaphore(MAX_MCP_REMOTE_INFLIGHT)
            self._large_payload_sem = asyncio.Semaphore(MAX_LARGE_PAYLOAD_RPC)
            self._node_sems.clear()
        return self._remote_inflight_sem, self._large_payload_sem

    def _get_node_sem(self, node_id: str) -> asyncio.Semaphore:
        self._ensure_loop_sems()
        sem = self._node_sems.get(node_id)
        if sem is None:
            sem = asyncio.Semaphore(MAX_NODE_CONCURRENT_RPC)
            self._node_sems[node_id] = sem
        return sem

    def _notify_topology(self) -> None:
        if callable(self.on_topology_changed):
            try:
                self.on_topology_changed()
            except Exception:
                pass

    # ------------------------------------------------------------------
    # Stream Lifecycle (Boot-Safe conn_gen CAS Fencing + 20s Grace)
    # ------------------------------------------------------------------

    @staticmethod
    def _parse_conn_gen(conn_gen: str) -> tuple[str, int]:
        if ":" in conn_gen:
            b, s = conn_gen.rsplit(":", 1)
            try:
                return b, int(s)
            except ValueError:
                return b, 0
        return conn_gen, 0

    def attach_stream(self, node_id: str, conn_gen: str, loop: asyncio.AbstractEventLoop) -> _NodeStreamConn:
        q: asyncio.Queue[str | None] = asyncio.Queue(maxsize=128)
        new_conn = _NodeStreamConn(node_id=node_id, conn_gen=conn_gen, queue=q, loop=loop)
        old_conn: _NodeStreamConn | None = None
        old_timer: asyncio.TimerHandle | None = None
        new_boot, new_seq = self._parse_conn_gen(conn_gen)
        stale_incoming = False
        with self._state_lock:
            cur = self._streams.get(node_id)
            if cur is not None:
                cur_boot, cur_seq = self._parse_conn_gen(cur.conn_gen)
                if cur_boot == new_boot and new_seq < cur_seq:
                    stale_incoming = True
            if not stale_incoming:
                old_conn = cur
                self._streams[node_id] = new_conn
                old_timer = self._reconnect_timers.pop(node_id, None)
        if stale_incoming:
            self._evict_queue_nowait(new_conn.queue)
            return new_conn
        if old_timer is not None:
            try:
                old_timer.cancel()
            except Exception:
                pass
        if old_conn is not None:
            # Push eviction sentinel to old stream immediately (split-brain prevention)
            try:
                old_conn.loop.call_soon_threadsafe(self._evict_queue_nowait, old_conn.queue)
            except Exception:
                pass
            # Fail any pending RPCs bound to the evicted conn_gen
            self._fail_pending_for_conn(node_id, old_conn.conn_gen, "Node stream evicted by reconnect")
        self._notify_topology()
        return new_conn

    @staticmethod
    def _evict_queue_nowait(q: asyncio.Queue[str | None]) -> None:
        try:
            q.put_nowait(None)
        except asyncio.QueueFull:
            try:
                q.get_nowait()
                q.put_nowait(None)
            except Exception:
                pass

    def detach_stream_cas(self, node_id: str, my_conn_gen: str) -> bool:
        """
        CAS cleanup on SSE disconnect: cleans up ONLY if active_conn.conn_gen == my_conn_gen.
        Enters fixed `reconnecting` grace period before marking `offline` & notifying clients.
        """
        evicted_self = False
        with self._state_lock:
            cur = self._streams.get(node_id)
            if cur is None or cur.conn_gen != my_conn_gen:
                return False
            self._streams.pop(node_id, None)
            evicted_self = True
        if evicted_self:
            self._fail_pending_for_conn(node_id, my_conn_gen, "Edge reverse SSE stream disconnected")
            node = self.registry.get_node(node_id)
            if node and node["status"] != "revoked":
                if self.reconnect_grace_sec <= 0.0:
                    self.registry.update_hot_state(node_id, status="offline")
                    self._notify_topology()
                else:
                    self.registry.update_hot_state(node_id, status="reconnecting")
                    try:
                        loop = asyncio.get_running_loop()

                        def _mark_offline() -> None:
                            with self._state_lock:
                                self._reconnect_timers.pop(node_id, None)
                                if node_id in self._streams:
                                    return
                            n = self.registry.get_node(node_id)
                            if n and n["status"] == "reconnecting":
                                self.registry.update_hot_state(node_id, status="offline")
                                self._notify_topology()

                        handle = loop.call_later(self.reconnect_grace_sec, _mark_offline)
                        with self._state_lock:
                            prev_t = self._reconnect_timers.pop(node_id, None)
                            if prev_t is not None:
                                prev_t.cancel()
                            self._reconnect_timers[node_id] = handle
                    except RuntimeError:
                        self.registry.update_hot_state(node_id, status="offline")
                        self._notify_topology()
        return evicted_self

    def evict_node(self, node_id: str) -> None:
        """Immediately evict an active node stream (called on revoke)."""
        with self._state_lock:
            old_conn = self._streams.pop(node_id, None)
            old_timer = self._reconnect_timers.pop(node_id, None)
            self._probe_states.pop(node_id, None)
        if old_timer is not None:
            try:
                old_timer.cancel()
            except Exception:
                pass
        if old_conn is not None:
            try:
                old_conn.loop.call_soon_threadsafe(self._evict_queue_nowait, old_conn.queue)
            except Exception:
                pass
            self._fail_pending_for_conn(node_id, old_conn.conn_gen, "Node revoked")
        self._notify_topology()

    def get_active_stream(self, node_id: str) -> _NodeStreamConn | None:
        with self._state_lock:
            return self._streams.get(node_id)

    def register_pending_rpc(self, pending: _PendingRpc) -> None:
        with self._state_lock:
            self._pending[pending.rpc_id] = pending

    def unregister_pending_rpc(self, rpc_id: str) -> None:
        with self._state_lock:
            self._pending.pop(rpc_id, None)

    def _fail_pending_for_conn(self, node_id: str, conn_gen: str, reason: str) -> None:
        with self._state_lock:
            victims = [
                p
                for p in self._pending.values()
                if p.node_id == node_id and p.conn_gen == conn_gen
            ]
        for p in victims:
            if not p.final_future.done():
                try:
                    p.final_future.get_loop().call_soon_threadsafe(
                        p.final_future.set_exception,
                        RemoteTransportError(reason, status_code=503, retryable=False),
                    )
                except Exception:
                    pass

    # ------------------------------------------------------------------
    # Reply Frame Handling ((node_id, conn_gen, rpc_id) Verification)
    # ------------------------------------------------------------------

    async def handle_reply_frame(
        self,
        *,
        node_id: str,
        conn_gen: str,
        rpc_id: str,
        kind: str,
        status_code: int = 200,
        payload: dict[str, Any] | None = None,
        raw_bytes: bytes | None = None,
        seq: int = 0,
    ) -> tuple[bool, int, str]:
        if kind == "job_reconcile":
            active = self.get_active_stream(node_id)
            if active is None or active.conn_gen != conn_gen:
                return False, 409, "Stale conn_gen for job_reconcile"
            jobs = payload.get("jobs") if isinstance(payload, dict) else []
            if isinstance(jobs, list):
                with self._state_lock:
                    self._reconciled_jobs[node_id] = [dict(j) for j in jobs if isinstance(j, dict)]
            self.registry.update_hot_state(node_id, last_seen_at=time.time())
            return True, 200, ""

        with self._state_lock:
            pending = self._pending.get(rpc_id)
        if pending is None:
            return False, 404, "Unknown or completed rpc_id"
        if pending.node_id != node_id or pending.conn_gen != conn_gen:
            return False, 409, "Mismatched (node_id, conn_gen) for rpc_id"

        self.registry.update_hot_state(node_id, last_seen_at=time.time())

        if kind == "accepted":
            pending.accepted_event.set()
            return True, 200, ""

        if kind == "progress":
            # Discard late progress frames after final or out-of-order seq
            if pending.final_future.done():
                return True, 200, ""
            if seq <= pending.last_progress_seq:
                return True, 200, ""
            pending.last_progress_seq = seq
            now_mono = time.monotonic()
            if (now_mono - pending.last_progress_emit_mono) >= PROGRESS_THROTTLE_S:
                pending.last_progress_emit_mono = now_mono
                if callable(pending.on_progress):
                    try:
                        res = pending.on_progress(dict(payload or {}))
                        if asyncio.iscoroutine(res):
                            await res
                    except Exception:
                        pass
            return True, 200, ""

        if kind == "final":
            pending.accepted_event.set()
            if not pending.final_future.done():
                pending.final_future.set_result((int(status_code), dict(payload or {}), raw_bytes))
            return True, 200, ""

        return False, 400, f"Unknown reply kind: {kind!r}"

    # ------------------------------------------------------------------
    # Background Mesh Probe & Failover Hysteresis
    # ------------------------------------------------------------------

    def record_direct_mesh_failure(self, node_id: str) -> None:
        """Immediate 1-failure degrade to reverse_sse and start 30s promotion cooldown."""
        now_mono = time.monotonic()
        with self._state_lock:
            ps = self._probe_states.setdefault(node_id, _MeshProbeState())
            ps.consecutive_successes = 0
            ps.last_degrade_mono = now_mono
            ps.ever_degraded = True
            ps.verified_url = ""
            ps.verified_provider = ""
        self.registry.update_hot_state(
            node_id,
            active_transport="reverse_sse",
            active_mesh_url="",
            active_mesh_provider="",
        )

    async def probe_node_mesh_once(self, node_id: str, *, force_promote: bool = False) -> dict[str, Any]:
        """
        Probe all candidate `mesh_endpoints` for `node_id` in parallel within <= 1.5s using
        zero-token Challenge-Response `GET /internal/node/ping?nonce=...`.
        Enforces 2 consecutive probe successes + 30s cooldown after degrade before promotion.
        """
        node = self.registry.get_node(node_id)
        if not node:
            return {"ok": False, "error": "Node not found"}
        keys = self.registry.get_node_keys(node_id)
        if keys is None:
            return {"ok": False, "error": "Node keys unavailable"}
        k_n2h, _ = keys

        endpoints = list(node.get("mesh_endpoints") or [])
        if not endpoints:
            return {"ok": False, "error": "No mesh_endpoints advertised"}

        valid_eps: list[str] = []
        for raw_ep in endpoints:
            try:
                norm_url, _, _ = mesh_security.validate_mesh_endpoint(
                    raw_ep,
                    trusted_cidrs=self.trusted_mesh_cidrs,
                    allow_loopback_for_test=self.allow_loopback_mesh_for_test,
                )
                valid_eps.append(norm_url)
            except mesh_security.NodeValidationError:
                continue

        if not valid_eps:
            return {"ok": False, "error": "No valid trusted mesh endpoints"}

        async def _probe_one(url: str) -> tuple[str, float] | None:
            nonce = mesh_security.generate_ping_nonce()
            t0 = time.monotonic()
            try:
                resp = await self.http_pool.request(
                    "GET",
                    url,
                    f"/internal/node/ping?nonce={nonce}",
                    headers={"X-GemBridge-Advertised-Url": url},
                    timeout=MESH_PROBE_TIMEOUT_S,
                )
                if resp.status != 200:
                    return None
                data = json.loads(resp.body.decode("utf-8"))
                if not isinstance(data, dict) or not data.get("ok"):
                    return None
                if str(data.get("node_id") or "") != node_id:
                    return None
                if str(data.get("nonce") or "") != nonce:
                    return None
                proof = str(data.get("proof") or "")
                if not mesh_security.verify_ping_proof(
                    k_node_to_hub=k_n2h,
                    node_id=node_id,
                    nonce=nonce,
                    advertised_url=url,
                    proof=proof,
                ):
                    return None
                rtt_ms = (time.monotonic() - t0) * 1000.0
                return url, rtt_ms
            except Exception:
                return None

        tasks = [asyncio.create_task(_probe_one(ep)) for ep in valid_eps]
        winner: tuple[str, float] | None = None
        try:
            done, pending = await asyncio.wait(tasks, timeout=MESH_PROBE_TIMEOUT_S)
            for t in pending:
                t.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            successes = [t.result() for t in done if not t.cancelled() and t.exception() is None and t.result() is not None]
            if successes:
                successes.sort(key=lambda item: item[1])  # fastest RTT
                winner = successes[0]
        except Exception:
            winner = None

        now_mono = time.monotonic()
        with self._state_lock:
            ps = self._probe_states.setdefault(node_id, _MeshProbeState())
            ps.last_probe_mono = now_mono
            if winner is None:
                ps.consecutive_successes = 0
                return {"ok": False, "node_id": node_id, "promoted": False, "error": "Mesh ping failed"}

            win_url, rtt_ms = winner
            ps.consecutive_successes += 1
            cooldown_elapsed = (not ps.ever_degraded) or ((now_mono - ps.last_degrade_mono) >= self.promote_cooldown_sec)
            should_promote = force_promote or (
                ps.consecutive_successes >= PROMOTE_CONSECUTIVE_SUCCESSES and cooldown_elapsed
            )
            consec = ps.consecutive_successes
            if should_promote:
                ps.verified_url = win_url

        if should_promote:
            prov = mesh_security.infer_mesh_provider(win_url)
            await asyncio.to_thread(
                self.registry.update_hot_state,
                node_id,
                active_transport="direct_mesh",
                active_mesh_url=win_url,
                active_mesh_provider=prov,
                probe_rtt_ms=rtt_ms,
                last_seen_at=time.time(),
            )
        else:
            await asyncio.to_thread(self.registry.update_hot_state, node_id, probe_rtt_ms=rtt_ms)

        return {
            "ok": True,
            "node_id": node_id,
            "url": win_url,
            "rtt_ms": round(rtt_ms, 2),
            "consecutive_successes": consec,
            "cooldown_elapsed": cooldown_elapsed,
            "promoted": should_promote,
        }

    def schedule_background_probe(self, node_id: str) -> None:
        """Fire-and-forget background mesh probe (never blocks synchronous RPC path)."""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        now_mono = time.monotonic()
        with self._state_lock:
            ps = self._probe_states.setdefault(node_id, _MeshProbeState())
            if ps.probe_inflight or (now_mono - ps.last_probe_mono) < 2.0:
                return
            ps.probe_inflight = True

        async def _run() -> None:
            try:
                await self.probe_node_mesh_once(node_id)
            finally:
                with self._state_lock:
                    st = self._probe_states.get(node_id)
                    if st is not None:
                        st.probe_inflight = False

        task = loop.create_task(_run())
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    # ------------------------------------------------------------------
    # Concurrency-Guarded Remote RPC Dispatch
    # ------------------------------------------------------------------

    async def invoke_remote(
        self,
        node_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        caller_meta: dict[str, Any],
        timeout_sec: float = DEFAULT_RPC_TIMEOUT_S,
        on_progress: Callable[[dict[str, Any]], Awaitable[None] | None] | None = None,
        rpc_id: str | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """
        Execute a remote tool call with anti-deadlock concurrency limits:
        - Caps total remote MCP calls at 64 (`32` inflight + `32` queue); fast-fails `503` beyond 64.
        - Enforces per-node semaphore (`6`) and large-payload semaphore (`4` for `files_read_image`).
        """
        max_total = MAX_MCP_REMOTE_INFLIGHT + MAX_MCP_REMOTE_QUEUE
        with self._cap_lock:
            if self._remote_waiting_and_inflight >= max_total:
                raise RemoteCapacityExceededError()
            self._remote_waiting_and_inflight += 1

        try:
            global_sem, large_sem = self._ensure_loop_sems()
            node_sem = self._get_node_sem(node_id)
            is_large = tool_name in _LARGE_PAYLOAD_TOOLS
            eff_rpc_id = rpc_id or f"rpc_{secrets.token_hex(12)}"

            async with global_sem:
                async with node_sem:
                    if is_large:
                        async with large_sem:
                            return await self.transport.invoke(
                                node_id,
                                tool_name,
                                arguments,
                                rpc_id=eff_rpc_id,
                                caller_meta=caller_meta,
                                timeout_sec=timeout_sec,
                                on_progress=on_progress,
                            )
                    return await self.transport.invoke(
                        node_id,
                        tool_name,
                        arguments,
                        rpc_id=eff_rpc_id,
                        caller_meta=caller_meta,
                        timeout_sec=timeout_sec,
                        on_progress=on_progress,
                    )
        finally:
            with self._cap_lock:
                self._remote_waiting_and_inflight = max(0, self._remote_waiting_and_inflight - 1)

    async def close(self) -> None:
        with self._state_lock:
            for t in list(self._reconnect_timers.values()):
                try:
                    t.cancel()
                except Exception:
                    pass
            self._reconnect_timers.clear()
            for conn in list(self._streams.values()):
                try:
                    conn.loop.call_soon_threadsafe(self._evict_queue_nowait, conn.queue)
                except Exception:
                    pass
            self._streams.clear()
        for task in list(self._bg_tasks):
            task.cancel()
        self._bg_tasks.clear()
        await self.http_pool.close()


# ---------------------------------------------------------------------------
# Hub Internal Starlette Routes (/internal/nodes/{join,stream,reply,heartbeat})
# ---------------------------------------------------------------------------

def build_hub_node_routes(ctx: Any) -> list[Route]:
    """Build Starlette routes for Hub internal node control plane (`/internal/nodes/*`)."""

    def _get_broker() -> NodeBroker | None:
        return getattr(ctx, "node_broker", None)

    def _get_registry() -> NodeRegistry | None:
        return getattr(ctx, "node_registry", None)

    def _verify_node_hmac(request: Request, body: bytes, *, meta_header: str = "") -> tuple[str | None, JSONResponse | None]:
        broker = _get_broker()
        reg = _get_registry()
        if broker is None or reg is None:
            return None, JSONResponse({"ok": False, "error": "Node broker unavailable"}, status_code=503)
        node_id = (request.headers.get(mesh_security.HDR_NODE_ID) or "").strip()
        if not mesh_security.is_valid_remote_node_id(node_id):
            return None, JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
        keys = reg.get_node_keys(node_id)
        if keys is None:
            return None, JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
        k_n2h, _ = keys
        ok, reason = mesh_security.verify_mesh_request(
            subkey=k_n2h,
            direction=mesh_security.DIRECTION_NODE_TO_HUB,
            method=request.method,
            path=request.url.path,
            headers=request.headers,
            body=body,
            expected_node_id=node_id,
            nonce_cache=broker.nonce_cache,
            meta_header=meta_header,
        )
        if not ok:
            security.audit_event(
                ctx,
                security._client_ip(ctx, request),
                request.method,
                request.url.path,
                401,
                {"reason": reason, "node_id": node_id},
            )
            return None, JSONResponse({"ok": False, "error": f"Unauthorized ({reason})"}, status_code=401)
        return node_id, None

    async def handle_node_join(request: Request) -> Response:
        broker = _get_broker()
        reg = _get_registry()
        if broker is None or reg is None:
            return JSONResponse({"ok": False, "error": "Node broker unavailable"}, status_code=503)
        ip = security._client_ip(ctx, request)
        try:
            body = await security._read_json_body(request, max_bytes=64 * 1024)
        except Exception as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        code = str(body.get("code") or "").strip()
        raw_eps = body.get("mesh_endpoints") or []
        valid_eps: list[str] = []
        if isinstance(raw_eps, list):
            for ep in raw_eps[:8]:
                if not isinstance(ep, str) or not ep.strip():
                    continue
                try:
                    norm_url, _, _ = mesh_security.validate_mesh_endpoint(
                        ep,
                        trusted_cidrs=broker.trusted_mesh_cidrs,
                        allow_loopback_for_test=broker.allow_loopback_mesh_for_test,
                    )
                    valid_eps.append(norm_url)
                except mesh_security.NodeValidationError as exc:
                    return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        ok, status_code, err_msg, res = await asyncio.to_thread(
            reg.consume_join_code,
            code,
            client_ip=ip,
            os_name=str(body.get("os") or ""),
            shell_dialect=str(body.get("shell_dialect") or ""),
            path_sep=str(body.get("path_sep") or "/"),
            profile=str(body.get("profile") or "power"),
            writes_paused=bool(body.get("writes_paused", False)),
            capabilities=body.get("capabilities") if isinstance(body.get("capabilities"), dict) else {},
            mesh_endpoints=valid_eps,
            transport_pref=str(body.get("transport_pref") or "auto"),
        )
        if not ok or res is None:
            security.audit_event(ctx, ip, "POST", "/internal/nodes/join", status_code, {"reason": err_msg})
            hdrs = {"Retry-After": "10"} if status_code == 429 else None
            return JSONResponse({"ok": False, "error": err_msg}, status_code=status_code, headers=hdrs)

        security.audit_event(ctx, ip, "POST", "/internal/nodes/join", 200, {"node_id": res["node_id"]})
        if valid_eps:
            broker.schedule_background_probe(res["node_id"])
        broker._notify_topology()
        return JSONResponse(res, status_code=200, headers={"Cache-Control": "no-store"})

    async def handle_node_stream(request: Request) -> Response:
        node_id, err = _verify_node_hmac(request, b"")
        if err is not None or node_id is None:
            return err or JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
        broker = _get_broker()
        reg = _get_registry()
        assert broker is not None and reg is not None

        conn_gen = await asyncio.to_thread(reg.issue_conn_gen, node_id)
        if not conn_gen:
            return JSONResponse({"ok": False, "error": "Node revoked"}, status_code=403)
        node = reg.get_node(node_id) or {}
        lease_epoch = int(node.get("lease_epoch") or 1)
        loop = asyncio.get_running_loop()
        stream_conn = broker.attach_stream(node_id, conn_gen, loop)

        if node.get("mesh_endpoints") and str(node.get("transport_pref") or "auto") != "reverse_sse":
            broker.schedule_background_probe(node_id)

        headers = {
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
            "X-GemBridge-Conn-Gen": conn_gen,
        }

        async def _gen():
            try:
                yield ": connected\n\n"
                hello = {
                    "type": "hello",
                    "node_id": node_id,
                    "conn_gen": conn_gen,
                    "lease_epoch": lease_epoch,
                    "hub_boot_id": reg.hub_boot_id,
                }
                yield f"event: hello\ndata: {json.dumps(hello, separators=(',', ':'))}\n\n"
                while True:
                    if ctx.shutdown_event.is_set():
                        break
                    if await request.is_disconnected():
                        break
                    try:
                        item = await asyncio.wait_for(stream_conn.queue.get(), timeout=REVERSE_SSE_HEARTBEAT_S)
                    except asyncio.TimeoutError:
                        if await request.is_disconnected():
                            break
                        yield ": ping\n\n"
                        continue
                    if item is None:
                        break
                    yield item
            except asyncio.CancelledError:
                pass
            finally:
                broker.detach_stream_cas(node_id, conn_gen)

        return StreamingResponse(_gen(), media_type="text/event-stream", headers=headers)

    async def handle_node_reply(request: Request) -> Response:
        chunks: list[bytes] = []
        total = 0
        max_b = MAX_MESH_RESPONSE_BYTES
        async for chunk in request.stream():
            total += len(chunk)
            if total > max_b:
                return JSONResponse({"ok": False, "error": "Reply body exceeds limit"}, status_code=413)
            chunks.append(chunk)
        raw_body = b"".join(chunks)

        ctype = (request.headers.get("content-type") or "").lower()
        meta_hdr_raw = (request.headers.get("x-gembridge-reply-meta") or "") if "application/octet-stream" in ctype else ""
        node_id, err = _verify_node_hmac(request, raw_body, meta_header=meta_hdr_raw)
        if err is not None or node_id is None:
            return err or JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
        broker = _get_broker()
        assert broker is not None

        raw_bin: bytes | None = None
        if "application/octet-stream" in ctype:
            meta_hdr = meta_hdr_raw or "{}"
            try:
                envelope = json.loads(meta_hdr)
                if not isinstance(envelope, dict):
                    raise ValueError("Invalid reply meta header")
            except Exception as exc:
                return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
            raw_bin = raw_body
        else:
            try:
                envelope = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
                if not isinstance(envelope, dict):
                    raise ValueError("Reply body must be a JSON object")
            except Exception as exc:
                return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        conn_gen = str(envelope.get("conn_gen") or "").strip()
        rpc_id = str(envelope.get("rpc_id") or "").strip()
        kind = str(envelope.get("kind") or "final").strip().lower()
        status_code = int(envelope.get("status_code") or 200)
        seq = int(envelope.get("seq") or 0)
        payload = envelope.get("payload") if isinstance(envelope.get("payload"), dict) else {}

        ok, st, msg = await broker.handle_reply_frame(
            node_id=node_id,
            conn_gen=conn_gen,
            rpc_id=rpc_id,
            kind=kind,
            status_code=status_code,
            payload=payload,
            raw_bytes=raw_bin,
            seq=seq,
        )
        if not ok:
            return JSONResponse({"ok": False, "error": msg}, status_code=st)
        return JSONResponse({"ok": True}, status_code=200)

    async def handle_node_heartbeat(request: Request) -> Response:
        raw_body = await request.body()
        if len(raw_body) > 64 * 1024:
            return JSONResponse({"ok": False, "error": "Heartbeat too large"}, status_code=413)
        node_id, err = _verify_node_hmac(request, raw_body)
        if err is not None or node_id is None:
            return err or JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)
        broker = _get_broker()
        reg = _get_registry()
        assert broker is not None and reg is not None

        try:
            body = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
            if not isinstance(body, dict):
                raise ValueError("Heartbeat body must be JSON object")
        except Exception as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        valid_eps: list[str] | None = None
        if "mesh_endpoints" in body:
            raw_eps = body.get("mesh_endpoints")
            if isinstance(raw_eps, list):
                valid_eps = []
                for ep in raw_eps[:8]:
                    if not isinstance(ep, str) or not ep.strip():
                        continue
                    try:
                        norm_url, _, _ = mesh_security.validate_mesh_endpoint(
                            ep,
                            trusted_cidrs=broker.trusted_mesh_cidrs,
                            allow_loopback_for_test=broker.allow_loopback_mesh_for_test,
                        )
                        valid_eps.append(norm_url)
                    except mesh_security.NodeValidationError as exc:
                        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

        await asyncio.to_thread(
            reg.update_hot_state,
            node_id,
            last_seen_at=time.time(),
            writes_paused=body.get("writes_paused") if "writes_paused" in body else None,
            profile=body.get("profile") if "profile" in body else None,
            os_name=body.get("os") if "os" in body else None,
            shell_dialect=body.get("shell_dialect") if "shell_dialect" in body else None,
            path_sep=body.get("path_sep") if "path_sep" in body else None,
            capabilities=body.get("capabilities") if isinstance(body.get("capabilities"), dict) else None,
            mesh_endpoints=valid_eps,
        )
        node = reg.get_node(node_id) or {}
        if node.get("mesh_endpoints") and node.get("active_transport") != "direct_mesh" and node.get("transport_pref") != "reverse_sse":
            broker.schedule_background_probe(node_id)
        return JSONResponse(
            {
                "ok": True,
                "node_id": node_id,
                "lease_epoch": int(node.get("lease_epoch") or 1),
                "active_transport": node.get("active_transport", "reverse_sse"),
            },
            status_code=200,
        )

    return [
        Route("/internal/nodes/join", handle_node_join, methods=["POST"]),
        Route("/internal/nodes/stream", handle_node_stream, methods=["GET"]),
        Route("/internal/nodes/reply", handle_node_reply, methods=["POST"]),
        Route("/internal/nodes/heartbeat", handle_node_heartbeat, methods=["POST"]),
    ]
