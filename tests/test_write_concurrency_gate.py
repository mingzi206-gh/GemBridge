#!/usr/bin/env python3
"""Phase B tests: declarative write_lane gate, async collab activity, and instance-scoped overview caches."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import secrets
import tempfile
import time
from typing import Any
import unittest
from unittest.mock import patch

from gateway import office_ops, task_gateway, ui_bridge
from gateway.mcp import schemas as mcp_schemas
from gateway.mcp import transport as mcp_transport


async def _asgi_req(
    app: Any,
    method: str,
    path: str,
    *,
    payload: Any = None,
    token: str = "",
    headers: dict[str, str] | None = None,
    client_ip: str = "127.0.0.1",
) -> tuple[int, dict[str, str], Any]:
    raw_headers: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8787")]
    body = b""
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
        raw_headers.append((b"content-type", b"application/json"))
    if token:
        raw_headers.append((b"authorization", f"Bearer {token}".encode("ascii")))
    for k, v in (headers or {}).items():
        raw_headers.append((k.lower().encode("ascii"), v.encode("utf-8")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "client": (client_ip, 54321),
        "server": ("127.0.0.1", 8787),
    }
    sent = False
    status = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    resp_done = asyncio.Event()

    async def receive() -> dict:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await resp_done.wait()
        return {"type": "http.disconnect"}

    async def send(msg: dict[str, Any]) -> None:
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            resp_headers.update({k.decode("latin-1").lower(): v.decode("latin-1") for k, v in msg.get("headers") or []})
        elif msg["type"] == "http.response.body":
            if not msg.get("more_body", False):
                resp_done.set()
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    raw = b"".join(chunks)
    if not raw:
        return status, resp_headers, None
    try:
        return status, resp_headers, json.loads(raw.decode("utf-8"))
    except Exception:
        return status, resp_headers, raw.decode("utf-8", errors="replace")


def _close_app(app: Any) -> None:
    ctx = getattr(app.state, "ctx", None)
    if ctx is None:
        return
    if getattr(ctx, "memory", None) is not None:
        ctx.memory.close()
    if getattr(ctx, "collab", None) is not None:
        ctx.collab.close()
    ctx.close_loggers()


class TestWriteConcurrencyGateAndCaches(unittest.TestCase):
    def test_declarative_write_lane_and_schema_hint(self) -> None:
        expected = {"files_patch", "files_write", "files_move", "files_delete", "office_write"}
        self.assertEqual(set(mcp_schemas.WRITE_TOOL_NAMES), expected)
        for name in expected:
            self.assertEqual(mcp_schemas.get_tool_write_lane(name), "fs")
        for read_name in ("files_read", "files_list", "files_search", "workspace_spec", "office_read", ""):
            self.assertIsNone(mcp_schemas.get_tool_write_lane(read_name))
        fw_desc = mcp_schemas.TOOL_REGISTRY["files_write"].schema["description"]
        self.assertIn("files_patch", fw_desc)
        self.assertIn("parallel large writes", fw_desc)

    def test_per_session_write_gate_caps_concurrency_reads_bypass_and_sessions_isolated(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_wgate_") as td:
            root = Path(td).resolve()
            ws, home = root / "ws", root / "home"
            ws.mkdir()
            home.mkdir()
            tok = "tok_" + secrets.token_hex(24)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={"TASK_GATEWAY_TOKEN": tok, "TASK_GATEWAY_WORKSPACE_ROOT": str(ws)},
            )
            try:
                async def _run() -> None:
                    active_a = 0
                    peak_a = 0
                    both_sessions_concurrent = False
                    active_b = 0
                    read_finished_while_writes_active = False

                    async def fake_dispatch(rt: Any, request: Any, payload: Any) -> tuple[dict[str, Any] | None, str | None, str | None]:
                        nonlocal active_a, peak_a, active_b, both_sessions_concurrent, read_finished_while_writes_active
                        sid = request.headers.get("mcp-session-id", "")
                        tname = str((payload.get("params") or {}).get("name") or "")
                        if tname == "files_write":
                            if sid == "sess-A":
                                active_a += 1
                                peak_a = max(peak_a, active_a)
                                if active_b > 0:
                                    both_sessions_concurrent = True
                                try:
                                    await asyncio.sleep(0.14)
                                finally:
                                    active_a -= 1
                            elif sid == "sess-B":
                                active_b += 1
                                if active_a > 0:
                                    both_sessions_concurrent = True
                                try:
                                    await asyncio.sleep(0.14)
                                finally:
                                    active_b -= 1
                        elif tname == "files_read":
                            if active_a >= 1:
                                read_finished_while_writes_active = True
                        return (
                            {"jsonrpc": "2.0", "id": payload.get("id"), "result": {"content": [{"type": "text", "text": "ok"}]}},
                            None,
                            None,
                        )

                    with (
                        patch.dict(os.environ, {"TASK_GATEWAY_MAX_CONCURRENT_WRITES": "2", "TASK_GATEWAY_WRITE_QUEUE_TIMEOUT": "10"}),
                        patch.object(mcp_transport, "handle_jsonrpc_message", side_effect=fake_dispatch),
                    ):
                        async def call_tool(req_id: int, sid: str, name: str, delay: float = 0.0) -> tuple[int, Any]:
                            if delay:
                                await asyncio.sleep(delay)
                            st, _, body = await _asgi_req(
                                app,
                                "POST",
                                "/mcp",
                                payload={"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": {"name": name, "arguments": {}}},
                                token=tok,
                                headers={"Mcp-Session-Id": sid},
                            )
                            return st, body

                        results = await asyncio.gather(
                            call_tool(1, "sess-A", "files_write"),
                            call_tool(2, "sess-A", "files_write"),
                            call_tool(3, "sess-A", "files_write"),
                            call_tool(4, "sess-A", "files_write"),
                            call_tool(5, "sess-A", "files_read", delay=0.03),
                            call_tool(6, "sess-B", "files_write", delay=0.02),
                        )

                    for st, body in results:
                        self.assertEqual(st, 200)
                        self.assertIn("result", body)
                    self.assertEqual(peak_a, 2)
                    self.assertTrue(read_finished_while_writes_active)
                    self.assertTrue(both_sessions_concurrent)

                asyncio.run(_run())
            finally:
                _close_app(app)

    def test_write_queue_timeout_returns_32002_and_respects_notifications(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_wto_") as td:
            root = Path(td).resolve()
            ws, home = root / "ws", root / "home"
            ws.mkdir()
            home.mkdir()
            tok = "tok_" + secrets.token_hex(24)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={"TASK_GATEWAY_TOKEN": tok, "TASK_GATEWAY_WORKSPACE_ROOT": str(ws)},
            )
            try:
                async def _run() -> None:
                    gate_held = asyncio.Event()

                    async def slow_write(rt: Any, request: Any, payload: Any) -> tuple[dict[str, Any] | None, str | None, str | None]:
                        gate_held.set()
                        await asyncio.sleep(0.45)
                        return ({"jsonrpc": "2.0", "id": payload.get("id"), "result": {"ok": True}}, None, None)

                    with (
                        patch.dict(os.environ, {"TASK_GATEWAY_MAX_CONCURRENT_WRITES": "1", "TASK_GATEWAY_WRITE_QUEUE_TIMEOUT": "0.15"}),
                        patch.object(mcp_transport, "handle_jsonrpc_message", side_effect=slow_write),
                    ):
                        holder = asyncio.create_task(
                            _asgi_req(
                                app, "POST", "/mcp",
                                payload={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "files_write", "arguments": {}}},
                                token=tok,
                                headers={"Mcp-Session-Id": "sess-timeout"},
                            )
                        )
                        await asyncio.wait_for(gate_held.wait(), timeout=2.0)

                        # Request with id -> JSON-RPC -32002 retryable error
                        st_err, _, body_err = await _asgi_req(
                            app, "POST", "/mcp",
                            payload={"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "office_write", "arguments": {}}},
                            token=tok,
                            headers={"Mcp-Session-Id": "sess-timeout"},
                        )
                        # Notification without id -> HTTP 202 empty body (no JSON-RPC error object)
                        st_not, _, body_not = await _asgi_req(
                            app, "POST", "/mcp",
                            payload={"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "files_patch", "arguments": {}}},
                            token=tok,
                            headers={"Mcp-Session-Id": "sess-timeout"},
                        )
                        st_hold, _, body_hold = await holder

                    self.assertEqual(st_hold, 200)
                    self.assertIn("result", body_hold)
                    self.assertEqual(st_err, 200)
                    self.assertEqual(body_err["id"], 99)
                    self.assertEqual(body_err["error"]["code"], -32002)
                    self.assertTrue(body_err["error"]["data"]["retryable"])
                    self.assertEqual(body_err["error"]["data"]["lane"], "fs")
                    self.assertEqual(st_not, 202)
                    self.assertIsNone(body_not)

                asyncio.run(_run())
            finally:
                _close_app(app)

    def test_e2e_concurrent_writes_and_async_collab_read_your_writes(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_w_e2e_") as td:
            root = Path(td).resolve()
            ws, home = root / "ws", root / "home"
            ws.mkdir()
            home.mkdir()
            tok = "tok_" + secrets.token_hex(24)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={"TASK_GATEWAY_TOKEN": tok, "TASK_GATEWAY_WORKSPACE_ROOT": str(ws)},
            )
            ctx = app.state.ctx
            try:
                async def _run() -> None:
                    async def write_one(idx: int) -> tuple[int, Any]:
                        st, _, body = await _asgi_req(
                            app, "POST", "/mcp",
                            payload={
                                "jsonrpc": "2.0",
                                "id": idx,
                                "method": "tools/call",
                                "params": {
                                    "name": "files_write",
                                    "arguments": {"path": f"file_{idx}.txt", "content": f"hello-{idx}\n", "overwrite": True},
                                },
                            },
                            token=tok,
                            headers={"Mcp-Session-Id": "sess-e2e"},
                        )
                        return st, body

                    res_list = await asyncio.gather(*(write_one(i) for i in range(4)))
                    for i, (st, body) in enumerate(res_list):
                        self.assertEqual(st, 200, body)
                        self.assertFalse(body["result"].get("isError"), body)
                        self.assertEqual((ws / f"file_{i}.txt").read_text(encoding="utf-8"), f"hello-{i}\n")

                    # Read-your-writes consistency without sleeping: get_recent_activity flushes async writer cleanly
                    acts = ctx.collab.get_recent_activity(limit=20)
                    write_acts = [a for a in acts if a.get("action") == "write"]
                    self.assertEqual(len(write_acts), 4, write_acts)

                asyncio.run(_run())
            finally:
                _close_app(app)

    def test_instance_scoped_overview_cache_isolation_and_invalidation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_ov_iso_") as td:
            root = Path(td).resolve()
            ws1, home1 = root / "ws1", root / "home1"
            ws2, home2 = root / "ws2", root / "home2"
            for d in (ws1, home1, ws2, home2):
                d.mkdir()
            tok1 = "tok1_" + secrets.token_hex(24)
            tok2 = "tok2_" + secrets.token_hex(24)
            app1 = task_gateway.create_app(
                home_dir=home1,
                env_overrides={"TASK_GATEWAY_TOKEN": tok1, "TASK_GATEWAY_WORKSPACE_ROOT": str(ws1)},
            )
            app2 = task_gateway.create_app(
                home_dir=home2,
                env_overrides={"TASK_GATEWAY_TOKEN": tok2, "TASK_GATEWAY_WORKSPACE_ROOT": str(ws2)},
            )
            ctx1, ctx2 = app1.state.ctx, app2.state.ctx
            try:
                ov1_a = ui_bridge._build_local_ui_overview(ctx1)
                self.assertEqual(len(ctx1._native_overview_cache), 1)
                self.assertEqual(len(ctx2._native_overview_cache), 0)

                # Config update bumps config_generation and immediately refreshes overview native tool count
                gen_before = ctx1.runtime.get_generation()
                ctx1.runtime.apply_update(disabled_toolsets=("memory", "collab", "checkpoints"))
                self.assertGreater(ctx1.runtime.get_generation(), gen_before)
                ov1_b = ui_bridge._build_local_ui_overview(ctx1)
                self.assertLess(
                    ov1_b["token_budget"]["native_tools_count"],
                    ov1_a["token_budget"]["native_tools_count"],
                )

                # Office capability toggle invalidates cache without stale reads
                with (
                    patch.object(office_ops, "has_office_read_support", return_value=False),
                    patch.object(office_ops, "has_office_write_support", return_value=False),
                ):
                    ov_no_off = ui_bridge._build_local_ui_overview(ctx2)
                with (
                    patch.object(office_ops, "has_office_read_support", return_value=True),
                    patch.object(office_ops, "has_office_write_support", return_value=True),
                ):
                    ov_with_off = ui_bridge._build_local_ui_overview(ctx2)
                self.assertEqual(
                    ov_with_off["token_budget"]["native_tools_count"],
                    ov_no_off["token_budget"]["native_tools_count"] + 2,
                )
            finally:
                _close_app(app1)
                _close_app(app2)


if __name__ == "__main__":
    unittest.main()
