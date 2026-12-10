"""Unit tests for tools/list cache & prewarm, non-stream job_status wait clamp, rg fallback, SQLite WAL retries, and O(1) log tail reader."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import secrets
import tempfile
import time
import unittest
from unittest.mock import patch

from starlette.applications import Starlette
from starlette.responses import JSONResponse

from gateway import config, context, jobs_store, mcp_server, security, task_gateway


async def _asgi_post(app: Starlette, path: str, payload: dict, token: str, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    body = json.dumps(payload).encode("utf-8")
    raw_headers = [
        (b"host", b"127.0.0.1:8787"),
        (b"authorization", f"Bearer {token}".encode("ascii")),
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    for k, v in (headers or {}).items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": "POST", "scheme": "http", "path": path, "raw_path": path.encode("ascii"),
        "query_string": b"", "headers": raw_headers,
        "client": ("127.0.0.1", 51234), "server": ("127.0.0.1", 8787),
    }
    sent = False
    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}
    status = 0
    chunks: list[bytes] = []
    async def send(msg):
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))
    await app(scope, receive, send)
    return status, b"".join(chunks)


class TestPerfPrewarmRgSqliteLogs(unittest.TestCase):
    def test_cached_tools_list_and_hub_generation_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            tok = "tok_" + secrets.token_hex(24)
            app = task_gateway.create_app(
                home_dir=Path(td) / "home",
                env_overrides={"TASK_GATEWAY_TOKEN": tok, "TASK_GATEWAY_WORKSPACE_ROOT": str(ws)},
            )
            ctx = app.state.ctx
            try:
                async def _run():
                    req = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
                    st1, b1 = await _asgi_post(app, "/mcp", req, tok)
                    self.assertEqual(st1, 200)
                    tools1 = json.loads(b1.decode("utf-8"))["result"]["tools"]
                    self.assertGreaterEqual(len(tools1), 15)
                    t0 = time.perf_counter()
                    for _ in range(5):
                        st2, _ = await _asgi_post(app, "/mcp", req, tok)
                        self.assertEqual(st2, 200)
                    avg_ms = ((time.perf_counter() - t0) * 1000.0) / 5.0
                    self.assertLess(avg_ms, 25.0)
                    g0 = ctx.mcp_hub.get_tools_generation()
                    ctx.mcp_hub._emit_tools_changed()
                    self.assertGreater(ctx.mcp_hub.get_tools_generation(), g0)
                asyncio.run(_run())
            finally:
                if ctx.memory:
                    ctx.memory.close()
                if ctx.collab:
                    ctx.collab.close()
                ctx.flush_and_close_log_handles()

    def test_job_status_non_stream_wait_sec_clamped_to_15s(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tok = "tok_" + secrets.token_hex(24)
            store = mcp_server.OAuthStore(Path(td) / "oauth.db", tok)
            seen_waits: list[float] = []

            async def _fake_jobs_get(req):
                seen_waits.append(float(req.query_params.get("wait_sec", "0")))
                return JSONResponse({"ok": True, "job": {"id": "j1", "status": "running"}})

            routes = mcp_server.build_mcp_and_oauth_routes(
                oauth_store=store, workspace_root=Path(td), public_url_configured="",
                bind_port=8787, trusted_proxy_hops=1, api_token=tok,
                check_auth=lambda r: (True, None), record_auth_failure=lambda ip: None,
                is_ip_rate_limited=lambda ip: False, client_ip=lambda r: "127.0.0.1",
                audit_event=lambda *a, **k: None, max_body_bytes=1048576,
                handlers={"jobs_get": _fake_jobs_get},
            )
            app = Starlette(routes=routes)
            req = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "job_status", "arguments": {"job_id": "j1", "wait_sec": 25}}}
            st, _ = asyncio.run(_asgi_post(app, "/mcp", req, tok))
            self.assertEqual(st, 200)
            self.assertEqual(seen_waits, [15.0])

    def test_windows_safe_log_rollover_and_reverse_tail_reader(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_p = Path(td) / "audit.jsonl"
            h = context._WindowsSafeRotatingFileHandler(log_p, maxBytes=128, backupCount=2, encoding="utf-8")
            try:
                with patch.object(context.RotatingFileHandler, "doRollover", side_effect=PermissionError("WinError 32")):
                    h.doRollover()
            finally:
                h.close()
            sample = json.dumps({"status": 200, "msg": "x" * 80}) + "\n"
            log_p.write_text(sample * 2500, encoding="utf-8")
            tail = security._read_tail_utf8_lines(log_p, 25)
            self.assertEqual(len(tail), 25)

    def test_rg_discovery_cache_clear_and_jobs_wal_connection(self) -> None:
        config.clear_rg_discovery_cache()
        with tempfile.TemporaryDirectory() as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            ctx = context.init_context(
                home_dir=Path(td) / "home",
                env_overrides={"TASK_GATEWAY_TOKEN": "tok_" + secrets.token_hex(24), "TASK_GATEWAY_WORKSPACE_ROOT": str(ws)},
            )
            try:
                jobs_store._init_jobs_db(ctx)
                conn = jobs_store._connect_jobs_db(ctx)
                try:
                    mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
                    self.assertEqual(str(mode).lower(), "wal")
                finally:
                    conn.close()
            finally:
                ctx.flush_and_close_log_handles()


if __name__ == "__main__":
    unittest.main()
