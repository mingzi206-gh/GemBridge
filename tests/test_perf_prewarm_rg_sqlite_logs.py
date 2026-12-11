"""Unit and ASGI tests for tools/list cache & prewarm, handoff freshness, rg discovery/early-cap, SQLite WAL retries, and O(1) log tail reader."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import typing
import unittest
from unittest.mock import patch

from starlette.applications import Starlette
from starlette.responses import JSONResponse

from gateway import (
    config,
    context,
    file_ops,
    jobs_store,
    mcp_hub,
    mcp_server,
    office_ops,
    security,
    session_sync,
    task_gateway,
)


async def _asgi_post(
    app: Starlette,
    path: str,
    payload: dict,
    token: str,
    headers: dict[str, str] | None = None,
) -> tuple[int, bytes]:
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
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 51234),
        "server": ("127.0.0.1", 8787),
    }
    sent = False

    resp_done = asyncio.Event()

    async def receive() -> dict:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await resp_done.wait()
        return {"type": "http.disconnect"}

    status = 0
    chunks: list[bytes] = []

    async def send(msg):
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
        elif msg["type"] == "http.response.body":
            if not msg.get("more_body", False):
                resp_done.set()
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    return status, b"".join(chunks)


class TestPerfPrewarmRgSqliteLogs(unittest.TestCase):
    def test_cached_tools_list_invalidation_and_handoff_beacon_freshness(self) -> None:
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
                    list_req = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
                    init_req = {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "initialize",
                        "params": {"protocolVersion": "2025-11-25"},
                    }

                    # 1. Deterministic cache-hit verification via list_exposed_tools call count
                    list_calls = 0
                    orig_list = ctx.mcp_hub.list_exposed_tools

                    def _counting_list(*a, **kw):
                        nonlocal list_calls
                        list_calls += 1
                        return orig_list(*a, **kw)

                    with patch.object(ctx.mcp_hub, "list_exposed_tools", side_effect=_counting_list):
                        st1, b1 = await _asgi_post(app, "/mcp", list_req, tok)
                        self.assertEqual(st1, 200)
                        tools1 = json.loads(b1.decode("utf-8"))["result"]["tools"]
                        names1 = {t["name"] for t in tools1}
                        self.assertIn("shell_exec", names1)
                        self.assertIn("memory_manage", names1)
                        self.assertNotIn("desktop_handoff", names1)
                        self.assertEqual(list_calls, 1)

                        # Second identical tools/list MUST hit cache (no extra list_exposed_tools call)
                        st2, b2 = await _asgi_post(app, "/mcp", list_req, tok)
                        self.assertEqual(st2, 200)
                        self.assertEqual(len(json.loads(b2.decode("utf-8"))["result"]["tools"]), len(tools1))
                        self.assertEqual(list_calls, 1)

                        # Hot-reload: enable desktop_handoff & disable builtin_memory -> cache invalidates immediately
                        ctx.runtime.apply_update(allow_desktop_handoff=True, builtin_memory_enabled=False)
                        st3, b3 = await _asgi_post(app, "/mcp", list_req, tok)
                        self.assertEqual(st3, 200)
                        names3 = {t["name"] for t in json.loads(b3.decode("utf-8"))["result"]["tools"]}
                        self.assertIn("desktop_handoff", names3)
                        self.assertNotIn("memory_manage", names3)
                        self.assertEqual(list_calls, 2)

                        # Hot-reload: switch to readonly -> removes mutating tools immediately
                        ctx.runtime.apply_update(security_profile="readonly")
                        st4, b4 = await _asgi_post(app, "/mcp", list_req, tok)
                        self.assertEqual(st4, 200)
                        names4 = {t["name"] for t in json.loads(b4.decode("utf-8"))["result"]["tools"]}
                        self.assertNotIn("shell_exec", names4)
                        self.assertNotIn("desktop_handoff", names4)
                        self.assertEqual(list_calls, 3)

                        # Hub tools generation bump invalidates cache
                        g0 = ctx.mcp_hub.get_tools_generation()
                        ctx.mcp_hub._emit_tools_changed()
                        self.assertGreater(ctx.mcp_hub.get_tools_generation(), g0)
                        st5, _ = await _asgi_post(app, "/mcp", list_req, tok)
                        self.assertEqual(st5, 200)
                        self.assertEqual(list_calls, 4)

                        # Office capability change invalidates cache
                        with patch.object(office_ops, "has_office_read_support", return_value=not office_ops.has_office_read_support()):
                            st6, _ = await _asgi_post(app, "/mcp", list_req, tok)
                            self.assertEqual(st6, 200)
                            self.assertEqual(list_calls, 5)

                    # 2. initialize MUST read fresh handoff_beacon immediately (<10ms after write, zero 2s TTL lag)
                    ctx.runtime.apply_update(security_profile="power", builtin_memory_enabled=True)
                    st_i1, b_i1 = await _asgi_post(app, "/mcp", init_req, tok)
                    self.assertEqual(st_i1, 200)
                    instr1 = json.loads(b_i1.decode("utf-8"))["result"]["instructions"]
                    self.assertLessEqual(len(instr1), 1400)
                    self.assertNotIn("Recent local activity detected", instr1)

                    ctx.collab.record_activity(
                        action="files_patch",
                        author="agent-a",
                        principal_id="p-a",
                        scope="project:demo",
                        paths=["app.py"],
                        summary="Updated app.py",
                    )
                    st_i2, b_i2 = await _asgi_post(app, "/mcp", init_req, tok)
                    self.assertEqual(st_i2, 200)
                    instr2 = json.loads(b_i2.decode("utf-8"))["result"]["instructions"]
                    self.assertLessEqual(len(instr2), 1400)
                    self.assertIn("Recent local activity detected", instr2)
                    self.assertIn("agent-a", instr2)

                asyncio.run(_run())
            finally:
                if ctx.memory:
                    ctx.memory.close()
                if ctx.collab:
                    ctx.collab.close()
                ctx.flush_and_close_log_handles()

    def test_hub_prewarm_readonly_list_no_spawn_cooldown_and_close_cancellation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            home.mkdir()
            (home / "mcp_hub.json").write_text(
                json.dumps(
                    {
                        "servers": {
                            "broken": {"command": "nonexistent_cmd_xyz", "args": [], "enabled": True, "mode": "direct", "cached_tools": []},
                            "empty": {"command": "empty_cmd_xyz", "args": [], "enabled": True, "mode": "direct", "cached_tools": []},
                            "disabled": {"command": "off_cmd_xyz", "args": [], "enabled": False, "mode": "direct", "cached_tools": []},
                        }
                    }
                ),
                encoding="utf-8",
            )
            hub = mcp_hub.McpHub(home)

            async def _run():
                probed: list[str] = []

                async def _fake_probe(name: str, **_kw):
                    probed.append(name)
                    if name == "broken":
                        return {"ok": False, "name": name, "error": "spawn failed"}
                    return {"ok": True, "name": name, "tool_count": 0}

                with patch.object(hub, "probe_server", side_effect=_fake_probe):
                    # Pure read-only list_exposed_tools MUST NOT trigger prewarm or spawn subprocesses
                    hub.list_exposed_tools(read_only=False)
                    await asyncio.sleep(0)
                    self.assertEqual(probed, [])
                    self.assertIsNone(hub._prewarm_task)

                    # First prewarm probes only cold enabled servers (skips disabled)
                    res1 = await hub.prewarm_unprobed_servers(cooldown_sec=300.0)
                    self.assertTrue(res1["ok"])
                    self.assertEqual(sorted(probed), ["broken", "empty"])

                    # Immediate second prewarm MUST NOT re-spawn failing or 0-tool servers within cooldown
                    res2 = await hub.prewarm_unprobed_servers(cooldown_sec=300.0)
                    self.assertTrue(res2.get("skipped_cached"))
                    self.assertEqual(sorted(probed), ["broken", "empty"])

                # Tracked task from start_background_prewarm is cancelled cleanly by close_all()
                hub._prewarm_attempted_at.clear()
                started_ev = asyncio.Event()
                cancelled_flag = False

                async def _hanging_probe(name: str, **_kw):
                    nonlocal cancelled_flag
                    started_ev.set()
                    try:
                        await asyncio.sleep(30.0)
                    except asyncio.CancelledError:
                        cancelled_flag = True
                        raise
                    return {"ok": True, "name": name}

                with patch.object(hub, "probe_server", side_effect=_hanging_probe):
                    task = hub.start_background_prewarm(cooldown_sec=300.0)
                    self.assertIsNotNone(task)
                    assert task is not None
                    self.assertIs(hub._prewarm_task, task)
                    await asyncio.wait_for(started_ev.wait(), timeout=2.0)
                    await hub.close_all()
                    self.assertTrue(task.done())
                    self.assertTrue(cancelled_flag)
                    self.assertIsNone(hub._prewarm_task)

            asyncio.run(_run())

    def test_job_status_non_stream_wait_sec_clamped_to_15s_and_sse_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tok = "tok_" + secrets.token_hex(24)
            store = mcp_server.OAuthStore(Path(td) / "oauth.db", tok)
            seen_waits: list[float] = []

            async def _fake_jobs_get(req):
                seen_waits.append(float(req.query_params.get("wait_sec", "0")))
                return JSONResponse({"ok": True, "job": {"id": "j1", "status": "running"}})

            routes = mcp_server.build_mcp_and_oauth_routes(
                oauth_store=store,
                workspace_root=Path(td),
                public_url_configured="",
                bind_port=8787,
                trusted_proxy_hops=1,
                api_token=tok,
                check_auth=lambda r: (True, None),
                record_auth_failure=lambda ip: None,
                is_ip_rate_limited=lambda ip: False,
                client_ip=lambda r: "127.0.0.1",
                audit_event=lambda *a, **k: None,
                max_body_bytes=1048576,
                handlers={"jobs_get": _fake_jobs_get},
            )
            app = Starlette(routes=routes)
            req = {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "job_status", "arguments": {"job_id": "j1", "wait_sec": 25}},
            }
            st, _ = asyncio.run(_asgi_post(app, "/mcp", req, tok))
            self.assertEqual(st, 200)
            self.assertEqual(seen_waits, [15.0])

            # Streaming SSE progressToken request preserves wait_sec=25
            req_sse = {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "job_status",
                    "arguments": {"job_id": "j1", "wait_sec": 25},
                    "_meta": {"progressToken": "p1"},
                },
            }
            st_sse, _ = asyncio.run(
                _asgi_post(app, "/mcp", req_sse, tok, headers={"Accept": "text/event-stream, application/json"})
            )
            self.assertEqual(st_sse, 200)
            self.assertEqual(seen_waits, [15.0, 25.0])

    def test_windows_safe_log_rollover_cooldown_env_override_and_tail_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "ws"
            ws.mkdir()

            # 1. env_overrides TASK_GATEWAY_LOG_MAX_MB is honored by init_context
            ctx = context.init_context(
                home_dir=root / "home",
                env_overrides={
                    "TASK_GATEWAY_TOKEN": "tok_" + secrets.token_hex(24),
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_LOG_MAX_MB": "10",
                },
            )
            try:
                self.assertEqual(ctx.log.handlers[0].maxBytes, 10 * 1024 * 1024)
                self.assertEqual(ctx.audit_logger.handlers[0].maxBytes, 10 * 1024 * 1024)
            finally:
                ctx.flush_and_close_log_handles()

            # 2. PermissionError cooldown prevents thrashing on delay=True handler
            log_p = root / "audit.jsonl"
            h = context._WindowsSafeRotatingFileHandler(
                log_p, maxBytes=64, backupCount=2, encoding="utf-8", delay=True, cooldown_sec=30.0
            )
            try:
                log_p.write_text("x" * 100 + "\n", encoding="utf-8")
                with patch.object(context.RotatingFileHandler, "doRollover", side_effect=PermissionError("WinError 32")) as m_roll:
                    rec = logging.LogRecord("t", logging.INFO, "", 0, "hello world", (), None)
                    self.assertTrue(bool(h.shouldRollover(rec)))
                    h.doRollover()
                    self.assertEqual(m_roll.call_count, 1)
                    # During 30s cooldown: shouldRollover returns 0 and direct doRollover does not retry
                    self.assertEqual(h.shouldRollover(rec), 0)
                    h.doRollover()
                    self.assertEqual(m_roll.call_count, 1)
            finally:
                h.close()

            # 3. O(1) tail reader handles empty file, tiny file, CRLF, trailing blank lines, and multi-byte UTF-8 across >64 KiB chunks
            empty_p = root / "empty.jsonl"
            empty_p.write_bytes(b"")
            self.assertEqual(security._read_tail_utf8_lines(empty_p, 10), [])

            tiny_p = root / "tiny.jsonl"
            tiny_p.write_bytes(b"line1\r\nline2\r\n\r\n\r\n")
            self.assertEqual(security._read_tail_utf8_lines(tiny_p, 5), ["line1", "line2"])

            cjk_p = root / "cjk_big.jsonl"
            cjk_lines = [json.dumps({"i": i, "msg": "中文日志测试" * 16}, ensure_ascii=False) for i in range(1200)]
            raw_bytes = ("\r\n".join(cjk_lines) + "\r\n" + ("\r\n" * 60)).encode("utf-8")
            self.assertGreater(len(raw_bytes), 131072)  # > 2x 64 KiB chunks
            cjk_p.write_bytes(raw_bytes)
            tail = security._read_tail_utf8_lines(cjk_p, 25, chunk_bytes=4096)
            self.assertEqual(len(tail), 25)
            self.assertEqual(tail, cjk_lines[-25:])
            self.assertEqual(json.loads(tail[-1])["i"], 1199)
            self.assertNotIn("\ufffd", "".join(tail))

    def test_rg_early_cap_context_cache_sensitive_filter_and_no_negative_cache(self) -> None:
        # Verify file_ops type hints resolve cleanly (Sequence imported)
        hints = typing.get_type_hints(file_ops._safe_create_checkpoint)
        self.assertIn("targets", hints)

        config.clear_rg_discovery_cache()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "ws"
            ws.mkdir()
            (ws / "app.py").write_text("alpha\nbeta\ngamma\n", encoding="utf-8")
            (ws / ".env").write_text("SECRET=1\n", encoding="utf-8")
            ctx = context.init_context(
                home_dir=root / "home",
                env_overrides={"TASK_GATEWAY_TOKEN": "tok_" + secrets.token_hex(24), "TASK_GATEWAY_WORKSPACE_ROOT": str(ws)},
            )
            try:
                fake_stdout = "\n".join(
                    [
                        ".env:1:SECRET=1",
                        ".env-2-OTHER=2",
                        "app.py:1:alpha",
                        "app.py-2-beta",
                        "app.py:3:gamma",
                        "app.py:4:delta",
                        "app.py:5:epsilon",
                    ]
                ).encode("utf-8")

                with patch.object(file_ops, "_find_rg_exec", return_value="rg"), patch.object(
                    file_ops, "_run_sync_proc", return_value=(0, fake_stdout, b"")
                ):
                    res = asyncio.run(
                        file_ops._execute_single_search(
                            ctx, pattern="a", max_results=3, output_mode="content", context_lines=1
                        )
                    )
                self.assertEqual(res["engine"], "rg")
                self.assertTrue(res["truncated"])
                self.assertEqual(res["count"], 3)
                self.assertTrue(all(".env" not in m for m in res["matches"]))
                self.assertEqual(res["matches"], ["app.py:1:alpha", "app.py-2-beta", "app.py:3:gamma"])

                # No negative caching of None in find_real_rg
                fake_bin_dir = root / "empty_path"
                fake_bin_dir.mkdir()
                with patch.dict(
                    os.environ,
                    {
                        "PATH": str(fake_bin_dir),
                        "LAGK_REAL_RG_PATH": "",
                        "LOCALAPPDATA": str(root / "no_la"),
                        "ProgramFiles": str(root / "no_pf"),
                        "ProgramData": str(root / "no_pd"),
                    },
                    clear=False,
                ), patch.object(config, "_iter_common_rg_fallbacks", return_value=iter(())):
                    config.clear_rg_discovery_cache()
                    self.assertIsNone(config.find_real_rg())
                    rg_name = "rg.exe" if os.name == "nt" else "rg"
                    fake_rg = fake_bin_dir / rg_name
                    fake_rg.write_bytes(b"#!/bin/sh\n")
                    if os.name != "nt":
                        os.chmod(fake_rg, 0o755)
                    found = config.find_real_rg()
                    self.assertEqual(found, str(fake_rg.resolve()))
            finally:
                ctx.flush_and_close_log_handles()

    def test_sqlite_wal_retry_rollback_and_session_sync_conn(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ws = root / "ws"
            ws.mkdir()
            ctx = context.init_context(
                home_dir=root / "home",
                env_overrides={"TASK_GATEWAY_TOKEN": "tok_" + secrets.token_hex(24), "TASK_GATEWAY_WORKSPACE_ROOT": str(ws)},
            )
            try:
                jobs_store._init_jobs_db(ctx)
                conn = jobs_store._connect_jobs_db(ctx)
                try:
                    mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
                    self.assertEqual(str(mode).lower(), "wal")
                    bt = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
                    self.assertEqual(int(bt), jobs_store._SQLITE_BUSY_TIMEOUT_MS)
                finally:
                    conn.close()

                # Verify transient OperationalError("database is locked") triggers rollback + retry and succeeds
                attempts = {"n": 0}
                rollbacks = {"n": 0}
                real_connect = jobs_store._connect_jobs_db

                class _FlakyConn:
                    def __init__(self, inner: sqlite3.Connection) -> None:
                        self._inner = inner

                    def execute(self, sql: str, params: tuple = ()):
                        attempts["n"] += 1
                        if attempts["n"] == 1:
                            raise sqlite3.OperationalError("database is locked")
                        return self._inner.execute(sql, params)

                    def commit(self) -> None:
                        self._inner.commit()

                    def rollback(self) -> None:
                        rollbacks["n"] += 1
                        self._inner.rollback()

                    def close(self) -> None:
                        self._inner.close()

                with patch.object(jobs_store, "_connect_jobs_db", side_effect=lambda c: _FlakyConn(real_connect(c))):
                    rows = jobs_store._db_exec(ctx, "SELECT COUNT(*) AS c FROM jobs", fetchone=True)
                self.assertEqual(attempts["n"], 2)
                self.assertEqual(rollbacks["n"], 1)
                self.assertEqual(rows["c"], 0)

                # Non-lock OperationalError (e.g. bad SQL) MUST NOT retry
                bad_attempts = {"n": 0}

                class _BadSqlConn(_FlakyConn):
                    def execute(self, sql: str, params: tuple = ()):
                        bad_attempts["n"] += 1
                        return self._inner.execute(sql, params)

                with patch.object(jobs_store, "_connect_jobs_db", side_effect=lambda c: _BadSqlConn(real_connect(c))):
                    with self.assertRaises(sqlite3.OperationalError):
                        jobs_store._db_exec(ctx, "SELECT * FROM nonexistent_table_xyz", fetchall=True)
                self.assertEqual(bad_attempts["n"], 1)

                # Verify session_sync.init_db sets WAL and get_conn works cleanly
                with patch.object(session_sync, "STATE_DIR", root / "ss_state"), patch.object(
                    session_sync, "DB_PATH", root / "ss_state" / "sessions.db"
                ):
                    sconn = session_sync.init_db()
                    try:
                        smode = sconn.execute("PRAGMA journal_mode;").fetchone()[0]
                        self.assertEqual(str(smode).lower(), "wal")
                    finally:
                        sconn.close()
            finally:
                ctx.flush_and_close_log_handles()


if __name__ == "__main__":
    unittest.main()
