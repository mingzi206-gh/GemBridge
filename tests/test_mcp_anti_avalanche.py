"""Tests for MCP handshake & OAuth anti-avalanche / stampede-protection improvements."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest
from typing import Any
from unittest.mock import patch

from starlette.applications import Starlette
from starlette.requests import Request

from gateway import collab_store, file_ops, mcp_server, task_gateway, ui_bridge
from gateway.mcp import transport as mcp_transport


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(40)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


def _mint_oauth_pair(store: mcp_server.OAuthStore, client_id: str, cb_uri: str) -> dict[str, Any]:
    verifier, challenge = _pkce_pair()
    code = store.create_code(
        client_id=client_id,
        redirect_uri=cb_uri,
        code_challenge=challenge,
        resource="https://gw.example.ts.net/mcp",
        scope="mcp:tools",
    )
    tok = store.exchange_code(
        code=code,
        client_id=client_id,
        redirect_uri=cb_uri,
        code_verifier=verifier,
    )
    assert tok is not None
    return tok


def _close_app(app: Starlette) -> None:
    ctx = app.state.ctx
    ctx.notify_hub.close_all()
    ctx.procs.close_all()
    if ctx.memory is not None:
        ctx.memory.close()
    if ctx.collab is not None:
        ctx.collab.close()
    ctx.close_loggers()


async def _asgi_mcp_post(
    app: Starlette,
    payload: Any,
    bearer_token: str,
    *,
    disconnected: bool = False,
    disconnect_event: asyncio.Event | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], Any]:
    body = json.dumps(payload).encode("utf-8")
    raw_headers = [
        (b"host", b"gw.example.ts.net"),
        (b"authorization", f"Bearer {bearer_token}".encode("ascii")),
        (b"content-type", b"application/json"),
        (b"accept", b"application/json, text/event-stream"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    for k, v in (extra_headers or {}).items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "https",
        "path": "/mcp",
        "raw_path": b"/mcp",
        "query_string": b"",
        "headers": raw_headers,
        "client": ("198.51.100.42", 54321),
        "server": ("127.0.0.1", 8787),
    }
    sent = False
    resp_done = asyncio.Event()

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        if disconnected:
            return {"type": "http.disconnect"}
        if disconnect_event is not None:
            if not disconnect_event.is_set():
                await disconnect_event.wait()
            return {"type": "http.disconnect"}
        await resp_done.wait()
        return {"type": "http.disconnect"}

    status = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(msg: dict[str, Any]) -> None:
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            for hk, hv in msg.get("headers", []):
                resp_headers[hk.decode("latin-1").lower()] = hv.decode("latin-1")
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))
            if not msg.get("more_body", False):
                resp_done.set()

    await app(scope, receive, send)
    raw = b"".join(chunks).decode("utf-8")
    return status, resp_headers, json.loads(raw) if raw else {}


class TestMCPAntiAvalanche(unittest.TestCase):
    def test_shell_dialect_and_desktop_clis_cold_single_flight_and_stale_follower(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_shell_swr_") as td:
            root = Path(td).resolve()
            ws, home = root / "ws", root / "home"
            ws.mkdir()
            home.mkdir()
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": "tok_" + secrets.token_hex(24),
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                },
            )
            ctx = app.state.ctx
            with file_ops._SHELL_DIALECT_CACHE_LOCK:
                saved_shell_cache = dict(file_ops._SHELL_DIALECT_CACHE)
                file_ops._SHELL_DIALECT_CACHE.clear()
            with ui_bridge._DESKTOP_CLIS_LOCK:
                saved_cli_cache = dict(ui_bridge._DESKTOP_CLIS_CACHE)
                ui_bridge._DESKTOP_CLIS_CACHE.clear()
            try:
                self.assertEqual(file_ops._SHELL_DIALECT_TTL_SEC, 3600.0)
                self.assertEqual(ui_bridge._DESKTOP_CLIS_TTL_SEC, 600.0)

                # 1. Cold single-flight: 8 concurrent callers trigger exactly 1 shell probe
                probe_calls = 0
                probe_lock = threading.Lock()

                def _slow_cold_probe(_ws: Path) -> str:
                    nonlocal probe_calls
                    with probe_lock:
                        probe_calls += 1
                    time.sleep(0.06)
                    return "PowerShell 7.7.0 (initial)"

                with patch.object(file_ops, "_probe_shell_dialect", side_effect=_slow_cold_probe):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                        futs = [pool.submit(file_ops._get_shell_dialect, ctx) for _ in range(8)]
                        results = [f.result(timeout=5.0) for f in futs]
                self.assertEqual(results, ["PowerShell 7.7.0 (initial)"] * 8)
                self.assertEqual(probe_calls, 1)

                # 2. Try-lock leader + non-blocking stale followers on TTL expiry (zero orphan threads)
                cache_key = (str(ctx.get_workspace_root()), os.environ.get("PATH", ""))
                with file_ops._SHELL_DIALECT_CACHE_LOCK:
                    file_ops._SHELL_DIALECT_CACHE[cache_key] = (
                        time.monotonic() - (file_ops._SHELL_DIALECT_TTL_SEC + 10.0),
                        "PowerShell 7.7.0 (initial)",
                    )

                leader_entered = threading.Event()
                leader_release = threading.Event()
                refresh_calls = 0

                def _gated_leader_probe(_ws: Path) -> str:
                    nonlocal refresh_calls
                    with probe_lock:
                        refresh_calls += 1
                    leader_entered.set()
                    leader_release.wait(timeout=3.0)
                    return "PowerShell 7.8.0 (refreshed)"

                with patch.object(file_ops, "_probe_shell_dialect", side_effect=_gated_leader_probe):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                        leader_fut = pool.submit(file_ops._get_shell_dialect, ctx)
                        self.assertTrue(leader_entered.wait(timeout=2.0))
                        t0 = time.perf_counter()
                        stale_followers = [file_ops._get_shell_dialect(ctx) for _ in range(5)]
                        elapsed_ms = (time.perf_counter() - t0) * 1000.0
                        self.assertEqual(stale_followers, ["PowerShell 7.7.0 (initial)"] * 5)
                        self.assertLess(elapsed_ms, 80.0)
                        self.assertEqual(refresh_calls, 1)
                        leader_release.set()
                        self.assertEqual(leader_fut.result(timeout=3.0), "PowerShell 7.8.0 (refreshed)")

                self.assertEqual(file_ops._get_shell_dialect(ctx), "PowerShell 7.8.0 (refreshed)")

                # 3. _detect_desktop_clis_cached cold single-flight + non-blocking stale follower
                with ui_bridge._DESKTOP_CLIS_LOCK:
                    ui_bridge._DESKTOP_CLIS_CACHE.clear()
                which_calls = 0

                def _slow_which(cmd: str) -> str | None:
                    nonlocal which_calls
                    with probe_lock:
                        which_calls += 1
                    time.sleep(0.05)
                    return "/usr/local/bin/agent-desktop" if cmd == "agent-desktop" else None

                with patch.object(ui_bridge.shutil, "which", side_effect=_slow_which):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                        cli_res = [
                            f.result(timeout=5.0)
                            for f in [pool.submit(ui_bridge._detect_desktop_clis_cached) for _ in range(8)]
                        ]
                self.assertEqual(cli_res, [["agent-desktop"]] * 8)
                self.assertEqual(which_calls, 1)
            finally:
                with file_ops._SHELL_DIALECT_CACHE_LOCK:
                    file_ops._SHELL_DIALECT_CACHE.clear()
                    file_ops._SHELL_DIALECT_CACHE.update(saved_shell_cache)
                with ui_bridge._DESKTOP_CLIS_LOCK:
                    ui_bridge._DESKTOP_CLIS_CACHE.clear()
                    ui_bridge._DESKTOP_CLIS_CACHE.update(saved_cli_cache)
                _close_app(app)

    def test_collab_beacon_try_lock_leader_stale_follower_vs_sync_freshness(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_beacon_swr_") as td:
            db_path = Path(td) / "collab.db"
            store = collab_store.CollabStore(db_path)
            try:
                # 1. Cold single-flight on an unseeded age_key (12.0h) across 6 concurrent callers
                orig_connect = store._connect
                connect_calls = 0
                cnt_lock = threading.Lock()

                def _counted_connect(*, timeout_sec: float = 5.0):
                    nonlocal connect_calls
                    with cnt_lock:
                        connect_calls += 1
                    time.sleep(0.05)
                    return orig_connect(timeout_sec=timeout_sec)

                with patch.object(store, "_connect", side_effect=_counted_connect):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                        cold_res = [
                            f.result(timeout=5.0)
                            for f in [
                                pool.submit(lambda: store.get_hot_handoff_beacon(max_age_hours=12.0))
                                for _ in range(6)
                            ]
                        ]
                self.assertEqual(cold_res, [None] * 6)
                self.assertEqual(connect_calls, 1)

                # 2. Try-lock leader + non-blocking stale followers on TTL expiry (allow_stale=True)
                store.post_message(
                    author="agent-1",
                    principal_id="oauth:fam_1",
                    kind="handoff",
                    scope="src/core.py",
                    body="Handoff ready for verification.",
                )
                with store._beacon_lock:
                    store._beacon_cache[24.0] = (store._beacon_gen, time.time() - 120.0, None)
                    store._beacon_last[24.0] = None

                leader_entered = threading.Event()
                leader_release = threading.Event()
                leader_queries = 0

                def _gated_connect(*, timeout_sec: float = 5.0):
                    nonlocal leader_queries
                    with cnt_lock:
                        leader_queries += 1
                    leader_entered.set()
                    leader_release.wait(timeout=3.0)
                    return orig_connect(timeout_sec=timeout_sec)

                with patch.object(store, "_connect", side_effect=_gated_connect):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                        leader_fut = pool.submit(lambda: store.get_hot_handoff_beacon(allow_stale=True))
                        self.assertTrue(leader_entered.wait(timeout=2.0))
                        t0 = time.perf_counter()
                        stale_snaps = [store.get_hot_handoff_beacon(allow_stale=True) for _ in range(5)]
                        elapsed_ms = (time.perf_counter() - t0) * 1000.0
                        self.assertEqual(stale_snaps, [None] * 5)
                        self.assertLess(elapsed_ms, 80.0)
                        self.assertEqual(leader_queries, 1)
                        leader_release.set()
                        leader_res = leader_fut.result(timeout=3.0)
                        self.assertIsNotNone(leader_res)
                        assert leader_res is not None
                        self.assertTrue(leader_res["has_handoff"])

                # 3. SQLite OperationalError("database is locked") contention returns _beacon_last immediately
                with store._beacon_lock:
                    store._beacon_gen += 1
                    store._beacon_cache.clear()
                    store._beacon_last[24.0] = {"has_handoff": False, "handoff_seq": None, "recent_activity_count": 0}

                with patch.object(store, "_connect", side_effect=sqlite3.OperationalError("database is locked")):
                    t_busy = time.perf_counter()
                    busy_snap = store.get_hot_handoff_beacon(allow_stale=True)
                    dt_busy_ms = (time.perf_counter() - t_busy) * 1000.0
                    self.assertIsNotNone(busy_snap)
                    assert busy_snap is not None
                    self.assertFalse(busy_snap["has_handoff"])
                    self.assertLess(dt_busy_ms, 80.0)

                refreshed = store.get_hot_handoff_beacon(allow_stale=True)
                self.assertIsNotNone(refreshed)
                assert refreshed is not None
                self.assertTrue(refreshed["has_handoff"])

                # 4. allow_stale=False enforces synchronous read-after-write visibility
                store.record_activity(
                    author="agent-2",
                    principal_id="oauth:fam_2",
                    action="files_patch",
                    scope="src/core.py",
                    ok=True,
                )
                fresh_sync = store.get_hot_handoff_beacon(allow_stale=False)
                self.assertIsNotNone(fresh_sync)
                assert fresh_sync is not None
                self.assertEqual(fresh_sync["recent_activity_count"], 1)
                self.assertEqual(fresh_sync["last_actor"], "agent-2")
            finally:
                store.close()
                self.assertIsNone(store.get_hot_handoff_beacon(allow_stale=True))
                self.assertIsNone(store.get_hot_handoff_beacon(allow_stale=False))

    def test_oauth_fast_cache_stale_follower_single_flight_and_strict_invalidation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_oauth_swr_") as td:
            db_path = Path(td) / "oauth.db"
            store = mcp_server.OAuthStore(db_path, secrets.token_hex(32), refresh_grace_sec=0.08)
            try:
                cb_uri = "https://client.example/oauth/callback"
                cid = store.register_client("StampedeClient", [cb_uri])["client_id"]
                tok = _mint_oauth_pair(store, cid, cb_uri)
                at = tok["access_token"]
                at_hash = mcp_server._sha256_hex(at)

                # 1. Cold single-flight SQLite deduplication across 8 concurrent threads
                orig_db_resolve = store._resolve_access_token_db
                db_calls = 0
                db_lock = threading.Lock()

                def _slow_db_resolve(t: str, h: str):
                    nonlocal db_calls
                    with db_lock:
                        db_calls += 1
                    time.sleep(0.06)
                    return orig_db_resolve(t, h)

                with patch.object(store, "_resolve_access_token_db", side_effect=_slow_db_resolve):
                    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                        infos = [
                            f.result(timeout=5.0)
                            for f in [pool.submit(store.resolve_access_token, at) for _ in range(8)]
                        ]
                self.assertEqual(db_calls, 1)
                for inf in infos:
                    self.assertIsNotNone(inf)
                    self.assertEqual(inf["client_id"], cid)
                fid = infos[0]["family_id"]

                # 2. O(1) warm hit touches zero SQLite connections
                with patch.object(store, "_connect", side_effect=AssertionError("unexpected SQLite read")):
                    handled, fast_info = store.resolve_access_token_fast(at)
                    self.assertTrue(handled)
                    self.assertEqual(fast_info["family_id"], fid)

                # 3. Stale-while-revalidate within 120s grace: 1 leader refreshes SQLite while followers return O(1)
                now = time.time()
                with store._lock:
                    _cu, he, cfp, cinf = store._access_cache[at_hash]
                    store._access_cache[at_hash] = (now - 5.0, he, cfp, cinf)

                rev_started = threading.Event()
                rev_release = threading.Event()
                rev_calls = 0

                def _gated_leader_db(t: str, h: str):
                    nonlocal rev_calls
                    with db_lock:
                        rev_calls += 1
                    rev_started.set()
                    rev_release.wait(timeout=3.0)
                    return orig_db_resolve(t, h)

                with patch.object(store, "_resolve_access_token_db", side_effect=_gated_leader_db):
                    # First caller after TTL expiry sees (False, None) on fast path and becomes single-flight leader
                    self.assertEqual(store.resolve_access_token_fast(at), (False, None))
                    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                        leader_fut = pool.submit(store.resolve_access_token, at)
                        self.assertTrue(rev_started.wait(timeout=2.0))
                        t0 = time.perf_counter()
                        swr_hits = [store.resolve_access_token_fast(at) for _ in range(4)]
                        sync_follower = store.resolve_access_token(at)
                        elapsed_ms = (time.perf_counter() - t0) * 1000.0
                        for h_flag, h_info in swr_hits:
                            self.assertTrue(h_flag)
                            self.assertEqual(h_info["family_id"], fid)
                        self.assertIsNotNone(sync_follower)
                        self.assertEqual(sync_follower["family_id"], fid)
                        self.assertLess(elapsed_ms, 80.0)
                        self.assertEqual(rev_calls, 1)
                        rev_release.set()
                        leader_out = leader_fut.result(timeout=3.0)
                        self.assertIsNotNone(leader_out)
                        self.assertEqual(leader_out["family_id"], fid)

                with store._lock:
                    refreshed_until = store._access_cache[at_hash][0]
                self.assertGreater(refreshed_until, time.time() + 200.0)

                # 4. Synchronous invalidation on rotation, grant revocation, alias/profile update, and set_api_token
                store.set_grant_alias(fid, "RenamedClient")
                self.assertEqual(store.resolve_access_token_fast(at), (False, None))
                self.assertEqual(store.resolve_access_token(at)["alias"], "RenamedClient")

                rotated = store.refresh(refresh_token=tok["refresh_token"], client_id=cid, grace_sec=0.0)
                self.assertIsNotNone(rotated)
                self.assertEqual(store.resolve_access_token_fast(at), (False, None))
                self.assertIsNone(store.resolve_access_token(at))

                at2 = rotated["access_token"]
                self.assertIsNotNone(store.resolve_access_token(at2))
                store.revoke_grant(fid)
                self.assertEqual(store.resolve_access_token_fast(at2), (False, None))
                self.assertIsNone(store.resolve_access_token(at2))

                tok3 = _mint_oauth_pair(store, cid, cb_uri)
                at3 = tok3["access_token"]
                self.assertIsNotNone(store.resolve_access_token(at3))
                store.set_api_token(secrets.token_hex(32))
                self.assertEqual(store.resolve_access_token_fast(at3), (False, None))
                self.assertIsNone(store.resolve_access_token(at3))
            finally:
                store.close()

    def test_mcp_post_499_on_disconnect_and_default_threadpool_starvation_immunity(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_mcp_499_") as td:
            root = Path(td).resolve()
            ws, home = root / "ws", root / "home"
            ws.mkdir()
            home.mkdir()
            api_tok = "tok_" + secrets.token_hex(24)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": api_tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                },
            )
            ctx = app.state.ctx
            try:
                cb_uri = "https://client.example/oauth/callback"
                cid = ctx.oauth_store.register_client("TunnelClient", [cb_uri])["client_id"]
                tok_pair = _mint_oauth_pair(ctx.oauth_store, cid, cb_uri)
                oauth_at = tok_pair["access_token"]

                init_req = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25"},
                }
                list_req = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
                write_call = {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "files_write",
                        "arguments": {"path": "should_not_exist.txt", "content": "zombie", "overwrite": True},
                    },
                }

                async def _run() -> None:
                    # 1. Pre-exec client disconnect returns 499 immediately without executing tools or handshakes
                    st_d1, _, _ = await _asgi_mcp_post(app, write_call, oauth_at, disconnected=True)
                    self.assertEqual(st_d1, 499)
                    self.assertFalse((ws / "should_not_exist.txt").exists())

                    async def _always_disconnected(_self: Request) -> bool:
                        return True

                    with patch.object(Request, "is_disconnected", _always_disconnected):
                        st_d2, _, _ = await _asgi_mcp_post(app, init_req, oauth_at)
                        self.assertEqual(st_d2, 499)
                        st_batch, _, _ = await _asgi_mcp_post(app, [init_req, write_call], oauth_at)
                        self.assertEqual(st_batch, 499)
                    self.assertFalse((ws / "should_not_exist.txt").exists())

                    # 2. Mid-flight handshake disconnect polling cancels abandoned initialize and returns 499
                    disc_ev = asyncio.Event()
                    rt_block = threading.Event()
                    rt_entered = threading.Event()
                    orig_rt_state = ui_bridge._get_mcp_runtime_state

                    def _slow_rt_state(c):
                        rt_entered.set()
                        rt_block.wait(timeout=3.0)
                        return orig_rt_state(c)

                    async def _trigger_disconnect_soon() -> None:
                        while not rt_entered.is_set():
                            await asyncio.sleep(0.01)
                        disc_ev.set()

                    with (
                        patch.object(mcp_transport, "HANDSHAKE_DISCONNECT_POLL_SEC", 0.04),
                        patch.object(ui_bridge, "_get_mcp_runtime_state", side_effect=_slow_rt_state),
                    ):
                        trig_task = asyncio.create_task(_trigger_disconnect_soon())
                        try:
                            t0 = time.perf_counter()
                            st_mid, _, _ = await _asgi_mcp_post(
                                app, init_req, oauth_at, disconnect_event=disc_ev
                            )
                            dt_mid = time.perf_counter() - t0
                            self.assertEqual(st_mid, 499)
                            self.assertLess(dt_mid, 1.0)
                        finally:
                            rt_block.set()
                            await trig_task

                    # 3. Complete saturation of Python's default asyncio threadpool:
                    with ctx.oauth_store._lock:
                        ctx.oauth_store._access_cache.clear()

                    loop = asyncio.get_running_loop()
                    wedge_release = threading.Event()
                    wedge_ready = threading.Event()
                    wedged_count = 0
                    w_lock = threading.Lock()

                    def _wedge_worker() -> None:
                        nonlocal wedged_count
                        with w_lock:
                            wedged_count += 1
                            if wedged_count == 2:
                                wedge_ready.set()
                        wedge_release.wait(timeout=8.0)

                    starved_default_pool = concurrent.futures.ThreadPoolExecutor(
                        max_workers=2, thread_name_prefix="test-starved-default"
                    )
                    loop.set_default_executor(starved_default_pool)
                    f1 = loop.run_in_executor(None, _wedge_worker)
                    f2 = loop.run_in_executor(None, _wedge_worker)
                    try:
                        self.assertTrue(wedge_ready.wait(timeout=2.0))
                        t_fast = time.perf_counter()
                        st_i, hdrs_i, body_i = await _asgi_mcp_post(app, init_req, oauth_at)
                        sid = hdrs_i.get("mcp-session-id", "")
                        st_l, _, body_l = await _asgi_mcp_post(
                            app, list_req, oauth_at, extra_headers={"Mcp-Session-Id": sid}
                        )
                        elapsed_ms = (time.perf_counter() - t_fast) * 1000.0
                        self.assertEqual(st_i, 200, body_i)
                        self.assertEqual(st_l, 200, body_l)
                        self.assertGreater(len(body_l["result"]["tools"]), 10)
                        self.assertLess(
                            elapsed_ms,
                            800.0,
                            f"Handshake stalled under saturated default asyncio threadpool: {elapsed_ms:.1f}ms",
                        )
                    finally:
                        wedge_release.set()
                        await asyncio.gather(f1, f2, return_exceptions=True)
                        replacement_pool = concurrent.futures.ThreadPoolExecutor(max_workers=4)
                        loop.set_default_executor(replacement_pool)
                        starved_default_pool.shutdown(wait=True)

                asyncio.run(_run())
            finally:
                _close_app(app)


if __name__ == "__main__":
    unittest.main()
