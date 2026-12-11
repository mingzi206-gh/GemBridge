"""Unit and ASGI tests for SSE FIFO eviction, dual-path anti-oracle DELETE /mcp, and concurrency limits."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest import mock

from starlette.applications import Starlette
from starlette.responses import JSONResponse

from gateway import context, mcp_server


async def _asgi_request(
    app: Starlette,
    method: str,
    path: str,
    *,
    payload: dict | None = None,
    headers: dict[str, str] | None = None,
    client_ip: str = "127.0.0.1",
) -> tuple[int, dict[str, str], bytes]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    raw_headers: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8787")]
    if payload is not None:
        raw_headers.append((b"content-type", b"application/json"))
        raw_headers.append((b"content-length", str(len(body)).encode("ascii")))
    for k, v in (headers or {}).items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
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

    resp_done = asyncio.Event()

    async def receive() -> dict:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await resp_done.wait()
        return {"type": "http.disconnect"}

    status = 0
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(msg):
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            resp_headers.update(
                {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in msg.get("headers", [])}
            )
        elif msg["type"] == "http.response.body":
            if not msg.get("more_body", False):
                resp_done.set()
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


class TestSSEEvictionAndDeleteTeardown(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.api_token = "tok_" + secrets.token_hex(24)
        self.store = mcp_server.OAuthStore(self.tmp_dir / "oauth.db", self.api_token)
        self.hub = mcp_server.MCPNotificationHub(max_global=64, max_per_session=8)
        self.auth_failures: list[str] = []
        self.audit_events: list[tuple[str, str, str, int, dict]] = []
        self.rate_limited_ips: set[str] = set()

        def _check_auth(req):
            auth = (req.headers.get("authorization") or "").strip()
            if auth == f"Bearer {self.api_token}":
                return True, None
            return False, JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)

        routes = mcp_server.build_mcp_and_oauth_routes(
            oauth_store=self.store,
            workspace_root=self.tmp_dir,
            public_url_configured="https://gw.example",
            bind_port=8787,
            trusted_proxy_hops=1,
            api_token=self.api_token,
            check_auth=_check_auth,
            record_auth_failure=lambda ip: self.auth_failures.append(ip),
            is_ip_rate_limited=lambda ip: ip in self.rate_limited_ips,
            client_ip=lambda req: req.client.host if req.client else "127.0.0.1",
            audit_event=lambda ip, m, p, st, meta=None: self.audit_events.append((ip, m, p, st, dict(meta or {}))),
            max_body_bytes=1024 * 1024,
            handlers={},
            notification_hub=self.hub,
        )
        self.app = Starlette(routes=routes)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _init_session(self) -> str:
        st, hdrs, _ = asyncio.run(
            _asgi_request(
                self.app,
                "POST",
                "/mcp",
                payload={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                headers={"Authorization": f"Bearer {self.api_token}"},
            )
        )
        self.assertEqual(st, 200)
        sid = hdrs.get("mcp-session-id", "")
        self.assertRegex(sid, r"^lagk_mcp_[0-9a-f]{32}$")
        return sid

    def test_sse_defaults_and_fifo_per_session_eviction(self) -> None:
        self.assertEqual(mcp_server.SSE_MAX_GLOBAL_STREAMS, 64)
        self.assertEqual(mcp_server.SSE_MAX_SESSION_STREAMS, 8)

        async def _run() -> None:
            hub = mcp_server.MCPNotificationHub(max_global=10, max_per_session=2)
            q_other = hub.subscribe("sid:other")
            q1 = hub.subscribe("sid:a")
            q2 = hub.subscribe("sid:a")
            q3 = hub.subscribe("sid:a")
            assert q_other is not None and q1 is not None and q2 is not None and q3 is not None
            await asyncio.sleep(0)
            self.assertEqual(hub.active_count(), 3)
            self.assertIsNone(q1.get_nowait())
            self.assertTrue(q2.empty())
            self.assertTrue(q3.empty())
            self.assertTrue(q_other.empty())

        asyncio.run(_run())

    def test_sse_fifo_global_eviction(self) -> None:
        async def _run() -> None:
            hub = mcp_server.MCPNotificationHub(max_global=3, max_per_session=2)
            q1 = hub.subscribe("sid:s1")
            q2 = hub.subscribe("sid:s2")
            q3 = hub.subscribe("sid:s3")
            q4 = hub.subscribe("sid:s4")
            assert q1 is not None and q2 is not None and q3 is not None and q4 is not None
            await asyncio.sleep(0)
            self.assertEqual(hub.active_count(), 3)
            self.assertIsNone(q1.get_nowait())
            self.assertTrue(q2.empty())
            self.assertTrue(q3.empty())
            self.assertTrue(q4.empty())

        asyncio.run(_run())

    def test_context_env_clamping_sse_and_concurrency(self) -> None:
        ws = self.tmp_dir / "ws"
        ws.mkdir()
        home = self.tmp_dir / "home"
        ctx_default = context.init_context(
            home_dir=home,
            env_overrides={"TASK_GATEWAY_TOKEN": self.api_token, "TASK_GATEWAY_WORKSPACE_ROOT": str(ws)},
        )
        try:
            self.assertEqual(ctx_default.notify_hub.max_global, 64)
            self.assertEqual(ctx_default.notify_hub.max_per_session, 8)
            self.assertEqual(ctx_default.limit_concurrency, 256)
        finally:
            ctx_default.close_loggers()

        ctx_clamped = context.init_context(
            home_dir=home,
            env_overrides={
                "TASK_GATEWAY_TOKEN": self.api_token,
                "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                "TASK_GATEWAY_SSE_MAX_GLOBAL": "999",
                "TASK_GATEWAY_SSE_MAX_PER_SESSION": "0",
                "TASK_GATEWAY_LIMIT_CONCURRENCY": "10",
            },
        )
        try:
            self.assertEqual(ctx_clamped.notify_hub.max_global, 256)
            self.assertEqual(ctx_clamped.notify_hub.max_per_session, 1)
            self.assertEqual(ctx_clamped.limit_concurrency, 64)
        finally:
            ctx_clamped.close_loggers()

    def test_authenticated_delete_returns_200_and_closes_stream(self) -> None:
        sid = self._init_session()

        async def _run() -> None:
            q = self.hub.subscribe(f"sid:{sid}")
            assert q is not None
            st, _hdrs, raw = await _asgi_request(
                self.app,
                "DELETE",
                "/mcp",
                headers={"Authorization": f"Bearer {self.api_token}", "Mcp-Session-Id": sid},
            )
            await asyncio.sleep(0)
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(raw.decode("utf-8")), {"ok": True, "closed_streams": 1})
            self.assertIsNone(q.get_nowait())
            self.assertEqual(self.hub.active_count(), 0)

        asyncio.run(_run())

    def test_unauth_delete_valid_issued_session_returns_204_and_closes_only_sid(self) -> None:
        sid1 = self._init_session()
        sid2 = self._init_session()

        async def _run() -> None:
            q1 = self.hub.subscribe(f"sid:{sid1}")
            q2 = self.hub.subscribe(f"sid:{sid2}")
            q_ip = self.hub.subscribe("ip:127.0.0.1")
            assert q1 is not None and q2 is not None and q_ip is not None

            st, hdrs, raw = await _asgi_request(
                self.app,
                "DELETE",
                "/mcp",
                headers={"Mcp-Session-Id": sid1},
            )
            await asyncio.sleep(0)
            self.assertEqual(st, 204)
            self.assertEqual(raw, b"")
            self.assertNotIn("www-authenticate", hdrs)
            self.assertIsNone(q1.get_nowait())
            self.assertTrue(q2.empty())
            self.assertTrue(q_ip.empty())
            self.assertEqual(self.hub.active_count(), 2)
            self.assertEqual(self.auth_failures, [])

        asyncio.run(_run())

    def test_unauth_delete_unknown_wellformed_session_anti_oracle_204(self) -> None:
        fake_sid = f"lagk_mcp_{secrets.token_hex(16)}"

        async def _run() -> None:
            q_ip = self.hub.subscribe("ip:127.0.0.1")
            assert q_ip is not None
            st1, hdrs1, raw1 = await _asgi_request(self.app, "DELETE", "/mcp", headers={"Mcp-Session-Id": fake_sid})
            st2, hdrs2, raw2 = await _asgi_request(self.app, "DELETE", "/mcp", headers={"Mcp-Session-Id": fake_sid})
            self.assertEqual((st1, raw1), (204, b""))
            self.assertEqual((st2, raw2), (204, b""))
            self.assertNotIn("www-authenticate", hdrs1)
            self.assertNotIn("www-authenticate", hdrs2)
            self.assertTrue(q_ip.empty())
            self.assertEqual(self.auth_failures, [])
            noop_audits = [e for e in self.audit_events if e[1] == "DELETE" and e[3] == 204 and e[4].get("closed_streams") == 0]
            self.assertEqual(len(noop_audits), 1)

        asyncio.run(_run())

    def test_unauth_delete_missing_or_malformed_session_returns_401(self) -> None:
        for hdrs in [{}, {"Mcp-Session-Id": "bad-sid"}, {"Mcp-Session-Id": "ip:127.0.0.1"}]:
            st, resp_hdrs, _ = asyncio.run(_asgi_request(self.app, "DELETE", "/mcp", headers=hdrs))
            self.assertEqual(st, 401, f"Expected 401 for headers={hdrs}")
            self.assertIn("www-authenticate", resp_hdrs)

    def test_unauth_delete_rate_limit_429_without_auth_failure_poisoning(self) -> None:
        fake_sid = f"lagk_mcp_{secrets.token_hex(16)}"
        for i in range(mcp_server.UNAUTH_DELETE_MAX_PER_WINDOW):
            st, _, _ = asyncio.run(
                _asgi_request(self.app, "DELETE", "/mcp", headers={"Mcp-Session-Id": fake_sid}, client_ip="10.0.0.5")
            )
            self.assertEqual(st, 204, f"Request {i+1} should be 204")
        st, hdrs, _ = asyncio.run(
            _asgi_request(self.app, "DELETE", "/mcp", headers={"Mcp-Session-Id": fake_sid}, client_ip="10.0.0.5")
        )
        self.assertEqual(st, 429)
        self.assertNotIn("www-authenticate", hdrs)
        self.assertEqual(self.auth_failures, [])

        self.rate_limited_ips.add("10.0.0.9")
        st_blocked, hdrs_blocked, _ = asyncio.run(
            _asgi_request(self.app, "DELETE", "/mcp", headers={"Mcp-Session-Id": fake_sid}, client_ip="10.0.0.9")
        )
        self.assertEqual(st_blocked, 429)
        self.assertNotIn("www-authenticate", hdrs_blocked)

    def test_oauth_revoke_clears_issued_sessions_and_closes_streams(self) -> None:
        sid = self._init_session()

        async def _run() -> None:
            q = self.hub.subscribe(f"sid:{sid}")
            assert q is not None
            self.store.revoke_all_tokens()
            await asyncio.sleep(0)
            self.assertIsNone(q.get_nowait())
            self.assertEqual(self.hub.active_count(), 0)

            q_after = self.hub.subscribe(f"sid:{sid}")
            assert q_after is not None
            st, _, raw = await _asgi_request(self.app, "DELETE", "/mcp", headers={"Mcp-Session-Id": sid})
            await asyncio.sleep(0)
            self.assertEqual((st, raw), (204, b""))
            self.assertTrue(q_after.empty())
            self.assertEqual(self.hub.active_count(), 1)

        asyncio.run(_run())

    def test_unauth_delete_noop_audit_works_under_60s_vm_uptime(self) -> None:
        fake_sid = f"lagk_mcp_{secrets.token_hex(16)}"
        with mock.patch.object(mcp_server.time, "monotonic", return_value=12.5):
            st1, _, _ = asyncio.run(
                _asgi_request(self.app, "DELETE", "/mcp", headers={"Mcp-Session-Id": fake_sid}, client_ip="10.0.0.42")
            )
            st2, _, _ = asyncio.run(
                _asgi_request(self.app, "DELETE", "/mcp", headers={"Mcp-Session-Id": fake_sid}, client_ip="10.0.0.42")
            )
        self.assertEqual((st1, st2), (204, 204))
        noop_audits = [
            e for e in self.audit_events
            if e[0] == "10.0.0.42" and e[1] == "DELETE" and e[3] == 204 and e[4].get("closed_streams") == 0
        ]
        self.assertEqual(len(noop_audits), 1)

    def test_authenticated_delete_clears_cached_client_name_across_rotated_tokens(self) -> None:
        tok_old = "tok_old_" + secrets.token_hex(16)
        tok_new = "tok_new_" + secrets.token_hex(16)
        seen_client_names: list[str | None] = []

        def _check_auth_multi(req):
            seen_client_names.append(getattr(req.state, "mcp_session_client_name", None))
            auth = (req.headers.get("authorization") or "").strip()
            if auth in (f"Bearer {tok_old}", f"Bearer {tok_new}"):
                return True, None
            return False, JSONResponse({"ok": False, "error": "Unauthorized"}, status_code=401)

        routes = mcp_server.build_mcp_and_oauth_routes(
            oauth_store=self.store,
            workspace_root=self.tmp_dir,
            public_url_configured="https://gw.example",
            bind_port=8787,
            trusted_proxy_hops=1,
            api_token=tok_new,
            check_auth=_check_auth_multi,
            record_auth_failure=lambda _ip: None,
            is_ip_rate_limited=lambda _ip: False,
            client_ip=lambda req: req.client.host if req.client else "127.0.0.1",
            audit_event=lambda *_a, **_kw: None,
            max_body_bytes=1024 * 1024,
            handlers={},
            notification_hub=self.hub,
        )
        app = Starlette(routes=routes)

        st_init, hdrs_init, _ = asyncio.run(
            _asgi_request(
                app,
                "POST",
                "/mcp",
                payload={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25", "clientInfo": {"name": "cursor-ide"}},
                },
                headers={"Authorization": f"Bearer {tok_old}"},
            )
        )
        self.assertEqual(st_init, 200)
        sid = hdrs_init["mcp-session-id"]

        # Before DELETE: tok_old sees cached client name
        seen_client_names.clear()
        st_ping, _, _ = asyncio.run(
            _asgi_request(
                app,
                "POST",
                "/mcp",
                payload={"jsonrpc": "2.0", "id": 2, "method": "ping"},
                headers={"Authorization": f"Bearer {tok_old}", "Mcp-Session-Id": sid},
            )
        )
        self.assertEqual(st_ping, 200)
        self.assertEqual(seen_client_names[-1], "cursor-ide")

        # Authenticated DELETE using rotated tok_new must purge (tok_old, sid) entry too
        st_del, _, _ = asyncio.run(
            _asgi_request(
                app,
                "DELETE",
                "/mcp",
                headers={"Authorization": f"Bearer {tok_new}", "Mcp-Session-Id": sid},
            )
        )
        self.assertEqual(st_del, 200)

        seen_client_names.clear()
        asyncio.run(
            _asgi_request(
                app,
                "POST",
                "/mcp",
                payload={"jsonrpc": "2.0", "id": 3, "method": "ping"},
                headers={"Authorization": f"Bearer {tok_old}", "Mcp-Session-Id": sid},
            )
        )
        self.assertIsNone(seen_client_names[-1])


if __name__ == "__main__":
    unittest.main()
