"""Unit tests for OAuthStore concurrency, family revocation, redirect validation, pairing codes, and MCP tools/instructions."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
from pathlib import Path
import re
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest

from starlette.applications import Starlette

import gateway
from gateway import mcp_server, office_ops


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(40)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


async def _asgi_post_json(
    app: Starlette,
    path: str,
    payload: dict,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    body = json.dumps(payload).encode("utf-8")
    raw_headers = [
        (b"host", b"127.0.0.1:8787"),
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
        "client": ("127.0.0.1", 54321),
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

    status = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(msg):
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            for hk, hv in msg.get("headers", []):
                resp_headers[hk.decode("latin-1").lower()] = hv.decode("latin-1")
        elif msg["type"] == "http.response.body":
            if not msg.get("more_body", False):
                resp_done.set()
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


class TestOAuthAndMcp(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="gb_oauth_unit_")
        self.db_path = Path(self._td.name) / "oauth.db"
        self.api_token = secrets.token_hex(32)
        self.store = mcp_server.OAuthStore(self.db_path, self.api_token, refresh_grace_sec=0.08)
        self.cb_uri = "https://client.example/oauth/callback"
        self.client_id = self.store.register_client("UnitClient", [self.cb_uri])["client_id"]

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_concurrent_exchange_code_and_consume_csrf_single_winner(self) -> None:
        n_threads = 12

        # 1. Concurrent consume_csrf race -> strictly 1 winner
        verifier, challenge = _pkce_pair()
        csrf_tok = self.store.create_csrf(self.client_id, self.cb_uri, challenge)
        barrier1 = threading.Barrier(n_threads)
        csrf_results: list[bool] = []
        lock = threading.Lock()

        def _race_csrf() -> None:
            barrier1.wait()
            ok = self.store.consume_csrf(csrf_tok, self.client_id, self.cb_uri, challenge)
            with lock:
                csrf_results.append(ok)

        threads = [threading.Thread(target=_race_csrf) for _ in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)
        self.assertEqual(len(csrf_results), n_threads)
        self.assertEqual(sum(1 for r in csrf_results if r), 1, f"Expected strictly 1 CSRF winner, got {csrf_results}")

        # 2. Concurrent exchange_code race -> strictly 1 winner
        code = self.store.create_code(
            client_id=self.client_id,
            redirect_uri=self.cb_uri,
            code_challenge=challenge,
            resource="https://gw.example/mcp",
            scope="mcp:tools",
        )
        barrier2 = threading.Barrier(n_threads)
        ex_results: list[dict | None] = []

        def _race_exchange() -> None:
            barrier2.wait()
            res = self.store.exchange_code(
                code=code,
                client_id=self.client_id,
                redirect_uri=self.cb_uri,
                code_verifier=verifier,
            )
            with lock:
                ex_results.append(res)

        threads2 = [threading.Thread(target=_race_exchange) for _ in range(n_threads)]
        for t in threads2:
            t.start()
        for t in threads2:
            t.join(timeout=5)
        winners = [r for r in ex_results if r is not None]
        self.assertEqual(len(winners), 1, f"Expected strictly 1 exchange_code winner, got {len(winners)}")

    def test_post_grace_refresh_family_revocation_spares_independent_session(self) -> None:
        revoked_hits = 0

        def _on_revoke() -> None:
            nonlocal revoked_hits
            revoked_hits += 1

        self.store.add_on_revoke_callback(_on_revoke)

        # Session A
        va, ca = _pkce_pair()
        code_a = self.store.create_code(
            client_id=self.client_id,
            redirect_uri=self.cb_uri,
            code_challenge=ca,
            resource="",
            scope="mcp:tools",
        )
        tok_a1 = self.store.exchange_code(code=code_a, client_id=self.client_id, redirect_uri=self.cb_uri, code_verifier=va)
        self.assertIsNotNone(tok_a1)
        assert tok_a1 is not None

        # Independent Session B (same client, separate family_id)
        vb, cb = _pkce_pair()
        code_b = self.store.create_code(
            client_id=self.client_id,
            redirect_uri=self.cb_uri,
            code_challenge=cb,
            resource="",
            scope="mcp:tools",
        )
        tok_b1 = self.store.exchange_code(code=code_b, client_id=self.client_id, redirect_uri=self.cb_uri, code_verifier=vb)
        self.assertIsNotNone(tok_b1)
        assert tok_b1 is not None

        # Rotate Session A once -> tok_a2
        tok_a2 = self.store.refresh(refresh_token=tok_a1["refresh_token"], client_id=self.client_id)
        self.assertIsNotNone(tok_a2)
        assert tok_a2 is not None
        self.assertTrue(self.store.verify_access_token(tok_a2["access_token"]))
        self.assertTrue(self.store.verify_access_token(tok_b1["access_token"]))

        # Wait past refresh_grace_sec (0.08s), then replay stale tok_a1 refresh_token
        time.sleep(0.14)
        replayed = self.store.refresh(refresh_token=tok_a1["refresh_token"], client_id=self.client_id)
        self.assertIsNone(replayed)

        # Entire Session A family revoked + callback fired
        self.assertFalse(self.store.verify_access_token(tok_a2["access_token"]))
        self.assertIsNone(self.store.refresh(refresh_token=tok_a2["refresh_token"], client_id=self.client_id))
        self.assertGreaterEqual(revoked_hits, 1)

        # Independent Session B MUST remain completely intact
        self.assertTrue(self.store.verify_access_token(tok_b1["access_token"]))
        tok_b2 = self.store.refresh(refresh_token=tok_b1["refresh_token"], client_id=self.client_id)
        self.assertIsNotNone(tok_b2)

    def test_validate_redirect_uri(self) -> None:
        for bad in (
            "https://good.example@evil.example/cb",
            "https://user:pass@good.example/cb",
            "ms-msdt:/foo",
            "search-ms:query=foo",
            "javascript:alert(1)",
            "data:text/html,hi",
            "file:///etc/passwd",
            "http://evil.example/cb",
            "https://good.example\\evil.example/cb",
            "https://good.example/cb\r\nX-Inject: 1",
            "",
        ):
            with self.subTest(bad=bad):
                self.assertFalse(mcp_server._validate_redirect_uri(bad))

        for good in (
            "https://claude.ai/api/mcp/auth_callback",
            "http://127.0.0.1:8080/callback",
            "http://localhost:3000/cb",
            "cursor://anysphere.cursor-retrieval/callback",
        ):
            with self.subTest(good=good):
                self.assertTrue(mcp_server._validate_redirect_uri(good))

    def test_pairing_code_format_single_use_and_expiry(self) -> None:
        res = self.store.create_pairing_code(ttl_sec=120)
        code = res["code"]
        self.assertRegex(code, r"^[A-Z0-9]{4}-[A-Z0-9]{4}$")
        self.assertEqual(res["ttl_sec"], 120)

        # Single-use: first consume succeeds, second fails
        self.assertTrue(self.store.consume_pairing_code(code))
        self.assertFalse(self.store.consume_pairing_code(code))
        self.assertFalse(self.store.consume_pairing_code("XXXX-YYYY"))

        # Expiry test (backdate expires_at in SQLite so test is instant)
        res2 = self.store.create_pairing_code(ttl_sec=120)
        with contextlib.closing(sqlite3.connect(str(self.db_path))) as conn:
            conn.execute("UPDATE pairing_codes SET expires_at = ?", (int(time.time()) - 5,))
            conn.commit()
        self.assertFalse(self.store.consume_pairing_code(res2["code"]))

        # Revocation clears active pairing codes
        res3 = self.store.create_pairing_code(ttl_sec=120)
        self.store.revoke_all_tokens()
        self.assertFalse(self.store.consume_pairing_code(res3["code"]))

    def test_list_effective_tool_names_counts_and_gating(self) -> None:
        ro_off = int(office_ops.has_office_read_support())
        rw_off = ro_off + int(office_ops.has_office_write_support())

        ro = mcp_server.list_effective_tool_names(allow_shell=False, read_only=True, allow_desktop_handoff=False)
        ro_desk = mcp_server.list_effective_tool_names(allow_shell=True, read_only=True, allow_desktop_handoff=True)
        std = mcp_server.list_effective_tool_names(allow_shell=False, read_only=False, allow_desktop_handoff=False)
        std_desk = mcp_server.list_effective_tool_names(allow_shell=False, read_only=False, allow_desktop_handoff=True)
        pwr = mcp_server.list_effective_tool_names(allow_shell=True, read_only=False, allow_desktop_handoff=False)
        pwr_desk = mcp_server.list_effective_tool_names(allow_shell=True, read_only=False, allow_desktop_handoff=True)

        self.assertEqual(len(ro), 15 + ro_off)
        self.assertEqual(len(ro_desk), 15 + ro_off)
        self.assertNotIn("desktop_handoff", ro_desk)
        self.assertNotIn("office_write", ro_desk)
        self.assertNotIn("checkpoints_manage", ro)
        self.assertIn("files_search_batch", ro)
        self.assertIn("memory_manage", ro)
        self.assertIn("collab_board", ro)

        self.assertEqual(len(std), 22 + rw_off)
        self.assertEqual(len(std_desk), 23 + rw_off)
        self.assertIn("files_search_batch", std)
        self.assertIn("checkpoints_manage", std)
        self.assertIn("memory_manage", std)
        self.assertIn("collab_board", std)
        self.assertNotIn("desktop_handoff", std)
        self.assertIn("desktop_handoff", std_desk)

        self.assertEqual(len(pwr), 24 + rw_off)
        self.assertEqual(len(pwr_desk), 25 + rw_off)
        self.assertIn("files_search_batch", pwr)
        self.assertIn("checkpoints_manage", pwr)
        self.assertIn("memory_manage", pwr)
        self.assertIn("collab_board", pwr)
        self.assertNotIn("desktop_handoff", pwr)
        self.assertIn("desktop_handoff", pwr_desk)

        # builtin_memory=False hides memory_manage (-1) while keeping collab_board active
        ro_nomem = mcp_server.list_effective_tool_names(
            allow_shell=False, read_only=True, allow_desktop_handoff=False, builtin_memory=False
        )
        std_nomem = mcp_server.list_effective_tool_names(
            allow_shell=False, read_only=False, allow_desktop_handoff=False, builtin_memory=False
        )
        std_desk_nomem = mcp_server.list_effective_tool_names(
            allow_shell=False, read_only=False, allow_desktop_handoff=True, builtin_memory=False
        )
        pwr_nomem = mcp_server.list_effective_tool_names(
            allow_shell=True, read_only=False, allow_desktop_handoff=False, builtin_memory=False
        )
        pwr_desk_nomem = mcp_server.list_effective_tool_names(
            allow_shell=True, read_only=False, allow_desktop_handoff=True, builtin_memory=False
        )
        self.assertEqual(len(ro_nomem), 14 + ro_off)
        self.assertEqual(len(std_nomem), 21 + rw_off)
        self.assertEqual(len(std_desk_nomem), 22 + rw_off)
        self.assertEqual(len(pwr_nomem), 23 + rw_off)
        self.assertEqual(len(pwr_desk_nomem), 24 + rw_off)
        for group in (ro_nomem, std_nomem, std_desk_nomem, pwr_nomem, pwr_desk_nomem):
            self.assertNotIn("memory_manage", group)
            self.assertIn("collab_board", group)
        self.assertEqual(mcp_server.MCP_SERVER_VERSION, gateway.__version__)

    def test_dynamic_turn0_initialize_instructions(self) -> None:
        routes = mcp_server.build_mcp_and_oauth_routes(
            oauth_store=self.store,
            workspace_root=Path("/demo/ws"),
            public_url_configured="https://gw.example",
            bind_port=8787,
            trusted_proxy_hops=1,
            api_token=self.api_token,
            check_auth=lambda _req: (True, None),
            record_auth_failure=lambda _ip: None,
            is_ip_rate_limited=lambda _ip: False,
            client_ip=lambda _req: "127.0.0.1",
            audit_event=lambda *_a, **_kw: None,
            max_body_bytes=1024 * 1024,
            handlers={},
            allow_shell=True,
            read_only=False,
            get_runtime_state=lambda: {
                "workspace_root": Path("/demo/ws"),
                "allow_shell": True,
                "read_only": False,
                "allow_desktop_handoff": True,
                "is_broad_workspace": True,
                "shell_dialect": "PowerShell 7.7.0 (pwsh; supports '&&' and ';' with UTF-8)",
                "mount_aliases": [{"alias": "docs", "mode": "ro"}, {"alias": "app", "mode": "rw"}],
                "hub_summary": "MCP Hub: chrome-devtools (3 tools).",
            },
        )
        app = Starlette(routes=routes)
        st, _hdrs, raw = asyncio.run(
            _asgi_post_json(
                app,
                "/mcp",
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                headers={"Authorization": f"Bearer {self.api_token}"},
            )
        )
        self.assertEqual(st, 200)
        obj = json.loads(raw.decode("utf-8"))
        res = obj["result"]
        self.assertEqual(res["serverInfo"]["version"], gateway.__version__)
        instr = res.get("instructions", "")
        self.assertIn("ws", instr)
        self.assertIn("PowerShell 7.7.0", instr)
        self.assertIn("@docs(ro)", instr)
        self.assertIn("@app(rw)", instr)
        self.assertIn("chrome-devtools", instr)
        self.assertIn("files_search_batch", instr)
        self.assertIn("checkpoints_manage", instr)
        self.assertIn("broad drive root", instr)


if __name__ == "__main__":
    unittest.main()
