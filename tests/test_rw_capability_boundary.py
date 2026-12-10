from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from gateway import mcp_hub, mcp_server, oauth_server, office_ops, task_gateway
from gateway.routes import ROUTE_ACCESS_MAP, build_rest_routes


REPO_ROOT = Path(__file__).resolve().parent.parent


async def _asgi_req(
    app: Any,
    method: str,
    path: str,
    *,
    payload: dict[str, Any] | None = None,
    form: dict[str, str] | None = None,
    query: str = "",
    token: str = "",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], Any]:
    if form is not None:
        body = urlencode(form).encode("utf-8")
        ctype = "application/x-www-form-urlencoded"
    elif payload is not None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        ctype = "application/json"
    else:
        body = b""
        ctype = ""

    hdrs: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8787")]
    if ctype:
        hdrs.append((b"content-type", ctype.encode("ascii")))
        hdrs.append((b"content-length", str(len(body)).encode("ascii")))
    if token:
        hdrs.append((b"authorization", f"Bearer {token}".encode("ascii")))
    for k, v in (headers or {}).items():
        hdrs.append((k.lower().encode("latin-1"), v.encode("latin-1")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": query.encode("utf-8"),
        "headers": hdrs,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8787),
    }
    sent = False
    status_code = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def _recv() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(msg: dict[str, Any]) -> None:
        nonlocal status_code
        if msg["type"] == "http.response.start":
            status_code = int(msg["status"])
            for k, v in msg.get("headers") or []:
                resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif msg["type"] == "http.response.body":
            chunks.append(bytes(msg.get("body") or b""))

    await app(scope, _recv, _send)
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    try:
        parsed: Any = json.loads(raw) if raw.strip() else {}
    except Exception:
        parsed = raw
    return status_code, resp_headers, parsed


def _close_ctx(app: Any) -> None:
    ctx = getattr(getattr(app, "state", None), "ctx", None)
    if ctx is None:
        return
    ctx.notify_hub.close_all()
    ctx.procs.close_all()
    if ctx.memory is not None:
        ctx.memory.close()
    if ctx.collab is not None:
        ctx.collab.close()
    ctx.close_loggers()


def _pkce_pair() -> tuple[str, str]:
    verifier = "v_" + secrets.token_urlsafe(36)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return verifier, challenge


async def _mint_oauth_grant(
    app: Any,
    *,
    resource: str = "http://127.0.0.1:8787/mcp",
    max_profile: str = "inherit",
    alias: str = "",
    client_override_profile: str = "",
) -> dict[str, str]:
    ctx = app.state.ctx
    ui_headers = {
        "Origin": "http://127.0.0.1:8787",
        "X-GemBridge-UI-CSRF": ctx.local_ui_csrf,
    }
    # 1. Issue pairing code via local UI API (same route used by `gembridge pair`)
    pair_payload: dict[str, Any] = {"max_profile": max_profile}
    if alias:
        pair_payload["alias"] = alias
    st_p, _, d_p = await _asgi_req(
        app,
        "POST",
        "/_local/api/oauth/pairing-code",
        payload=pair_payload,
        headers=ui_headers,
    )
    assert st_p == 200, (st_p, d_p)
    pairing_code = str(d_p["code"])

    # 2. DCR
    redirect_uri = "https://gemini.google.com/callback"
    st_reg, _, d_reg = await _asgi_req(
        app,
        "POST",
        "/oauth/register",
        payload={
            "client_name": f"client-{max_profile}",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "none",
        },
    )
    assert st_reg in (200, 201), (st_reg, d_reg)
    client_id = str(d_reg["client_id"])

    verifier, challenge = _pkce_pair()
    state_val = "st_" + secrets.token_hex(8)
    auth_q = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state_val,
            "resource": resource,
        }
    )
    st_get, _, html = await _asgi_req(app, "GET", "/oauth/authorize", query=auth_q)
    assert st_get == 200 and isinstance(html, str), (st_get, html)
    m = re.search(r'name="csrf"\s+value="([^"]+)"', html)
    assert m is not None, "csrf hidden input missing"
    csrf_tok = m.group(1)

    form = {
        "csrf": csrf_tok,
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": state_val,
        "resource": resource,
        "scope": "mcp:tools",
        "gateway_token": pairing_code,
    }
    if client_override_profile:
        form["max_profile"] = client_override_profile
    st_post, hdrs_post, body_post = await _asgi_req(app, "POST", "/oauth/authorize", form=form)
    assert st_post == 302, (st_post, body_post)
    loc = hdrs_post.get("location", "")
    qs = parse_qs(urlparse(loc).query)
    code = qs["code"][0]

    # 3. Token exchange
    st_tok, _, d_tok = await _asgi_req(
        app,
        "POST",
        "/oauth/token",
        form={
            "grant_type": "authorization_code",
            "code": code,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
    )
    assert st_tok == 200, (st_tok, d_tok)
    access_token = str(d_tok["access_token"])
    refresh_token = str(d_tok["refresh_token"])
    info = ctx.oauth_store.resolve_access_token(access_token)
    assert info is not None
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "client_id": client_id,
        "family_id": str(info["family_id"]),
        "max_profile": str(info["max_profile"]),
        "resource": str(info["resource"]),
    }


def _mcp_call_payload(req_id: int, tool_name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments or {}},
    }


def _is_mcp_tool_error(resp: Any, expected_code: str) -> bool:
    if not isinstance(resp, dict):
        return False
    res = resp.get("result")
    if isinstance(res, dict) and res.get("isError"):
        txt = " ".join(str(c.get("text", "")) for c in (res.get("content") or []) if isinstance(c, dict))
        return expected_code in txt
    err = resp.get("error")
    if isinstance(err, dict):
        return expected_code in str(err.get("message", "")) or str(err.get("code", "")) == expected_code
    return False


class TestRwCapabilityBoundary(unittest.TestCase):
    def _make_app(self, root: Path, *, profile: str = "power", desktop: bool = False) -> tuple[Any, str, Path]:
        ws = root / "ws"
        home = root / "home"
        ws.mkdir(parents=True, exist_ok=True)
        home.mkdir(parents=True, exist_ok=True)
        (ws / "sample.py").write_text("x = 1\n", encoding="utf-8")
        (ws / "AGENTS.md").write_text("# Root Rules\n", encoding="utf-8")
        (ws / "CLAUDE.md").write_text("# Claude Rules\n", encoding="utf-8")
        (ws / "ACTIVE_SESSIONS.md").write_text("# Sessions\n", encoding="utf-8")
        tok = "tok_" + secrets.token_hex(24)
        env = {
            "TASK_GATEWAY_TOKEN": tok,
            "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
            "TASK_GATEWAY_SECURITY_PROFILE": profile,
        }
        if desktop:
            env["TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF"] = "1"
        app = task_gateway.create_app(home_dir=home, env_overrides=env)
        return app, tok, ws

    def test_01_registry_route_map_and_mixed_validators(self) -> None:
        all_defs = [
            *mcp_server.MCP_TOOL_DEFINITIONS,
            mcp_server.MCP_SHELL_TOOL_DEFINITION,
            mcp_server.MCP_PROC_TOOL_DEFINITION,
            mcp_server.MCP_DESKTOP_HANDOFF_TOOL_DEFINITION,
            mcp_server.MCP_OFFICE_READ_TOOL_DEFINITION,
            mcp_server.MCP_OFFICE_WRITE_TOOL_DEFINITION,
        ]
        all_names = {t["name"] for t in all_defs}
        self.assertEqual(set(mcp_server.TOOL_REGISTRY.keys()), all_names)
        derived_mut = frozenset(s.name for s in mcp_server.TOOL_REGISTRY.values() if s.access == "write")
        self.assertEqual(mcp_server._MUTATING_MCP_TOOLS, derived_mut)

        mixed_specs = [s for s in mcp_server.TOOL_REGISTRY.values() if s.access == "mixed"]
        self.assertEqual({s.name for s in mixed_specs}, {"exec_tool", "local_http_check", "memory_manage", "collab_board"})
        for spec in mixed_specs:
            self.assertTrue(callable(spec.readonly_validator), f"mixed tool {spec.name} missing readonly_validator")

        # Fail-closed validation checks on mixed tools
        self.assertTrue(mcp_server.TOOL_REGISTRY["exec_tool"].readonly_validator({"tool": "git", "args": ["status"]}))
        self.assertFalse(mcp_server.TOOL_REGISTRY["exec_tool"].readonly_validator({"tool": "shell", "args": ["echo hi"]}))
        self.assertFalse(mcp_server.TOOL_REGISTRY["exec_tool"].readonly_validator({"tool": "git", "args": ["push"]}))
        self.assertFalse(mcp_server.TOOL_REGISTRY["exec_tool"].readonly_validator({"tool": "unknown_tool", "args": []}))

        self.assertTrue(mcp_server.TOOL_REGISTRY["local_http_check"].readonly_validator({"port": 8000}))
        self.assertTrue(mcp_server.TOOL_REGISTRY["local_http_check"].readonly_validator({"port": 8000, "method": "HEAD"}))
        self.assertFalse(mcp_server.TOOL_REGISTRY["local_http_check"].readonly_validator({"port": 8000, "method": "POST"}))
        self.assertFalse(mcp_server.TOOL_REGISTRY["local_http_check"].readonly_validator({"port": 8000, "method": "DELETE"}))

        self.assertTrue(mcp_server.TOOL_REGISTRY["memory_manage"].readonly_validator({"action": "search"}))
        self.assertTrue(mcp_server.TOOL_REGISTRY["memory_manage"].readonly_validator({"action": "get"}))
        self.assertTrue(mcp_server.TOOL_REGISTRY["memory_manage"].readonly_validator({"action": "stats"}))
        self.assertFalse(mcp_server.TOOL_REGISTRY["memory_manage"].readonly_validator({"action": "save"}))
        self.assertFalse(mcp_server.TOOL_REGISTRY["memory_manage"].readonly_validator({"action": "delete"}))
        self.assertFalse(mcp_server.TOOL_REGISTRY["memory_manage"].readonly_validator({"action": "bogus"}))

        for ro_act in ("read", "resume", "threads", "blockers", "leases"):
            self.assertTrue(mcp_server.TOOL_REGISTRY["collab_board"].readonly_validator({"action": ro_act}))
        for mut_act in ("post", "claim_lease", "release_lease", "bogus", ""):
            self.assertFalse(mcp_server.TOOL_REGISTRY["collab_board"].readonly_validator({"action": mut_act}))

        # Tool counts strictly preserved: 24 / 22 / 15 core; 26 / 24 / 16 office
        has_office = office_ops.has_office_read_support() and office_ops.has_office_write_support()
        pwr = mcp_server.list_effective_tool_names(allow_shell=True, read_only=False)
        std = mcp_server.list_effective_tool_names(allow_shell=False, read_only=False)
        ro = mcp_server.list_effective_tool_names(allow_shell=False, read_only=True)
        if has_office:
            self.assertEqual((len(pwr), len(std), len(ro)), (26, 24, 16))
        else:
            self.assertEqual((len(pwr), len(std), len(ro)), (24, 22, 15))

        # Every single one of the 46 Starlette REST routes must be annotated in ROUTE_ACCESS_MAP
        with tempfile.TemporaryDirectory(prefix="gb_rw_map_") as td:
            app, _, _ = self._make_app(Path(td))
            try:
                routes, _ = build_rest_routes(app.state.ctx)
                self.assertEqual(len(routes), 46)
                for r in routes:
                    methods = [m for m in (r.methods or ()) if m != "HEAD"]
                    for m in methods:
                        self.assertIn((m, r.path), ROUTE_ACCESS_MAP, f"Missing ROUTE_ACCESS_MAP entry for {m} {r.path}")
                self.assertEqual(ROUTE_ACCESS_MAP[("POST", "/jobs")], "mixed")
            finally:
                _close_ctx(app)

    def test_02_exhaustive_mutating_mcp_and_rest_matrix_403_and_423(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_rw_mat_") as td:
            app, master_tok, _ = self._make_app(Path(td), profile="power", desktop=True)
            ctx = app.state.ctx
            try:
                async def _run() -> None:
                    ro_grant = await _mint_oauth_grant(app, max_profile="readonly", alias="ro-bot")

                    mutating_mcp_calls: list[tuple[str, dict[str, Any]]] = [
                        ("files_patch", {"path": "sample.py", "edits": [{"target": "x = 1", "replacement": "x = 2"}]}),
                        ("files_patch", {"files": [{"path": "sample.py", "edits": [{"target": "x = 1", "replacement": "x = 2"}]}]}),
                        ("files_write", {"path": "new.txt", "content": "hi"}),
                        ("files_move", {"src": "sample.py", "dst": "sample2.py"}),
                        ("files_delete", {"path": "sample.py"}),
                        ("checkpoints_manage", {"action": "restore", "cp_id": "cp_none"}),
                        ("job_submit", {"tool": "pytest", "args": ["-q"]}),
                        ("shell_exec", {"command": "echo hi"}),
                        ("proc_manage", {"action": "list"}),
                        ("desktop_handoff", {"action": "notify", "message": "hi"}),
                        ("office_write", {"path": "doc.docx", "operations": []}),
                        # Mutating invocations of all 4 mixed tools
                        ("exec_tool", {"tool": "git", "args": ["commit", "-m", "x"]}),
                        ("exec_tool", {"tool": "shell", "args": ["echo hi"]}),
                        ("local_http_check", {"port": 9999, "method": "POST"}),
                        ("memory_manage", {"action": "save", "title": "t", "body": "b"}),
                        ("collab_board", {"action": "post", "scope": "project:ws", "kind": "finding", "body": "hi"}),
                    ]

                    # 1) Grant max_profile="readonly" on /mcp -> 403 for every mutating call
                    for idx, (tool_name, args) in enumerate(mutating_mcp_calls, 1):
                        st, _, body = await _asgi_req(
                            app, "POST", "/mcp", payload=_mcp_call_payload(idx, tool_name, args), token=ro_grant["access_token"]
                        )
                        self.assertEqual(st, 200, (tool_name, body))
                        self.assertTrue(_is_mcp_tool_error(body, "403"), f"ro grant expected 403 for {tool_name}: {body}")

                    # 2) Master token on /mcp/ro -> 403 for every mutating call
                    for idx, (tool_name, args) in enumerate(mutating_mcp_calls, 100):
                        st, _, body = await _asgi_req(
                            app, "POST", "/mcp/ro", payload=_mcp_call_payload(idx, tool_name, args), token=master_tok
                        )
                        self.assertEqual(st, 200, (tool_name, body))
                        self.assertTrue(_is_mcp_tool_error(body, "403"), f"/mcp/ro expected 403 for {tool_name}: {body}")

                    # 3) Mutating REST endpoints under ro_grant -> 403
                    mutating_rest: list[tuple[str, str, dict[str, Any]]] = [
                        ("POST", "/v1/files/write", {"path": "x.txt", "content": "a"}),
                        ("POST", "/v1/files/patch", {"path": "sample.py", "edits": [{"target": "x = 1", "replacement": "x = 2"}]}),
                        ("POST", "/v1/files/patch_multi", {"files": [{"path": "sample.py", "edits": [{"target": "x = 1", "replacement": "x = 2"}]}]}),
                        ("POST", "/v1/files/move", {"src": "sample.py", "dst": "b.py"}),
                        ("POST", "/v1/files/delete", {"path": "sample.py"}),
                        ("POST", "/v1/shell", {"command": "echo hi"}),
                        ("POST", "/v1/procs/start", {"command": "echo hi"}),
                        ("POST", "/v1/exec", {"tool": "git", "args": ["commit", "-m", "x"]}),
                        ("POST", "/jobs", {"tool": "pytest", "args": ["-q"]}),
                        ("POST", "/v1/net/local_http", {"port": 9999, "method": "POST"}),
                        ("POST", "/v1/memory", {"title": "t", "body": "b"}),
                        ("POST", "/v1/collab/posts", {"scope": "project:ws", "kind": "finding", "body": "x"}),
                        ("POST", "/v1/collab/leases", {"scope": "project:ws", "paths": ["sample.py"]}),
                        ("POST", "/v1/desktop/handoff", {"action": "notify", "message": "hi"}),
                    ]
                    for method, path, payload in mutating_rest:
                        st, _, body = await _asgi_req(app, method, path, payload=payload, token=ro_grant["access_token"])
                        self.assertEqual(st, 403, f"ro grant REST {method} {path} expected 403, got {st}: {body}")

                    # 4) writes_paused == True -> 423 Locked for master token on mutating MCP & REST
                    ctx.set_writes_paused(True)
                    try:
                        for idx, (tool_name, args) in enumerate(mutating_mcp_calls, 200):
                            st, _, body = await _asgi_req(
                                app, "POST", "/mcp", payload=_mcp_call_payload(idx, tool_name, args), token=master_tok
                            )
                            self.assertEqual(st, 200, (tool_name, body))
                            self.assertTrue(_is_mcp_tool_error(body, "423"), f"writes_paused expected 423 for {tool_name}: {body}")
                        for method, path, payload in mutating_rest:
                            st, _, body = await _asgi_req(app, method, path, payload=payload, token=master_tok)
                            self.assertEqual(st, 423, f"writes_paused REST {method} {path} expected 423, got {st}: {body}")
                    finally:
                        ctx.set_writes_paused(False)

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_03_dynamic_mcp_hub_tools_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_rw_hub_") as td:
            app, master_tok, _ = self._make_app(Path(td), profile="power")
            ctx = app.state.ctx
            try:
                # Seed a mock direct-mode MCP Hub server with 1 read-only tool and 1 mutating tool (no child process spawned)
                hub = ctx.mcp_hub
                hub._servers["demo"] = {
                    "name": "demo",
                    "enabled": True,
                    "mode": "direct",
                    "command": sys.executable,
                    "args": ["-c", "raise SystemExit(1)"],
                    "read_only": False,
                    "cached_tools": [
                        {
                            "name": "get_info",
                            "description": "Read-only info tool",
                            "inputSchema": {"type": "object", "properties": {}},
                            "annotations": {"readOnlyHint": True, "destructiveHint": False},
                        },
                        {
                            "name": "drop_table",
                            "description": "Mutating tool",
                            "inputSchema": {"type": "object", "properties": {}},
                            "annotations": {"readOnlyHint": False, "destructiveHint": True},
                        },
                    ],
                }
                hub._rebuild_exposed_index_locked()
                exp_ro = mcp_hub.make_exposed_tool_name("demo", "get_info")
                exp_mut = mcp_hub.make_exposed_tool_name("demo", "drop_table")

                self.assertTrue(hub.is_bridged_tool_readonly(exp_ro))
                self.assertFalse(hub.is_bridged_tool_readonly(exp_mut))
                self.assertFalse(hub.is_bridged_tool_readonly("demo__nonexistent"))

                async def _run() -> None:
                    ro_grant = await _mint_oauth_grant(app, max_profile="readonly")
                    # tools/list for readonly hides exp_mut, keeps exp_ro
                    st_l, _, d_l = await _asgi_req(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                        token=ro_grant["access_token"],
                    )
                    self.assertEqual(st_l, 200, d_l)
                    ro_names = {t["name"] for t in d_l["result"]["tools"]}
                    self.assertIn(exp_ro, ro_names)
                    self.assertNotIn(exp_mut, ro_names)

                    # Calling mutating direct bridged tool under readonly grant -> 403 fail-closed
                    st_c, _, d_c = await _asgi_req(
                        app,
                        "POST",
                        "/mcp",
                        payload=_mcp_call_payload(2, exp_mut, {}),
                        token=ro_grant["access_token"],
                    )
                    self.assertEqual(st_c, 200, d_c)
                    self.assertTrue(_is_mcp_tool_error(d_c, "403"), d_c)

                    # Calling mutating direct bridged tool when writes_paused -> 423 fail-closed
                    ctx.set_writes_paused(True)
                    try:
                        st_p, _, d_p = await _asgi_req(
                            app,
                            "POST",
                            "/mcp",
                            payload=_mcp_call_payload(3, exp_mut, {}),
                            token=master_tok,
                        )
                        self.assertEqual(st_p, 200, d_p)
                        self.assertTrue(_is_mcp_tool_error(d_p, "423"), d_p)
                    finally:
                        ctx.set_writes_paused(False)

                    # Catalog-mode mcp_hub_call fail-closed without spawning child servers
                    hub._servers["cat"] = {
                        "name": "cat",
                        "enabled": True,
                        "mode": "catalog",
                        "command": sys.executable,
                        "args": ["-c", "raise SystemExit(1)"],
                        "read_only": False,
                        "cached_tools": [
                            {"name": "mut_op", "description": "Mutating op", "inputSchema": {"type": "object", "properties": {}}},
                        ],
                    }
                    hub._rebuild_exposed_index_locked()
                    self.assertFalse(hub.is_bridged_tool_readonly("mcp_hub_call", {"server": "cat", "tool": "mut_op"}))
                    st_cat_ro, _, d_cat_ro = await _asgi_req(
                        app,
                        "POST",
                        "/mcp",
                        payload=_mcp_call_payload(4, "mcp_hub_call", {"server": "cat", "tool": "mut_op", "arguments": {}}),
                        token=ro_grant["access_token"],
                    )
                    self.assertEqual(st_cat_ro, 200, d_cat_ro)
                    self.assertTrue(_is_mcp_tool_error(d_cat_ro, "403"), d_cat_ro)
                    ctx.set_writes_paused(True)
                    try:
                        st_cat_p, _, d_cat_p = await _asgi_req(
                            app,
                            "POST",
                            "/mcp",
                            payload=_mcp_call_payload(5, "mcp_hub_call", {"server": "cat", "tool": "mut_op", "arguments": {}}),
                            token=master_tok,
                        )
                        self.assertEqual(st_cat_p, 200, d_cat_p)
                        self.assertTrue(_is_mcp_tool_error(d_cat_p, "423"), d_cat_p)
                    finally:
                        ctx.set_writes_paused(False)

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_04_concurrent_profiles_zero_cache_bleed_spec_and_escalation_clamp(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_rw_iso_") as td:
            app, master_tok, _ = self._make_app(Path(td), profile="power")
            ctx = app.state.ctx
            try:
                async def _run() -> None:
                    std_grant = await _mint_oauth_grant(app, max_profile="standard", alias="std-bot")
                    ro_grant = await _mint_oauth_grant(app, max_profile="readonly", alias="ro-bot")

                    # Interleave power, standard, readonly tools/list repeatedly to verify zero cache bleed
                    for i in range(3):
                        st_p, _, d_p = await _asgi_req(
                            app, "POST", "/mcp", payload={"jsonrpc": "2.0", "id": 10 + i, "method": "tools/list", "params": {}}, token=master_tok
                        )
                        st_s, _, d_s = await _asgi_req(
                            app, "POST", "/mcp", payload={"jsonrpc": "2.0", "id": 20 + i, "method": "tools/list", "params": {}}, token=std_grant["access_token"]
                        )
                        st_r, _, d_r = await _asgi_req(
                            app, "POST", "/mcp", payload={"jsonrpc": "2.0", "id": 30 + i, "method": "tools/list", "params": {}}, token=ro_grant["access_token"]
                        )
                        self.assertEqual((st_p, st_s, st_r), (200, 200, 200))
                        p_tools = {t["name"]: t for t in d_p["result"]["tools"]}
                        s_tools = {t["name"]: t for t in d_s["result"]["tools"]}
                        r_tools = {t["name"]: t for t in d_r["result"]["tools"]}

                        self.assertIn("shell_exec", p_tools)
                        self.assertIn("proc_manage", p_tools)
                        self.assertNotIn("shell_exec", s_tools)
                        self.assertNotIn("proc_manage", s_tools)
                        self.assertIn("files_write", s_tools)
                        self.assertNotIn("files_write", r_tools)
                        self.assertNotIn("shell_exec", r_tools)
                        # Standard strips "shell" from exec_tool & job_submit enum
                        std_exec_enum = s_tools["exec_tool"]["inputSchema"]["properties"]["tool"].get("enum") or []
                        self.assertNotIn("shell", std_exec_enum)
                        std_job_enum = s_tools["job_submit"]["inputSchema"]["properties"]["tool"].get("enum") or []
                        self.assertNotIn("shell", std_job_enum)
                        # Readonly annotations
                        for t in r_tools.values():
                            ann = t.get("annotations") or {}
                            self.assertIs(ann.get("readOnlyHint"), True, (t["name"], ann))
                            self.assertIs(ann.get("destructiveHint"), False, (t["name"], ann))

                    # GET /v1/spec reflects caller effective profile
                    st_sp, _, sp_ro = await _asgi_req(app, "GET", "/v1/spec", token=ro_grant["access_token"])
                    self.assertEqual(st_sp, 200)
                    self.assertEqual(sp_ro["security_profile"], "readonly")
                    self.assertTrue(sp_ro["read_only"])
                    self.assertFalse(sp_ro["allow_shell"])
                    self.assertNotIn("push", sp_ro["git_allowed_subcommands"])
                    self.assertNotIn("files_write", sp_ro["mcp_tools"])
                    self.assertEqual(sp_ro.get("mcp_ro_endpoint"), "/mcp/ro")

                    # workspace_spec via /mcp/ro propagates endpoint_profile_cap through _dispatch_internal
                    st_ws, _, d_ws = await _asgi_req(
                        app, "POST", "/mcp/ro", payload=_mcp_call_payload(40, "workspace_spec", {}), token=master_tok
                    )
                    self.assertEqual(st_ws, 200, d_ws)
                    self.assertFalse(d_ws["result"]["isError"], d_ws)
                    ws_spec = json.loads(d_ws["result"]["content"][0]["text"])
                    self.assertEqual(ws_spec["security_profile"], "readonly")
                    self.assertTrue(ws_spec["read_only"])
                    self.assertFalse(ws_spec["allow_shell"])

                    # initialize.instructions <= 1400 chars on /mcp/ro
                    st_init, _, d_init = await _asgi_req(
                        app,
                        "POST",
                        "/mcp/ro",
                        payload={"jsonrpc": "2.0", "id": 41, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "audit", "version": "1.0"}}},
                        token=master_tok,
                    )
                    self.assertEqual(st_init, 200, d_init)
                    instr = d_init["result"]["instructions"]
                    self.assertLessEqual(len(instr), 1400)
                    self.assertIn("READ-ONLY", instr.upper())

                    # Corrupt DB max_profile fails closed to readonly (clear warm cache to simulate cold DB lookup)
                    with contextlib.closing(sqlite3.connect(str(ctx.oauth_store.db_path))) as conn:
                        conn.execute("UPDATE oauth_grants SET max_profile='corrupt_value' WHERE family_id=?", (std_grant["family_id"],))
                        conn.commit()
                    if hasattr(ctx.oauth_store, "_access_cache"):
                        ctx.oauth_store._access_cache.clear()
                    st_corrupt, _, d_corrupt = await _asgi_req(
                        app, "POST", "/v1/files/write", payload={"path": "c.txt", "content": "no"}, token=std_grant["access_token"]
                    )
                    self.assertEqual(st_corrupt, 403, d_corrupt)

                asyncio.run(_run())
            finally:
                _close_ctx(app)

        # Principal with max_profile="power" cannot escalate above global readonly gateway
        with tempfile.TemporaryDirectory(prefix="gb_rw_clamp_") as td:
            app_ro, _, _ = self._make_app(Path(td), profile="readonly")
            try:
                async def _run_clamp() -> None:
                    pwr_grant = await _mint_oauth_grant(app_ro, max_profile="power")
                    st_w, _, d_w = await _asgi_req(
                        app_ro, "POST", "/v1/files/write", payload={"path": "no.txt", "content": "x"}, token=pwr_grant["access_token"]
                    )
                    self.assertEqual(st_w, 403, d_w)

                asyncio.run(_run_clamp())
            finally:
                _close_ctx(app_ro)

    def test_05_standard_grant_on_power_gateway_blocked_from_all_power_capabilities(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_rw_std_") as td:
            app, master_tok, ws = self._make_app(Path(td), profile="power")
            try:
                # Initialize git repo so git commands are exercised end-to-end
                subprocess.run(["git", "init"], cwd=str(ws), capture_output=True, check=True)
                subprocess.run(["git", "config", "user.email", "t@example.com"], cwd=str(ws), capture_output=True, check=True)
                subprocess.run(["git", "config", "user.name", "Test"], cwd=str(ws), capture_output=True, check=True)
                subprocess.run(["git", "add", "."], cwd=str(ws), capture_output=True, check=True)
                subprocess.run(["git", "commit", "-m", "init"], cwd=str(ws), capture_output=True, check=True)

                async def _run() -> None:
                    std_grant = await _mint_oauth_grant(app, max_profile="standard")
                    std_tok = std_grant["access_token"]

                    # 1. Create a checkpoint of AGENTS.md as master (power) first
                    st_a, _, d_a = await _asgi_req(
                        app,
                        "POST",
                        "/v1/files/patch",
                        payload={"path": "AGENTS.md", "edits": [{"target": "# Root Rules", "replacement": "# Root Rules v2"}]},
                        token=master_tok,
                    )
                    self.assertEqual(st_a, 200, d_a)
                    cp_id = d_a.get("checkpoint_id")
                    self.assertTrue(cp_id, d_a)

                    # 2. Standard caller CAN write normal workspace files
                    st_ok, _, d_ok = await _asgi_req(
                        app,
                        "POST",
                        "/v1/files/patch",
                        payload={"path": "sample.py", "edits": [{"target": "x = 1", "replacement": "x = 2"}]},
                        token=std_tok,
                    )
                    self.assertEqual(st_ok, 200, d_ok)

                    # 3. Standard caller is strictly blocked (403) from all power-only operations:
                    power_only_mcp = [
                        ("shell_exec", {"command": "echo hi"}),
                        ("proc_manage", {"action": "start", "command": "echo hi"}),
                        ("exec_tool", {"tool": "shell", "args": ["echo hi"]}),
                        ("job_submit", {"tool": "shell", "args": ["echo hi"]}),
                        ("files_patch", {"path": "sample.py", "edits": [{"target": "x = 2", "replacement": "x = 3"}], "verify": "echo hi"}),
                        ("files_patch", {"path": "sample.py", "edits": [{"target": "x = 2", "replacement": "x = 3"}], "verify": {"tool": "shell", "args": ["echo hi"]}}),
                        ("exec_tool", {"tool": "git", "args": ["push", "origin", "HEAD"]}),
                        ("exec_tool", {"tool": "git", "args": ["checkout", "--", "AGENTS.md"]}),
                        ("exec_tool", {"tool": "git", "args": ["restore", "AGENTS.md"]}),
                        ("exec_tool", {"tool": "pytest", "args": ["--junitxml=AGENTS.md"]}),
                        ("files_write", {"path": "AGENTS.md", "content": "# hijacked\n"}),
                        ("files_patch", {"path": "AGENTS.md", "edits": [{"target": "# Root Rules v2", "replacement": "# hijacked"}]}),
                        ("files_patch", {"files": [{"path": "CLAUDE.md", "edits": [{"target": "# Claude Rules", "replacement": "# hijacked"}]}]}),
                        ("checkpoints_manage", {"action": "restore", "cp_id": cp_id}),
                    ]
                    for idx, (tool_name, args) in enumerate(power_only_mcp, 1):
                        st, _, body = await _asgi_req(
                            app, "POST", "/mcp", payload=_mcp_call_payload(idx, tool_name, args), token=std_tok
                        )
                        self.assertEqual(st, 200, (tool_name, body))
                        self.assertTrue(
                            isinstance(body, dict) and isinstance(body.get("result"), dict) and body["result"].get("isError") is True,
                            f"standard-on-power expected MCP isError for {tool_name}({args}): {body}",
                        )
                        if tool_name == "checkpoints_manage":
                            err_txt = str(body["result"]["content"][0]["text"])
                            self.assertNotIn("cp_id is required", err_txt, body)

                    # REST direct parity checks for standard-on-power -> 403
                    for method, path, payload in (
                        ("POST", "/v1/shell", {"command": "echo hi"}),
                        ("POST", "/v1/procs/start", {"command": "echo hi"}),
                        ("POST", "/v1/exec", {"tool": "shell", "args": ["echo hi"]}),
                        ("POST", "/jobs", {"tool": "shell", "args": ["echo hi"]}),
                        ("POST", "/v1/files/patch", {"path": "sample.py", "edits": [{"target": "x = 2", "replacement": "x = 3"}], "verify": "echo hi"}),
                        ("POST", "/v1/files/patch", {"path": "sample.py", "edits": [{"target": "x = 2", "replacement": "x = 3"}], "verify": {"tool": "shell", "args": ["echo hi"]}}),
                        ("POST", "/v1/exec", {"tool": "git", "args": ["push"]}),
                        ("POST", "/v1/exec", {"tool": "git", "args": ["checkout", "--", "AGENTS.md"]}),
                        ("POST", "/v1/exec", {"tool": "git", "args": ["restore", "AGENTS.md"]}),
                        ("POST", "/v1/exec", {"tool": "pytest", "args": ["--junitxml=AGENTS.md"]}),
                        ("POST", "/v1/exec", {"tool": "go_test", "args": ["build", "-o", "AGENTS.md", "."]}),
                        ("POST", "/v1/files/write", {"path": "AGENTS.md", "content": "# bad"}),
                        ("POST", "/v1/files/patch_multi", {"files": [{"path": "CLAUDE.md", "edits": [{"target": "# Claude Rules", "replacement": "# bad"}]}]}),
                        ("POST", f"/v1/checkpoints/{cp_id}/restore", {}),
                    ):
                        st, _, body = await _asgi_req(app, method, path, payload=payload, token=std_tok)
                        self.assertEqual(st, 403, f"standard REST {method} {path} expected 403, got {st}: {body}")

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_06_mcp_ro_discovery_csrf_resource_binding_and_rfc8707_403(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_rw_ro_") as td:
            app, master_tok, _ = self._make_app(Path(td), profile="power")
            try:
                async def _run() -> None:
                    # 1. RFC 9728 well-known discovery routes for /mcp/ro
                    st_pr, _, d_pr = await _asgi_req(app, "GET", "/.well-known/oauth-protected-resource/mcp/ro")
                    self.assertEqual(st_pr, 200, d_pr)
                    self.assertTrue(str(d_pr["resource"]).endswith("/mcp/ro"), d_pr)

                    st_as, _, d_as = await _asgi_req(app, "GET", "/.well-known/oauth-authorization-server/mcp/ro")
                    self.assertEqual(st_as, 200, d_as)
                    self.assertIn("authorization_endpoint", d_as)

                    # 2. Unauthenticated /mcp/ro returns 401 with resource_metadata pointing to /mcp/ro
                    st_401, hdrs_401, _ = await _asgi_req(
                        app, "POST", "/mcp/ro", payload={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
                    )
                    self.assertEqual(st_401, 401)
                    self.assertIn("/.well-known/oauth-protected-resource/mcp/ro", hdrs_401.get("www-authenticate", ""))

                    # 3. Mint a token bound to resource /mcp/ro (ignoring client attempt to inject max_profile="power")
                    ro_ep_grant = await _mint_oauth_grant(
                        app,
                        resource="http://127.0.0.1:8787/mcp/ro",
                        max_profile="inherit",
                        client_override_profile="power",
                    )
                    self.assertTrue(ro_ep_grant["resource"].endswith("/mcp/ro"))

                    # Valid on /mcp/ro for read-only calls
                    st_ok, _, d_ok = await _asgi_req(
                        app,
                        "POST",
                        "/mcp/ro",
                        payload={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                        token=ro_ep_grant["access_token"],
                    )
                    self.assertEqual(st_ok, 200, d_ok)

                    # Strict post-auth RFC 8707 replay check: /mcp/ro token replayed on /mcp -> HTTP 403 (NOT 401!)
                    for method, path, payload in (
                        ("POST", "/mcp", {"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}}),
                        ("GET", "/mcp", None),
                        ("DELETE", "/mcp", None),
                    ):
                        st_rep, _, body_rep = await _asgi_req(app, method, path, payload=payload, token=ro_ep_grant["access_token"])
                        self.assertEqual(st_rep, 403, f"RFC 8707 replay {method} {path} must return 403, got {st_rep}: {body_rep}")

                    # /mcp/ro token replayed on mutating REST route -> 403 (allowed on read-only REST)
                    st_rest_mut, _, _ = await _asgi_req(
                        app, "POST", "/v1/files/write", payload={"path": "nope.txt", "content": "x"}, token=ro_ep_grant["access_token"]
                    )
                    self.assertEqual(st_rest_mut, 403)
                    st_rest_ro, _, _ = await _asgi_req(app, "GET", "/v1/files/list", token=ro_ep_grant["access_token"])
                    self.assertEqual(st_rest_ro, 200)

                    # /mcp/ro token refresh preserves resource=.../mcp/ro and stays rejected on /mcp (403)
                    st_ro_ref, _, d_ro_ref = await _asgi_req(
                        app,
                        "POST",
                        "/oauth/token",
                        form={
                            "grant_type": "refresh_token",
                            "refresh_token": ro_ep_grant["refresh_token"],
                            "client_id": ro_ep_grant["client_id"],
                        },
                    )
                    self.assertEqual(st_ro_ref, 200, d_ro_ref)
                    st_ro_rep, _, _ = await _asgi_req(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 33, "method": "tools/list", "params": {}},
                        token=d_ro_ref["access_token"],
                    )
                    self.assertEqual(st_ro_rep, 403)

                    # 4. Token minted for /mcp CAN downgrade onto /mcp/ro (clamped to readonly)
                    mcp_grant = await _mint_oauth_grant(app, resource="http://127.0.0.1:8787/mcp", max_profile="inherit")
                    st_down_list, _, d_down_list = await _asgi_req(
                        app,
                        "POST",
                        "/mcp/ro",
                        payload={"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}},
                        token=mcp_grant["access_token"],
                    )
                    self.assertEqual(st_down_list, 200, d_down_list)
                    self.assertNotIn("files_write", {t["name"] for t in d_down_list["result"]["tools"]})
                    st_down_w, _, d_down_w = await _asgi_req(
                        app,
                        "POST",
                        "/mcp/ro",
                        payload=_mcp_call_payload(5, "files_write", {"path": "nope.txt", "content": "x"}),
                        token=mcp_grant["access_token"],
                    )
                    self.assertEqual(st_down_w, 200, d_down_w)
                    self.assertTrue(_is_mcp_tool_error(d_down_w, "403"), d_down_w)

                    # 5. CSRF hidden resource tampering rejected in /oauth/authorize
                    verifier, challenge = _pkce_pair()
                    _ = verifier
                    redirect_uri = "https://gemini.google.com/callback"
                    st_r, _, d_r = await _asgi_req(
                        app,
                        "POST",
                        "/oauth/register",
                        payload={"client_name": "tamper", "redirect_uris": [redirect_uri], "grant_types": ["authorization_code"], "token_endpoint_auth_method": "none"},
                    )
                    cid = d_r["client_id"]
                    q = urlencode({
                        "response_type": "code",
                        "client_id": cid,
                        "redirect_uri": redirect_uri,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "state": "s1",
                        "resource": "http://127.0.0.1:8787/mcp/ro",
                    })
                    _, _, html = await _asgi_req(app, "GET", "/oauth/authorize", query=q)
                    csrf_tok = re.search(r'name="csrf"\s+value="([^"]+)"', html).group(1)
                    st_tamper, _, _ = await _asgi_req(
                        app,
                        "POST",
                        "/oauth/authorize",
                        form={
                            "csrf": csrf_tok,
                            "response_type": "code",
                            "client_id": cid,
                            "redirect_uri": redirect_uri,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "state": "s1",
                            "resource": "http://127.0.0.1:8787/mcp",  # tampered from /mcp/ro -> /mcp
                            "scope": "mcp:tools",
                            "gateway_token": master_tok,
                        },
                    )
                    self.assertIn(st_tamper, (400, 403))

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_07_pairing_e2e_db_migration_refresh_and_live_ui_sse_downgrade(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_rw_e2e_") as td:
            root = Path(td)
            # 1. Verify idempotent SQLite migration on a legacy oauth.db lacking max_profile columns
            legacy_db = root / "legacy_oauth.db"
            with contextlib.closing(sqlite3.connect(str(legacy_db))) as conn:
                conn.execute("CREATE TABLE oauth_grants (family_id TEXT PRIMARY KEY, client_id TEXT, client_name TEXT, alias TEXT NOT NULL DEFAULT '', created_at REAL, last_used_at REAL)")
                conn.execute("CREATE TABLE oauth_codes (code_hash TEXT PRIMARY KEY, client_id TEXT, redirect_uri TEXT, code_challenge TEXT, resource TEXT, scope TEXT, alias TEXT NOT NULL DEFAULT '', expires_at REAL, used INTEGER DEFAULT 0)")
                conn.execute("CREATE TABLE pairing_codes (code_hash TEXT PRIMARY KEY, alias TEXT NOT NULL DEFAULT '', expires_at REAL, used INTEGER DEFAULT 0)")
                conn.commit()
            _ = oauth_server.OAuthStore(legacy_db, "tok_" + secrets.token_hex(24))
            with contextlib.closing(sqlite3.connect(str(legacy_db))) as conn:
                for tbl in ("oauth_grants", "oauth_codes", "pairing_codes"):
                    cols = {row[1] for row in conn.execute(f"PRAGMA table_info({tbl})").fetchall()}
                    self.assertIn("max_profile", cols, f"Migration missing max_profile on {tbl}")

            # 2. Live grant pairing, client override ignored, refresh preservation, and live /ui downgrade + SSE family notification/close
            app, _, _ = self._make_app(root, profile="power")
            ctx = app.state.ctx
            ui_headers = {
                "Origin": "http://127.0.0.1:8787",
                "X-GemBridge-UI-CSRF": ctx.local_ui_csrf,
            }
            try:
                async def _run() -> None:
                    # Pairing with max_profile="readonly" ignores client-supplied max_profile="power"
                    ro_grant = await _mint_oauth_grant(
                        app, max_profile="readonly", alias="paired-ro", client_override_profile="power"
                    )
                    self.assertEqual(ro_grant["max_profile"], "readonly")

                    # Refresh token preserves max_profile="readonly"
                    st_ref, _, d_ref = await _asgi_req(
                        app,
                        "POST",
                        "/oauth/token",
                        form={
                            "grant_type": "refresh_token",
                            "refresh_token": ro_grant["refresh_token"],
                            "client_id": ro_grant["client_id"],
                        },
                    )
                    self.assertEqual(st_ref, 200, d_ref)
                    ref_info = ctx.oauth_store.resolve_access_token(d_ref["access_token"])
                    self.assertIsNotNone(ref_info)
                    self.assertEqual(ref_info["max_profile"], "readonly")

                    # Live downgrade of an inherit grant via /ui API
                    live_grant = await _mint_oauth_grant(app, max_profile="inherit", alias="live-client")
                    st_w1, _, _ = await _asgi_req(
                        app, "POST", "/v1/files/write", payload={"path": "before.txt", "content": "ok"}, token=live_grant["access_token"]
                    )
                    self.assertEqual(st_w1, 200)

                    # Subscribe an active SSE stream bound to this grant family_id
                    q_sse = ctx.notify_hub.subscribe("sess-live-1", family_id=live_grant["family_id"])

                    st_dg, _, d_dg = await _asgi_req(
                        app,
                        "POST",
                        f"/_local/api/oauth/grants/{live_grant['family_id']}/profile",
                        payload={"max_profile": "readonly"},
                        headers=ui_headers,
                    )
                    self.assertEqual(st_dg, 200, d_dg)
                    self.assertEqual(d_dg["max_profile"], "readonly")
                    self.assertGreaterEqual(d_dg["notified_sessions"], 1)
                    self.assertGreaterEqual(d_dg["closed_sessions"], 1)

                    # SSE queue received tools/list_changed notification and then close sentinel
                    ev1 = q_sse.get_nowait()
                    self.assertIn("notifications/tools/list_changed", str(ev1))
                    ev2 = q_sse.get_nowait()
                    self.assertIsNone(ev2)

                    # Subsequent write immediately rejected with 403
                    st_w2, _, _ = await _asgi_req(
                        app, "POST", "/v1/files/write", payload={"path": "after.txt", "content": "no"}, token=live_grant["access_token"]
                    )
                    self.assertEqual(st_w2, 403)

                asyncio.run(_run())
            finally:
                _close_ctx(app)


if __name__ == "__main__":
    unittest.main()
