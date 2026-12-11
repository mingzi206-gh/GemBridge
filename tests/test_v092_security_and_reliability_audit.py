#!/usr/bin/env python3
"""Regression tests for all 15 security, reliability, protocol, and UI audit fixes."""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import socket
import sys
import tempfile
import threading
import unittest

from gateway import config as cfg
from gateway import exec_policy
from gateway import file_ops
from gateway import mcp_server
from gateway import runtime_extras
from gateway import security
from gateway import session_sync
from gateway import task_gateway
from gateway import verify_and_compact


async def _asgi_json(
    app,
    method: str,
    path: str,
    payload: dict | None = None,
    *,
    headers: dict[str, str] | None = None,
    port: int = 18992,
) -> tuple[int, dict[str, str], dict]:
    raw_body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    req_headers: list[tuple[bytes, bytes]] = [(b"host", f"127.0.0.1:{port}".encode("ascii"))]
    if payload is not None:
        req_headers.append((b"content-type", b"application/json"))
    for k, v in (headers or {}).items():
        req_headers.append((k.lower().encode("ascii"), v.encode("utf-8")))
    qs = b""
    p_only = path
    if "?" in path:
        p_only, qs_s = path.split("?", 1)
        qs = qs_s.encode("ascii")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": p_only,
        "raw_path": p_only.encode("ascii"),
        "query_string": qs,
        "headers": req_headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", port),
    }
    sent = False

    resp_done = asyncio.Event()

    async def receive() -> dict:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        await resp_done.wait()
        return {"type": "http.disconnect"}

    st = 500
    resp_hdrs: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(msg):
        nonlocal st
        if msg["type"] == "http.response.start":
            st = int(msg["status"])
            for hk, hv in msg.get("headers") or []:
                resp_hdrs[hk.decode("latin-1").lower()] = hv.decode("latin-1")
        elif msg["type"] == "http.response.body":
            if not msg.get("more_body", False):
                resp_done.set()
            chunks.append(msg.get("body") or b"")

    await app(scope, receive, send)
    raw = b"".join(chunks)
    try:
        data = json.loads(raw.decode("utf-8")) if raw else {}
    except Exception:
        data = {"raw": raw.decode("utf-8", errors="replace")}
    return st, resp_hdrs, data


class TestV092SecurityAndReliabilityAudit(unittest.TestCase):
    def test_01_cross_chunk_proc_redaction_and_cursor_slice(self) -> None:
        fake_pat = "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz1234"
        mgr = runtime_extras.PersistentProcessManager(
            kill_tree_fn=exec_policy._kill_proc_tree,
            env_fn=lambda: dict(os.environ),
            redact_fn=lambda s: cfg.redact_secrets(s),
            clean_fn=lambda s: s,
        )
        script = (
            "import sys, time; "
            "sys.stdout.write('TOKEN=" + fake_pat[:16] + "'); sys.stdout.flush(); "
            "time.sleep(0.12); "
            "sys.stdout.write('" + fake_pat[16:] + "\\nAFTER_OK\\n'); sys.stdout.flush()"
        )
        with tempfile.TemporaryDirectory(prefix="lagk_red_") as tmp:
            st = mgr.start(
                command_argv=[sys.executable, "-u", "-c", script],
                cwd=Path(tmp),
                display_cwd=".",
                label="split-secret-test",
                ready_pattern="AFTER_OK",
                wait_timeout_sec=2.0,
            )
            pid_key = st["proc_id"]
            try:
                # Full read from cursor 0 must never expose any fragment of fake_pat
                r0 = mgr.read(pid_key, cursor=0, max_chars=4096)
                self.assertIn("[REDACTED_SECRET]", r0["output"])
                self.assertNotIn(fake_pat[16:], r0["output"])
                self.assertIn("AFTER_OK", r0["output"])

                # Mid-buffer cursor slice (previously leaked tail of secret from mp.buf!)
                for cur in (6, 12, 18, 22, 26):
                    rc = mgr.read(pid_key, cursor=cur, max_chars=4096)
                    self.assertNotIn(fake_pat[16:], rc["output"], f"Leaked secret tail at cursor={cur}: {rc}")
                    self.assertNotIn(fake_pat[:16], rc["output"], f"Leaked secret head at cursor={cur}: {rc}")
            finally:
                mgr.stop(pid_key)

    def test_02_session_sync_no_abbrev_and_sensitive_checks(self) -> None:
        parser = session_sync.build_parser()
        self.assertFalse(parser.allow_abbrev)
        with self.assertRaises(SystemExit):
            parser.parse_args(["report", "s_123", "--fi", "foo.txt"])

        # Independent _is_sensitive_path now isolates HOME_DIR and sensitive .txt
        self.assertTrue(session_sync._is_sensitive_path(session_sync.HOME_DIR / "gateway.env", "gateway.env"))
        self.assertTrue(session_sync._is_sensitive_path(Path("my_secret_notes.txt"), "my_secret_notes.txt"))

        # exec_policy._build_session_sync_argv rejects abbreviated flags
        with tempfile.TemporaryDirectory(prefix="lagk_ss_") as tmp:
            base = Path(tmp)
            ws = base / "ws"
            home = base / "home"
            ws.mkdir()
            home.mkdir()
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": "ss-" + secrets.token_hex(16),
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "standard",
                },
            )
            ctx = app.state.ctx
            try:
                for bad_args in (
                    ["report", "s_1", "--fi", "a.txt"],
                    ["start", "obj", "--proj", "../outside"],
                    ["start", "obj", "--work", "../outside"],
                ):
                    with self.assertRaises(security.GatewayPermissionError):
                        exec_policy._build_session_sync_argv(ctx, bad_args, ws, sys.executable)
            finally:
                ctx.close_loggers()

    def test_03_git_reflog_expire_and_delete_are_mutating(self) -> None:
        self.assertTrue(exec_policy._is_tool_call_readonly("git", ["reflog"]))
        self.assertTrue(exec_policy._is_tool_call_readonly("git", ["reflog", "-n", "5"]))
        self.assertTrue(exec_policy._is_tool_call_readonly("git", ["reflog", "show", "HEAD"]))
        self.assertFalse(exec_policy._is_tool_call_readonly("git", ["reflog", "expire", "--all"]))
        self.assertFalse(exec_policy._is_tool_call_readonly("git", ["reflog", "delete", "HEAD@{0}"]))

    def test_04_rg_blocks_unrestricted_and_post_filters_sensitive_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="lagk_rg_") as tmp:
            base = Path(tmp)
            ws = base / "ws"
            home = base / "home"
            ws.mkdir()
            home.mkdir()
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": "rg-" + secrets.token_hex(16),
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "readonly",
                },
            )
            ctx = app.state.ctx
            try:
                for bad in (
                    ["-u", "foo"],
                    ["-uuu", "foo"],
                    ["--unrestricted", "foo"],
                    ["--pre=cat", "foo"],
                ):
                    with self.assertRaises(security.GatewayPermissionError, msg=f"Should block rg {bad}"):
                        exec_policy._build_rg_argv(ctx, bad, ws)

                from unittest.mock import patch

                with patch("gateway.exec_policy._resolve_rg_exec", return_value="rg"):
                    for ok_args in (["--no-ignore", "foo"], ["--no-ignore-vcs", "foo"]):
                        argv = exec_policy._build_rg_argv(ctx, ok_args, ws)
                        self.assertIn(ok_args[0], argv)
                        self.assertIn("!.env", argv)
                        self.assertIn("!*.env", argv)

                raw_out = (
                    "app.py:10:hello = 1\n"
                    "my_secret_notes.txt:1:TOP_SECRET\n"
                    "passwords.txt:2:admin123\n"
                    "secret.properties:3:pass=1\n"
                    "vault.kdbx:1:bin\n"
                    "requirements.txt:1:starlette\n"
                )
                filtered = exec_policy.filter_rg_sensitive_output(ctx, ws, raw_out)
                self.assertIn("app.py:10:hello = 1", filtered)
                self.assertIn("requirements.txt:1:starlette", filtered)
                self.assertNotIn("my_secret_notes.txt", filtered)
                self.assertNotIn("passwords.txt", filtered)
                self.assertNotIn("secret.properties", filtered)
                self.assertNotIn("vault.kdbx", filtered)
            finally:
                ctx.close_loggers()

    def test_05_txt_removed_from_safe_source_exts_with_manifest_exemptions(self) -> None:
        self.assertNotIn(".txt", security.SAFE_SOURCE_CODE_EXTS)
        with tempfile.TemporaryDirectory(prefix="lagk_txt_") as tmp:
            base = Path(tmp)
            ws = base / "ws"
            home = base / "home"
            ws.mkdir()
            home.mkdir()
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": "txt-" + secrets.token_hex(16),
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                },
            )
            ctx = app.state.ctx
            try:
                for blocked_name in ("my_secret_notes.txt", "passwords.txt", "tokens.txt", "api_keys.txt", "credentials.txt"):
                    p = ws / blocked_name
                    p.write_text("dummy", encoding="utf-8")
                    self.assertTrue(security._is_sensitive_path(ctx, p.resolve(), blocked_name), f"Expected block: {blocked_name}")

                for allowed_name in ("requirements.txt", "requirements-dev.txt", "CMakeLists.txt", "oauth_token_handler.py", "notes.txt"):
                    p = ws / allowed_name
                    p.write_text("dummy", encoding="utf-8")
                    self.assertFalse(security._is_sensitive_path(ctx, p.resolve(), allowed_name), f"Unexpected block: {allowed_name}")
            finally:
                ctx.close_loggers()

    def test_06_07_12_14_http_ports_ipv6_activity_scope_and_path_hygiene(self) -> None:
        self.assertNotIn(9222, file_ops._KNOWN_DEV_PORTS)
        self.assertNotIn(9229, file_ops._KNOWN_DEV_PORTS)
        self.assertNotIn(9222, file_ops._FALLBACK_PROBE_PORTS)

        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="lagk_e2e92_") as tmp:
                base = Path(tmp)
                ws = base / "ws"
                home = base / "home"
                ws.mkdir()
                home.mkdir()
                token = "e2e92-" + secrets.token_hex(16)
                port = 18993
                app = task_gateway.create_app(
                    home_dir=home,
                    env_overrides={
                        "TASK_GATEWAY_TOKEN": token,
                        "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                        "TASK_GATEWAY_SECURITY_PROFILE": "power",
                        "TASK_GATEWAY_PORT": str(port),
                    },
                )
                hdrs = {"Authorization": f"Bearer {token}"}
                ctx = app.state.ctx
                try:
                    # #6: 9229, 8765, 8766, 19225 blocked by local_http_check
                    for p_bad in (9229, 8765, 8766, 19225, 19229):
                        st, _, data = await _asgi_json(app, "POST", "/v1/net/local_http", {"port": p_bad, "path": "/"}, headers=hdrs, port=port)
                        self.assertEqual(st, 403, f"Expected 403 for port {p_bad}, got {st}: {data}")

                    # #12: Bare Windows drive "D:" rejected cleanly
                    st_d, _, _ = await _asgi_json(app, "POST", "/v1/files/read", {"path": "D:"}, headers=hdrs, port=port)
                    self.assertEqual(st_d, 403)

                    # #7: files_move, files_delete, checkpoints_restore record auto activity
                    (ws / "a.py").write_text("x = 1\n", encoding="utf-8")
                    st_mv, _, d_mv = await _asgi_json(app, "POST", "/v1/files/move", {"src": "a.py", "dst": "b.py"}, headers=hdrs, port=port)
                    self.assertEqual(st_mv, 200, d_mv)
                    st_del, _, d_del = await _asgi_json(app, "POST", "/v1/files/delete", {"path": "b.py"}, headers=hdrs, port=port)
                    self.assertEqual(st_del, 200, d_del)
                    cp_id = d_del["checkpoint_id"]
                    st_rst, _, d_rst = await _asgi_json(app, "POST", f"/v1/checkpoints/{cp_id}/restore", {}, headers=hdrs, port=port)
                    self.assertEqual(st_rst, 200, d_rst)

                    acts = ctx.collab.get_recent_activity(limit=20)
                    actions = [a["action"] for a in acts]
                    self.assertIn("files_move", actions)
                    self.assertIn("files_delete", actions)
                    self.assertIn("checkpoints_restore", actions)

                    # #14: IPv6-only [::1] loopback probe fallback (deterministic mock + live check when permitted)
                    from unittest.mock import patch
                    import urllib.error
                    import urllib.request

                    tried_hosts: list[str] = []

                    class _DummySock:
                        def __enter__(self): return self
                        def __exit__(self, *a): return False

                    def _fake_create_conn(addr, timeout=0.2):
                        tried_hosts.append(addr[0])
                        if addr[0] == "127.0.0.1":
                            raise ConnectionRefusedError("v4 refused")
                        return _DummySock()

                    with patch("gateway.runtime_extras.socket.create_connection", side_effect=_fake_create_conn):
                        self.assertTrue(runtime_extras.PersistentProcessManager._probe_loopback_port(5173))
                    self.assertEqual(tried_hosts, ["127.0.0.1", "::1"])

                    seen_urls: list[tuple[str, str]] = []

                    class _FakeResp:
                        status = 200
                        headers = {"Content-Type": "application/json", "Set-Cookie": "sid=secret123"}
                        def read(self, _n=-1): return b'{"ipv6_ok": true}'
                        def __enter__(self): return self
                        def __exit__(self, *a): return False

                    class _FakeOpener:
                        def open(self, req, timeout=5):
                            seen_urls.append((req.full_url, req.get_header("Host") or ""))
                            if "127.0.0.1" in req.full_url:
                                raise urllib.error.URLError(ConnectionRefusedError("v4 refused"))
                            return _FakeResp()

                    with patch("gateway.rest_routes.urllib.request.build_opener", return_value=_FakeOpener()):
                        st_v6, _, d_v6 = await _asgi_json(
                            app, "POST", "/v1/net/local_http", {"port": 5173, "path": "/health"}, headers=hdrs, port=port
                        )
                    self.assertEqual(st_v6, 200, d_v6)
                    self.assertIn("ipv6_ok", d_v6.get("body", ""))
                    self.assertEqual((d_v6.get("headers") or {}).get("set-cookie"), "[REDACTED]")
                    self.assertEqual(len(seen_urls), 2)
                    self.assertIn("http://[::1]:5173/health", seen_urls[1][0])
                    self.assertEqual(seen_urls[1][1], "localhost:5173")
                finally:
                    ctx.close_loggers()

        asyncio.run(_run())

    def test_08_verify_parser_go_cargo_and_windows_backslashes(self) -> None:
        self.assertEqual(verify_and_compact._try_parse_standard_verify_string("go test ./..."), ("go_test", ["test", "./..."]))
        self.assertEqual(verify_and_compact._try_parse_standard_verify_string("go vet ./..."), ("go_test", ["vet", "./..."]))
        self.assertEqual(verify_and_compact._try_parse_standard_verify_string("cargo check --all-targets"), ("cargo_check", ["check", "--all-targets"]))
        self.assertEqual(verify_and_compact._try_parse_standard_verify_string("cargo clippy"), ("cargo_check", ["clippy"]))
        self.assertEqual(
            verify_and_compact._try_parse_standard_verify_string(r"pytest tests\test_foo.py -q"),
            ("pytest", [r"tests\test_foo.py", "-q"]),
        )

    def test_10_11_13_instructions_budget_schema_and_env_whitelist(self) -> None:
        # #13: ENV_UPSERT_ALLOWED_KEYS contains TASK_GATEWAY_BUILTIN_MEMORY
        self.assertIn("TASK_GATEWAY_BUILTIN_MEMORY", cfg.ENV_UPSERT_ALLOWED_KEYS)
        with tempfile.TemporaryDirectory(prefix="lagk_env_") as tmp:
            env_p = Path(tmp) / "gateway.env"
            env_p.write_text("TASK_GATEWAY_PORT=8787\n", encoding="utf-8")
            ok, err = cfg.upsert_env_atomic(env_p, {"TASK_GATEWAY_BUILTIN_MEMORY": "0"})
            self.assertTrue(ok, err)
            self.assertEqual(cfg.parse_env_file(env_p).get("TASK_GATEWAY_BUILTIN_MEMORY"), "0")

        # #11: Schema alignment
        by_name = {t["name"]: t for t in mcp_server.MCP_TOOL_DEFINITIONS}
        batch_props = by_name["files_search_batch"]["inputSchema"]["properties"]["queries"]["items"]["properties"]
        self.assertIn("max_symbols", batch_props)
        cb_props = by_name["collab_board"]["inputSchema"]["properties"]
        self.assertEqual(cb_props["ttl_hours"]["minimum"], 1)
        self.assertEqual(cb_props["ttl_sec"]["minimum"], 60)

        # #10: Worst-case initialize.instructions strictly <= 1400 chars with Power mode intact
        with tempfile.TemporaryDirectory(prefix="lagk_instr_") as tmp:
            tok = "instr-" + secrets.token_hex(16)
            store = mcp_server.OAuthStore(Path(tmp) / "oauth.db", api_token=tok)
            routes = mcp_server.build_mcp_and_oauth_routes(
                oauth_store=store,
                workspace_root=Path("D:/"),
                public_url_configured="https://gw.example",
                bind_port=8787,
                trusted_proxy_hops=1,
                api_token=tok,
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
                    "workspace_root": Path("D:/"),
                    "allow_shell": True,
                    "read_only": False,
                    "allow_desktop_handoff": True,
                    "builtin_memory_enabled": False,
                    "is_broad_workspace": True,
                    "shell_dialect": "Windows PowerShell 5.1 (chain with ';', NOT '&&')",
                    "mount_aliases": [{"alias": "drive_c", "mode": "ro"}, {"alias": "docs", "mode": "rw"}],
                    "hub_summary": "MCP Hub: fast(direct, 5t), magpie-memory(direct, 4t), chrome-devtools(catalog, 26t).",
                    "external_memory_servers": ["magpie-memory"],
                    "desktop_clis": ["agent-desktop"],
                    "handoff_beacon": {
                        "has_handoff": True,
                        "handoff_seq": 71,
                        "handoff_author": "web-architect",
                        "handoff_scope": "project:local-agent-gateway-kit",
                        "handoff_age_min": 2,
                        "recent_activity_count": 14,
                    },
                },
            )
            from starlette.applications import Starlette

            app = Starlette(routes=routes)
            st, _, data = asyncio.run(
                _asgi_json(
                    app,
                    "POST",
                    "/mcp",
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                    headers={"Authorization": f"Bearer {tok}"},
                )
            )
            self.assertEqual(st, 200)
            instr = (data.get("result") or {}).get("instructions") or ""
            self.assertLessEqual(len(instr), 1400, f"instructions too long ({len(instr)} chars): {instr}")
            self.assertIn("Power mode", instr)
            self.assertIn("NEVER run sleep", instr)
            self.assertIn("broad drive root", instr)
            self.assertIn("collab_board(action='resume')", instr)
            self.assertIn("auto-promote to background hub_* jobs", instr)

    def test_16_git_grep_open_pager_and_rg_fail_closed_bypasses(self) -> None:
        with tempfile.TemporaryDirectory(prefix="lagk_p0r2_") as tmp:
            base = Path(tmp)
            ws = base / "ws"
            custom_home = ws / "my_gw_home"
            ws.mkdir()
            custom_home.mkdir()
            app = task_gateway.create_app(
                home_dir=custom_home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": "p0r2-" + secrets.token_hex(16),
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "readonly",
                },
            )
            ctx = app.state.ctx
            try:
                # #1: git grep -O / --open-files-in-pager blocked
                for bad_git in (
                    ["grep", "-O", "calc", "foo"],
                    ["grep", "-Ocalc", "foo"],
                    ["grep", "-nOcalc", "foo"],
                    ["grep", "--open-files-in-pager", "calc", "foo"],
                    ["grep", "--open-files-in-pager=calc", "foo"],
                ):
                    with self.assertRaises(security.GatewayPermissionError, msg=f"Should block {bad_git}"):
                        exec_policy._build_git_argv(ctx, bad_git, ws)

                # #2: rg format-breaking flags blocked
                for bad_rg in (["-I", "foo"], ["--no-filename", "foo"], ["--heading", "foo"], ["--json", "foo"], ["-0", "foo"]):
                    with self.assertRaises(security.GatewayPermissionError, msg=f"Should block rg {bad_rg}"):
                        exec_policy._build_rg_argv(ctx, bad_rg, ws)

                # Mandatory format flags placed AFTER user flags and custom home excluded via --iglob
                from unittest.mock import patch

                with patch("gateway.exec_policy._resolve_rg_exec", return_value="rg"):
                    rg_cmd = exec_policy._build_rg_argv(ctx, ["-i", "-C", "2", "hello"], ws)
                idx_user = rg_cmd.index("-i")
                self.assertGreater(rg_cmd.index("--with-filename"), idx_user)
                self.assertGreater(rg_cmd.index("--no-heading"), idx_user)
                self.assertIn("!my_gw_home/**", rg_cmd)

                # #2: Fail-closed filter drops context lines (-C), NUL lines, and custom home_dir lines
                raw_ctx = (
                    "app.py:10:hello = 1\n"
                    "app.py-11-context ok\n"
                    "--\n"
                    "my_gw_home/gateway.env-2-TASK_GATEWAY_TOKEN=abc\n"
                    ".npmrc-2-//registry/:_authToken=secret\n"
                    "bad\x00path:1:leak\n"
                    '{"type":"match","data":{"path":{"text":"my_gw_home/gateway.env"}}}\n'
                )
                filtered = exec_policy.filter_rg_sensitive_output(ctx, ws, raw_ctx)
                self.assertIn("app.py:10:hello = 1", filtered)
                self.assertIn("app.py-11-context ok", filtered)
                self.assertNotIn("gateway.env", filtered)
                self.assertNotIn("_authToken", filtered)
                self.assertNotIn("\x00", filtered)
            finally:
                ctx.close_loggers()

    def test_17_runner_write_jails_ro_mounts_and_venv_module_probe(self) -> None:
        with tempfile.TemporaryDirectory(prefix="lagk_runjail_") as tmp:
            base = Path(tmp)
            ws = base / "ws"
            ro_dir = base / "ro_repo"
            home = base / "home"
            ws.mkdir()
            ro_dir.mkdir()
            home.mkdir()
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": "rj-" + secrets.token_hex(16),
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_EXTRA_ROOTS": f"ro_mod:ro={ro_dir}",
                    "TASK_GATEWAY_SECURITY_PROFILE": "standard",
                },
            )
            ctx = app.state.ctx
            try:
                # #3 pytest --debug & --cov-report outside / :ro
                for bad_pt in (
                    ["--debug"],
                    ["--debug=../outside.log"],
                    ["--cov-report=html:../outside_cov"],
                    ["--cov-report", "xml:@ro_mod/cov.xml"],
                ):
                    with self.assertRaises(security.GatewayPermissionError, msg=f"Should block pytest {bad_pt}"):
                        exec_policy._build_pytest_argv(ctx, bad_pt, ws, sys.executable)
                # Benign --cov-report=term-missing remains allowed
                exec_policy._build_pytest_argv(ctx, ["--cov-report=term-missing", "-q"], ws, sys.executable)

                # #3 ruff format / --fix targeting :ro mount blocked, while format --check allowed
                with self.assertRaises(security.GatewayPermissionError):
                    exec_policy._build_python_check_argv(ctx, ["ruff", "format", "@ro_mod"], ws, sys.executable)
                with self.assertRaises(security.GatewayPermissionError):
                    exec_policy._build_python_check_argv(ctx, ["ruff", "check", "--fix", "@ro_mod"], ws, sys.executable)
                exec_policy._build_python_check_argv(ctx, ["ruff", "format", "--check", "@ro_mod"], ws, sys.executable)

                # #3 mypy --custom-typeshed-dir & *-report flags jailed
                for bad_mp in (
                    ["mypy", "--custom-typeshed-dir", "../outside", "."],
                    ["mypy", "--export-types=../outside", "."],
                    ["mypy", "--linecoverage-report", "@ro_mod/rep", "."],
                ):
                    with self.assertRaises(security.GatewayPermissionError, msg=f"Should block {bad_mp}"):
                        exec_policy._build_python_check_argv(ctx, bad_mp, ws, sys.executable)

                # #3 cargo --target-dir on :ro mount blocked
                with self.assertRaises(security.GatewayPermissionError):
                    exec_policy._build_cargo_argv(ctx, ["check", "--target-dir", "@ro_mod/target"], ws)

                # #6 _resolve_project_python skips .venv without pytest, selects .venv with pytest
                venv_dir = ws / ".venv"
                py_rel = Path("Scripts/python.exe") if os.name == "nt" else Path("bin/python3")
                py_bin = venv_dir / py_rel
                py_bin.parent.mkdir(parents=True, exist_ok=True)
                py_bin.write_bytes(b"#!/usr/bin/env python3\n")
                if os.name != "nt":
                    os.chmod(py_bin, 0o755)
                # Without pytest installed -> falls back to sys.executable
                self.assertEqual(exec_policy._resolve_project_python(ws, ws, required_module="pytest"), sys.executable)
                # Once pytest exists inside .venv -> picks project .venv interpreter
                pt_rel = Path("Scripts/pytest.exe") if os.name == "nt" else Path("bin/pytest")
                (venv_dir / pt_rel).write_bytes(b"stub")
                self.assertEqual(Path(exec_policy._resolve_project_python(ws, ws, required_module="pytest")).resolve(), py_bin.resolve())
            finally:
                ctx.close_loggers()

    def test_18_proc_monotonic_cursor_http_no_replay_cli_broad_and_scoped_resume(self) -> None:
        # #4: Early poll never leaks split token AND subsequent cursor never drops trailing normal logs
        fake_pat = "ghp_" + "9876543210zyxwvutsrqponmlkjihgfedcba4321"
        mgr = runtime_extras.PersistentProcessManager(
            kill_tree_fn=exec_policy._kill_proc_tree,
            env_fn=lambda: dict(os.environ),
            redact_fn=lambda s: cfg.redact_secrets(s),
            clean_fn=lambda s: s,
        )
        script = (
            "import sys, time; "
            "sys.stdout.write('TOKEN=" + fake_pat[:16] + "'); sys.stdout.flush(); "
            "time.sleep(0.10); "
            "sys.stdout.write('" + fake_pat[16:] + "\\nIMPORTANT_AFTER_LOG_999\\n'); sys.stdout.flush()"
        )
        with tempfile.TemporaryDirectory(prefix="lagk_mono_") as tmp:
            st = mgr.start(
                command_argv=[sys.executable, "-u", "-c", script],
                cwd=Path(tmp),
                display_cwd=".",
                label="mono-test",
                wait_timeout_sec=0.0,
            )
            pid_key = st["proc_id"]
            try:
                cur = st["next_cursor"]
                collected = st["output"]
                for _ in range(30):
                    r = mgr.read(pid_key, cursor=cur, max_chars=4096, wait_sec=0.1)
                    self.assertNotIn(fake_pat[:16], r["output"])
                    self.assertNotIn(fake_pat[16:], r["output"])
                    collected += r["output"]
                    cur = r["next_cursor"]
                    if "IMPORTANT_AFTER_LOG_999" in collected:
                        break
                self.assertIn("[REDACTED_SECRET]", collected)
                self.assertIn("IMPORTANT_AFTER_LOG_999", collected)
            finally:
                mgr.stop(pid_key)

        # #7: CLI parser keeps --allow-broad-workspace separate from --allow-self-workspace
        from gateway import cli as gb_cli
        p = gb_cli._build_parser()
        ns_broad = p.parse_args(["up", "--workspace", "D:\\", "--allow-broad-workspace"])
        self.assertTrue(ns_broad.allow_broad_workspace)
        self.assertFalse(ns_broad.allow_self_workspace)

        # #5: local_http_check does NOT replay POST on TimeoutError/ConnectionResetError, and bare TimeoutError -> 502
        async def _run_http() -> None:
            from unittest.mock import patch
            import urllib.error

            with tempfile.TemporaryDirectory(prefix="lagk_h5_") as tmp:
                base = Path(tmp)
                ws = base / "ws"
                home = base / "home"
                ws.mkdir()
                home.mkdir()
                tok = "h5-" + secrets.token_hex(16)
                port = 18995
                app = task_gateway.create_app(
                    home_dir=home,
                    env_overrides={
                        "TASK_GATEWAY_TOKEN": tok,
                        "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                        "TASK_GATEWAY_PORT": str(port),
                    },
                )
                hdrs = {"Authorization": f"Bearer {tok}"}
                try:
                    calls_reset: list[str] = []

                    class _ResetOpener:
                        def open(self, req, timeout=5):
                            calls_reset.append(req.full_url)
                            raise urllib.error.URLError(ConnectionResetError("peer reset"))

                    with patch("gateway.rest_routes.urllib.request.build_opener", return_value=_ResetOpener()):
                        st1, _, _ = await _asgi_json(
                            app, "POST", "/v1/net/local_http", {"port": 5173, "method": "POST", "path": "/seed"}, headers=hdrs, port=port
                        )
                    self.assertEqual(st1, 502)
                    self.assertEqual(len(calls_reset), 1, f"Must NOT replay POST to [::1] on reset: {calls_reset}")

                    class _TimeoutOpener:
                        def open(self, req, timeout=5):
                            raise TimeoutError("read timed out")

                    with patch("gateway.rest_routes.urllib.request.build_opener", return_value=_TimeoutOpener()):
                        st2, _, _ = await _asgi_json(
                            app, "POST", "/v1/net/local_http", {"port": 5173, "method": "GET", "path": "/slow"}, headers=hdrs, port=port
                        )
                    self.assertEqual(st2, 502)
                finally:
                    app.state.ctx.close_loggers()

        asyncio.run(_run_http())

    def test_19_v094_ux_git_diff_templates_rg_no_ignore_repl_and_instr_priority(self) -> None:
        import subprocess
        import time
        from unittest.mock import patch

        with tempfile.TemporaryDirectory(prefix="lagk_v094_") as tmp:
            base = Path(tmp)
            ws = base / "ws"
            home = base / "home"
            ws.mkdir()
            home.mkdir()
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": "v094-" + secrets.token_hex(16),
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "standard",
                },
            )
            ctx = app.state.ctx
            try:
                # 1) Live dirty git repo: git diff must succeed (rc=0, no diff.external= crash)
                git_env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@e.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@e.com"}
                subprocess.run(["git", "init", "-q"], cwd=str(ws), check=True, env=git_env)
                sample = ws / "demo.py"
                sample.write_text("x = 1\n", encoding="utf-8")
                subprocess.run(["git", "add", "demo.py"], cwd=str(ws), check=True, env=git_env)
                subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(ws), check=True, env=git_env)
                sample.write_text("x = 2\n", encoding="utf-8")

                diff_argv, _, _ = exec_policy._build_git_argv(ctx, ["diff"], ws)
                self.assertNotIn("diff.external=", diff_argv)
                self.assertIn("--no-ext-diff", diff_argv)
                self.assertIn("--no-textconv", diff_argv)
                res_diff = subprocess.run(diff_argv, cwd=str(ws), capture_output=True, text=True, timeout=15)
                self.assertEqual(res_diff.returncode, 0, f"git diff failed: {res_diff.stderr}")
                self.assertIn("+x = 2", res_diff.stdout)

                show_argv, _, _ = exec_policy._build_git_argv(ctx, ["show", "--stat", "HEAD"], ws)
                self.assertIn("--no-ext-diff", show_argv)
                self.assertIn("--no-textconv", show_argv)
                res_show = subprocess.run(show_argv, cwd=str(ws), capture_output=True, text=True, timeout=15)
                self.assertEqual(res_show.returncode, 0, f"git show failed: {res_show.stderr}")

                log_argv, _, _ = exec_policy._build_git_argv(ctx, ["log", "-n", "1"], ws)
                self.assertIn("--no-ext-diff", log_argv)
                self.assertIn("--no-textconv", log_argv)
                res_log = subprocess.run(log_argv, cwd=str(ws), capture_output=True, text=True, timeout=15)
                self.assertEqual(res_log.returncode, 0, f"git log failed: {res_log.stderr}")

                # 2) Safe .env.example templates & modern source extensions allowed; real secrets stay blocked
                for allowed_name in (
                    ".env.example",
                    ".env.sample",
                    ".env.template",
                    ".env.dist",
                    "secret_config.json.example",
                    "token_helper.dart",
                    "reset_password.astro",
                    "auth_token.sol",
                    "secret_policy.tf",
                    "auth_token.lua",
                    "password_reset.prisma",
                ):
                    p = ws / allowed_name
                    p.write_text("placeholder=1\n", encoding="utf-8")
                    self.assertFalse(security._is_sensitive_path(ctx, p.resolve(), allowed_name), f"Should allow: {allowed_name}")

                for blocked_name in (
                    ".env",
                    ".env.local",
                    ".env.production",
                    "passwords.txt",
                    "secret_config.json",
                    "private.key.example",
                    "ca.pem.example",
                    "vault.kdbx",
                ):
                    p = ws / blocked_name
                    p.write_text("secret=1\n", encoding="utf-8")
                    self.assertTrue(security._is_sensitive_path(ctx, p.resolve(), blocked_name), f"Should block: {blocked_name}")

                # 3) rg --no-ignore allowed while secret exclusions stay active
                with patch("gateway.exec_policy._resolve_rg_exec", return_value="rg"):
                    rg_argv = exec_policy._build_rg_argv(ctx, ["--no-ignore", "NEEDLE"], ws)
                self.assertIn("--no-ignore", rg_argv)
                self.assertIn("!.env", rg_argv)
                self.assertIn("--with-filename", rg_argv)

                # 4) REPL non-secret prompt with ':' flushes immediately on ready_pattern without leaking split secrets
                mgr = runtime_extras.PersistentProcessManager(
                    kill_tree_fn=exec_policy._kill_proc_tree,
                    env_fn=lambda: dict(os.environ),
                    redact_fn=lambda s: cfg.redact_secrets(s),
                    clean_fn=lambda s: s,
                )
                prompt_code = (
                    "import sys, time; "
                    "sys.stdout.write('Enter choice (READY): '); sys.stdout.flush(); "
                    "time.sleep(3.0)"
                )
                t0 = time.monotonic()
                started = mgr.start(
                    command_argv=[sys.executable, "-u", "-c", prompt_code],
                    cwd=ws,
                    display_cwd=".",
                    label="repl-prompt",
                    ready_pattern="READY",
                    wait_timeout_sec=2.0,
                )
                elapsed = time.monotonic() - t0
                pid_key = started["proc_id"]
                try:
                    self.assertTrue(started.get("ready"), f"Prompt without newline should match ready_pattern: {started}")
                    self.assertLess(elapsed, 1.5, f"Prompt should flush immediately without waiting for timeout ({elapsed:.2f}s)")
                    self.assertIn("Enter choice (READY):", started.get("output", ""))
                finally:
                    mgr.stop(pid_key)

                # 5) Priority-preserving initialize.instructions keeps critical rules <= 1400 chars under heavy bloat
                tok = "prio-" + secrets.token_hex(16)
                store = mcp_server.OAuthStore(base / "oauth_prio.db", api_token=tok)
                routes = mcp_server.build_mcp_and_oauth_routes(
                    oauth_store=store,
                    workspace_root=Path("D:/"),
                    public_url_configured="https://gw.example",
                    bind_port=8787,
                    trusted_proxy_hops=1,
                    api_token=tok,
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
                        "workspace_root": Path("D:/"),
                        "allow_shell": True,
                        "read_only": False,
                        "allow_desktop_handoff": True,
                        "builtin_memory_enabled": False,
                        "is_broad_workspace": True,
                        "shell_dialect": "Windows PowerShell 5.1 (chain with ';', NOT '&&')",
                        "mount_aliases": [{"alias": f"very_long_workspace_mount_alias_{i:02d}", "mode": "ro"} for i in range(10)],
                        "hub_summary": (
                            "MCP Hub: very-long-server-alpha(direct, 18t), very-long-server-beta(direct, 14t), "
                            "very-long-server-gamma(catalog, 26t), very-long-server-delta(catalog, 19t), "
                            "very-long-server-epsilon(direct, 11t), very-long-server-zeta(catalog, 22t) +4 more. "
                            "Use mcp_hub_tools to search/call catalog tools. Long-running Hub calls auto-promote to background hub_* jobs."
                        ),
                        "external_memory_servers": ["magpie-memory"],
                        "desktop_clis": ["agent-desktop"],
                        "handoff_beacon": {
                            "has_handoff": True,
                            "handoff_seq": 88,
                            "handoff_author": "web-architect",
                            "handoff_scope": "project:local-agent-gateway-kit",
                            "handoff_age_min": 1,
                            "recent_activity_count": 25,
                        },
                    },
                )
                from starlette.applications import Starlette

                mcp_app = Starlette(routes=routes)
                st_m, _, data_m = asyncio.run(
                    _asgi_json(
                        mcp_app,
                        "POST",
                        "/mcp",
                        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                        headers={"Authorization": f"Bearer {tok}"},
                    )
                )
                self.assertEqual(st_m, 200)
                instr = (data_m.get("result") or {}).get("instructions") or ""
                self.assertLessEqual(len(instr), 1400, f"instructions exceeded 1400 ({len(instr)}): {instr}")
                self.assertIn("Power mode", instr)
                self.assertIn("NEVER run sleep", instr)
                self.assertIn("broad drive root", instr)
                self.assertIn("Active handoff available", instr)
                self.assertIn("magpie-memory", instr)
            finally:
                ctx.close_loggers()


if __name__ == "__main__":
    unittest.main()
