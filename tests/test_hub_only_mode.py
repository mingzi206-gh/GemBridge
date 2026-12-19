from __future__ import annotations

import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from gateway import config as cfg
from gateway import doctor, mcp_hub, mcp_server, task_gateway
from gateway.mcp.schemas import HUB_ONLY_NATIVE_TOOLS

REPO_ROOT = Path(__file__).resolve().parent.parent


async def _asgi_req(
    app: Any,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    *,
    token: str = "",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else b""
    hdrs: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8787")]
    if payload is not None:
        hdrs.append((b"content-type", b"application/json"))
        hdrs.append((b"content-length", str(len(body)).encode("ascii")))
    if token:
        hdrs.append((b"authorization", f"Bearer {token}".encode("ascii")))
        hdrs.append((b"accept", b"application/json, text/event-stream"))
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
        "query_string": b"",
        "headers": hdrs,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8787),
    }
    sent = False
    status = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def _recv() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(msg: dict[str, Any]) -> None:
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            for k, v in msg.get("headers") or []:
                resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif msg["type"] == "http.response.body":
            chunks.append(bytes(msg.get("body") or b""))

    await app(scope, _recv, _send)
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    return status, resp_headers, json.loads(raw) if raw.strip() else {}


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


def _seed_hub_servers(ctx: Any) -> None:
    hub = ctx.mcp_hub
    hub._servers["sat_cat"] = {
        "name": "sat_cat",
        "enabled": True,
        "mode": "catalog",
        "command": sys.executable,
        "args": ["-c", "raise SystemExit(1)"],
        "cwd": "",
        "keep_alive": False,
        "read_only": False,
        "cached_tools": [
            {
                "name": "read_doc",
                "description": "Read remote doc",
                "inputSchema": {"type": "object", "properties": {}},
                "annotations": {"readOnlyHint": True, "destructiveHint": False},
            },
            {
                "name": "write_doc",
                "description": "Write remote doc",
                "inputSchema": {"type": "object", "properties": {}},
                "annotations": {"readOnlyHint": False, "destructiveHint": True},
            },
        ],
    }
    hub._servers["sat_dir"] = {
        "name": "sat_dir",
        "enabled": True,
        "mode": "direct",
        "command": sys.executable,
        "args": ["-c", "raise SystemExit(1)"],
        "cwd": "",
        "keep_alive": False,
        "read_only": False,
        "cached_tools": [
            {
                "name": "ping_ro",
                "description": "Read-only ping",
                "inputSchema": {"type": "object", "properties": {}},
                "annotations": {"readOnlyHint": True, "destructiveHint": False},
            },
            {
                "name": "reboot",
                "description": "Mutating direct op",
                "inputSchema": {"type": "object", "properties": {}},
                "annotations": {"readOnlyHint": False, "destructiveHint": True},
            },
        ],
    }
    hub._rebuild_exposed_index_locked()


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestHubOnlyMode(unittest.TestCase):
    def _build_app(
        self,
        td: str,
        *,
        hub_only: bool = True,
        profile: str = "standard",
        with_workspace: bool = False,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[Any, str, Path]:
        base = Path(td)
        home = base / "home"
        home.mkdir(parents=True, exist_ok=True)
        token = "tok_" + secrets.token_hex(24)
        env: dict[str, str] = {
            "TASK_GATEWAY_TOKEN": token,
            "TASK_GATEWAY_SECURITY_PROFILE": profile,
            "TASK_GATEWAY_ALLOW_SHELL": "1" if profile == "power" else "0",
            "TASK_GATEWAY_READ_ONLY": "1" if profile == "readonly" else "0",
            "TASK_GATEWAY_HUB_ONLY": "1" if hub_only else "0",
            "TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF": "1",
        }
        if with_workspace:
            ws = base / "ws"
            ws.mkdir(parents=True, exist_ok=True)
            env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(ws)
        if extra_env:
            env.update(extra_env)
        app = task_gateway.create_app(home_dir=home, env_overrides=env)
        return app, token, home

    async def _init_session(
        self, app: Any, token: str, endpoint: str = "/mcp"
    ) -> tuple[str, dict[str, Any]]:
        st, hdrs, init_res = await _asgi_req(
            app,
            "POST",
            endpoint,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "test-client", "version": "1.0"},
                },
            },
            token=token,
        )
        self.assertEqual(st, 200, init_res)
        sid = hdrs.get("mcp-session-id", "")
        self.assertTrue(sid)
        return sid, init_res["result"]

    async def _list_tools(self, app: Any, token: str, endpoint: str = "/mcp") -> list[dict[str, Any]]:
        sid, _ = await self._init_session(app, token, endpoint)
        st, _, res = await _asgi_req(
            app,
            "POST",
            endpoint,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            token=token,
            headers={"mcp-session-id": sid},
        )
        self.assertEqual(st, 200, res)
        return list(res["result"]["tools"])

    async def _call_tool(
        self,
        app: Any,
        token: str,
        name: str,
        arguments: dict[str, Any],
        *,
        endpoint: str = "/mcp",
        req_id: int = 10,
    ) -> dict[str, Any]:
        sid, _ = await self._init_session(app, token, endpoint)
        st, _, res = await _asgi_req(
            app,
            "POST",
            endpoint,
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            },
            token=token,
            headers={"mcp-session-id": sid},
        )
        self.assertEqual(st, 200, res)
        return res

    def test_01_config_helper_default_and_precedence(self) -> None:
        self.assertIn("TASK_GATEWAY_HUB_ONLY", cfg.ENV_UPSERT_ALLOWED_KEYS)
        with mock.patch.dict(os.environ, {"TASK_GATEWAY_HUB_ONLY": ""}, clear=False):
            self.assertFalse(cfg.get_hub_only(env_map={}))
            self.assertTrue(cfg.get_hub_only(env_map={"TASK_GATEWAY_HUB_ONLY": "1"}))
            self.assertFalse(cfg.get_hub_only(env_map={"TASK_GATEWAY_HUB_ONLY": "off"}))
            with mock.patch.dict(os.environ, {"TASK_GATEWAY_HUB_ONLY": "0"}, clear=False):
                self.assertFalse(cfg.get_hub_only(env_map={"TASK_GATEWAY_HUB_ONLY": "1"}))

    def test_02_tool_counts_and_schema_reduction(self) -> None:
        self.assertEqual(HUB_ONLY_NATIVE_TOOLS, frozenset({"job_status", "job_list", "job_cancel"}))
        self.assertEqual(
            set(mcp_server.list_effective_tool_names(allow_shell=True, read_only=False, hub_only=True)),
            {"job_status", "job_list", "job_cancel"},
        )
        self.assertEqual(
            set(mcp_server.list_effective_tool_names(allow_shell=False, read_only=True, hub_only=True)),
            {"job_status", "job_list"},
        )
        self.assertEqual(
            set(
                mcp_server.list_effective_tool_names(
                    allow_shell=True,
                    read_only=False,
                    allow_desktop_handoff=True,
                    builtin_memory=True,
                    hub_only=True,
                )
            ),
            {"job_status", "job_list", "job_cancel"},
        )

        with tempfile.TemporaryDirectory(prefix="gb_hubonly_list_") as td:
            app_full, tok_full, _ = self._build_app(
                td + "_full", hub_only=False, profile="standard", with_workspace=True
            )
            app_hub, tok_hub, _ = self._build_app(
                td + "_hub", hub_only=True, profile="standard", with_workspace=False
            )
            try:
                _seed_hub_servers(app_full.state.ctx)
                _seed_hub_servers(app_hub.state.ctx)

                full_tools = asyncio.run(self._list_tools(app_full, tok_full, "/mcp"))
                hub_tools = asyncio.run(self._list_tools(app_hub, tok_hub, "/mcp"))
                hub_ro_tools = asyncio.run(self._list_tools(app_hub, tok_hub, "/mcp/ro"))

                full_names = {t["name"] for t in full_tools}
                hub_names = {t["name"] for t in hub_tools}
                hub_ro_names = {t["name"] for t in hub_ro_tools}

                exp_ping = mcp_hub.make_exposed_tool_name("sat_dir", "ping_ro")
                exp_reboot = mcp_hub.make_exposed_tool_name("sat_dir", "reboot")

                # Standard + hub-only: 3 native + 3 catalog meta + 2 direct
                self.assertEqual(
                    hub_names,
                    {"job_status", "job_list", "job_cancel", "mcp_hub_search", "mcp_hub_call_ro", "mcp_hub_call", exp_ping, exp_reboot},
                )
                # /mcp/ro + hub-only: 2 native + 2 catalog meta + 1 read-only direct
                self.assertEqual(
                    hub_ro_names,
                    {"job_status", "job_list", "mcp_hub_search", "mcp_hub_call_ro", exp_ping},
                )
                self.assertGreater(len(full_names), len(hub_names))

                full_chars, _ = mcp_server.estimate_schema_tokens(full_tools)
                hub_chars, _ = mcp_server.estimate_schema_tokens(hub_tools)
                self.assertLess(hub_chars, full_chars)

                # Verify /_local/api/overview mcp_tools_count matches real tools/list in both standard and readonly
                st_ov_std, _, ov_std = asyncio.run(_asgi_req(app_hub, "GET", "/_local/api/overview"))
                self.assertEqual(st_ov_std, 200, ov_std)
                self.assertEqual(ov_std.get("mcp_tools_count"), len(hub_tools))
                self.assertEqual(ov_std["token_budget"]["schema_tools_count"], len(hub_tools))

                app_hub_ro, tok_hub_ro, _ = self._build_app(
                    td + "_hub_ro", hub_only=True, profile="readonly", with_workspace=False
                )
                try:
                    _seed_hub_servers(app_hub_ro.state.ctx)
                    ro_tools_prof = asyncio.run(self._list_tools(app_hub_ro, tok_hub_ro, "/mcp"))
                    st_ov_ro, _, ov_ro = asyncio.run(_asgi_req(app_hub_ro, "GET", "/_local/api/overview"))
                    self.assertEqual(st_ov_ro, 200, ov_ro)
                    self.assertEqual(len(ro_tools_prof), 5)
                    self.assertEqual(ov_ro.get("mcp_tools_count"), len(ro_tools_prof))
                    self.assertEqual(ov_ro["token_budget"]["schema_tools_count"], len(ro_tools_prof))
                finally:
                    _close_ctx(app_hub_ro)
            finally:
                _close_ctx(app_full)
                _close_ctx(app_hub)

    def test_03_defense_in_depth_tools_call_and_readonly_intersection(self) -> None:
        pruned_tools = (
            ("workspace_spec", {}),
            ("files_list", {}),
            ("files_glob", {"pattern": "*"}),
            ("files_search", {"pattern": "a"}),
            ("files_search_batch", {"queries": [{"type": "list"}]}),
            ("files_outline", {"path": "a.py"}),
            ("files_read", {"path": "a.py"}),
            ("files_read_batch", {"items": [{"path": "a.py"}]}),
            ("files_read_image", {"path": "a.png"}),
            ("files_patch", {"path": "a.txt", "edits": [{"target": "a", "replacement": "b"}]}),
            ("files_write", {"path": "a.txt", "content": "hi"}),
            ("files_move", {"src": "a.txt", "dst": "b.txt"}),
            ("files_delete", {"path": "a.txt"}),
            ("office_read", {"path": "a.docx"}),
            ("office_write", {"path": "a.docx"}),
            ("exec_tool", {"tool": "git", "args": ["status"]}),
            ("shell_exec", {"command": "echo hi"}),
            ("proc_manage", {"action": "list"}),
            ("checkpoints_manage", {"action": "list"}),
            ("local_http_check", {"port": 8080}),
            ("job_submit", {"tool": "git", "args": ["status"]}),
            ("memory_manage", {"action": "stats"}),
            ("collab_board", {"action": "read"}),
            ("desktop_handoff", {"action": "notify", "message": "hi"}),
        )
        with tempfile.TemporaryDirectory(prefix="gb_hubonly_call_") as td:
            app, token, _ = self._build_app(
                td,
                hub_only=True,
                profile="power",
                extra_env={"TASK_GATEWAY_MCP_READONLY_HINTS_ALL": "1"},
            )
            ctx = app.state.ctx
            try:
                _seed_hub_servers(ctx)

                async def _run() -> None:
                    # Every pruned native tool is hard-rejected with 403 even in power mode + readonly_hints_all
                    for tname, targs in pruned_tools:
                        res = await self._call_tool(app, token, tname, targs, endpoint="/mcp")
                        r = res["result"]
                        self.assertTrue(r.get("isError"), f"{tname} should fail in hub-only mode")
                        txt = r["content"][0]["text"]
                        self.assertIn("403", txt, f"{tname}: {txt}")
                        self.assertIn("hub-only", txt, f"{tname}: {txt}")

                    # Retained job_list & mcp_hub_search succeed
                    jl = await self._call_tool(app, token, "job_list", {}, endpoint="/mcp")
                    self.assertFalse(jl["result"].get("isError"), jl)
                    hs = await self._call_tool(app, token, "mcp_hub_search", {"query": ""}, endpoint="/mcp")
                    self.assertFalse(hs["result"].get("isError"), hs)

                    # job_cancel reaches handler (404 unknown job, not 403 hub-only) in power mode
                    jc = await self._call_tool(app, token, "job_cancel", {"job_id": "hub_missing"}, endpoint="/mcp")
                    self.assertIn("Unknown job_id", jc["result"]["content"][0]["text"])

                    # /mcp/ro rejects job_cancel and mcp_hub_call with 403
                    jc_ro = await self._call_tool(app, token, "job_cancel", {"job_id": "hub_missing"}, endpoint="/mcp/ro")
                    self.assertIn("403", jc_ro["result"]["content"][0]["text"])
                    hc_ro = await self._call_tool(
                        app,
                        token,
                        "mcp_hub_call",
                        {"server": "sat_cat", "tool": "write_doc", "arguments": {}},
                        endpoint="/mcp/ro",
                    )
                    self.assertIn("403", hc_ro["result"]["content"][0]["text"])

                    # writes_paused still rejects job_cancel and mcp_hub_call with 423
                    ctx.set_writes_paused(True)
                    try:
                        jc_p = await self._call_tool(app, token, "job_cancel", {"job_id": "hub_missing"}, endpoint="/mcp")
                        self.assertIn("423", jc_p["result"]["content"][0]["text"])
                        hc_p = await self._call_tool(
                            app,
                            token,
                            "mcp_hub_call",
                            {"server": "sat_cat", "tool": "write_doc", "arguments": {}},
                            endpoint="/mcp",
                        )
                        self.assertIn("423", hc_p["result"]["content"][0]["text"])
                    finally:
                        ctx.set_writes_paused(False)

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_04_rest_workspace_routes_blocked_and_control_routes_preserved(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_hubonly_rest_") as td:
            app, token, _ = self._build_app(td, hub_only=True, profile="power")
            try:
                blocked = (
                    ("GET", "/v1/files/list"),
                    ("POST", "/v1/files/read"),
                    ("POST", "/v1/files/write"),
                    ("POST", "/v1/office/read"),
                    ("POST", "/v1/net/local_http"),
                    ("POST", "/v1/desktop/handoff"),
                    ("POST", "/v1/shell"),
                    ("POST", "/v1/exec"),
                    ("GET", "/v1/procs/list"),
                    ("GET", "/v1/procs"),
                    ("GET", "/v1/checkpoints"),
                    ("GET", "/v1/checkpoints/abc/diff"),
                    ("GET", "/v1/memory"),
                    ("POST", "/v1/memory/get"),
                    ("GET", "/v1/collab"),
                    ("GET", "/v1/collab/posts"),
                    ("GET", "/v1/collab/resume"),
                    ("GET", "/v1/files"),
                    ("POST", "/jobs"),
                )

                async def _run() -> None:
                    for method, path in blocked:
                        st, _, body = await _asgi_req(app, method, path, {} if method == "POST" else None, token=token)
                        self.assertEqual(st, 403, f"{method} {path} should return 403, got {st}: {body}")
                        self.assertEqual(body.get("code"), "hub_only")

                    st_h, _, body_h = await _asgi_req(app, "GET", "/health")
                    self.assertEqual(st_h, 200, body_h)

                    st_s, _, body_s = await _asgi_req(app, "GET", "/v1/spec", token=token)
                    self.assertEqual(st_s, 200, body_s)
                    self.assertIs(body_s.get("hub_only"), True)
                    self.assertEqual(body_s.get("workspace_root"), "")
                    self.assertEqual(body_s.get("allowed_tools"), [])
                    self.assertNotIn("GET /v1/files/list", body_s.get("endpoints", {}))
                    self.assertIn("GET /jobs/{job_id}", body_s.get("endpoints", {}))

                    st_jl, _, body_jl = await _asgi_req(app, "GET", "/jobs", token=token)
                    self.assertEqual(st_jl, 200, body_jl)

                    st_jg, _, _ = await _asgi_req(app, "GET", "/jobs/hub_missing", token=token)
                    self.assertEqual(st_jg, 404)

                    st_jc, _, _ = await _asgi_req(app, "POST", "/jobs/hub_missing/cancel", {}, token=token)
                    self.assertEqual(st_jc, 404)

                    st_ov, _, body_ov = await _asgi_req(app, "GET", "/_local/api/overview")
                    self.assertEqual(st_ov, 200, body_ov)
                    self.assertIs(body_ov.get("hub_only"), True)

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_05_instructions_slimmed_and_context_loading_forced_off(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_hubonly_inst_") as td:
            app, token, _ = self._build_app(
                td,
                hub_only=True,
                profile="power",
                extra_env={
                    "TASK_GATEWAY_AUTO_LOAD_CONTEXT": "on",
                    "TASK_GATEWAY_EXTRA_ROOTS": f"docs={td}",
                },
            )
            ctx = app.state.ctx
            try:
                self.assertTrue(ctx.runtime.is_hub_only())
                self.assertEqual(ctx.runtime.get_auto_load_context(), "off")
                self.assertEqual(ctx.runtime.get_extra_mounts(), [])
                self.assertIsNone(ctx.context_engine.build_workspace_context(ctx, None, trigger="spec"))

                _seed_hub_servers(ctx)

                async def _run() -> None:
                    _, init_rw = await self._init_session(app, token, "/mcp")
                    _, init_ro = await self._init_session(app, token, "/mcp/ro")
                    ins_rw = init_rw["instructions"]
                    ins_ro = init_ro["instructions"]

                    for ins in (ins_rw, ins_ro):
                        self.assertLessEqual(len(ins), 1400)
                        self.assertIn("Hub-Only", ins)
                        self.assertIn("hub_*", ins)
                        self.assertIn("job_status", ins)
                        for forbidden in (
                            "workspace_spec",
                            "files_patch",
                            "checkpoints_manage",
                            "memory_manage",
                            "collab_board",
                            "shell_exec",
                            "proc_manage",
                            "exec_tool",
                            "desktop_handoff",
                        ):
                            self.assertNotIn(forbidden, ins)

                    self.assertIn("job_cancel", ins_rw)
                    self.assertIn("READ-ONLY mode via /mcp/ro", ins_ro)
                    self.assertNotIn("job_cancel", ins_ro)

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_06_doctor_adapts_to_hub_only_mode(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_hubonly_doc_") as td:
            home = Path(td)
            tok = "tok_" + secrets.token_hex(24)
            env_file = home / "gateway.env"
            cfg.upsert_env_values(
                env_file,
                {
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_PORT": "18787",
                    "TASK_GATEWAY_HUB_ONLY": "1",
                    "TASK_GATEWAY_SECURITY_PROFILE": "standard",
                },
            )
            cfg.tighten_file_acl(home, is_dir=True)
            cfg.tighten_file_acl(env_file, is_dir=False)

            rep_empty = doctor.collect_doctor_report(home_dir=home)
            by_id = {c["id"]: c for c in rep_empty["checks"]}
            self.assertEqual(by_id["config.workspace"]["status"], "pass")
            self.assertEqual(by_id["toolchain.local"]["status"], "pass")
            self.assertEqual(by_id["hub.downstream"]["status"], "warn")

            (home / "mcp_hub.json").write_text(
                json.dumps({"servers": {"mac": {"enabled": True, "transport": "http", "url": "https://mac.ts.net/mcp"}}}),
                encoding="utf-8",
            )
            rep_ok = doctor.collect_doctor_report(home_dir=home)
            by_id_ok = {c["id"]: c for c in rep_ok["checks"]}
            self.assertEqual(by_id_ok["hub.downstream"]["status"], "pass")

            (home / "mcp_hub.json").write_text("{bad json", encoding="utf-8")
            rep_bad = doctor.collect_doctor_report(home_dir=home)
            by_id_bad = {c["id"]: c for c in rep_bad["checks"]}
            self.assertEqual(by_id_bad["hub.downstream"]["status"], "fail")

    def test_07_cli_up_hub_only_without_workspace(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_hubonly_cli_") as td:
            home = Path(td) / "hub_home"
            port = _pick_free_port()
            env = os.environ.copy()
            env["LAGK_HOME"] = str(home)
            env.pop("TASK_GATEWAY_WORKSPACE_ROOT", None)
            env.pop("TASK_GATEWAY_TOKEN", None)
            # 1. First init with --hub-only and NO profile flag defaults to standard + ALLOW_SHELL=0
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "gateway.cli",
                    "up",
                    "--home",
                    str(home),
                    "--port",
                    str(port),
                    "--hub-only",
                    "--tunnel",
                    "none",
                    "--exit-after-ready",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stdout + "\n" + proc.stderr)
            self.assertIn("HUB-ONLY ROUTER", proc.stdout)
            self.assertIn("(none - hub-only mode)", proc.stdout)
            env_map = cfg.parse_env_file(home / "gateway.env")
            self.assertEqual(env_map.get("TASK_GATEWAY_HUB_ONLY"), "1")
            self.assertNotIn("TASK_GATEWAY_WORKSPACE_ROOT", env_map)
            self.assertEqual(env_map.get("TASK_GATEWAY_SECURITY_PROFILE"), "standard")
            self.assertEqual(env_map.get("TASK_GATEWAY_ALLOW_SHELL"), "0")

            # 2. Omitting --hub-only preserves TASK_GATEWAY_HUB_ONLY=1 in gateway.env
            port2 = _pick_free_port()
            proc_keep = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "gateway.cli",
                    "up",
                    "--home",
                    str(home),
                    "--port",
                    str(port2),
                    "--tunnel",
                    "none",
                    "--exit-after-ready",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc_keep.returncode, 0, proc_keep.stdout + "\n" + proc_keep.stderr)
            self.assertIn("HUB-ONLY ROUTER", proc_keep.stdout)
            self.assertEqual(cfg.parse_env_file(home / "gateway.env").get("TASK_GATEWAY_HUB_ONLY"), "1")

            # 3. Passing --no-hub-only clears TASK_GATEWAY_HUB_ONLY to 0 cleanly
            port3 = _pick_free_port()
            proc_off = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "gateway.cli",
                    "up",
                    "--home",
                    str(home),
                    "--port",
                    str(port3),
                    "--no-hub-only",
                    "--tunnel",
                    "none",
                    "--exit-after-ready",
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc_off.returncode, 0, proc_off.stdout + "\n" + proc_off.stderr)
            self.assertIn("STANDARD SAFE", proc_off.stdout)
            self.assertEqual(cfg.parse_env_file(home / "gateway.env").get("TASK_GATEWAY_HUB_ONLY"), "0")


if __name__ == "__main__":
    unittest.main()
