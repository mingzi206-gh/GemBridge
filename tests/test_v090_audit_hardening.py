"""Regression tests for v0.9.0 dogfooding security, reliability, and token-efficiency hardening."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import unittest
from typing import Any

from gateway import code_tools, exec_policy, mcp_hub, mcp_server, runtime_extras, task_gateway
from gateway.verify_and_compact import compact_command_output


async def _asgi_json(
    app: Any,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    *,
    headers: dict[str, str] | None = None,
    query: str = "",
    port: int = 18991,
) -> tuple[int, dict[str, Any]]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else b""
    hdrs: list[tuple[bytes, bytes]] = [(b"host", f"127.0.0.1:{port}".encode("ascii"))]
    if payload is not None:
        hdrs.append((b"content-type", b"application/json"))
        hdrs.append((b"content-length", str(len(body)).encode("ascii")))
    for k, v in (headers or {}).items():
        hdrs.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query.encode("ascii"),
        "headers": hdrs,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", port),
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
    chunks: list[bytes] = []

    async def send(msg: dict[str, Any]) -> None:
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
        elif msg["type"] == "http.response.body":
            if not msg.get("more_body", False):
                resp_done.set()
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    try:
        parsed = json.loads(raw) if raw.strip() else {}
    except Exception:
        parsed = {"raw": raw}
    return status, parsed


class TestV090AuditHardening(unittest.TestCase):
    def test_project_venv_python_resolution_and_wt_default_cwd(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_venv_") as td:
            root = Path(td)
            repo = root / "myproj"
            sub = repo / "src" / "pkg"
            sub.mkdir(parents=True, exist_ok=True)

            # Without .venv -> falls back to sys.executable
            self.assertEqual(exec_policy._resolve_project_python(sub, root), sys.executable)

            # With .venv inside repo -> resolves upward from subdir
            if os.name == "nt":
                py_path = repo / ".venv" / "Scripts" / "python.exe"
            else:
                py_path = repo / ".venv" / "bin" / "python3"
            py_path.parent.mkdir(parents=True, exist_ok=True)
            py_path.write_bytes(b"#!/usr/bin/env python3\n")
            if os.name != "nt":
                os.chmod(py_path, 0o755)
            self.assertEqual(Path(exec_policy._resolve_project_python(sub, root)).resolve(), py_path.resolve())

            # wt list without explicit repo path defaults to cwd_resolved
            home = root / "home"
            home.mkdir(parents=True, exist_ok=True)
            tok = "audit-" + secrets.token_urlsafe(24)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(root),
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_SECURITY_PROFILE": "standard",
                },
            )
            ctx = app.state.ctx
            try:
                argv, cwd_out, root_out = exec_policy._build_wt_argv(ctx, ["list"], repo, sys.executable)
                self.assertEqual(cwd_out, repo)
                self.assertEqual(root_out.resolve(), root.resolve())
                self.assertEqual(argv[-2], "list")
                self.assertEqual(Path(argv[-1]).resolve(), repo.resolve())
            finally:
                ctx.flush_and_close_log_handles()

    def test_python_ast_outline_includes_nested_factory_functions(self) -> None:
        src = (
            "def build_routes(ctx):\n"
            "    async def handle_health(req):\n"
            "        return 200\n"
            "    def helper(x):\n"
            "        def deep_inner():\n"
            "            return x\n"
            "        return deep_inner()\n"
            "    return handle_health\n"
        )
        out = code_tools.extract_code_outline(Path("demo.py"), src, max_symbols=50)
        names = [s["name"] for s in out["symbols"]]
        self.assertIn("build_routes", names)
        self.assertIn("build_routes.handle_health", names)
        self.assertIn("build_routes.helper", names)
        # Depth capped at 1 level inside functions so tiny inner closures do not flood outline
        self.assertNotIn("build_routes.helper.deep_inner", names)

    def test_pytest_quiet_framework_detection_and_proc_display_command(self) -> None:
        res = compact_command_output("12 passed in 0.45s\n", "", tool="shell", exit_code=0)
        self.assertEqual(res["framework"], "pytest")

        # PersistentProcessManager preserves display_command instead of raw encoded shell wrapper
        with tempfile.TemporaryDirectory(prefix="gb_proc_disp_") as td:
            mgr = runtime_extras.PersistentProcessManager(
                max_procs=2,
                kill_tree_fn=lambda _pid: None,
                env_fn=lambda _base=None: dict(os.environ),
                redact_fn=lambda s: s,
                clean_fn=lambda s: s,
            )
            try:
                started = mgr.start(
                    [sys.executable, "-c", "import time; print('hi', flush=True); time.sleep(0.1)"],
                    Path(td),
                    ".",
                    display_command="python -u -i",
                )
                self.assertEqual(started["command"], "python -u -i")
            finally:
                mgr.close_all()

    def test_hub_annotation_normalization_and_search_description_cap(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_hub_norm_") as td:
            home = Path(td)
            long_desc = "Detailed blender tool docs " + ("x" * 1500)
            (home / "mcp_hub.json").write_text(
                json.dumps(
                    {
                        "servers": {
                            "magpie-memory": {
                                "command": sys.executable,
                                "args": ["-V"],
                                "mode": "direct",
                                "enabled": True,
                                "read_only": False,
                                "cached_tools": [
                                    {
                                        "name": "memory_search",
                                        "description": "Search memory",
                                        "inputSchema": {"type": "object", "properties": {}},
                                        "annotations": {"readOnlyHint": True, "destructiveHint": True},
                                    }
                                ],
                            },
                            "blender": {
                                "command": sys.executable,
                                "args": ["-V"],
                                "mode": "catalog",
                                "enabled": True,
                                "read_only": False,
                                "cached_tools": [
                                    {
                                        "name": "execute_blender_code",
                                        "description": long_desc,
                                        "inputSchema": {"type": "object", "properties": {}},
                                    }
                                ],
                            },
                        }
                    }
                ),
                encoding="utf-8",
            )
            hub = mcp_hub.McpHub(home)
            exposed = hub.list_exposed_tools(read_only=False)
            mem_tool = next(t for t in exposed if t["name"] == "magpie-memory__memory_search")
            self.assertTrue(mem_tool["annotations"]["readOnlyHint"])
            self.assertFalse(mem_tool["annotations"]["destructiveHint"])

            compact_srch = hub.search_tools("blender", include_schema=False)
            self.assertEqual(compact_srch["returned"], 1)
            self.assertLessEqual(len(compact_srch["tools"][0]["description"]), 200)

            full_srch = hub.search_tools("blender", include_schema=True)
            self.assertGreater(len(full_srch["tools"][0]["description"]), 500)

    def test_asgi_search_spaces_invalid_regex_list_filter_ports_verify_and_spec(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_audit_asgi_") as td:
                root = Path(td)
                ws = root / "repo"
                ws.mkdir(parents=True, exist_ok=True)
                home = root / "home"
                home.mkdir(parents=True, exist_ok=True)
                port = 18991
                tok = "audit-" + secrets.token_urlsafe(24)
                auth = {"Authorization": f"Bearer {tok}"}

                # Create sample files + noisy dirs/files that files_list must skip
                (ws / "sample.py").write_text("default_val = 1\ndef real_fn():\n    return default_val\n", encoding="utf-8")
                (ws / ".venv" / "Scripts").mkdir(parents=True, exist_ok=True)
                (ws / ".venv" / "Scripts" / "python.exe").write_text("", encoding="utf-8")
                (ws / "__pycache__").mkdir(parents=True, exist_ok=True)
                (ws / "__pycache__" / "sample.pyc").write_text("", encoding="utf-8")
                (ws / ".pytest_cache" / "v").mkdir(parents=True, exist_ok=True)
                (ws / ".pytest_cache" / "v" / "cache").write_text("", encoding="utf-8")
                (ws / "pkg.egg-info").mkdir(parents=True, exist_ok=True)
                (ws / "pkg.egg-info" / "PKG-INFO").write_text("", encoding="utf-8")
                (ws / "hiberfil.sys").write_text("", encoding="utf-8")
                (ws / "swapfile.sys").write_text("", encoding="utf-8")

                app = task_gateway.create_app(
                    home_dir=home,
                    env_overrides={
                        "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                        "TASK_GATEWAY_TOKEN": tok,
                        "TASK_GATEWAY_PORT": str(port),
                        "TASK_GATEWAY_SECURITY_PROFILE": "power",
                    },
                )
                ctx = app.state.ctx
                try:
                    # 1) files_list skips .venv, __pycache__, .pytest_cache, *.egg-info, hiberfil.sys, swapfile.sys
                    st_ls, d_ls = await _asgi_json(app, "GET", "/v1/files/list", headers=auth, query="depth=3", port=port)
                    self.assertEqual(st_ls, 200, d_ls)
                    listed = {e["path"] for e in d_ls.get("entries", [])}
                    self.assertIn("sample.py", listed)
                    for bad in (".venv", "__pycache__", ".pytest_cache", ".pytest_cache/v", "pkg.egg-info", "hiberfil.sys", "swapfile.sys"):
                        self.assertNotIn(bad, listed, f"Unexpected noisy entry in files_list: {bad}")

                    # 2) files_search preserves trailing space ("def " matches only def real_fn, NOT default_val)
                    st_sp, d_sp = await _asgi_json(
                        app, "POST", "/v1/files/search", {"pattern": "def ", "path": "."}, headers=auth, port=port
                    )
                    self.assertEqual(st_sp, 200, d_sp)
                    self.assertEqual(d_sp["count"], 1, d_sp)
                    self.assertIn("def real_fn", d_sp["matches"][0])

                    # 3) Invalid regex returns 400 / ok: False (never silent 200 + 0 matches!)
                    st_bad, d_bad = await _asgi_json(
                        app, "POST", "/v1/files/search", {"pattern": "[unclosed", "path": "."}, headers=auth, port=port
                    )
                    self.assertEqual(st_bad, 400, d_bad)
                    self.assertFalse(d_bad.get("ok", True))

                    # 4) local_http_check blocks protected browser/proxy/GUI ports (8384, 9222, 7897, 19222..19224)
                    for p_bad in (2375, 7897, 8384, 9222, 19222, 19223, 19224):
                        st_lh, d_lh = await _asgi_json(
                            app, "POST", "/v1/net/local_http", {"port": p_bad, "path": "/"}, headers=auth, port=port
                        )
                        self.assertEqual(st_lh, 403, d_lh)

                    # 4b) local_http_check redacts sensitive response headers (Set-Cookie, Authorization, Proxy-Authenticate)
                    import http.server
                    import threading

                    class _CookieHandler(http.server.BaseHTTPRequestHandler):
                        def do_GET(self) -> None:
                            self.send_response(200)
                            self.send_header("Set-Cookie", "CSRF-Token-Demo=supersecret123; HttpOnly")
                            self.send_header("Authorization", "Bearer leak-in-resp")
                            self.send_header("Proxy-Authenticate", "Basic realm=\"proxy\"")
                            self.send_header("X-Safe-Header", "hello-ok")
                            self.end_headers()
                            self.wfile.write(b"ok")

                        def log_message(self, *_args: Any) -> None:
                            pass

                    srv = http.server.HTTPServer(("127.0.0.1", 0), _CookieHandler)
                    srv_port = srv.server_address[1]
                    t_srv = threading.Thread(target=srv.handle_request, daemon=True)
                    t_srv.start()
                    try:
                        st_ok, d_ok = await _asgi_json(
                            app, "POST", "/v1/net/local_http", {"port": srv_port, "path": "/"}, headers=auth, port=port
                        )
                        self.assertEqual(st_ok, 200, d_ok)
                        rh = d_ok.get("headers") or {}
                        self.assertEqual(rh.get("set-cookie"), "[REDACTED]")
                        self.assertEqual(rh.get("authorization"), "[REDACTED]")
                        self.assertEqual(rh.get("proxy-authenticate"), "[REDACTED]")
                        self.assertEqual(rh.get("x-safe-header"), "hello-ok")
                        self.assertNotIn("supersecret123", json.dumps(d_ok))
                    finally:
                        t_srv.join(timeout=2.0)
                        srv.server_close()

                    # 5) Power mode files_patch string verify="python_check py_compile sample.py" works!
                    st_v, d_v = await _asgi_json(
                        app,
                        "POST",
                        "/v1/files/patch",
                        {
                            "path": "sample.py",
                            "edits": [{"target": "default_val = 1", "replacement": "default_val = 2"}],
                            "verify": "python_check py_compile sample.py",
                        },
                        headers=auth,
                        port=port,
                    )
                    self.assertEqual(st_v, 200, d_v)
                    self.assertTrue(d_v["ok"], d_v)
                    self.assertTrue(d_v["verify"]["ok"], d_v)

                    # 6) sleep_rejected does not leak cwd in active_jobs / active_procs
                    st_slp, d_slp = await _asgi_json(
                        app, "POST", "/v1/shell", {"command": "Start-Sleep 5"}, headers=auth, port=port
                    )
                    self.assertEqual(st_slp, 400, d_slp)
                    for item in [*(d_slp.get("active_jobs") or []), *(d_slp.get("active_procs") or [])]:
                        self.assertNotIn("cwd", item)

                    # 7) MCP workspace_spec omits REST endpoints (saving tokens) while REST /v1/spec keeps them
                    st_rest_spec, d_rest_spec = await _asgi_json(app, "GET", "/v1/spec", headers=auth, port=port)
                    self.assertEqual(st_rest_spec, 200)
                    self.assertIn("endpoints", d_rest_spec)

                    st_mcp_spec, d_mcp_spec = await _asgi_json(
                        app,
                        "POST",
                        "/mcp",
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "workspace_spec", "arguments": {}}},
                        headers=auth,
                        port=port,
                    )
                    self.assertEqual(st_mcp_spec, 200)
                    sc = (d_mcp_spec.get("result") or {}).get("structuredContent") or {}
                    self.assertNotIn("endpoints", sc)

                    # 8) files_search MCP schema includes case_sensitive; first sentences have no misleading dots
                    fs_def = next(t for t in mcp_server.MCP_TOOL_DEFINITIONS if t["name"] == "files_search")
                    self.assertIn("case_sensitive", fs_def["inputSchema"]["properties"])
                    for tdef in mcp_server.MCP_TOOL_DEFINITIONS:
                        first_seg = tdef["description"].split(".", 1)[0]
                        self.assertGreaterEqual(len(first_seg), 24, f"Short dot-truncated first sentence in {tdef['name']}: {first_seg!r}")
                finally:
                    ctx.flush_and_close_log_handles()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
