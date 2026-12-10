from __future__ import annotations

import asyncio
import json
import secrets
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from typing import Any

from gateway import mcp_server, rest_routes, task_gateway
from gateway.routes import build_rest_routes


REPO_ROOT = Path(__file__).resolve().parent.parent


async def _asgi_post_mcp(app: Any, token: str, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/mcp",
        "raw_path": b"/mcp",
        "query_string": b"",
        "headers": [
            (b"host", b"127.0.0.1:8787"),
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"authorization", f"Bearer {token}".encode("ascii")),
        ],
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8787),
    }
    sent = False
    status_code = 500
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
        elif msg["type"] == "http.response.body":
            chunks.append(bytes(msg.get("body") or b""))

    await app(scope, _recv, _send)
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    return status_code, json.loads(raw) if raw.strip() else {}


class TestModularizationSmoke(unittest.TestCase):
    def test_01_acyclic_mcp_imports(self) -> None:
        code = (
            "import sys\n"
            "import gateway.mcp_server\n"
            "import gateway.mcp\n"
            "import gateway.mcp.schemas\n"
            "import gateway.mcp.instructions\n"
            "import gateway.mcp.dispatch\n"
            "import gateway.mcp.transport\n"
            "forbidden = [m for m in ('gateway.context', 'gateway.routes', 'gateway.rest_routes') if m in sys.modules]\n"
            "assert not forbidden, f'forbidden imports loaded: {forbidden}'\n"
            "print('OK')\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertEqual(proc.stdout.strip(), "OK")

    def test_02_facade_reexports_and_monkeypatch_targets(self) -> None:
        expected_mcp_symbols = (
            "time",
            "MCP_SERVER_VERSION",
            "MCPNotificationHub",
            "SSE_MAX_GLOBAL_STREAMS",
            "SSE_MAX_SESSION_STREAMS",
            "UNAUTH_DELETE_MAX_PER_WINDOW",
            "OPTIONAL_TOOLSET_TOOLS",
            "VALID_OPTIONAL_TOOLSETS",
            "LITE_DISABLED_TOOLSETS",
            "normalize_disabled_toolsets",
            "estimate_schema_tokens",
            "compute_schema_saved_chars",
            "get_optional_toolset_schema_costs",
            "list_effective_tool_names",
            "list_effective_native_tool_defs",
            "MCP_TOOL_DEFINITIONS",
            "_MUTATING_MCP_TOOLS",
            "MCP_SHELL_TOOL_DEFINITION",
            "MCP_PROC_TOOL_DEFINITION",
            "MCP_DESKTOP_HANDOFF_TOOL_DEFINITION",
            "MCP_OFFICE_READ_TOOL_DEFINITION",
            "MCP_OFFICE_WRITE_TOOL_DEFINITION",
            "OAuthStore",
            "_validate_redirect_uri",
            "build_mcp_and_oauth_routes",
        )
        for name in expected_mcp_symbols:
            self.assertTrue(hasattr(mcp_server, name), f"gateway.mcp_server missing {name}")

        expected_rest_symbols = (
            "build_rest_routes",
            "_find_rg_exec",
            "_list_extra_allowed_tools",
            "compact_command_output",
            "urllib",
        )
        for name in expected_rest_symbols:
            self.assertTrue(hasattr(rest_routes, name), f"gateway.rest_routes missing {name}")
        self.assertTrue(hasattr(rest_routes.urllib, "request"))
        self.assertTrue(hasattr(rest_routes.urllib.request, "build_opener"))
        self.assertIs(rest_routes.build_rest_routes, build_rest_routes)

    def test_03_pyproject_packages_include_subpackages(self) -> None:
        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        packages = pyproject["tool"]["setuptools"]["packages"]
        self.assertIn("gateway", packages)
        self.assertIn("gateway.routes", packages)
        self.assertIn("gateway.mcp", packages)

    def test_04_route_counts_and_multi_app_state_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_mod_iso_") as td:
            root = Path(td).resolve()
            ws1, home1 = root / "ws1", root / "home1"
            ws2, home2 = root / "ws2", root / "home2"
            for d in (ws1, home1, ws2, home2):
                d.mkdir()
            tok1 = "tok1_" + secrets.token_hex(24)
            tok2 = "tok2_" + secrets.token_hex(24)

            app1 = task_gateway.create_app(
                home_dir=home1,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok1,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws1),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                },
            )
            app2 = task_gateway.create_app(
                home_dir=home2,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok2,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws2),
                    "TASK_GATEWAY_SECURITY_PROFILE": "readonly",
                },
            )
            ctx1, ctx2 = app1.state.ctx, app2.state.ctx
            try:
                routes1, handlers1 = build_rest_routes(ctx1)
                self.assertEqual(len(routes1), 46)
                self.assertEqual(len(handlers1), 44)
                app_endpoint_names = {getattr(getattr(r, "endpoint", None), "__name__", "") for r in app1.routes}
                for name in ("handle_mcp_post", "handle_mcp_get", "handle_mcp_delete"):
                    self.assertIn(name, app_endpoint_names, f"app1.routes missing endpoint {name}")

                self.assertIsNot(ctx1, ctx2)
                self.assertIsNot(ctx1.notify_hub, ctx2.notify_hub)
                self.assertIsNot(ctx1.oauth_store, ctx2.oauth_store)
                self.assertIsNot(ctx1.runtime, ctx2.runtime)

                async def _check() -> None:
                    st1, d1 = await _asgi_post_mcp(
                        app1, tok1, {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
                    )
                    st2, d2 = await _asgi_post_mcp(
                        app2, tok2, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
                    )
                    self.assertEqual(st1, 200, d1)
                    self.assertEqual(st2, 200, d2)
                    names1 = {t["name"] for t in d1["result"]["tools"]}
                    names2 = {t["name"] for t in d2["result"]["tools"]}
                    self.assertIn("shell_exec", names1)
                    self.assertNotIn("shell_exec", names2)
                    self.assertIn("files_write", names1)
                    self.assertNotIn("files_write", names2)

                    # Verify CI monkeypatch target rest_routes._find_rg_exec stays live in /v1/spec
                    orig_find_rg = rest_routes._find_rg_exec
                    try:
                        rest_routes._find_rg_exec = lambda _ctx=None: None
                        scope = {
                            "type": "http",
                            "asgi": {"version": "3.0"},
                            "http_version": "1.1",
                            "method": "GET",
                            "scheme": "http",
                            "path": "/v1/spec",
                            "raw_path": b"/v1/spec",
                            "query_string": b"",
                            "headers": [
                                (b"host", b"127.0.0.1:8787"),
                                (b"authorization", f"Bearer {tok1}".encode("ascii")),
                            ],
                            "client": ("127.0.0.1", 54321),
                            "server": ("127.0.0.1", 8787),
                        }
                        spec_status = 500
                        spec_chunks: list[bytes] = []

                        async def _recv_empty() -> dict[str, Any]:
                            return {"type": "http.request", "body": b"", "more_body": False}

                        async def _send_spec(msg: dict[str, Any]) -> None:
                            nonlocal spec_status
                            if msg["type"] == "http.response.start":
                                spec_status = int(msg["status"])
                            elif msg["type"] == "http.response.body":
                                spec_chunks.append(bytes(msg.get("body") or b""))

                        await app1(scope, _recv_empty, _send_spec)
                        self.assertEqual(spec_status, 200)
                        spec_data = json.loads(b"".join(spec_chunks).decode("utf-8"))
                        self.assertEqual(spec_data["search_engine"], "python")
                    finally:
                        rest_routes._find_rg_exec = orig_find_rg

                asyncio.run(_check())
            finally:
                for ctx in (ctx1, ctx2):
                    ctx.notify_hub.close_all()
                    ctx.procs.close_all()
                    if ctx.memory is not None:
                        ctx.memory.close()
                    if ctx.collab is not None:
                        ctx.collab.close()
                    ctx.close_loggers()


if __name__ == "__main__":
    unittest.main()
