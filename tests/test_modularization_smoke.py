from __future__ import annotations

import ast
import asyncio
import fnmatch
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
        setuptools_cfg = pyproject["tool"]["setuptools"]
        disk_packages = sorted(
            ".".join(p.parent.relative_to(REPO_ROOT).parts)
            for p in (REPO_ROOT / "gateway").rglob("__init__.py")
        )
        self.assertIn("gateway", disk_packages)
        self.assertIn("gateway.routes", disk_packages)
        self.assertIn("gateway.mcp", disk_packages)

        find_cfg = setuptools_cfg.get("packages", {}).get("find")
        if isinstance(find_cfg, dict):
            includes = list(find_cfg.get("include") or ["*"])
            excludes = list(find_cfg.get("exclude") or [])
            for pkg in disk_packages:
                matched = any(fnmatch.fnmatchcase(pkg, pat) for pat in includes)
                excluded = any(fnmatch.fnmatchcase(pkg, pat) for pat in excludes)
                self.assertTrue(
                    matched and not excluded,
                    f"pyproject.toml [tool.setuptools.packages.find] does not include {pkg!r}",
                )
            self.assertFalse(
                any(fnmatch.fnmatchcase("tests", pat) for pat in includes),
                "pyproject.toml [tool.setuptools.packages.find] must not package tests/",
            )
            try:
                from setuptools import find_packages
            except ImportError:
                find_packages = None
            if find_packages is not None:
                discovered = set(find_packages(where=str(REPO_ROOT), include=includes, exclude=excludes))
                for pkg in disk_packages:
                    self.assertIn(pkg, discovered)
                self.assertNotIn("tests", discovered)
        else:
            packages = setuptools_cfg["packages"]
            for pkg in disk_packages:
                self.assertIn(pkg, packages)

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

    def test_05_ast_layer_import_boundaries(self) -> None:
        def _collect_imports(py_path: Path) -> set[str]:
            rel = py_path.relative_to(REPO_ROOT).with_suffix("")
            pkg_parts = rel.parts[:-1]
            tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
            targets: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        targets.add(alias.name)
                elif isinstance(node, ast.ImportFrom):
                    if node.level > 0:
                        up = node.level - 1
                        if up > len(pkg_parts):
                            continue
                        base_parts = pkg_parts[: len(pkg_parts) - up] if up > 0 else pkg_parts
                        if node.module:
                            base = ".".join((*base_parts, node.module))
                            targets.add(base)
                            for alias in node.names:
                                if alias.name != "*":
                                    targets.add(f"{base}.{alias.name}")
                        else:
                            for alias in node.names:
                                if alias.name != "*":
                                    targets.add(".".join((*base_parts, alias.name)))
                    elif node.module:
                        targets.add(node.module)
                        for alias in node.names:
                            if alias.name != "*":
                                targets.add(f"{node.module}.{alias.name}")
            return targets

        def _assert_no_forbidden(py_path: Path, forbidden: tuple[str, ...]) -> None:
            imports = _collect_imports(py_path)
            violations = sorted(
                imp
                for imp in imports
                if any(imp == prefix or imp.startswith(prefix + ".") for prefix in forbidden)
            )
            self.assertEqual(
                violations,
                [],
                f"{py_path.relative_to(REPO_ROOT).as_posix()} violates import boundary: {violations}",
            )

        # 1. gateway/mcp/* never imports gateway.context, gateway.routes, or gateway.rest_routes
        mcp_dir = REPO_ROOT / "gateway" / "mcp"
        mcp_global_forbidden = ("gateway.context", "gateway.routes", "gateway.rest_routes")
        for py_path in sorted(mcp_dir.glob("*.py")):
            _assert_no_forbidden(py_path, mcp_global_forbidden)

        # 2. gateway/mcp internal layering: schemas -> instructions -> dispatch -> transport -> __init__
        _assert_no_forbidden(
            mcp_dir / "schemas.py",
            ("gateway.mcp.instructions", "gateway.mcp.dispatch", "gateway.mcp.transport"),
        )
        _assert_no_forbidden(
            mcp_dir / "instructions.py",
            ("gateway.mcp.dispatch", "gateway.mcp.transport"),
        )
        _assert_no_forbidden(
            mcp_dir / "dispatch.py",
            ("gateway.mcp.transport",),
        )

        # 3. gateway/routes domain modules never import sibling domain modules laterally
        routes_dir = REPO_ROOT / "gateway" / "routes"
        domain_files = sorted(
            p for p in routes_dir.glob("*.py") if p.stem not in ("__init__", "_common")
        )
        self.assertGreaterEqual(len(domain_files), 4)
        for py_path in domain_files:
            siblings = tuple(
                f"gateway.routes.{other.stem}"
                for other in domain_files
                if other != py_path
            )
            _assert_no_forbidden(py_path, siblings)


if __name__ == "__main__":
    unittest.main()
