from __future__ import annotations

import asyncio
import json
import secrets
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from gateway import config as cfg
from gateway import mcp_server, task_gateway


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    payload: dict[str, Any] | None = None,
    token: str = "",
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else b""
    hdrs: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8787")]
    if payload is not None:
        hdrs.append((b"content-type", b"application/json"))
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
        "query_string": b"",
        "headers": hdrs,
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
    try:
        parsed = json.loads(raw) if raw.strip() else {}
    except Exception:
        parsed = {"raw": raw}
    return status_code, parsed if isinstance(parsed, dict) else {"value": parsed}


def _close_app_ctx(app: Any) -> None:
    ctx = getattr(getattr(app, "state", None), "ctx", None)
    if ctx is not None:
        ctx.flush_and_close_log_handles()


class TestQuotaSaverAndToolsets(unittest.TestCase):
    def test_01_schema_token_budget_regression_gate(self) -> None:
        core_power_24 = [
            *mcp_server.MCP_TOOL_DEFINITIONS,
            mcp_server.MCP_SHELL_TOOL_DEFINITION,
            mcp_server.MCP_PROC_TOOL_DEFINITION,
        ]
        chars_full, tok_full = mcp_server.estimate_schema_tokens(core_power_24)
        # Hard CI budget gate: prevents future PRs from re-bloating schemas toward v0.9.6's 34,914 chars (~8,728 tok)
        self.assertLessEqual(chars_full, 21000, f"Full 24-tool schema exceeded budget: {chars_full} chars (~{tok_full} tok)")

        lite_defs = mcp_server.list_effective_native_tool_defs(
            allow_shell=True,
            read_only=False,
            disabled_toolsets=mcp_server.LITE_DISABLED_TOOLSETS,
        )
        chars_lite, tok_lite = mcp_server.estimate_schema_tokens(lite_defs)
        self.assertLessEqual(chars_lite, 14500, f"Lite schema exceeded budget: {chars_lite} chars (~{tok_lite} tok)")
        self.assertLess(tok_lite, tok_full)

        # Ensure every native tool preserves a clean first sentence (>=24 chars) and valid schema
        for tdef in (
            *mcp_server.MCP_TOOL_DEFINITIONS,
            mcp_server.MCP_SHELL_TOOL_DEFINITION,
            mcp_server.MCP_PROC_TOOL_DEFINITION,
            mcp_server.MCP_DESKTOP_HANDOFF_TOOL_DEFINITION,
            mcp_server.MCP_OFFICE_READ_TOOL_DEFINITION,
            mcp_server.MCP_OFFICE_WRITE_TOOL_DEFINITION,
        ):
            first_seg = str(tdef["description"]).split(".", 1)[0]
            self.assertGreaterEqual(len(first_seg), 24, f"Short first sentence in {tdef['name']}: {first_seg!r}")
            self.assertEqual(tdef["inputSchema"]["type"], "object")

        costs = mcp_server.get_optional_toolset_schema_costs()
        self.assertEqual(set(costs.keys()), set(mcp_server.VALID_OPTIONAL_TOOLSETS))
        for ts, info in costs.items():
            self.assertGreater(info["est_tokens"], 0, ts)

        # Per-tool quota ledger: priciest schemas first, capped, deterministic.
        ledger = mcp_server.get_tool_schema_costs(core_power_24, limit=3)
        self.assertEqual(len(ledger), 3)
        self.assertEqual(
            [r["chars"] for r in ledger],
            sorted((r["chars"] for r in ledger), reverse=True),
        )
        full_ledger = mcp_server.get_tool_schema_costs(core_power_24, limit=0)
        self.assertEqual(len(full_ledger), len(core_power_24))
        self.assertEqual(ledger, full_ledger[:3])
        for row in full_ledger:
            self.assertGreater(row["est_tokens"], 0, row)
            self.assertIn("toolset", row)
        # Malformed entries are skipped, never crash the ledger.
        self.assertEqual(
            mcp_server.get_tool_schema_costs([{}, {"name": "  "}, "nope"]),  # type: ignore[list-item]
            [],
        )

    def test_02_toolsets_hot_reload_enforcement_memory_sync_and_checkpoint_safety(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_ts_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            home = root / "home"
            ws.mkdir()
            home.mkdir()
            (ws / "sample.py").write_text("x = 1\n", encoding="utf-8")
            tok = "tok_" + secrets.token_hex(24)

            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                },
            )
            ctx = app.state.ctx
            ui_headers = {
                "Origin": "http://127.0.0.1:8787",
                "X-GemBridge-UI-CSRF": ctx.local_ui_csrf,
            }
            try:
                async def _run() -> None:
                    # 1. Default overview reports Full mode + valid token_budget
                    st_ov, ov = await _asgi_request(app, "GET", "/_local/api/overview")
                    self.assertEqual(st_ov, 200)
                    self.assertEqual(ov["disabled_toolsets"], [])
                    self.assertFalse(ov["auto_compact_large_outputs"])
                    tb_full = ov["token_budget"]
                    self.assertGreater(tb_full["schema_est_tokens"], 0)
                    self.assertTrue(tb_full["top_schema_tools"])
                    self.assertLessEqual(len(tb_full["top_schema_tools"]), 8)
                    self.assertGreater(tb_full["top_schema_tools"][0]["est_tokens"], 0)
                    self.assertEqual(tb_full["native_tools_count"], tb_full["full_native_tools_count"])

                    # 2. Switch to Solo Lite via /_local/api/config -> hides optional toolsets & syncs builtin_memory_enabled
                    st_cfg, res_cfg = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/config",
                        payload={"disabled_toolsets": list(mcp_server.LITE_DISABLED_TOOLSETS)},
                        headers=ui_headers,
                    )
                    self.assertEqual(st_cfg, 200, res_cfg)
                    self.assertEqual(set(res_cfg["disabled_toolsets"]), set(mcp_server.LITE_DISABLED_TOOLSETS))
                    self.assertFalse(res_cfg["builtin_memory_enabled"])
                    env_map = cfg.parse_env_file(home / "gateway.env")
                    self.assertEqual(env_map.get("TASK_GATEWAY_BUILTIN_MEMORY"), "0")
                    self.assertIn("collab", env_map.get("TASK_GATEWAY_DISABLED_TOOLSETS", ""))

                    # 3. MCP tools/list immediately drops disabled optional toolsets & shrinks schema footprint
                    st_list, d_list = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                        token=tok,
                    )
                    self.assertEqual(st_list, 200, d_list)
                    names = {t["name"] for t in d_list["result"]["tools"]}
                    for hidden in ("collab_board", "memory_manage", "proc_manage", "checkpoints_manage", "local_http_check", "office_read", "office_write"):
                        self.assertNotIn(hidden, names)
                    # Core coding tools remain always enabled
                    for core_tool in ("workspace_spec", "files_read", "files_patch", "files_search_batch", "shell_exec", "job_submit"):
                        self.assertIn(core_tool, names)

                    # 4. initialize.instructions omits collab_board when collab is disabled
                    st_init, d_init = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                        token=tok,
                    )
                    self.assertEqual(st_init, 200, d_init)
                    instr = d_init["result"]["instructions"]
                    self.assertLessEqual(len(instr), 1400)
                    self.assertNotIn("collab_board", instr)

                    # 5. Calling a disabled optional tool returns clean toolset_disabled error
                    st_call, d_call = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "collab_board", "arguments": {"action": "read"}}},
                        token=tok,
                    )
                    self.assertEqual(st_call, 200, d_call)
                    self.assertTrue(d_call["result"]["isError"])
                    self.assertIn("toolset_disabled", d_call["result"]["content"][0]["text"])

                    # 6. Safety invariant: automatic file checkpoints STILL run on disk even when 'checkpoints' MCP tool is hidden
                    cp_before = len(ctx.checkpoints.list_checkpoints(limit=20))
                    st_patch, d_patch = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {
                                "name": "files_patch",
                                "arguments": {"path": "sample.py", "edits": [{"target": "x = 1", "replacement": "x = 2"}]},
                            },
                        },
                        token=tok,
                    )
                    self.assertEqual(st_patch, 200, d_patch)
                    self.assertFalse(d_patch["result"]["isError"], d_patch)
                    cp_after = len(ctx.checkpoints.list_checkpoints(limit=20))
                    self.assertGreater(cp_after, cp_before)

                    # 7. Invalid toolset name rejected with 400
                    st_bad, _ = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/config",
                        payload={"disabled_toolsets": ["not_a_real_toolset"]},
                        headers=ui_headers,
                    )
                    self.assertEqual(st_bad, 400)

                    # 8. Legacy builtin_memory_enabled=True re-enables 'memory' without affecting other disabled toolsets
                    st_mem, res_mem = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/config",
                        payload={"builtin_memory_enabled": True},
                        headers=ui_headers,
                    )
                    self.assertEqual(st_mem, 200, res_mem)
                    self.assertTrue(res_mem["builtin_memory_enabled"])
                    self.assertNotIn("memory", res_mem["disabled_toolsets"])
                    self.assertIn("collab", res_mem["disabled_toolsets"])

                    # 9. Overview token_budget reflects shrunk schema + recorded session tool calls
                    st_ov2, ov2 = await _asgi_request(app, "GET", "/_local/api/overview")
                    self.assertEqual(st_ov2, 200)
                    tb_lite = ov2["token_budget"]
                    self.assertLess(tb_lite["native_est_tokens"], tb_full["native_est_tokens"])
                    self.assertGreaterEqual(tb_lite["session_tool_calls"], 1)
                    self.assertGreater(tb_lite["session_output_chars"], 0)

                asyncio.run(_run())
            finally:
                _close_app_ctx(app)

    def test_03_safe_auto_compact_threshold_redaction_and_lossless_code_reads(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_ac_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            home = root / "home"
            ws.mkdir()
            home.mkdir()
            # Large code file (>10 KB) to verify files_read stays 100% lossless
            big_code = "\n".join(f"line_{i:04d} = {i}  # payload {'abcdefghij' * 4}" for i in range(1, 220)) + "\n"
            (ws / "big.py").write_text(big_code, encoding="utf-8")

            # Synthetic secret assembled at runtime (never literal, avoiding GH013)
            fake_secret = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
            (ws / "emit_small.py").write_text(
                "import sys\nprint('Traceback (most recent call last):')\nprint('AssertionError: expected 1 got 2')\nsys.exit(1)\n",
                encoding="utf-8",
            )
            (ws / "emit_big.py").write_text(
                "import sys\n"
                f"tok = {fake_secret!r}\n"
                "for i in range(260):\n"
                "    print(f'tests/test_mod.py::test_case_{i:03d} PASSED  padding_' + 'x' * 30)\n"
                "print('token=' + tok)\n"
                "print('FAILED tests/test_mod.py::test_real_bug - AssertionError: boom')\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )
            tok = "tok_" + secrets.token_hex(24)
            py_exe = sys.executable

            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                    "TASK_GATEWAY_AUTO_COMPACT": "1",
                },
            )
            try:
                async def _run() -> None:
                    cmd_small = f'& "{py_exe}" emit_small.py' if sys.platform == "win32" else f'"{py_exe}" emit_small.py'
                    cmd_big = f'& "{py_exe}" emit_big.py' if sys.platform == "win32" else f'"{py_exe}" emit_big.py'

                    # 1. Small error (< 8 KB) is NEVER compacted (preserves exact error output with zero degradation)
                    st_sm, d_sm = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "shell_exec", "arguments": {"command": cmd_small}}},
                        token=tok,
                    )
                    self.assertEqual(st_sm, 200, d_sm)
                    sm_payload = json.loads(d_sm["result"]["content"][0]["text"])
                    self.assertNotIn("auto_compacted", sm_payload)
                    self.assertIn("AssertionError: expected 1 got 2", sm_payload["stdout"])

                    # 2. Oversized output (> 8 KB) auto-compacts STRICTLY AFTER redaction, preserving FAILED error line
                    st_bg, d_bg = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "shell_exec", "arguments": {"command": cmd_big}}},
                        token=tok,
                    )
                    self.assertEqual(st_bg, 200, d_bg)
                    bg_text = d_bg["result"]["content"][0]["text"]
                    self.assertNotIn(fake_secret, bg_text)
                    bg_payload = json.loads(bg_text)
                    self.assertTrue(bg_payload.get("auto_compacted"))
                    self.assertTrue(bg_payload.get("compacted"))
                    self.assertGreater(bg_payload.get("original_chars", 0), 8000)
                    self.assertIn("test_real_bug", bg_payload["stdout"])
                    self.assertIn("rerun with compact=false", bg_payload["stdout"])

                    # 2b. Healthy generic big output (>8KB, exit 0) preserves BOTH head and tail + recovery hint
                    (ws / "emit_generic_ok.py").write_text(
                        "print('HEADER_LINE_001')\n"
                        "for i in range(2, 260):\n"
                        "    print(f'ROW_{i:03d}_' + 'z' * 40)\n"
                        "print('FOOTER_LINE_260')\n",
                        encoding="utf-8",
                    )
                    cmd_gen = f'& "{py_exe}" emit_generic_ok.py' if sys.platform == "win32" else f'"{py_exe}" emit_generic_ok.py'
                    st_gn, d_gn = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {"name": "shell_exec", "arguments": {"command": cmd_gen}}},
                        token=tok,
                    )
                    self.assertEqual(st_gn, 200, d_gn)
                    gn_payload = json.loads(d_gn["result"]["content"][0]["text"])
                    self.assertTrue(gn_payload.get("auto_compacted"))
                    self.assertIn("HEADER_LINE_001", gn_payload["stdout"])
                    self.assertIn("FOOTER_LINE_260", gn_payload["stdout"])
                    self.assertIn("middle lines omitted", gn_payload["stdout"])
                    self.assertIn("rerun with compact=false", gn_payload["stdout"])

                    # 2c. git diff > 8 KB is EXEMPT from auto-compact (never silently chopped)
                    import subprocess as _sp
                    _sp.run(["git", "init", "-q"], cwd=str(ws), check=True)
                    _sp.run(["git", "config", "user.email", "t@e.com"], cwd=str(ws), check=True)
                    _sp.run(["git", "config", "user.name", "T"], cwd=str(ws), check=True)
                    (ws / "tracked.txt").write_text("base\n", encoding="utf-8")
                    _sp.run(["git", "add", "tracked.txt"], cwd=str(ws), check=True)
                    _sp.run(["git", "commit", "-q", "-m", "init"], cwd=str(ws), check=True)
                    (ws / "tracked.txt").write_text(
                        "DIFF_TOP_MARKER\n" + "".join(f"changed_line_{i:03d}_" + "a" * 40 + "\n" for i in range(220)) + "DIFF_END_MARKER\n",
                        encoding="utf-8",
                    )
                    st_gd, d_gd = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {"name": "exec_tool", "arguments": {"tool": "git", "args": ["diff", "tracked.txt"]}}},
                        token=tok,
                    )
                    self.assertEqual(st_gd, 200, d_gd)
                    gd_payload = json.loads(d_gd["result"]["content"][0]["text"])
                    self.assertNotIn("auto_compacted", gd_payload)
                    self.assertIn("DIFF_TOP_MARKER", gd_payload["stdout"])
                    self.assertIn("DIFF_END_MARKER", gd_payload["stdout"])

                    # 3. Explicit compact=False overrides auto-compact and stays lossless
                    st_raw, d_raw = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "shell_exec", "arguments": {"command": cmd_big, "compact": False}},
                        },
                        token=tok,
                    )
                    self.assertEqual(st_raw, 200, d_raw)
                    raw_payload = json.loads(d_raw["result"]["content"][0]["text"])
                    self.assertNotIn("auto_compacted", raw_payload)
                    self.assertNotIn(fake_secret, raw_payload["stdout"])
                    self.assertGreater(len(raw_payload["stdout"]), 8000)

                    # 4. files_read stays 100% lossless even for >10 KB files when auto-compact is enabled
                    st_rd, d_rd = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {"name": "files_read", "arguments": {"path": "big.py", "start_line": 1, "end_line": 220}},
                        },
                        token=tok,
                    )
                    self.assertEqual(st_rd, 200, d_rd)
                    rd_payload = d_rd["result"]["structuredContent"]
                    self.assertEqual(rd_payload["content"], big_code.rstrip("\n"))

                    # 5. Telemetry tracks saved compaction tokens
                    st_ov, ov = await _asgi_request(app, "GET", "/_local/api/overview")
                    self.assertEqual(st_ov, 200)
                    self.assertTrue(ov["auto_compact_large_outputs"])
                    self.assertGreater(ov["token_budget"]["session_saved_chars"], 2000)
                    self.assertGreater(ov["token_budget"]["session_saved_est_tokens"], 500)

                asyncio.run(_run())
            finally:
                _close_app_ctx(app)

    def test_04_files_read_and_batch_symbol_slicing_python_ts_markdown(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_sym_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            home = root / "home"
            ws.mkdir()
            home.mkdir()
            (ws / "mod.py").write_text(
                "HEADER = 1\n\n"
                "def alpha():\n"
                "    return 'alpha'\n\n"
                "class Service:\n"
                "    @staticmethod\n"
                "    def compute(x):\n"
                "        return x * 2\n\n"
                "    def run(self):\n"
                "        return self.compute(21)\n\n"
                "FOOTER = 2\n",
                encoding="utf-8",
            )
            (ws / "app.ts").write_text(
                "export const TOP = 1;\n\n"
                "export function greet(name: string): string {\n"
                "  const msg = `hi ${name}`;\n"
                "  return msg;\n"
                "}\n\n"
                "export function other() {\n"
                "  return 42;\n"
                "}\n",
                encoding="utf-8",
            )
            (ws / "guide.md").write_text(
                "# Intro\nhello\n\n## Setup\nstep 1\nstep 2\n\n## Usage\nuse it\n",
                encoding="utf-8",
            )
            tok = "tok_" + secrets.token_hex(24)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                },
            )
            try:
                async def _run() -> None:
                    # 1. Python decorated method via qualified name AND unique suffix
                    st1, d1 = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "files_read", "arguments": {"path": "mod.py", "symbol": "Service.compute"}}},
                        token=tok,
                    )
                    self.assertEqual(st1, 200, d1)
                    sc1 = d1["result"]["structuredContent"]
                    self.assertIn("@staticmethod", sc1["content"])
                    self.assertIn("return x * 2", sc1["content"])
                    self.assertNotIn("HEADER = 1", sc1["content"])
                    self.assertNotIn("FOOTER = 2", sc1["content"])
                    self.assertEqual(sc1["matched_symbol"]["name"], "Service.compute")

                    # 2. Batch symbol read across Python + TypeScript + Markdown in 1 single roundtrip
                    st_b, d_b = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "files_read_batch",
                                "arguments": {
                                    "items": [
                                        {"path": "mod.py", "symbol": "compute"},
                                        {"path": "app.ts", "symbol": "greet"},
                                        {"path": "guide.md", "symbol": "Setup"},
                                    ]
                                },
                            },
                        },
                        token=tok,
                    )
                    self.assertEqual(st_b, 200, d_b)
                    res_list = d_b["result"]["structuredContent"]["results"]
                    self.assertEqual(len(res_list), 3)
                    self.assertTrue(all(r["ok"] for r in res_list), res_list)
                    self.assertIn("def compute", res_list[0]["content"])
                    self.assertIn("const msg =", res_list[1]["content"])
                    self.assertNotIn("return 42", res_list[1]["content"])
                    self.assertIn("step 1", res_list[2]["content"])
                    self.assertNotIn("use it", res_list[2]["content"])

                    # 3. Missing symbol returns actionable available_symbols list (404 / isError=True)
                    st_nf, d_nf = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "files_read", "arguments": {"path": "mod.py", "symbol": "comput"}}},
                        token=tok,
                    )
                    self.assertEqual(st_nf, 200, d_nf)
                    self.assertTrue(d_nf["result"]["isError"])
                    nf_obj = json.loads(d_nf["result"]["content"][0]["text"])
                    self.assertEqual(nf_obj["code"], "symbol_not_found")
                    self.assertTrue(any("compute" in s for s in nf_obj.get("available_symbols", [])))

                asyncio.run(_run())
            finally:
                _close_app_ctx(app)

    def test_05_hub_smart_optimize_tight_defaults_and_ui_mode_guide(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_hub_opt_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            home = root / "home"
            ws.mkdir()
            home.mkdir()
            tok = "tok_" + secrets.token_hex(24)

            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                },
            )
            try:
                ctx = app.state.ctx
                # Seed 4 enabled direct servers with 3, 4, 5, and 6 cached tools
                fake_tools = lambda n: [
                    {
                        "name": f"t{i}",
                        "description": f"Tool {i} description text for realistic schema sizing in catalog mode",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "target": {"type": "string", "description": "Target resource path or identifier"}
                            },
                        },
                    }
                    for i in range(n)
                ]
                with ctx.mcp_hub._config_lock:
                    for srv_name, cnt in (("s_tiny", 3), ("s_small", 4), ("s_five", 5), ("s_heavy", 6)):
                        ctx.mcp_hub._servers[srv_name] = {
                            "name": srv_name,
                            "command": sys.executable,
                            "args": ["-c", "pass"],
                            "env": {},
                            "cwd": str(ws),
                            "enabled": True,
                            "mode": "direct",
                            "read_only": False,
                            "keep_alive": False,
                            "cached_tools": fake_tools(cnt),
                        }
                    ctx.mcp_hub._save_config_locked()

                async def _run() -> None:
                    ui_headers = {
                        "Origin": "http://127.0.0.1:8787",
                        "X-GemBridge-UI-CSRF": ctx.local_ui_csrf,
                    }

                    st_opt, opt = await _asgi_request(
                        app,
                        "POST",
                        "/_local/api/hub/batch",
                        payload={"action": "optimize_smart"},
                        headers=ui_headers,
                    )
                    self.assertEqual(st_opt, 200, opt)
                    self.assertEqual(opt["threshold"], 5)
                    self.assertEqual(opt["max_direct_total"], 10)
                    modes = {s["name"]: s["mode"] for s in opt["summary"]["servers"]}
                    # 3 + 4 = 7 <= 10 stay direct; 5 (7+5=12>10) and 6 (>5) spill to catalog
                    self.assertEqual(modes["s_tiny"], "direct")
                    self.assertEqual(modes["s_small"], "direct")
                    self.assertEqual(modes["s_five"], "catalog")
                    self.assertEqual(modes["s_heavy"], "catalog")

                    # Verify catalog-folded tools are reported separately and do NOT inflate per-turn native schema savings
                    st_ov, ov = await _asgi_request(app, "GET", "/_local/api/overview")
                    self.assertEqual(st_ov, 200)
                    tb0 = ov["token_budget"]
                    self.assertEqual(tb0["hub_catalog_folded_tools"], 11)
                    self.assertGreater(tb0["hub_catalog_folded_est_tokens"], 0)
                    self.assertGreater(tb0["schema_saved_per_turn_tokens"], 3000)
                    self.assertLess(tb0["schema_saved_per_turn_tokens"], 8000)

                    # Invoke 2 immediate parallel MCP calls (files_read with symbol):
                    # parallel 2nd call within 2s must merge schema savings into 1 turn, while output savings add both
                    (ws / "big_sym.py").write_text(
                        "\n".join(f"pad_{i} = {i}  # {'x' * 40}" for i in range(60))
                        + "\ndef target_fn():\n    return 7\n",
                        encoding="utf-8",
                    )
                    for req_id in (9, 10):
                        st_r, d_r = await _asgi_request(
                            app,
                            "POST",
                            "/mcp",
                            payload={
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "method": "tools/call",
                                "params": {"name": "files_read", "arguments": {"path": "big_sym.py", "symbol": "target_fn"}},
                            },
                            token=tok,
                        )
                        self.assertEqual(st_r, 200, d_r)
                        self.assertFalse(d_r["result"]["isError"])
                        self.assertGreater(d_r["result"]["structuredContent"].get("symbol_saved_chars", 0), 1000)

                    st_ov2, ov2 = await _asgi_request(app, "GET", "/_local/api/overview")
                    self.assertEqual(st_ov2, 200)
                    tb2 = ov2["token_budget"]
                    self.assertEqual(tb2["session_tool_calls"], 2)
                    # Schema savings merged to 1 turn (sober native savings only, never 2x or inflated by catalog)
                    self.assertEqual(tb2["session_schema_saved_est_tokens"], tb0["schema_saved_per_turn_tokens"])
                    # Output symbol savings accumulated across both calls
                    self.assertGreater(tb2["session_output_saved_est_tokens"], 500)
                    self.assertEqual(
                        tb2["session_saved_chars"],
                        tb2["session_schema_saved_chars"] + tb2["session_output_saved_chars"],
                    )

                asyncio.run(_run())
            finally:
                _close_app_ctx(app)

            # Second app on the same home_dir reloads persisted cumulative metrics from state/token_stats.json
            app2 = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                },
            )
            try:
                async def _check_persist() -> None:
                    st_p, ov_p = await _asgi_request(app2, "GET", "/_local/api/overview")
                    self.assertEqual(st_p, 200)
                    self.assertGreaterEqual(ov_p["token_budget"]["session_tool_calls"], 1)
                    self.assertGreater(ov_p["token_budget"]["session_saved_est_tokens"], 3250)

                asyncio.run(_check_persist())
            finally:
                _close_app_ctx(app2)

        # Verify UI mode guide, compact fmtTok helper, & bilingual labels stay present in assets
        ui_dir = Path(__file__).resolve().parent.parent / "gateway" / "ui_assets"
        html = (ui_dir / "console.html").read_text(encoding="utf-8")
        i18n = (ui_dir / "i18n.js").read_text(encoding="utf-8")
        app_js = (ui_dir / "app.js").read_text(encoding="utf-8")
        self.assertIn('id="hub-mode-guide"', html)
        self.assertIn("function fmtTok(", i18n)
        self.assertIn('"kt"', i18n)
        self.assertIn('"Mt"', i18n)
        self.assertIn("hubGuideCatalogDesc", i18n)
        self.assertIn("hubCatalogRec", i18n)
        self.assertIn("hdModeAuto", i18n)
        self.assertIn("directTools > 10 || hubTok > 2500", app_js)

    def test_06_files_read_known_etag_conditional_receipt(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_etag_") as td:
            root = Path(td).resolve(); ws = root / "ws"; home = root / "home"
            ws.mkdir(); home.mkdir()
            (ws / "mod.py").write_text("HEADER = 1\n\ndef alpha():\n    return 'alpha'\n\nFOOTER = 2\n", encoding="utf-8")
            tok = "tok_" + secrets.token_hex(24)
            app = task_gateway.create_app(home_dir=home, env_overrides={"TASK_GATEWAY_TOKEN": tok, "TASK_GATEWAY_WORKSPACE_ROOT": str(ws), "TASK_GATEWAY_SECURITY_PROFILE": "power"})
            try:
                async def _call(args: dict[str, Any]) -> dict[str, Any]:
                    st, d = await _asgi_request(app, "POST", "/mcp", payload={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "files_read", "arguments": args}}, token=tok)
                    self.assertEqual(st, 200, d)
                    return d["result"]
                async def _run() -> None:
                    first = (await _call({"path": "mod.py", "start_line": 3, "end_line": 4}))["structuredContent"]
                    self.assertIn("def alpha", first["content"]); self.assertEqual(len(first["etag"]), 16)
                    hit = (await _call({"path": "mod.py", "start_line": 3, "end_line": 4, "known_etag": first["etag"]}))["structuredContent"]
                    self.assertTrue(hit["unchanged"]); self.assertNotIn("content", hit)
                    self.assertEqual(hit["saved_chars"], len(first["content"]))
                    # Append outside slice: still hits, metadata is fresh.
                    with (ws / "mod.py").open("a", encoding="utf-8") as fh: fh.write("EXTRA = 3\n")
                    hit2 = (await _call({"path": "mod.py", "start_line": 3, "end_line": 4, "known_etag": first["etag"]}))["structuredContent"]
                    self.assertTrue(hit2["unchanged"]); self.assertEqual(hit2["total_lines"], first["total_lines"] + 1)
                    # Formatting change and malformed etag miss safely with full content.
                    miss = (await _call({"path": "mod.py", "start_line": 3, "end_line": 4, "line_numbers": True, "known_etag": first["etag"]}))["structuredContent"]
                    self.assertIn("L3: def alpha", miss["content"]); self.assertNotEqual(miss["etag"], first["etag"])
                    bad = (await _call({"path": "mod.py", "start_line": 3, "end_line": 4, "known_etag": "not-hex!!"}))["structuredContent"]
                    self.assertIn("def alpha", bad["content"])
                    # Edit inside slice misses with new etag.
                    (ws / "mod.py").write_text("HEADER = 1\n\ndef alpha():\n    return 'beta'\n\nFOOTER = 2\nEXTRA = 3\n", encoding="utf-8")
                    changed = (await _call({"path": "mod.py", "start_line": 3, "end_line": 4, "known_etag": first["etag"]}))["structuredContent"]
                    self.assertIn("beta", changed["content"]); self.assertNotEqual(changed["etag"], first["etag"])
                    # Symbol hit keeps disjoint savings fields.
                    sym = (await _call({"path": "mod.py", "symbol": "alpha"}))["structuredContent"]
                    sym_hit = (await _call({"path": "mod.py", "symbol": "alpha", "known_etag": sym["etag"]}))["structuredContent"]
                    self.assertTrue(sym_hit["unchanged"]); self.assertNotIn("content", sym_hit)
                    self.assertLessEqual(sym_hit.get("symbol_saved_chars", 0) + sym_hit["saved_chars"], len((ws / "mod.py").read_bytes().decode("utf-8")))
                    # Guards first: deleted file errors, never a receipt.
                    (ws / "mod.py").unlink()
                    gone = await _call({"path": "mod.py", "known_etag": sym["etag"]})
                    self.assertTrue(gone["isError"])
                asyncio.run(_run())
            finally:
                _close_app_ctx(app)


if __name__ == "__main__":
    unittest.main()
