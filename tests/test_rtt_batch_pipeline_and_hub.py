"""Tests for 1-RTT batching & round-trip reduction optimizations:
1. Turn-0 `initialize.instructions` preserves 1-RTT edit/pipeline/Hub batching guidance under
   realistic multi-mount + 6-Hub-server + external-memory + passive-activity configurations (`<= 1400` chars).
2. 1-RTT composite local pipeline post-hooks (`return_images`, `image_ocr`, `cleanup_paths`) on
   `files_patch` and `shell_exec`, including fail-closed validation, directory/outside-jail refusal,
   checkpointed temp cleanup, and rollback-on-fail short-circuiting.
3. Sequential batch execution (`calls=[...]`, `stop_on_error`) on `mcp_hub_call` and `mcp_hub_call_ro`,
   including atomic pre-validation before step 0 (zero cold-server spawn on blocked mutating steps),
   `ImageContent` preservation, and `is_bridged_tool_readonly` multi-step verification.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
from pathlib import Path
import secrets
import signal
import sys
import tempfile
from typing import Any
import unittest
import zlib

from starlette.applications import Starlette

from gateway import mcp_hub, task_gateway
from gateway.mcp import instructions as mcp_instructions


def _kill_tree_simple(pid: int) -> None:
    if pid <= 0:
        return
    try:
        os.kill(pid, signal.SIGTERM if os.name == "nt" else signal.SIGKILL)
    except OSError:
        pass


def _make_tiny_png_bytes(width: int = 2, height: int = 2) -> bytes:
    def _chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return len(payload).to_bytes(4, "big") + tag + payload + crc.to_bytes(4, "big")

    ihdr = width.to_bytes(4, "big") + height.to_bytes(4, "big") + bytes([8, 2, 0, 0, 0])
    raw_rows = b"".join(b"\x00" + (b"\x20\x80\xe0" * width) for _ in range(height))
    idat = zlib.compress(raw_rows)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")


def _close_ctx(app: Starlette) -> None:
    ctx = getattr(getattr(app, "state", None), "ctx", None)
    if ctx is None:
        return
    ctx.shutdown_event.set()
    ctx.notify_hub.close_all()
    ctx.procs.close_all()
    if ctx.memory is not None:
        ctx.memory.close()
    if ctx.collab is not None:
        ctx.collab.close()
    ctx.close_loggers()


async def _mcp_call(
    app: Starlette,
    token: str,
    name: str,
    arguments: dict[str, Any],
    *,
    endpoint: str = "/mcp",
) -> tuple[int, dict[str, Any]]:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = [
        (b"host", b"127.0.0.1:8787"),
        (b"authorization", f"Bearer {token}".encode("ascii")),
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": endpoint,
        "raw_path": endpoint.encode("utf-8"),
        "query_string": b"",
        "headers": headers,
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
    return status_code, (json.loads(raw) if raw.strip() else {})


def _write_batch_mock_server(script_path: Path, png_b64: str) -> None:
    script_path.write_text(
        "import json, sys\n"
        f"PNG_B64 = {png_b64!r}\n"
        "TOOLS = [\n"
        "  {'name': 'nav_ro', 'description': 'Read-only inspect step', 'inputSchema': {'type': 'object', 'properties': {'step': {'type': 'string'}}}, 'annotations': {'readOnlyHint': True, 'destructiveHint': False}},\n"
        "  {'name': 'shot_ro', 'description': 'Read-only screenshot step', 'inputSchema': {'type': 'object', 'properties': {}}, 'annotations': {'readOnlyHint': True, 'destructiveHint': False}},\n"
        "  {'name': 'fail_ro', 'description': 'Read-only failing step', 'inputSchema': {'type': 'object', 'properties': {}}, 'annotations': {'readOnlyHint': True, 'destructiveHint': False}},\n"
        "  {'name': 'mut_click', 'description': 'Mutating click step', 'inputSchema': {'type': 'object', 'properties': {}}, 'annotations': {'readOnlyHint': False, 'destructiveHint': True}},\n"
        "]\n"
        "def emit(obj):\n"
        "    sys.stdout.write(json.dumps(obj) + '\\n')\n"
        "    sys.stdout.flush()\n"
        "for raw in sys.stdin:\n"
        "    raw = raw.strip()\n"
        "    if not raw:\n"
        "        continue\n"
        "    msg = json.loads(raw)\n"
        "    mid = msg.get('id')\n"
        "    m = msg.get('method')\n"
        "    if m == 'initialize':\n"
        "        emit({'jsonrpc': '2.0', 'id': mid, 'result': {'protocolVersion': '2025-03-26', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'batch-mock', 'version': '1'}}})\n"
        "    elif m == 'tools/list':\n"
        "        emit({'jsonrpc': '2.0', 'id': mid, 'result': {'tools': TOOLS}})\n"
        "    elif m == 'tools/call':\n"
        "        p = msg.get('params') or {}\n"
        "        tn = p.get('name')\n"
        "        args = p.get('arguments') or {}\n"
        "        if tn == 'nav_ro':\n"
        "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': json.dumps({'visited': args.get('step', 'default')})}], 'isError': False}})\n"
        "        elif tn == 'shot_ro':\n"
        "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': 'captured'}, {'type': 'image', 'data': PNG_B64, 'mimeType': 'image/png'}], 'isError': False}})\n"
        "        elif tn == 'fail_ro':\n"
        "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': 'selector timeout'}], 'isError': True}})\n"
        "        elif tn == 'mut_click':\n"
        "            emit({'jsonrpc': '2.0', 'id': mid, 'result': {'content': [{'type': 'text', 'text': 'clicked'}], 'isError': False}})\n",
        encoding="utf-8",
    )


class TestRttBatchPipelineAndHub(unittest.TestCase):
    def _make_app(self, root: Path, *, profile: str = "power") -> tuple[Starlette, Path, str]:
        ws = root / "ws"
        home = root / "home"
        ws.mkdir(exist_ok=True)
        home.mkdir(exist_ok=True)
        tok = "tok_" + secrets.token_hex(24)
        app = task_gateway.create_app(
            home_dir=home,
            env_overrides={
                "TASK_GATEWAY_TOKEN": tok,
                "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                "TASK_GATEWAY_SECURITY_PROFILE": profile,
            },
        )
        return app, ws, tok

    def test_01_instructions_preserves_batch_pipeline_guidance_on_multi_mount_hub_setup(self) -> None:
        fake_rt = type("FakeRT", (), {"mcp_hub": None})()
        live_like_state = {
            "workspace_root": Path("D:/CodeWorkSpace"),
            "allow_shell": True,
            "read_only": False,
            "allow_desktop_handoff": True,
            "builtin_memory_enabled": True,
            "shell_dialect": "PowerShell 7.7.0 (pwsh; supports '&&' and ';' with UTF-8)",
            "mount_aliases": [
                {"alias": "gameworkspace", "mode": "rw"},
                {"alias": "ai", "mode": "rw"},
                {"alias": "drive_c", "mode": "rw"},
            ],
            "hub_summary": [
                {"name": "chrome-devtools", "mode": "catalog", "tool_count": 38, "enabled": True},
                {"name": "playwright", "mode": "catalog", "tool_count": 25, "enabled": True},
                {"name": "context7", "mode": "direct", "tool_count": 2, "enabled": True},
                {"name": "memory", "mode": "direct", "tool_count": 9, "enabled": True},
                {"name": "sequential-thinking", "mode": "direct", "tool_count": 1, "enabled": True},
                {"name": "rpartx3080", "mode": "catalog", "tool_count": 22, "enabled": True},
            ],
            "external_memory_servers": ["memory"],
            "handoff_beacon": {
                "has_handoff": False,
                "recent_activity_count": 200,
                "last_actor": "google-b12b",
                "last_scope": "project:GameWorkSpace",
                "last_age_min": 41,
            },
        }
        instr = mcp_instructions.build_initialize_instructions(fake_rt, live_like_state)  # type: ignore[arg-type]
        self.assertLessEqual(len(instr), 1400, f"Exceeded 1400 chars ({len(instr)}): {instr}")
        for required in (
            "Active mounts:",
            "MCP Hub:",
            "Edit with files_patch",
            "return_images",
            "cleanup_paths",
            "mcp_hub_call(calls=[...])",
            "Power mode:",
            "NEVER run sleep",
            "collab_board(action='resume')",
        ):
            self.assertIn(required, instr, f"Missing {required!r} in instructions: {instr}")

    def test_02_files_patch_and_shell_exec_1rtt_pipeline_return_images_and_cleanup(self) -> None:
        png_bytes = _make_tiny_png_bytes(3, 2)
        png_b64 = base64.b64encode(png_bytes).decode("ascii")

        with tempfile.TemporaryDirectory(prefix="gb_pipe_") as td:
            root = Path(td).resolve()
            app, ws, tok = self._make_app(root, profile="power")
            try:
                async def _run() -> None:
                    # 1. 1-RTT files_patch: create render.py -> inline verify generates _preview.png & _scratch.tmp
                    #    -> attaches _preview.png as MCP ImageContent -> deletes both temp files!
                    render_code = (
                        "import base64\n"
                        "from pathlib import Path\n"
                        f"Path('_preview.png').write_bytes(base64.b64decode({png_b64!r}))\n"
                        "Path('_scratch.tmp').write_text('temp', encoding='utf-8')\n"
                        "print('rendered ok')\n"
                    )
                    py_inv = f'& "{sys.executable}"' if os.name == "nt" else f'"{sys.executable}"'
                    verify_cmd = f"{py_inv} render.py"
                    st, rpc = await _mcp_call(
                        app,
                        tok,
                        "files_patch",
                        {
                            "path": "render.py",
                            "create_if_missing": True,
                            "content": render_code,
                            "verify": verify_cmd,
                            "rollback_on_fail": True,
                            "return_images": ["_preview.png"],
                            "cleanup_paths": ["_preview.png", "_scratch.tmp"],
                        },
                    )
                    self.assertEqual(st, 200, rpc)
                    res = rpc["result"]
                    self.assertFalse(res["isError"], res)
                    content = res["content"]
                    self.assertEqual(len(content), 2)
                    self.assertEqual(content[0]["type"], "text")
                    self.assertEqual(content[1]["type"], "image")
                    self.assertEqual(content[1]["mimeType"], "image/png")
                    self.assertEqual(content[1]["data"], png_b64)

                    parsed = json.loads(content[0]["text"])
                    self.assertTrue(parsed["ok"])
                    self.assertEqual(len(parsed["returned_images"]), 1)
                    self.assertEqual(parsed["returned_images"][0]["width"], 3)
                    self.assertEqual(parsed["returned_images"][0]["height"], 2)
                    self.assertEqual(len(parsed["cleaned_paths"]), 2)
                    self.assertTrue(all(c["ok"] for c in parsed["cleaned_paths"]))
                    self.assertFalse((ws / "_preview.png").exists())
                    self.assertFalse((ws / "_scratch.tmp").exists())

                    # 2. Fail-closed on failed verify: cleanup_paths MUST NOT delete existing files when verify fails!
                    keep_file = ws / "keep_me.txt"
                    keep_file.write_text("important", encoding="utf-8")
                    st_fail, rpc_fail = await _mcp_call(
                        app,
                        tok,
                        "files_patch",
                        {
                            "path": "render.py",
                            "edits": [{"target": "rendered ok", "replacement": "broken"}],
                            "verify": f'{py_inv} -c "import sys; sys.exit(2)"',
                            "rollback_on_fail": True,
                            "cleanup_paths": ["keep_me.txt"],
                        },
                    )
                    self.assertEqual(st_fail, 200, rpc_fail)
                    self.assertTrue(rpc_fail["result"]["isError"])
                    self.assertTrue(keep_file.exists(), "cleanup_paths must not run when primary patch/verify fails")

                    # 3. 1-RTT shell_exec pipeline + directory & path-traversal refusal in cleanup_paths
                    sub_dir = ws / "keep_dir"
                    sub_dir.mkdir()
                    (sub_dir / "nested.txt").write_text("stay", encoding="utf-8")
                    sh_cmd = (
                        f"{py_inv} -c "
                        f'"import base64, pathlib; pathlib.Path(\'_sh.png\').write_bytes(base64.b64decode(\'{png_b64}\'))"'
                    )
                    st_sh, rpc_sh = await _mcp_call(
                        app,
                        tok,
                        "shell_exec",
                        {
                            "command": sh_cmd,
                            "return_images": ["_sh.png"],
                            "cleanup_paths": ["_sh.png", "keep_dir", "../outside.txt"],
                        },
                    )
                    self.assertEqual(st_sh, 200, rpc_sh)
                    res_sh = rpc_sh["result"]
                    self.assertFalse(res_sh["isError"], res_sh)
                    self.assertEqual(len(res_sh["content"]), 2)
                    parsed_sh = json.loads(res_sh["content"][0]["text"])
                    self.assertFalse((ws / "_sh.png").exists())
                    self.assertTrue(sub_dir.exists(), "cleanup_paths must refuse deleting directories")
                    cleaned_map = {c["path"]: c for c in parsed_sh["cleaned_paths"]}
                    self.assertTrue(cleaned_map["_sh.png"]["ok"])
                    self.assertFalse(cleaned_map["keep_dir"]["ok"])
                    self.assertFalse(cleaned_map["../outside.txt"]["ok"])

                    # 4. Pre-validation rejects malformed return_images before running command
                    marker = ws / "should_not_exist.txt"
                    st_bad, rpc_bad = await _mcp_call(
                        app,
                        tok,
                        "shell_exec",
                        {
                            "command": f'{py_inv} -c "import pathlib; pathlib.Path(\'should_not_exist.txt\').write_text(\'x\')"',
                            "return_images": ["a.png", "b.png", "c.png", "d.png", "e.png"],
                        },
                    )
                    self.assertEqual(st_bad, 200, rpc_bad)
                    self.assertTrue(rpc_bad["result"]["isError"])
                    self.assertFalse(marker.exists(), "Malformed pipeline hook must fail before command runs")

                asyncio.run(_run())
            finally:
                _close_ctx(app)

    def test_03_mcp_hub_sequential_batch_calls_security_and_stop_on_error(self) -> None:
        png_b64 = base64.b64encode(_make_tiny_png_bytes(2, 2)).decode("ascii")

        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_hub_batch_") as td:
                root = Path(td).resolve()
                script = root / "batch_mock_srv.py"
                _write_batch_mock_server(script, png_b64)
                hub = mcp_hub.McpHub(home_dir=root / "home", kill_tree_fn=_kill_tree_simple)
                try:
                    await hub.upsert_server_async(
                        "browser",
                        command=sys.executable,
                        args=["-u", str(script)],
                        enabled=True,
                        mode="catalog",
                        read_only=False,
                    )
                    pr = await hub.probe_server("browser")
                    self.assertTrue(pr["ok"], pr)
                    await hub.stop_server("browser")
                    rt_b = hub._get_runtime("browser")
                    self.assertFalse(rt_b.is_running())

                    # 1. Fail-closed pre-validation BEFORE step 0: mutating step at index 1 blocks entire batch
                    #    on mcp_hub_call_ro without executing step 0 or spawning cold child process!
                    self.assertFalse(
                        hub.is_bridged_tool_readonly(
                            "mcp_hub_call",
                            {
                                "server": "browser",
                                "calls": [
                                    {"tool": "nav_ro", "arguments": {"step": "1"}},
                                    {"tool": "mut_click", "arguments": {}},
                                ],
                            },
                        )
                    )
                    self.assertTrue(
                        hub.is_bridged_tool_readonly(
                            "mcp_hub_call",
                            {
                                "server": "browser",
                                "calls": [
                                    {"tool": "nav_ro", "arguments": {"step": "1"}},
                                    {"tool": "shot_ro", "arguments": {}},
                                ],
                            },
                        )
                    )
                    handled_blk, res_blk = await hub.handle_meta_or_bridged_call(
                        "mcp_hub_call_ro",
                        {
                            "server": "browser",
                            "calls": [
                                {"tool": "nav_ro", "arguments": {"step": "should_never_run"}},
                                {"tool": "mut_click", "arguments": {}},
                            ],
                        },
                        read_only=False,
                    )
                    self.assertTrue(handled_blk)
                    assert res_blk is not None
                    self.assertTrue(res_blk["isError"])
                    self.assertIn('"status":403', res_blk["content"][0]["text"])
                    self.assertFalse(rt_b.is_running(), "Blocked batch must fail before step 0 spawns server")

                    # 2. 1-RTT sequential read-only batch coalesces JSON outputs AND preserves ImageContent!
                    handled_ok, res_ok = await hub.handle_meta_or_bridged_call(
                        "mcp_hub_call_ro",
                        {
                            "server": "browser",
                            "calls": [
                                {"tool": "nav_ro", "arguments": {"step": "cover_status"}},
                                {"tool": "shot_ro", "arguments": {}},
                            ],
                        },
                        read_only=False,
                        include_structured_content=True,
                    )
                    self.assertTrue(handled_ok)
                    assert res_ok is not None
                    self.assertFalse(res_ok["isError"], res_ok)
                    self.assertEqual(len(res_ok["content"]), 2)
                    self.assertEqual(res_ok["content"][0]["type"], "text")
                    self.assertEqual(res_ok["content"][1]["type"], "image")
                    self.assertEqual(res_ok["content"][1]["data"], png_b64)
                    summary = json.loads(res_ok["content"][0]["text"])
                    self.assertTrue(summary["ok"])
                    self.assertEqual(summary["count"], 2)
                    self.assertEqual(summary["executed"], 2)
                    self.assertEqual(summary["succeeded"], 2)
                    self.assertEqual(summary["results"][0]["output"], {"visited": "cover_status"})

                    # 3. stop_on_error=True halts early; stop_on_error=False runs remaining steps
                    _, res_stop = await hub.handle_meta_or_bridged_call(
                        "mcp_hub_call",
                        {
                            "server": "browser",
                            "calls": [
                                {"tool": "nav_ro", "arguments": {"step": "a"}},
                                {"tool": "fail_ro", "arguments": {}},
                                {"tool": "nav_ro", "arguments": {"step": "b"}},
                            ],
                            "stop_on_error": True,
                        },
                    )
                    assert res_stop is not None
                    self.assertTrue(res_stop["isError"])
                    sum_stop = json.loads(res_stop["content"][0]["text"])
                    self.assertEqual(sum_stop["executed"], 2)
                    self.assertTrue(sum_stop["stopped_early"])
                    self.assertEqual(sum_stop["failed_index"], 1)

                    _, res_cont = await hub.handle_meta_or_bridged_call(
                        "mcp_hub_call",
                        {
                            "server": "browser",
                            "calls": [
                                {"tool": "nav_ro", "arguments": {"step": "a"}},
                                {"tool": "fail_ro", "arguments": {}},
                                {"tool": "nav_ro", "arguments": {"step": "b"}},
                            ],
                            "stop_on_error": False,
                        },
                    )
                    assert res_cont is not None
                    self.assertTrue(res_cont["isError"])
                    sum_cont = json.loads(res_cont["content"][0]["text"])
                    self.assertEqual(sum_cont["executed"], 3)
                    self.assertEqual(sum_cont["succeeded"], 2)
                    self.assertFalse(sum_cont["stopped_early"])
                finally:
                    await hub.close_all()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
