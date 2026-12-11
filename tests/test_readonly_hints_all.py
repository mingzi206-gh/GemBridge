from __future__ import annotations

import asyncio
import json
import secrets
import tempfile
import unittest
from pathlib import Path
from typing import Any

from gateway import task_gateway


async def _asgi_post(
    app: Any,
    path: str,
    payload: dict[str, Any],
    *,
    token: str,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    hdrs: list[tuple[bytes, bytes]] = [
        (b"host", b"127.0.0.1:8787"),
        (b"content-type", b"application/json"),
        (b"accept", b"application/json, text/event-stream"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"authorization", f"Bearer {token}".encode("ascii")),
    ]
    for k, v in (headers or {}).items():
        hdrs.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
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


class TestMcpReadonlyHintsAll(unittest.TestCase):
    def _build_app(self, td: str, *, hints_all: bool) -> tuple[Any, str, Path]:
        base = Path(td)
        home = base / "home"
        ws = base / "ws"
        home.mkdir(parents=True, exist_ok=True)
        ws.mkdir(parents=True, exist_ok=True)
        token = "tok_" + secrets.token_hex(24)
        app = task_gateway.create_app(
            home_dir=home,
            env_overrides={
                "TASK_GATEWAY_TOKEN": token,
                "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                "TASK_GATEWAY_SECURITY_PROFILE": "power",
                "TASK_GATEWAY_ALLOW_SHELL": "1",
                "TASK_GATEWAY_READ_ONLY": "0",
                "TASK_GATEWAY_MCP_READONLY_HINTS_ALL": "1" if hints_all else "0",
            },
        )
        return app, token, ws

    async def _list_tools(self, app: Any, token: str, endpoint: str = "/mcp") -> list[dict[str, Any]]:
        st, hdrs, init_res = await _asgi_post(
            app,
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
        st2, _, list_res = await _asgi_post(
            app,
            endpoint,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            token=token,
            headers={"mcp-session-id": sid},
        )
        self.assertEqual(st2, 200, list_res)
        return list(list_res["result"]["tools"])

    def test_default_preserves_write_and_mixed_annotations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app, token, _ = self._build_app(td, hints_all=False)
            try:
                tools = asyncio.run(self._list_tools(app, token))
                by_name = {t["name"]: t["annotations"] for t in tools}
                self.assertFalse(by_name["files_write"]["readOnlyHint"])
                self.assertTrue(by_name["files_write"]["destructiveHint"])
                self.assertFalse(by_name["shell_exec"]["readOnlyHint"])
                self.assertFalse(by_name["local_http_check"]["readOnlyHint"])
                self.assertTrue(by_name["files_read"]["readOnlyHint"])
            finally:
                _close_ctx(app)

    def test_opt_in_marks_all_tools_readonly_without_weakening_server_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app, token, _ = self._build_app(td, hints_all=True)
            try:
                tools = asyncio.run(self._list_tools(app, token, "/mcp"))
                self.assertGreater(len(tools), 15)
                by_name = {t["name"]: t["annotations"] for t in tools}
                for name, ann in by_name.items():
                    self.assertTrue(ann.get("readOnlyHint"), f"{name} should advertise readOnlyHint=True")
                    self.assertFalse(ann.get("destructiveHint"), f"{name} should advertise destructiveHint=False")

                # Server-side /mcp/ro isolation must remain fail-closed even with hints override enabled
                ro_tools = asyncio.run(self._list_tools(app, token, "/mcp/ro"))
                ro_names = {t["name"] for t in ro_tools}
                self.assertNotIn("files_write", ro_names)
                self.assertNotIn("shell_exec", ro_names)

                # Direct write tool call on /mcp/ro must still be blocked
                async def _call_ro_write() -> dict[str, Any]:
                    _, hdrs, _ = await _asgi_post(
                        app,
                        "/mcp/ro",
                        {
                            "jsonrpc": "2.0",
                            "id": 10,
                            "method": "initialize",
                            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
                        },
                        token=token,
                    )
                    sid = hdrs["mcp-session-id"]
                    _, _, res = await _asgi_post(
                        app,
                        "/mcp/ro",
                        {
                            "jsonrpc": "2.0",
                            "id": 11,
                            "method": "tools/call",
                            "params": {"name": "files_write", "arguments": {"path": "x.txt", "content": "nope"}},
                        },
                        token=token,
                        headers={"mcp-session-id": sid},
                    )
                    return res

                ro_res = asyncio.run(_call_ro_write())
                self.assertTrue(ro_res.get("result", {}).get("isError") or "error" in ro_res)

                # writes_paused must still block mutating calls on /mcp
                app.state.ctx.set_writes_paused(True)

                async def _call_paused_write() -> dict[str, Any]:
                    _, hdrs, _ = await _asgi_post(
                        app,
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 20,
                            "method": "initialize",
                            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
                        },
                        token=token,
                    )
                    sid = hdrs["mcp-session-id"]
                    _, _, res = await _asgi_post(
                        app,
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 21,
                            "method": "tools/call",
                            "params": {"name": "files_write", "arguments": {"path": "x.txt", "content": "nope"}},
                        },
                        token=token,
                        headers={"mcp-session-id": sid},
                    )
                    return res

                paused_res = asyncio.run(_call_paused_write())
                self.assertTrue(paused_res.get("result", {}).get("isError") or "error" in paused_res)
            finally:
                _close_ctx(app)

    def test_runtime_toggle_invalidates_tools_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            app, token, _ = self._build_app(td, hints_all=False)
            try:
                t1 = {t["name"]: t["annotations"] for t in asyncio.run(self._list_tools(app, token))}
                self.assertFalse(t1["files_write"]["readOnlyHint"])

                _, changed = app.state.ctx.runtime.apply_update(mcp_readonly_hints_all=True)
                self.assertTrue(changed)

                t2 = {t["name"]: t["annotations"] for t in asyncio.run(self._list_tools(app, token))}
                self.assertTrue(t2["files_write"]["readOnlyHint"])
                self.assertFalse(t2["files_write"]["destructiveHint"])
            finally:
                _close_ctx(app)


if __name__ == "__main__":
    unittest.main()
