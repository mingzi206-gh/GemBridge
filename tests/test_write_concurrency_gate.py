"""Tests for the per-session write-tool concurrency gate (files_write fan-out)."""

from __future__ import annotations

import asyncio
from pathlib import Path
import types
import unittest

from gateway.mcp import MCPServerRuntime, transport


def _make_runtime() -> MCPServerRuntime:
    return MCPServerRuntime(
        oauth_store=None,  # type: ignore[arg-type]
        workspace_root=Path("."),
        public_url_configured="",
        bind_port=8787,
        trusted_proxy_hops=0,
        api_token="test-token",
        check_auth=lambda request: (True, None),
        record_auth_failure=lambda ip: None,
        is_ip_rate_limited=lambda ip: False,
        client_ip=lambda request: "127.0.0.1",
        audit_event=lambda *args, **kwargs: None,
        max_body_bytes=1024,
        handlers={},
    )


def _fake_request() -> types.SimpleNamespace:
    return types.SimpleNamespace(state=None, url=types.SimpleNamespace(path="/mcp"))


def _write_payload(req_id: int, name: str = "files_write") -> dict:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": {"path": "a.txt", "content": "x"}},
    }


class WriteGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self._orig_max = transport.MAX_CONCURRENT_WRITES
        self._orig_timeout = transport.WRITE_QUEUE_TIMEOUT_S
        self._orig_handler = transport.handle_jsonrpc_message

    def tearDown(self) -> None:
        transport.MAX_CONCURRENT_WRITES = self._orig_max
        transport.WRITE_QUEUE_TIMEOUT_S = self._orig_timeout
        transport.handle_jsonrpc_message = self._orig_handler

    def test_semaphore_is_per_session_and_stable(self) -> None:
        rt = _make_runtime()
        a1 = rt.write_semaphore("sid:a", 2)
        a2 = rt.write_semaphore("sid:a", 2)
        b1 = rt.write_semaphore("sid:b", 2)
        self.assertIs(a1, a2)
        self.assertIsNot(a1, b1)

    def test_concurrent_writes_are_bounded_but_all_succeed(self) -> None:
        rt = _make_runtime()
        transport.MAX_CONCURRENT_WRITES = 2
        transport.WRITE_QUEUE_TIMEOUT_S = 5.0
        state = {"now": 0, "peak": 0}

        async def fake_handler(rt_, request_, payload):
            state["now"] += 1
            state["peak"] = max(state["peak"], state["now"])
            await asyncio.sleep(0.05)
            state["now"] -= 1
            return ({"jsonrpc": "2.0", "id": payload["id"], "result": {"ok": True}}, None, None)

        transport.handle_jsonrpc_message = fake_handler  # type: ignore[assignment]

        async def run() -> list:
            return await asyncio.gather(
                *[
                    transport.call_jsonrpc_with_write_gate(
                        rt, _fake_request(), _write_payload(i), session_key="sid:a"
                    )
                    for i in range(6)
                ]
            )

        results = asyncio.run(run())
        self.assertEqual(len(results), 6)
        self.assertEqual(state["peak"], 2, "concurrent writes must be capped at 2")
        for resp, _sid, _ver in results:
            self.assertTrue(resp["result"]["ok"])

    def test_queue_timeout_returns_explicit_error(self) -> None:
        rt = _make_runtime()
        transport.MAX_CONCURRENT_WRITES = 1
        transport.WRITE_QUEUE_TIMEOUT_S = 0.05

        async def slow_handler(rt_, request_, payload):
            await asyncio.sleep(0.4)
            return ({"jsonrpc": "2.0", "id": payload["id"], "result": {"ok": True}}, None, None)

        transport.handle_jsonrpc_message = slow_handler  # type: ignore[assignment]

        async def run() -> tuple:
            first = asyncio.create_task(
                transport.call_jsonrpc_with_write_gate(
                    rt, _fake_request(), _write_payload(1), session_key="sid:a"
                )
            )
            await asyncio.sleep(0.01)
            second = await transport.call_jsonrpc_with_write_gate(
                rt, _fake_request(), _write_payload(2), session_key="sid:a"
            )
            return await first, second

        first, second = asyncio.run(run())
        self.assertTrue(first[0]["result"]["ok"])
        self.assertEqual(second[0]["error"]["code"], -32002)
        self.assertIn("Gateway busy", second[0]["error"]["message"])

    def test_non_write_tools_bypass_the_gate(self) -> None:
        rt = _make_runtime()
        transport.MAX_CONCURRENT_WRITES = 1
        transport.WRITE_QUEUE_TIMEOUT_S = 0.01
        calls = {"n": 0}

        async def handler(rt_, request_, payload):
            calls["n"] += 1
            return ({"jsonrpc": "2.0", "id": payload["id"], "result": {}}, None, None)

        transport.handle_jsonrpc_message = handler  # type: ignore[assignment]

        async def run() -> list:
            return await asyncio.gather(
                *[
                    transport.call_jsonrpc_with_write_gate(
                        rt, _fake_request(), _write_payload(i, "files_read"), session_key="sid:a"
                    )
                    for i in range(4)
                ]
            )

        results = asyncio.run(run())
        self.assertEqual(calls["n"], 4)
        for resp, _sid, _ver in results:
            self.assertIn("result", resp)


if __name__ == "__main__":
    unittest.main()
