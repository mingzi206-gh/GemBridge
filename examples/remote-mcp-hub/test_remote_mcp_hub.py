"""Unit tests for examples/remote-mcp-hub/bridge_remote_mcp.py."""

from __future__ import annotations

import asyncio
import importlib.util
from pathlib import Path
from typing import Any

import pytest

SCRIPT_PATH = Path(__file__).resolve().parent / "bridge_remote_mcp.py"
SPEC = importlib.util.spec_from_file_location("bridge_remote_mcp", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def test_parse_json_args_accepts_object_and_rejects_non_object() -> None:
    assert MOD.parse_json_args('{"theater":"armor"}') == {"theater": "armor"}
    with pytest.raises(TypeError, match="JSON object"):
        MOD.parse_json_args("[1, 2, 3]")


def test_sanitize_terminal_text_strips_control_chars_and_truncates() -> None:
    dirty = "ok\x1b[31mred\x07" + ("a" * 30)
    cleaned = MOD.sanitize_terminal_text(dirty, max_chars=20)
    assert "\x1b" not in cleaned
    assert "\x07" not in cleaned
    assert cleaned.endswith("... [truncated]")


def test_run_remote_hub_demo_enforces_allowlist_and_closes_hub(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    events: list[str] = []

    class FakeHub:
        def __init__(self, **kwargs: Any) -> None:
            events.append("init")

        def upsert_server(self, name: str, **kwargs: Any) -> dict[str, Any]:
            assert kwargs["transport"] == "http"
            assert kwargs["read_only"] is True
            events.append(f"upsert:{name}")
            return {"name": name}

        async def probe_server(self, name: str) -> dict[str, Any]:
            events.append(f"probe:{name}")
            return {"ok": True, "tool_count": 2, "server_info": {"name": "demo", "version": "1.0"}}

        def list_exposed_tools(self, *, read_only: bool = False) -> list[dict[str, Any]]:
            assert read_only is True
            return [{"name": "demo__get_ladder"}, {"name": "demo__submit_bot"}]

        async def call_tool(
            self,
            tool_name: str,
            arguments: dict[str, Any] | None = None,
            *,
            read_only: bool = False,
            server_name: str | None = None,
        ) -> dict[str, Any]:
            assert read_only is True
            assert server_name == "demo"
            events.append(f"call:{tool_name}")
            return {"isError": False, "content": [{"type": "text", "text": "ok"}]}

        async def close_all(self) -> None:
            events.append("close")

    monkeypatch.setattr(MOD, "McpHub", FakeHub)

    with pytest.raises(PermissionError, match="allowlist"):
        asyncio.run(
            MOD.run_remote_hub_demo(
                name="demo",
                url="https://example.com/mcp",
                tool_name="submit_bot",
                home_dir=tmp_path,
            )
        )
    assert events[-1] == "close"

    events.clear()
    out = asyncio.run(
        MOD.run_remote_hub_demo(
            name="demo",
            url="https://example.com/mcp",
            tool_name="get_ladder",
            tool_args={"theater": "armor"},
            home_dir=tmp_path,
        )
    )
    assert out["probe_ok"] is True
    assert out["tool_count"] == 2
    assert out["call"]["tool"] == "get_ladder"
    assert events == ["init", "upsert:demo", "probe:demo", "call:get_ladder", "close"]
