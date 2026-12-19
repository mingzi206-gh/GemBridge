"""Register, probe, and invoke a remote Streamable HTTP MCP server via GemBridge's McpHub.

Demonstrates how to use `gateway.hub.McpHub` programmatically with:
- strict read-only server registration (`read_only=True`),
- explicit remote URL configuration (defaults to a local loopback endpoint),
- tool allowlist enforcement before invoking any bridged tool, and
- clean async shutdown via `hub.close_all()`.

Example against a public Streamable HTTP MCP server (such as battle.training):
    python3 examples/remote-mcp-hub/bridge_remote_mcp.py \
        --name battle-training \
        --url https://api.battle.training/mcp \
        --tool get_ladder \
        --args '{"theater":"armor"}'
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from gateway.hub import McpHub, is_loopback_url

DEFAULT_SERVER_NAME = os.environ.get("GEMBRIDGE_REMOTE_MCP_NAME", "local-mcp")
DEFAULT_SERVER_URL = os.environ.get("GEMBRIDGE_REMOTE_MCP_URL", "http://127.0.0.1:8787/mcp")
DEFAULT_READ_ONLY_ALLOWLIST: frozenset[str] = frozenset(
    {
        "get_ladder",
        "list_tournaments",
        "list_matches",
        "get_bot",
        "get_match",
        "get_rules",
        "list_theaters",
    }
)


def parse_json_args(raw: str) -> dict[str, Any]:
    """Parse CLI `--args` JSON and require a JSON object."""
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise TypeError("--args must decode to a JSON object")
    return parsed


def build_allowlist(raw_tools: str | None) -> frozenset[str]:
    """Build an explicit tool allowlist from comma-separated names or defaults."""
    if not raw_tools:
        return DEFAULT_READ_ONLY_ALLOWLIST
    names = {item.strip() for item in raw_tools.split(",") if item.strip()}
    if not names:
        raise ValueError("--allow-tools must contain at least one tool name")
    return frozenset(names)


def sanitize_terminal_text(text: str, *, max_chars: int = 1200) -> str:
    """Strip non-printable control characters from untrusted remote tool output."""
    cleaned = "".join(ch if (ch == "\n" or ch == "\t" or ord(ch) >= 32) else " " for ch in text)
    if len(cleaned) > max_chars:
        return cleaned[:max_chars] + "... [truncated]"
    return cleaned


async def run_remote_hub_demo(
    *,
    name: str,
    url: str,
    tool_name: str | None = None,
    tool_args: dict[str, Any] | None = None,
    allowlist: frozenset[str] = DEFAULT_READ_ONLY_ALLOWLIST,
    home_dir: Path | None = None,
    probe_timeout_sec: float = 20.0,
    call_timeout_sec: float = 20.0,
) -> dict[str, Any]:
    """Register a remote HTTP MCP server in read-only mode, probe tools, and optionally call one."""
    if home_dir is None:
        with tempfile.TemporaryDirectory(prefix="gembridge-remote-hub-") as tmp:
            return await run_remote_hub_demo(
                name=name,
                url=url,
                tool_name=tool_name,
                tool_args=tool_args,
                allowlist=allowlist,
                home_dir=Path(tmp),
                probe_timeout_sec=probe_timeout_sec,
                call_timeout_sec=call_timeout_sec,
            )

    hub = McpHub(
        home_dir=home_dir,
        probe_timeout_sec=probe_timeout_sec,
        call_timeout_sec=call_timeout_sec,
    )
    try:
        hub.upsert_server(
            name,
            transport="http",
            url=url,
            allow_private_http=is_loopback_url(url),
            mode="direct",
            read_only=True,
            enabled=True,
        )
        probe = await hub.probe_server(name)
        exposed = hub.list_exposed_tools(read_only=True)
        prefix = f"{name}__"
        discovered_names = sorted(
            raw.removeprefix(prefix)
            for item in exposed
            if isinstance(item, dict)
            for raw in (str(item.get("name", "")),)
            if raw
        )
        summary: dict[str, Any] = {
            "server": name,
            "url": url,
            "read_only": True,
            "probe_ok": bool(probe.get("ok", False)),
            "server_info": probe.get("server_info"),
            "tool_count": int(probe.get("tool_count") or len(discovered_names)),
            "tools": discovered_names,
            "exposed_read_only_count": len(exposed),
        }
        if tool_name:
            if tool_name not in allowlist:
                raise PermissionError(
                    f"Tool {tool_name!r} is not in the configured read-only allowlist: {sorted(allowlist)}"
                )
            if discovered_names and tool_name not in discovered_names:
                raise LookupError(f"Tool {tool_name!r} was not advertised by {url}")
            result = await hub.call_tool(
                tool_name,
                tool_args or {},
                read_only=True,
                server_name=name,
            )
            summary["call"] = {
                "tool": tool_name,
                "is_error": bool(result.get("isError", False)) if isinstance(result, dict) else False,
                "preview": sanitize_terminal_text(json.dumps(result, ensure_ascii=False)),
            }
        return summary
    finally:
        await hub.close_all()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Register and probe a remote Streamable HTTP MCP server through GemBridge McpHub."
    )
    parser.add_argument("--name", default=DEFAULT_SERVER_NAME, help="Hub server name (default: local-mcp)")
    parser.add_argument("--url", default=DEFAULT_SERVER_URL, help="Remote Streamable HTTP MCP endpoint URL")
    parser.add_argument("--tool", default=None, help="Optional allowlisted read-only tool to invoke after probing")
    parser.add_argument("--args", default="{}", help="JSON object of arguments for --tool")
    parser.add_argument(
        "--allow-tools",
        default=None,
        help="Comma-separated allowlist of tools permitted for --tool invocation",
    )
    parser.add_argument("--timeout", type=float, default=20.0, help="Probe and call timeout in seconds")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        tool_args = parse_json_args(args.args)
        allowlist = build_allowlist(args.allow_tools)
        summary = asyncio.run(
            run_remote_hub_demo(
                name=args.name,
                url=args.url,
                tool_name=args.tool,
                tool_args=tool_args,
                allowlist=allowlist,
                probe_timeout_sec=args.timeout,
                call_timeout_sec=args.timeout,
            )
        )
    except (OSError, ValueError, TypeError, PermissionError, LookupError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0 if summary.get("probe_ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
