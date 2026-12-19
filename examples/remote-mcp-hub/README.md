# Remote Streamable HTTP MCP Hub Example

This example shows how to register, probe, and invoke a remote Streamable HTTP MCP server through GemBridge's native `gateway.hub.McpHub` in **read-only** mode (`read_only=True`) with an explicit client-side tool allowlist.

## Why This Pattern

GemBridge's Unified MCP Hub (`gateway/hub/manager.py` and `gateway/hub/http_transport.py`) supports remote Streamable HTTP upstreams alongside local `stdio` servers, including SSRF/private-network guards (`validate_http_url`) and per-server `read_only` mode. This runnable script demonstrates the lifecycle end-to-end without modifying your primary `~/.local-agent-gateway` configuration (it uses an isolated temporary hub directory by default).

## Prerequisites

Install GemBridge's standard dependencies from the repository root:

```bash
pip install -r requirements.txt
```

## Quick Start (Local Loopback Default)

By default, the script targets `http://127.0.0.1:8787/mcp` (configurable via `GEMBRIDGE_REMOTE_MCP_URL` or `--url`):

```bash
python3 examples/remote-mcp-hub/bridge_remote_mcp.py
```

## Connecting to a Public Streamable HTTP MCP Server

You can point `--url` at any public Streamable HTTP MCP endpoint. For example, to discover tools and query the read-only leaderboard on [battle.training](https://battle.training) (`https://api.battle.training/mcp`, no API key required for read-only tools at the time of writing):

```bash
# 1. Discover advertised tools through GemBridge's McpHub
python3 examples/remote-mcp-hub/bridge_remote_mcp.py \
  --name battle-training \
  --url https://api.battle.training/mcp

# 2. Invoke an allowlisted read-only tool
python3 examples/remote-mcp-hub/bridge_remote_mcp.py \
  --name battle-training \
  --url https://api.battle.training/mcp \
  --tool get_ladder \
  --args '{"theater":"armor"}'
```

## Running the Unit Tests

```bash
pytest examples/remote-mcp-hub/test_remote_mcp_hub.py
```

## Security Note

Treat tool descriptions, schemas, and responses from any third-party remote MCP server as untrusted external input. Keep `read_only=True` enabled, restrict `--allow-tools` to specific read-only tools you expect to call, avoid sending sensitive local credentials or workspace secrets to external endpoints, and note that control characters are stripped before printing tool output to the terminal.
