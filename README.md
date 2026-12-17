# GemBridge

[![PyPI](https://img.shields.io/pypi/v/gembridge)](https://pypi.org/project/gembridge/)
[![CI](https://github.com/mingzi206-gh/GemBridge/actions/workflows/ci.yml/badge.svg)](https://github.com/mingzi206-gh/GemBridge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mingzi206-gh/GemBridge)](https://github.com/mingzi206-gh/GemBridge/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/mingzi206-gh/GemBridge/blob/main/LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776ab.svg)](https://github.com/mingzi206-gh/GemBridge/blob/main/pyproject.toml)

**English** | [简体中文](https://github.com/mingzi206-gh/GemBridge/blob/main/README_zh.md) | [繁體中文](https://github.com/mingzi206-gh/GemBridge/blob/main/README_zh-TW.md) | [日本語](https://github.com/mingzi206-gh/GemBridge/blob/main/README_ja.md) | [Español](https://github.com/mingzi206-gh/GemBridge/blob/main/README_es.md) | [한국어](https://github.com/mingzi206-gh/GemBridge/blob/main/README_ko.md) | [Security Policy](https://github.com/mingzi206-gh/GemBridge/blob/main/SECURITY.md) | [Changelog](https://github.com/mingzi206-gh/GemBridge/blob/main/CHANGELOG.md)

GemBridge lets cloud AI web clients like **Gemini Web**, **Claude Web**, and **Meta Muse** read, edit, and test your local repositories safely over HTTPS, even without a desktop app. It runs on Python 3.11+ with two core dependencies, automatic file snapshots with 1-click rollback, and a local control console at `http://127.0.0.1:8787/ui`.

![GemBridge Demo: 6-language /ui, 2-min OAuth pairing code, live permission hot-switch, unified Local + Remote HTTP MCP Hub, and snapshot diff rollback](https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/demo.gif)

## Quickstart

Requires Python 3.11+ and an HTTPS endpoint for cloud clients ([cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) for an instant free URL, [Tailscale Funnel](https://tailscale.com/) for a permanent URL, or your own reverse proxy via `--public-url`).

```bash
uvx gembridge up
```

First run opens the loopback `/ui` Setup Wizard in your browser automatically to pick a workspace and security profile (pass `--no-open` to skip; see [CLI Reference](https://github.com/mingzi206-gh/GemBridge/blob/main/docs/CLI-REFERENCE.md) for all flags).

Need read-only audit mode? Run `uvx gembridge up --workspace /path/to/code --read-only`. For daily use or OS background services, install persistently with `pip install gembridge` (optional `pip install "gembridge[office]"` for `.xlsx`/`.docx`/`.pdf`).

### Connect in 3 steps

1. **Copy your HTTPS MCP URL**: Grab the `/mcp` URL (or `/mcp/ro` for read-only) from `http://127.0.0.1:8787/ui` or terminal output and add it as a Custom MCP server in **Gemini Web**, **Claude Web**, **Meta Muse**, or your IDE.
2. **Authorize with a 2-minute pairing code**: Click **Generate 2m Pairing Code** in `/ui` (or run `gembridge pair`) and paste the one-time `XXXX-XXXX` code on the consent screen so your master token stays private.
3. **Open a new chat and mention `@Gembridge`**: Cloud web connectors do not auto-attach to existing chats or plain prompts. Open a **new chat** and type **`@Gembridge`** (matching your connector name), e.g. `@Gembridge inspect my local workspace`.

> **Gemini Web popup tip**: Open [`https://gemini.google.com/customize/connectors`](https://gemini.google.com/customize/connectors) -> select your connector -> **Available actions** -> change **Read only** to **Always allow** (or use **Task** mode for multi-step runs; full tips in [Gemini Web Guide](https://github.com/mingzi206-gh/GemBridge/blob/main/docs/GEMINI-WEB-GUIDE.md)).

## Why GemBridge

- **Native Remote MCP (`/mcp`)**: Streamable HTTP for Gemini Web MCP, Claude Web, and Meta Muse via Tailscale Funnel, `cloudflared`, or custom HTTPS proxies.
- **OAuth 2.1 + Pairing Codes**: 2-min one-time pairing codes, PKCE, and RFC 7591 confidential DCR keep your master token off browser forms.
- **Loopback-Only Console (`/ui`)**: Local control panel returns `404` on any proxy request, with opt-in token-gated `--ui-lan` mode for headless Linux.
- **Profiles & Snapshots**: Live-switch `power`, `standard`, and `readonly` profiles or `/mcp/ro`, backed by pre-mutation snapshots, diff rollback, and secret redaction.
- **Unified MCP Hub**: Aggregate local `stdio` servers and remote HTTP MCPs (plus multi-device federation) with `direct`/`catalog` routing and SWR tool refresh.
- **Gemini Web Extras**: Built-in vision/OS OCR fallback for stripped `ImageContent`, ambient rules/skills loading, persistent SQLite memory, and multi-client collaboration board.

## Permission profiles

Switch profiles live in `/ui` without restarting (core ships 2 dependencies: `starlette` and `uvicorn`; optional `[office]` adds 2 tools in `power`/`standard`, 1 in `readonly`):

| Profile | Native tools | Capabilities |
| :--- | :--- | :--- |
| `power` *(default)* | 24 | Full workspace edits, batch search, snapshots/rollback, memory & collab board, `shell_exec`, persistent processes, guarded `git push` |
| `standard` | 22 | Workspace edits, snapshots/rollback, memory & collab board, and 10 allowlisted dev runners (`git`, `rg`, `pytest`, etc.), no arbitrary shell |
| `readonly` | 15 | Listing, search, outlines, file/image reads, read-only memory/collab, `workspace_spec`, and read-only `git`/loopback probes (`/mcp/ro`) |

> [!WARNING]
> **Security & Provider Policy**: Connecting Gemini or any cloud client to GemBridge does not change provider terms, quotas, or abuse protections; respect limit/`429` signals and never rotate accounts or API keys to combine allowances.
> Start with least privilege (`/mcp/ro` or `gembridge pair --read-only`), treat your master token as local shell access (never commit `gateway.env`), and use **Pause writes** (`423 Locked`) or `gembridge rotate-token` if exposed.
> Guardrails protect against accidental drift and are not a multi-tenant VM; read [`SECURITY.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/SECURITY.md) and [`docs/PROVIDER-POLICY.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/docs/PROVIDER-POLICY.md) before running scheduled, unattended, or multi-client workloads.

<details>
<summary><strong>IDE & CLI client config snippets (Claude Code, Cursor, VS Code, Gemini CLI)</strong></summary>

Replace `https://YOUR-HOST/mcp` with your tunnel or tailnet URL (or `/mcp/ro` for read-only). OAuth 2.1 clients can omit `headers` and sign in with `gembridge pair`. For **Gemini macOS Local MCP**, see [`examples/gemini-macos/README.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/examples/gemini-macos/README.md).

**Claude Code** (`.mcp.json`, or run `claude mcp add --transport http gembridge https://YOUR-HOST/mcp`):

```json
{
  "mcpServers": {
    "gembridge": { "type": "http", "url": "https://YOUR-HOST/mcp", "headers": { "Authorization": "Bearer ${TASK_GATEWAY_TOKEN}" } }
  }
}
```

**Cursor** (`.cursor/mcp.json`):

```json
{
  "mcpServers": {
    "gembridge": { "url": "https://YOUR-HOST/mcp", "headers": { "Authorization": "Bearer ${env:TASK_GATEWAY_TOKEN}" } }
  }
}
```

**VS Code / Copilot** (`.vscode/mcp.json`, OAuth 2.1 automatic):

```json
{
  "servers": {
    "gembridge": { "type": "http", "url": "https://YOUR-HOST/mcp" }
  }
}
```

**Gemini CLI** (`.gemini/settings.json`, Streamable HTTP via `httpUrl`):

```json
{
  "mcpServers": {
    "gembridge": { "httpUrl": "https://YOUR-HOST/mcp", "headers": { "Authorization": "Bearer $TASK_GATEWAY_TOKEN" }, "trust": true }
  }
}
```

Client-side auto-approval: Claude Code `permissions.allow: ["mcp__gembridge__*"]`, Cursor Auto-Run / MCP allowlist, VS Code `chat.tools.autoApprove`, Gemini CLI `"trust": true`.

</details>

## Documentation

- [`docs/CLI-REFERENCE.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/docs/CLI-REFERENCE.md): All 10 CLI subcommands, `--no-open`, `--public-url`, `[office]` extra, OS background services, and verification commands.
- [`docs/CONFIGURATION.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/docs/CONFIGURATION.md): Full `gateway.env` reference, opt-in flags, ambient project rules/trust gate/`@skill:` mounts, and vision/OCR fallback settings.
- [`docs/GEMINI-WEB-GUIDE.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/docs/GEMINI-WEB-GUIDE.md): `@Gembridge` activation, 2-step popup guide, Chat vs Task mode, `ImageContent` fallbacks, and legacy `local-architect` skill notes.
- [`docs/ARCHITECTURE.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/docs/ARCHITECTURE.md): System diagram, endpoint/trust boundaries, quota/speed engineering, and internal module map (see also [`CONTRIBUTING.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/CONTRIBUTING.md)).
- [`docs/PROVIDER-POLICY.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/docs/PROVIDER-POLICY.md): Cloud provider terms, safe-use rules, concurrency limits, and account protection guidance.
- [`docs/MULTI-DEVICE-FEDERATION.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/docs/MULTI-DEVICE-FEDERATION.md): Mount another machine's GemBridge `/mcp` or `/mcp/ro` over Tailscale or LAN via MCP Hub.
- [`docs/CACHED-TOOLS-REFRESH.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/docs/CACHED-TOOLS-REFRESH.md): Zero-config SWR tool-cache refresh guarantees for bridged MCP Hub servers.
- [`docs/custom-reverse-proxy.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/docs/custom-reverse-proxy.md): Hardened Caddy, Nginx, and frp templates for custom domains (`--public-url`).
- [`docs/tailscale-only.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/docs/tailscale-only.md): Private tailnet-only access via `tailscale serve` and headless Linux `/ui` options.

## Gemini Web disconnecting mid-chat

In long **Gemini Web** conversations, Gemini periodically compacts earlier chat history to stay within its context window. If you send one or more plain text messages without `@Gembridge` (or without tool calls) after compaction, Gemini Web may drop the GemBridge connector from that chat. Once that happens, typing `@Gembridge` again in the same thread will not reconnect it—Gemini Web stops sending requests to your local GemBridge server entirely, even though GemBridge and your tunnel are still running normally.

**Workarounds:**

- **Start a new chat** and mention `@Gembridge` to reconnect immediately (paste the relevant file path or a brief summary if you are continuing a task).
- **Keep `@Gembridge` active after compaction:** Avoid back-to-back plain text turns without `@Gembridge` in a compacted chat if you still plan to run workspace actions.
- **Keep long workflows scoped:** Split large multi-step sessions into focused chats so you hit context compaction less often.

## Diagnostics & License

Run `gembridge doctor` (or `gembridge doctor --live`) to verify local health, file ACLs, workspace guardrails, and tunnel status. Licensed under [MIT](https://github.com/mingzi206-gh/GemBridge/blob/main/LICENSE).

---

*GemBridge is an independent open-source project and is not affiliated with, sponsored by, or endorsed by Google, Anthropic, Meta, or any AI provider.*
