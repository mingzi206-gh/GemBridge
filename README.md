# GemBridge

[![PyPI](https://img.shields.io/pypi/v/gembridge)](https://pypi.org/project/gembridge/)
[![CI](https://github.com/mingzi206-gh/GemBridge/actions/workflows/ci.yml/badge.svg)](https://github.com/mingzi206-gh/GemBridge/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mingzi206-gh/GemBridge)](https://github.com/mingzi206-gh/GemBridge/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/mingzi206-gh/GemBridge/blob/main/LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776ab.svg)](https://github.com/mingzi206-gh/GemBridge/blob/main/pyproject.toml)

**English** | [简体中文](https://github.com/mingzi206-gh/GemBridge/blob/main/README_zh.md) | [Security Policy](https://github.com/mingzi206-gh/GemBridge/blob/main/SECURITY.md) | [Changelog](https://github.com/mingzi206-gh/GemBridge/blob/main/CHANGELOG.md)

GemBridge is a local MCP server (`/mcp`, OAuth 2.1 + Bearer) and async task gateway (`/v1/*`, `/jobs`) that lets cloud AI web clients like **Gemini Web**, **Claude Web**, and **Meta Muse** work directly on your local repositories over HTTPS.

Even when a cloud client has no native Windows/desktop app and runs inside an isolated cloud VM that cannot reach `localhost`, GemBridge bridges it straight to your local project files, test runners, and existing local `stdio` MCP servers with automatic pre-mutation snapshots and 1-click rollback.

It requires no custom domain, runs with two Python dependencies (`starlette`, `uvicorn`), and includes a loopback-only desktop console for managing workspaces, permissions, checkpoints, one-time pairing codes, and local `stdio` MCP servers.

![GemBridge 20s Demo: uvx launch, live mode switch, MCP Hub, automatic checkpoint diff and rollback](https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/demo.gif)

## What it does

- **Native Remote MCP (`/mcp`)**: Streamable HTTP (`2025-11-25`, including `notifications/progress` SSE keepalive streaming when `progressToken` is supplied) with built-in OAuth 2.1 (PKCE S256, Dynamic Client Registration, 2-minute one-time pairing codes, refresh token family revocation) and Bearer auth.
- **Built for Cloud-Web Speed & Quota Efficiency**: Losslessly slimmed native MCP schemas (~45% smaller in Power mode, up to ~61% with the 1-click **Solo Lite** optional-toolset preset in `/ui` + persistent `t`/`kt`/`Mt` token telemetry), zero-dependency symbol slicing (`files_read(symbol="...")` / `files_read_batch`), atomic edit + inline verify + optional auto-rollback (`files_patch(..., verify="pytest ...", rollback_on_fail=true)` with `.venv` auto-detection and `sha256` concurrent-edit guard), framework-aware test/build/shell log compaction (`compact=true`, plus opt-in `> 8 KB` auto-compact strictly post-redaction while keeping `files_read`/`files_patch` 100% lossless), batched search/glob/outline (`files_search_batch`, up to 8 concurrent queries per turn), cached `tools/list`, 1-shot session orientation (`workspace_spec`), event-driven smart waits, and pure-sleep fast-fail guardrails.
- **Persistent Local Memory & Multi-Client Coordination**: Zero-dependency SQLite WAL + FTS5 shared memory (`memory_manage`, 3-layer progressive disclosure, human-pinned rules, automatic conflict detection & 1-click yield if you already run an external memory MCP like `magpie-memory` or `mem0`), plus a multi-client / multi-agent coordination board (`collab_board`, including an optional structured blocker inbox `action="blockers"` and verification gate), advisory file leases, OAuth client aliases, and a silent Auto Flight Recorder (`activity_trail`) for 1-turn handoffs across web clients, CLIs, and IDEs.
- **Local Control Center (`/ui`)**: Loopback-only web console (`http://127.0.0.1:8787/ui`, returns `404` on any proxied request) to change folders, switch permission profiles live, manage OAuth grant aliases and 2-minute pairing codes, post human overseer directives, inspect background processes, and roll back file edits.
- **Local MCP Hub with 40s Auto-Async Promotion**: Imports existing local `stdio` MCP servers from Claude Desktop, Claude Code, Cursor, Antigravity, Gemini CLI, VS Code, Windsurf, and Codex CLI, supports MCP `roots/list`, curated 1-click presets, `direct`/`catalog` routing, and automatically promotes slow bridged calls (>40s) into background `hub_*` jobs polled via `job_status` without hitting cloud 60s HTTP timeouts.
- **Automatic Snapshots & Guardrails**: Saves pre-mutation file snapshots with diff/rollback, keeps `.env`, `.ssh`, private keys, OS core directories, protected local control ports (CDP/proxy/GUI), and `~/.local-agent-gateway` isolated, and redacts secrets and `Set-Cookie`/`Authorization` headers from tool output.

## Quickstart

Requires Python 3.11+ and an HTTPS tunnel when connecting cloud clients ([Tailscale Funnel](https://tailscale.com/) for a permanent `*.ts.net` URL, or [cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) for an instant no-account `*.trycloudflare.com` URL). `git` and `ripgrep` (`rg`) are optional; text search falls back to Python when `rg` is not installed.

### Run directly

```bash
# Run without installing (recommended for quick start)
uvx gembridge up --workspace /path/to/your/code

# Optional: include hardened .xlsx / .docx / .pdf support (office_read & office_write)
uvx "gembridge[office]" up --workspace /path/to/your/code

# Or install persistently via pip / uv tool (recommended for daily use & OS services)
pip install gembridge                 # core (2 deps: starlette + uvicorn)
pip install "gembridge[office]"       # optional: adds openpyxl, python-docx, pypdf
gembridge up                                            # opens loopback /ui setup on first run
gembridge up --workspace /path/to/your/code             # Power mode (default, 24 tools; 26 with [office])
gembridge up --workspace /path/to/your/code --standard  # Standard mode (22 allowlisted tools, no shell)
gembridge up --workspace /path/to/your/code --read-only # Read-only mode (15 read-only tools)
```

`gembridge up` initializes `~/.local-agent-gateway` on first launch, generates a 64-hex `TASK_GATEWAY_TOKEN` with owner-only ACLs, starts the local gateway plus HTTPS tunnel (`--tunnel auto` prefers Tailscale Funnel over `cloudflared`), hot-syncs the live tunnel URL to `/ui` (without polluting `gateway.env` with ephemeral `trycloudflare.com` URLs), and prints both your `/mcp` URL and `http://127.0.0.1:8787/ui`.

To run the latest commit directly from GitHub before a PyPI release, use `uvx --from git+https://github.com/mingzi206-gh/GemBridge.git gembridge up --workspace /path/to/your/code`.

### CLI command reference

Run `gembridge --version` (`-V`) to inspect the installed version, or use any of these subcommands:

| Command | Purpose |
| :--- | :--- |
| `gembridge up` | Initialize if needed, start the gateway and HTTPS tunnel (`--workspace`, `--port`, `--tunnel`, `--standard`, `--read-only`, `--open`) |
| `gembridge stop` | Stop a running GemBridge process tree cleanly |
| `gembridge restart` | Restart the managed GemBridge gateway |
| `gembridge status` | Check supervisor PID, local `/health` status, and recent stderr logs |
| `gembridge ui` | Open the loopback Local Control Center (`http://127.0.0.1:<port>/ui`) in your browser |
| `gembridge pair` | Generate a 2-minute single-use `XXXX-XXXX` OAuth pairing code (`--json`) |
| `gembridge token` | Copy `TASK_GATEWAY_TOKEN` to the local clipboard without printing it |
| `gembridge rotate-token` | Atomically generate a fresh 64-hex `TASK_GATEWAY_TOKEN` with owner-only ACLs |
| `gembridge doctor` | Run built-in local health, ACL, workspace, tunnel, and DB checks (`--json`, `--live`) |
| `gembridge service` | Manage OS background services: `install`, `uninstall`, `status`, or `render` (Windows Task Scheduler, Linux `systemd --user`, macOS `launchd`; install requires `pip install` or `uv tool install`, not an ephemeral `uvx` cache) |

### Or ask your coding agent

Paste this repository URL into Antigravity, Claude Code, Codex, or Cursor and ask it to install and verify `GemBridge`. The included [`AGENTS.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/AGENTS.md) contract requires the agent to ask which workspace folder and security profile you want before configuring anything.

## Connecting clients

For the **Gemini macOS app** with a **Local MCP** connector, follow the [local setup and read-only test](examples/gemini-macos/). The app starts a small adapter that connects to GemBridge on the same Mac over loopback. For remote clients, use the HTTPS instructions below.

1. Copy the HTTPS `/mcp` URL from the terminal output or from `http://127.0.0.1:8787/ui` (for example `https://<your-host>.ts.net/mcp`).
2. Add it as a Custom MCP server in **Gemini Web**, **Claude Web**, **Meta Muse** (gives Muse Web full local Windows/macOS/Linux workspace + local `stdio` MCP access without a native desktop app), **Cursor**, **Claude Code**, **Antigravity**, or **VS Code**.
3. For **OAuth 2.1 web clients**, generate a **2-minute one-time pairing code** via `gembridge pair` or click **Generate 2m Pairing Code** in `/ui`, then paste that `XXXX-XXXX` code into the local authorization page (so your master `TASK_GATEWAY_TOKEN` never touches a browser form). Pasting the master token directly also remains supported.
4. For **Bearer clients**, pass `Authorization: Bearer <TASK_GATEWAY_TOKEN>` (use `gembridge token` to copy privately to clipboard).

> [!IMPORTANT]
> **Gemini Web activation step (common pitfall)**: Seeing `Live schema N / N tools` in Gemini Developer Mode means OAuth and `/mcp` are already connected, **but Gemini Web does not automatically attach custom MCP connectors to existing chats or plain prompts**. Open a **new chat** and explicitly invoke **`@Gembridge`** (matching the connector name you configured) in the prompt box, or enable the connector in a Gem, e.g.:
> `@Gembridge call workspace_spec and files_list to inspect my local workspace`
> Check Developer Mode's **Event log** tab and `http://127.0.0.1:8787/ui` activity logs to confirm tool calls reach your machine. If reads work while writes fail, verify in `/ui` that your profile is **Power** or **Standard** (not **Read-Only**) and **Pause writes** is OFF.

**Plain-HTTP Gemini Scheduled Tasks (`local-architect` skill)**: Generating `~/.local-agent-gateway/generated/local-architect-skill.md` is a **source-checkout** workflow via `python init.py --workspace /path/to/your/code` (PyPI wheel `gembridge up` does not write `generated/local-architect-skill.md`; you can also copy [`templates/local-architect-skill.tmpl.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/templates/local-architect-skill.tmpl.md) directly). Import it as a skill named `local-architect` and provide your token privately in chat (never inside the skill body).

## Permission profiles & scope

Switch profiles live in `/ui` or via `TASK_GATEWAY_SECURITY_PROFILE` in `gateway.env` without restarting:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/console-overview-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/console-overview-light.png">
  <img alt="GemBridge Local Control Center" src="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/console-overview-light.png">
</picture>

| Profile | Native MCP tools | Capabilities |
| :--- | :--- | :--- |
| `power` *(default)* | 24 | Full workspace edits, `files_search_batch`, `checkpoints_manage`, `memory_manage`, `collab_board`, `shell_exec`, persistent dev servers (`proc_manage`), guarded `git push` |
| `standard` | 22 | Workspace edits, `files_search_batch`, `checkpoints_manage`, `memory_manage`, `collab_board`, and 10 allowlisted runners (`git`, `rg`, `pytest`, `python_check`, `npm_test`, `bun_test`, `go_test`, `cargo_check`, `session_sync`, `wt`), no arbitrary shell |
| `readonly` | 15 | Listing, globbing, search, batch search, outlines, file/image reads, read-only `memory_manage`/`collab_board`, `workspace_spec`, and read-only `git` / loopback `GET` probes only |

- **Extra folders (`@mount`)**: Add additional directories visually in `/ui` or via `TASK_GATEWAY_EXTRA_ROOTS=docs:ro=/path/to/docs;libs:rw=/path/to/libs`, accessible as `@docs/...` and `@libs/...` with per-mount read-only or read-write controls.
- **Whole-drive access (opt-in, default OFF)**: Disabled by default to prevent accidental full-disk scans. Toggle `TASK_GATEWAY_ALLOW_BROAD_ROOTS` on in `/ui` if you want to mount local drives or select a drive root; the control directory, credential files, and OS core folders (`C:\Windows`, `Program Files`, `/proc`, `/sys`, `/dev`, `/etc`, `/usr`, `/System`, `/Library`) remain isolated.
- **Local Desktop Handoff (opt-in, default OFF)**: Disabled by default (`TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=0`). When explicitly enabled in `/ui` or `gateway.env`, exposes 1 additional tool (`desktop_handoff`, in `power`/`standard` only) for opening safe `http(s)` URLs, opening non-executable workspace files in the default viewer, rate-limited notifications, and clipboard writes. Redacted `clipboard_read` (16 KiB cap) requires a separate opt-in flag (`TASK_GATEWAY_ALLOW_CLIPBOARD_READ=1`).
- **Optional `[office]` pack (`office_read` / `office_write`)**: Install `gembridge[office]` to read/write `.xlsx` and `.docx` and read `.pdf` with streaming zip-bomb caps, OOXML `.rels` / `[Content_Types].xml` inspection (preserving benign `http`/`https`/`mailto` links), Excel formula/DDE guards, and binary checkpoints. Adds 2 tools in `power`/`standard` (1 read-only tool in `readonly`) while keeping core strictly 2 dependencies.
- **Local `gateway.env` power tuning**: Optionally configure local-only, append-only `TASK_GATEWAY_EXTRA_PATH` (appended strictly *after* `ctx.bin_dir` and OS system `PATH`, validated against workspace/`@mount`/home/temp/world-writable directories) for user-space CLIs in `shell_exec` and `job_submit(tool="shell")`, plus hard-clamped `TASK_GATEWAY_MAX_READ_LINES` (`100..2000`, default `800`) and `TASK_GATEWAY_MAX_OUTPUT_CHARS` (`4000..80000`, default `32000`).
- **Emergency pause**: Flip **Pause writes** in `/ui` to reject all remote mutations with `423 Locked` immediately.

## Local MCP Hub

GemBridge can aggregate your existing local `stdio` MCP servers behind the same `/mcp` endpoint. Click **Scan local MCPs** in `/ui` to discover servers from installed editors (including Windsurf and Codex CLI), or add curated **1-click presets** (`chrome-devtools` with automatic `127.0.0.1:9222` CDP detection, `playwright`, `context7`, `memory`, `sequential-thinking`). Keep small frequent servers in `Direct` mode and route large toolkits into `Catalog` mode (`mcp_hub_search` + `mcp_hub_call`) with 48 KB output caps.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/console-hub-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/console-hub-light.png">
  <img alt="GemBridge Local MCP Hub" src="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/console-hub-light.png">
</picture>

### Gemini Web multimodal image note & built-in vision fallback

`files_read_image` and bridged MCP Hub screenshot tools (such as `chrome-devtools` and `playwright`) return standard MCP `ImageContent` blocks, which work natively in Claude Web, Cursor, Claude Code, and Antigravity.

**Gemini Web (`gemini.google.com`) currently strips non-text `ImageContent` blocks from custom MCP tool results before passing them to the model.** GemBridge keeps standard `ImageContent` intact (so it works automatically once Google enables image forwarding) and gives you four practical options right now — all with zero extra Python dependencies:

1. **Built-in zero-dependency vision fallback (recommended for automated UI vision)**: Default **OFF** (`TASK_GATEWAY_VISION_PROVIDER=off`, zero outbound calls). Open `http://127.0.0.1:8787/ui` -> **Workspace** -> **Image vision fallback** -> **Configure...** (or set `TASK_GATEWAY_VISION_*` in `gateway.env`) to attach either a local **Ollama / LM Studio** vision model (`openai` compatible) or **Gemini REST API** (`gemini-2.5-flash`); the **AI/ML API** quick template fills the same `openai` compatible backend with `https://api.aimlapi.com/v1` and `openai/gpt-4o-mini`. Once enabled, `files_read_image` automatically appends a structured `vision_description` (and supports custom `question=...`) inside the text block so Gemini Web can inspect UI layouts, shapes, colors, and text directly; API keys stay strictly in local `gateway.env` and are redacted from all logs/outputs.
2. **Built-in zero-API-key offline OS OCR**: Pass `ocr=true` to `files_read_image` (or set vision backend to **Built-in OS offline OCR** in `/ui`) to extract visible text locally using `Windows.Media.Ocr` (Windows 10/11), Apple `Vision` (macOS), or `tesseract` (Linux) with no API key and no outbound network traffic.
3. **Interactive debugging (zero setup)**: Paste or drag local screenshots directly into the Gemini Web chat input (native multimodal attachment), while letting GemBridge handle repository search, edits, and tests.
4. **External vision MCP via Local MCP Hub**: Alternatively attach a standalone vision bridge such as [`mcp-vision-bridge`](https://github.com/KuaaMU/mcp-vision-bridge) in `/ui` -> **MCP Hub** -> **+ Add manually** -> **Paste JSON / JSONC** (`VISION_NO_SYNC: "1"`).

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/architecture.svg">
  <img alt="GemBridge Architecture" src="https://raw.githubusercontent.com/mingzi206-gh/GemBridge/main/assets/architecture.svg">
</picture>

| Path | Role |
| :--- | :--- |
| `gateway/task_gateway.py` & `gateway/routes/` | Loopback ASGI server (`127.0.0.1:8787`), modular REST `/v1/*` routes (`files`, `exec_jobs`, `state`, `extras`; `rest_routes.py` facade), `/jobs`, live `RuntimeConfig` |
| `gateway/mcp/` & `gateway/oauth_server.py` | Native MCP Streamable HTTP (`/mcp`: `schemas`, `instructions`, `dispatch`, `transport`; `mcp_server.py` facade), SSE notifications, OAuth 2.1 PKCE/DCR & 2-minute pairing codes |
| `gateway/mcp_hub.py` | Stdlib `stdio` MCP bridge, editor discovery, 1-click presets, `direct`/`catalog` routing, 48 KB output budget |
| `gateway/local_ui.py` & `ui_assets/` | Zero-build loopback Local Control Center (`/ui`) with strict proxy `404`, CSRF, and nonce CSP |
| `gateway/code_tools.py`, `office_ops.py`, `vision_bridge.py`, `runtime_extras.py` | EOL/BOM-preserving atomic file patching, optional hardened `[office]` ops, stdlib vision/OS OCR fallback, checkpoints, persistent process pool |
| `gateway/desktop_bridge.py` | Opt-in local desktop handoff (`open_url`, non-exec `open_file`, rate-limited `notify`, clipboard) |
| `gateway/cli.py`, `doctor.py`, `service.py`, `task_gateway_ctl.py` | Unified `gembridge` CLI, diagnostics, OS background services, and process-tree supervisor |
| `gateway/session_sync.py` & `wt.py` | SQLite WAL cross-agent session handoff (`ACTIVE_SESSIONS.md`) and Git worktree manager |
| `native/rg_shim.c` | Optional Windows C shim capping `rg --json` lines to prevent 64 KiB pipe stalls on minified files |

For the full submodule layout, CI-enforced import boundaries, and contributor workflow, see [`CONTRIBUTING.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/CONTRIBUTING.md).

## Security model

See [`SECURITY.md`](https://github.com/mingzi206-gh/GemBridge/blob/main/SECURITY.md) for the full threat model, supported versions, and private vulnerability disclosure policy.

- **Trust boundary**: Treat `TASK_GATEWAY_TOKEN` as local developer shell access within your selected profile. Never commit `gateway.env` or paste the token into reusable prompt/skill files. Rotate immediately with `gembridge rotate-token` and click **Revoke Sessions** in `/ui` if exposed.
- **Guardrails, not a multi-tenant VM**: Path boundaries, sensitive-file exclusions, output redaction, and automatic checkpoints protect against accidental agent drift for your own trusted sessions. For untrusted repositories or untrusted token holders, run inside a container, VM, or dedicated low-privilege OS user.
- **Explicit opt-in for desktop & Hub extensions**: By default, GemBridge operates only on configured workspace paths and mounted folders. Local Desktop Handoff (`TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF`), clipboard reads (`TASK_GATEWAY_ALLOW_CLIPBOARD_READ`), broad roots (`TASK_GATEWAY_ALLOW_BROAD_ROOTS`), and Local MCP Hub servers are all disabled until you explicitly enable or add them locally.

## Verification

For PyPI installs, run built-in local diagnostics:

```bash
gembridge doctor
gembridge doctor --live
```

From a source checkout, run the fast unit suite and full isolated E2E security suite:

```bash
python -m unittest discover -s tests -v
python verify.py --spawn-temp
```

To probe a live public HTTPS endpoint:

```bash
python verify.py --public-url https://YOUR-PUBLIC-URL
```

## License

[MIT](https://github.com/mingzi206-gh/GemBridge/blob/main/LICENSE)

---

*GemBridge is an independent open-source project and is not affiliated with, sponsored by, or endorsed by Google, Anthropic, Meta, or any AI provider.*
