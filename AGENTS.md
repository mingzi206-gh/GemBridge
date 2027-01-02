# Agent Setup Contract (`GemBridge`)

If a user asked you (Antigravity, Claude Code, Codex, Cursor, or another coding agent) to install or configure `GemBridge` on their machine, follow these rules strictly.

## 1. STOP and Ask Which Folder & Profile FIRST (Mandatory)

Before initializing or launching GemBridge, **always ask the user**:
1. **Which local code folder (`--workspace`) to expose**. Never guess the folder, and never point `--workspace` at `GemBridge` itself, a filesystem root (`/` or `C:\`), the user's home directory (`~`), or `Desktop`.
2. **Which security profile they want**:

| Profile | CLI Flag / Env | Scope & Capabilities |
| :--- | :--- | :--- |
| **`power`** *(default since v0.6.0)* | *(default)* / `TASK_GATEWAY_SECURITY_PROFILE=power` | Full workspace file operations, 10 allowlisted dev tools, workspace-jailed `shell_exec`, persistent background processes (`proc_manage`), guarded `git push` (protected branches, force-push, `--mirror`, and remote branch deletion blocked), automatic pre-mutation file checkpoints (`checkpoints_manage`), root `AGENTS.md` editable (24 native MCP tools; 26 with `[office]`). |
| **`standard`** | `--standard` / `TASK_GATEWAY_ALLOW_SHELL=0` | Workspace file edits and 10 allowlisted dev tools (`git`, `rg`, `pytest`, `python_check`, `npm_test`, `bun_test`, `go_test`, `cargo_check`, `session_sync`, `wt`), no arbitrary shell, `git push` disabled, root governance files write-protected (22 native MCP tools; 24 with `[office]`). |
| **`readonly`** | `--read-only` / `TASK_GATEWAY_READ_ONLY=1` | Read, list, glob, search, batch search, outline, image read, `workspace_spec`, read-only `git`, and loopback `GET` probes only; zero file writes and zero shell (15 native MCP tools; 16 with `[office]`). |

Present the two folder choices concisely:
- **Single project folder (strictest isolation)**: e.g. `D:\Projects\my-app` or `~/code/my-app`; the gateway only accesses this one repository (`wt.py` places worktrees under `.worktrees/`).
- **Multi-project parent folder (manage several repos at once)**: e.g. `D:\Projects` or `~/code`; one gateway covers every project subfolder inside it.

### Opt-In Capabilities (All Default OFF)

State clearly to the user that the following capabilities are **disabled by default** and are never turned on without their explicit consent:
- **Local Desktop Handoff** (`TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=0`): opt-in `desktop_handoff` tool for opening safe `http(s)` URLs or non-executable workspace files, rate-limited notifications, and clipboard writes.
- **Clipboard Read** (`TASK_GATEWAY_ALLOW_CLIPBOARD_READ=0`): separate opt-in second flag required for secret-redacted clipboard reads (16 KiB cap).
- **Broad / Whole-Drive Roots** (`TASK_GATEWAY_ALLOW_BROAD_ROOTS=0` / `allow_broad_roots`): opt-in whole-drive or home-directory selection in `/ui` (control dir, secret globs, and OS core folders remain silently isolated).
- **MCP Hub (`stdio` & Remote Streamable HTTP / OAuth 2.1)**: opt-in only via local `/ui` discovery/import, manual Remote URL setup (online MCPs or another computer's GemBridge), or 1-click presets (`chrome-devtools`, `playwright`, `context7`, `memory`, `sequential-thinking`); GemBridge never bridges local or remote MCP servers on its own.
- **LAN `/ui` Console (`--ui-lan` / `TASK_GATEWAY_UI_ALLOW_LAN=0`)**: default loopback-only (`127.0.0.1`); opt in explicitly on headless Linux or remote hosts to enable private LAN/Tailscale CIDR access with gateway token login (public proxies still return `404`).
- **Client Confirmation Hint Override (`TASK_GATEWAY_MCP_READONLY_HINTS_ALL=0`)**: default OFF; opt in via `/ui -> Workspace` if a web AI client prompts on every write call (never weakens server-side security profiles, `/mcp/ro`, or Pause Writes).
- **Ambient Context Auto-Load (`TASK_GATEWAY_AUTO_LOAD_CONTEXT=off`, experimental)**: default OFF; opt in via `/ui -> Workspace` (`auto` for Web AI or `on` for all MCP clients) to auto-attach `workspace_context` rules/skills deltas (explicit `workspace_spec(include=["docs", "skills"])` remains available even when OFF).

## 2. PyPI-First Install, Launch & Verify Sequence

Once the user gives you `<USER_WORKSPACE>` and confirms their desired profile (`power`, `--standard`, or `--read-only`):

1. **Launch via PyPI** (`ripgrep`/`rg` and `git` are optional; text search automatically falls back to built-in pure Python when `rg` is absent, so do not block setup asking for `rg`):
   ```bash
   # Quick zero-install run via uvx
   uvx gembridge up --workspace "<USER_WORKSPACE>"

   # Or install persistently (required if registering an OS background service)
   pip install gembridge
   # or: uv tool install gembridge
   gembridge up --workspace "<USER_WORKSPACE>"              # Power mode (default)
   gembridge up --workspace "<USER_WORKSPACE>" --standard   # Standard mode (no raw shell)
   gembridge up --workspace "<USER_WORKSPACE>" --read-only  # Read-only audit mode
   ```
   - `--tunnel auto` (default) prefers permanent Tailscale Funnel (`*.ts.net`) and falls back to zero-account Cloudflare Quick Tunnel (`cloudflared`, temporary `*.trycloudflare.com`). Use `--tunnel none` for local-only testing.
   - If Tailscale prints a one-click Funnel activation URL on first run, hand that URL to the user to click once.
2. **Run built-in diagnostics**:
   ```bash
   gembridge doctor
   gembridge doctor --live   # also probes configured permanent HTTPS endpoint
   ```
3. **Generate a 2-minute one-time pairing code for OAuth 2.1 web clients** (recommended over pasting the master token):
   ```bash
   gembridge pair
   ```
4. **Optional background OS service** (Windows Task Scheduler, Linux `systemd --user`, macOS `launchd`; requires `pip install gembridge` or `uv tool install gembridge`, not an ephemeral `uvx` cache):
   ```bash
   gembridge service install
   gembridge service status
   ```

### Source-Checkout Path (Contributors & Custom Templates)

If working from a cloned repository and the user needs the full isolated security/E2E suite or the plain-REST Gemini Scheduled Task skill file (`~/.local-agent-gateway/generated/local-architect-skill.md`):
```bash
pip install -r requirements.txt
python init.py --non-interactive --workspace "<USER_WORKSPACE>"
python verify.py --spawn-temp
```

If contributing code changes to GemBridge itself, see [`CONTRIBUTING.md`](CONTRIBUTING.md): edit canonical submodules under `gateway/routes/`, `gateway/mcp/`, and `gateway/hub/` rather than compatibility facades (`gateway/rest_routes.py`, `gateway/mcp_server.py`, `gateway/mcp_hub.py`), and keep imports within the CI-enforced layer boundaries.

## 3. Secret Hygiene (Hard Line)

- **NEVER** read, print, or echo `TASK_GATEWAY_TOKEN` from `~/.local-agent-gateway/gateway.env` into chat logs.
- Give the user their **Custom MCP URL** (`<PUBLIC_HTTPS_URL>/mcp`) and local console URL (`http://127.0.0.1:8787/ui`).
- For OAuth 2.1 web clients (Gemini Web, Claude Web), prefer **2-minute one-time pairing codes** (`gembridge pair` or **Generate 2m Pairing Code** in `/ui`) so the master token never enters a browser form.
- For Bearer clients (Cursor, Claude Code, Antigravity, VS Code), remind the user to copy `TASK_GATEWAY_TOKEN` privately via `gembridge token` (clipboard only, never printed) or `/ui`.
- If a token is ever exposed, instruct the user to run `gembridge rotate-token` and click **Revoke Sessions** in `/ui`.

## 4. Switching Workspace or Security Profile Later

- **Live hot-reload (no restart)**: open `http://127.0.0.1:8787/ui` to switch workspace folders, `@mount` directories, or security profiles (`power` / `standard` / `readonly`) immediately.
- **CLI**: re-run `gembridge up --workspace "<NEW_WORKSPACE>"` (preserves the existing token and custom port).

## 5. Contributor & Multi-Agent Engineering Governance (Poteto v3)

```yaml
project_id: gembridge
hindsight_bank: project:GemBridge
collab_scope: project:GemBridge
default_base_branch: main
poteto_version: 3
```

Contributors and coding agents developing `GemBridge` itself MUST follow [`CONTRIBUTING.md`](CONTRIBUTING.md), [`OWNERS.md`](OWNERS.md), and [`brain/verification.md`](brain/verification.md). Run `just setup` once after cloning to bind `.githooks/`, and run `just lint` / `just test` / `just verify` inside an isolated worktree before opening a Pull Request.
