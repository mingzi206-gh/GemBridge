# Multi-Device Federation via Remote Streamable HTTP MCP

GemBridge supports multi-device workflows without a bespoke peer-mesh protocol or extra runtime dependencies. Instead, your primary GemBridge instance (Device A) mounts any other GemBridge instance (Device B, C, ...) through **MCP Hub** using standard **Streamable HTTP MCP** (`/mcp` or `/mcp/ro`).

Because every GemBridge gateway already exposes an authenticated Streamable HTTP MCP server, Device A aggregates remote workspaces, shells, git repositories, and remote MCP tools under one unified client connection (Gemini Web, Claude, Codex, Cursor, or VS Code).

## 1. Architecture Overview

```text
AI Client (Gemini Web / Claude / Codex / IDE)
        |
        v  OAuth 2.1 / Bearer
Primary GemBridge (Device A, e.g. Workstation)
  |-- Native local tools (workspace, git, shell, memory)
  |-- Local stdio MCP servers (Playwright, Context7, ...)
  |-- Remote HTTP MCP: "mac_mini"  --> https://mac-mini.tailXXXX.ts.net/mcp  (Catalog)
  `-- Remote HTTP MCP: "prod_ro"   --> https://prod.tailXXXX.ts.net/mcp/ro  (Catalog, Read-Only)
```

Key properties:

- **Zero extra runtime dependencies**: uses GemBridge's built-in Python 3.11+ stdlib Streamable HTTP MCP client (`gateway/hub/http_transport.py`) and OAuth 2.1 PKCE client (`gateway/hub/oauth_client.py`).
- **Token-budget friendly**: setting federated peers to `catalog` exposure mode folds all remote tools behind `mcp_hub_search` and `mcp_hub_call` (~200 tokens/turn total regardless of how many devices are mounted).
- **Single-hop safety & loop detection**: every outgoing Hub HTTP request stamps `X-GemBridge-Via: <instance_id>` and increments `X-GemBridge-Hop`. If a misconfigured peer creates a cycle (`A -> B -> A`) or exceeds 2 hops, the receiving GemBridge rejects it with `HTTP 508 Loop Detected`.

## 2. Quick Setup in `/ui`

1. Open Device A's local console (`/ui`), go to **MCP Hub**, and click **+ Add manually**.
2. Switch **Transport** to **Remote HTTP**.
3. Fill in:
   - **Server name**: short identifier such as `mac_mini` or `home_server` (tools will be namespaced under this name).
   - **Remote MCP URL**: e.g. `https://mac-mini.tailXXXX.ts.net/mcp` (or `.../mcp/ro` for hard read-only access).
   - **Exposure mode**: select **Catalog** (recommended for federated GemBridge peers so you do not duplicate native tool schemas on every turn).
4. Choose an authentication method (Section 3) and click **Save & probe**.

## 3. Authentication Options

### Option A: OAuth 2.1 PKCE (Recommended for Tailscale HTTPS & Interactive Setup)

1. Leave **Custom headers** blank and click **Save & probe**.
2. The initial probe returns `401 Unauthorized` and displays a **Sign in** button on the server card.
3. On Device B's `/ui`, click **Generate 2-min Pairing Code** (optionally cap that grant's `max_profile` to `readonly` or `standard`).
4. On Device A's `/ui`, click **Sign in**. Your browser opens Device B's `/oauth/authorize` page.
5. Enter the one-time pairing code and approve. Device B redirects back to Device A's local callback (`http://127.0.0.1:<port>/_local/oauth/callback`), Device A exchanges the PKCE code for rotating tokens, stores them locally in `mcp_hub_oauth.json` (under `TASK_GATEWAY_HOME`, owner-only file permissions), and refreshes Device B's tool list automatically.

> Note for LAN `/ui` sessions: the OAuth redirect URI is intentionally pinned to loopback (`http://127.0.0.1:<port>/_local/oauth/callback`) to prevent credential redirection over untrusted networks. If your browser is on a different machine than Device A, either forward the port (`ssh -L 8787:127.0.0.1:8787 user@device-a`) or use Option B (static Bearer header).

### Option B: Static Bearer Token (Fastest for Headless & LAN Peers)

Add one line to **Custom headers**:

```text
Authorization: Bearer <DEVICE_B_API_TOKEN>
```

Header values are stored only on disk in `mcp_hub.json` (owner-only ACL) and are never returned to the browser. Editing the server later preserves saved headers unless you explicitly override them or check **Clear saved headers**.

## 4. Network & SSRF Security Policy

GemBridge enforces a two-tier DNS-pinned SSRF guard on all Remote HTTP MCP URLs, OAuth metadata discovery URLs, and token endpoints:

| Target Network | Default Policy | Notes |
| --- | --- | --- |
| Public `https://` & Tailscale `https://*.ts.net` | **Allowed** | Standard TLS certificate validation enabled |
| Tailscale CGNAT `http://100.64.0.0/10` | **Allowed** | WireGuard-encrypted overlay; convenient when Tailscale Serve/Funnel is not enabled |
| Loopback `http://127.0.0.1:<other_port>` / `localhost` | **Allowed** | Useful for co-located MCP servers on a different port |
| Private LAN `https://192.168.x.x` / `10.x` / `172.16-31.x` | **Allowed** | Encrypted HTTPS on RFC1918 / ULA / `.local` |
| Plaintext Private LAN `http://192.168.x.x` / `10.x` / `*.local` | **Blocked by default** | Opt-in per server via `allow_private_http: true` (checkbox appears automatically in `/ui` only when typing a plaintext LAN URL) |
| Cloud metadata (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`), link-local (`169.254.0.0/16`, `fe80::/10`), multicast, unspecified, IPv4-mapped IPv6 bypasses | **Unconditionally blocked** | Cannot be overridden |
| Self-loopback (own gateway `bind_port` or own `public_url` origin) | **Unconditionally blocked** | Prevents accidental self-mounting |

Additional transport safeguards:

- **DNS pinning**: hostnames are resolved once per request and connected directly to the validated IP (preserving TLS SNI and `Host` header), closing DNS rebinding TOCTOU windows.
- **No credential-leaking redirects**: HTTP `3xx` redirects are not followed automatically across origins or schemes.
- **Non-retryable mutating POSTs**: timeout retries are disabled on tool-call `POST` requests so non-idempotent remote actions are never executed twice.

## 5. Read-Only Isolation Best Practices

Understand the difference between **peer-side enforcement** and **hub-side pause policy**:

- **Peer-side enforcement (hard guarantee)**: Mount `https://device-b.tailXXXX.ts.net/mcp/ro` or issue a `readonly`-capped OAuth pairing grant on Device B. Device B physically hides write tools and blocks mutating calls regardless of Device A's profile.
- **Hub-side `read_only` checkbox (pause exemption)**: Marking a server as `read_only: true` in Device A's MCP Hub only tells Device A to keep forwarding calls to that server when Device A's global **Pause Writes (423)** or `readonly` profile is active. Always pair it with `/mcp/ro` or a `readonly` grant on Device B when true write protection is required.

## 6. JSON Paste Examples

You can also paste JSON/JSONC directly into **MCP Hub -> + Add manually -> Paste JSON / JSONC**:

```jsonc
{
  "mcpServers": {
    // Tailscale HTTPS peer (OAuth 2.1 PKCE: leave headers empty, then click Sign in)
    "mac_mini": {
      "url": "https://mac-mini.tailXXXX.ts.net/mcp"
    },
    // Tailscale HTTPS read-only peer
    "prod_ro": {
      "url": "https://prod.tailXXXX.ts.net/mcp/ro"
    },
    // Trusted home LAN peer over plaintext HTTP (requires explicit opt-in)
    "nas_lan": {
      "url": "http://192.168.1.50:8787/mcp",
      "allow_private_http": true,
      "headers": {
        "Authorization": "Bearer YOUR_PEER_TOKEN"
      }
    }
  }
}
```

## 7. Headless Cloud Router Mode (`--hub-only`)

When Device A runs on a stateless cloud node (such as a small VPS) solely to aggregate downstream workstations over Tailscale or LAN without exposing any local code folder, launch it with `--hub-only` (or `TASK_GATEWAY_HUB_ONLY=1`):

```bash
gembridge up --hub-only --standard --public-url https://hub.example.com
```

`--hub-only` is orthogonal to security profiles (`power` / `standard` / `readonly`):

- **No `--workspace` required**: skips local workspace validation, `TASK_GATEWAY_EXTRA_ROOTS`, `TASK_GATEWAY_AUTO_LOAD_CONTEXT`, and local `rg`/`git` warnings in `gembridge doctor`.
- **Lean tool surface**: exposes only async `hub_*` job polling (`job_status`, `job_list`, `job_cancel`) plus enabled MCP Hub meta-tools (`mcp_hub_search`, `mcp_hub_call_ro`, `mcp_hub_call`) and direct-mode downstream tools. Under `--read-only` or `/mcp/ro`, `job_cancel` and `mcp_hub_call` are also hidden and rejected.
- **Defense in depth**: pruned local workspace tools (`files_*`, `office_*`, `exec_tool`, `shell_exec`, `proc_manage`, `checkpoints_manage`, `local_http_check`, `job_submit`, `workspace_spec`, `memory_manage`, `collab_board`, `desktop_handoff`) are hidden from `tools/list`, hard-rejected with `403` in `tools/call`, and blocked with `403` on corresponding REST routes while keeping `/mcp`, `/mcp/ro`, `/oauth/*`, `/health`, `/v1/spec`, `/jobs` read/cancel, and `/_local/api/*` intact.
- **Slimmed `instructions`**: omits local workspace guidance and retains only Hub routing and `hub_*` async polling hints.
