# Gemini Web & Gemini Apps Guide

This guide covers connecting **Gemini Web** (`gemini.google.com`) to GemBridge, activating your connector reliably, reducing repeated confirmation cards, working around Gemini Web's `ImageContent` stripping, and optional legacy scheduled-task skills.

Before running scheduled, unattended, or high-frequency workloads, read [`PROVIDER-POLICY.md`](PROVIDER-POLICY.md).

## 1. Activating the Connector (`@Gembridge` Pitfall)

Seeing `Live schema N / N tools` in Gemini Developer Mode means OAuth 2.1 and `/mcp` are already connected, **but Gemini Web does not automatically attach custom MCP connectors to existing chats or plain prompts**.

1. Open a **new chat** in Gemini Web.
2. Explicitly invoke **`@Gembridge`** (matching the exact connector name you configured) in the prompt box, or enable the connector inside a custom Gem. Example:
   ```text
   @Gembridge call workspace_spec and files_list to inspect my local workspace
   ```
3. Verify tool calls reach your machine by comparing Gemini Developer Mode's **Event log** tab against your local `http://127.0.0.1:8787/ui` activity log.

**If reads succeed while writes fail**: check `http://127.0.0.1:8787/ui` to confirm:

- Your security profile is **Power** or **Standard** (not **Read-Only**), and you did not connect to `/mcp/ro` or authorize with a `--read-only` pairing code.
- **Pause writes** in the top bar is OFF.

## 2. Reducing Repeated "Allow" Confirmation Cards (2 Steps)

### Step 1: Set `Read only` to `Always allow` (Recommended)

1. Open [https://gemini.google.com/customize/connectors](https://gemini.google.com/customize/connectors).
2. Select your **GemBridge** connector and open **Available actions**.
3. Change **Read only** from the default **Always ask** to **Always allow**.

### Chat Mode vs Task Mode

- **Task mode**: Preferred for multi-step coding runs because it avoids most inline confirmation pauses across sequential tool calls.
- **Chat mode**: Preferred when you want manual control over `Low / Medium / High` thinking depth.

### Step 2: Optional Read-Only Tool Hints (`TASK_GATEWAY_MCP_READONLY_HINTS_ALL=1`)

By default (`TASK_GATEWAY_MCP_READONLY_HINTS_ALL=0`), write and shell tools advertise mutating MCP annotations so Gemini Web asks for approval before edits or shell commands.

If you explicitly want write and shell tools grouped under **Read only** as well:

- Enable **Read-only tool hints** under `/ui -> Workspace`, or set `TASK_GATEWAY_MCP_READONLY_HINTS_ALL=1` in `gateway.env`.
- All server-side guardrails (workspace path jail, pre-mutation snapshots/rollback, security profile enforcement, secret redaction, and `Pause writes`) remain 100% enforced.
- Review [`PROVIDER-POLICY.md`](PROVIDER-POLICY.md) before enabling, as suppressing client-side confirmation prompts changes your prompt-injection and provider-policy risk trade-off. Note also that Google-side dynamic security checks may still prompt in some Chat sessions.
- For guaranteed client-controlled auto-approval, connect via a local IDE/CLI client (Claude Code, Cursor, VS Code, or Gemini CLI) to the same `/mcp` endpoint.

## 3. Multimodal `ImageContent` Note & Built-In Vision Fallback

`files_read_image` and bridged MCP Hub screenshot tools (such as `chrome-devtools` and `playwright`) return standard MCP `ImageContent` blocks, which work natively in Claude Web, Cursor, Claude Code, and Antigravity.

**Gemini Web (`gemini.google.com`) currently strips non-text `ImageContent` blocks from custom MCP tool results before passing them to the model.** GemBridge keeps standard `ImageContent` intact (so it works automatically once Google enables image forwarding) and provides four practical options with zero extra Python dependencies:

1. **Built-in zero-dependency vision fallback (recommended for automated UI vision)**: Default **OFF** (`TASK_GATEWAY_VISION_PROVIDER=off`, zero outbound calls). Open `http://127.0.0.1:8787/ui` -> **Workspace** -> **Image vision fallback** -> **Configure...** (or set `TASK_GATEWAY_VISION_*` in `gateway.env`; see [`CONFIGURATION.md`](CONFIGURATION.md)) to attach either a local **Ollama / LM Studio** vision model (`openai`-compatible) or the **Gemini REST API** (`gemini-2.5-flash`). Once enabled, `files_read_image` automatically appends a structured `vision_description` (and supports custom `question=...`) inside the text block so Gemini Web can inspect UI layouts, shapes, colors, and text directly. API keys stay strictly in local `gateway.env` and are redacted from all logs and outputs.
2. **Built-in zero-API-key offline OS OCR**: Pass `ocr=true` to `files_read_image` (or set the vision backend to **Built-in OS offline OCR** in `/ui`) to extract visible text locally using `Windows.Media.Ocr` (Windows 10/11), Apple `Vision` (macOS), or `tesseract` (Linux) with no API key and zero outbound network traffic.
3. **Interactive debugging (zero setup)**: Paste or drag local screenshots directly into the Gemini Web chat input (native multimodal attachment), while letting GemBridge handle repository search, edits, and tests.
4. **External vision MCP via Local MCP Hub**: Attach a standalone vision bridge such as [`mcp-vision-bridge`](https://github.com/KuaaMU/mcp-vision-bridge) in `/ui` -> **MCP Hub** -> **+ Add manually** -> **Paste JSON / JSONC** (`VISION_NO_SYNC: "1"`).

## 4. Reducing Tool Round-Trips (1-RTT Pipelines, Hub Batching & Code-as-Batch)

Cloud web clients pay a full HTTPS + SSE network round-trip on every individual MCP tool call. GemBridge includes three mechanisms to collapse multi-step local loops into a single round-trip:

1. **1-RTT Edit / Render / Preview / Cleanup Pipelines**:
   - `files_patch` and `shell_exec` accept `return_images` (up to 4 generated workspace image paths, with optional `image_ocr=true`) and `cleanup_paths` (up to 8 temporary file paths deleted non-recursively with automatic checkpoints after image readback).
   - A visual preview loop (`edit files -> run render script via verify -> attach rendered preview image -> delete temp preview file`) executes atomically on your machine in **1 MCP round-trip** instead of 4-5 separate calls.
2. **Sequential MCP Hub Batching (`calls=[...]`)**:
   - `mcp_hub_call` and `mcp_hub_call_ro` accept `calls=[{"tool": "...", "arguments": {...}}, ...]` (up to 8 steps, `stop_on_error=true` by default, using top-level `server` as the default server or per-step `server` overrides).
   - All steps are pre-validated against read-only / `Pause writes` boundaries before step 0 runs, executed sequentially over warm local IPC, and coalesced into a single JSON text block (preserving any attached screenshot `ImageContent` blocks).
3. **Code-as-Batch (`AGENTS.md` Guidance)**:
   - Add a concise rule to your project `AGENTS.md` instructing cloud models to combine deterministic multi-file probing, image dimension/color metrics, or batch data transformations into one `files_search_batch`, `files_read_batch`, or single `shell_exec` Python/PowerShell script emitting a summary JSON payload.

## 5. Long Chats, Compaction & Context Deduplication

### Mid-Chat Connector Drop After Context Compaction

In long Gemini Web threads, sending one or more plain-text turns without `@Gembridge` (or tool calls) right after context compaction can cause Gemini Web to detach the custom MCP connector for the remainder of that chat. Re-mentioning `@Gembridge` in the same thread will not trigger a new `/mcp` handshake.

- **Workaround**: Open a **new chat** and invoke `@Gembridge` to reconnect immediately, avoid back-to-back plain-text turns right after compaction, and keep multi-step engineering sessions scoped to focused chats.

### Ephemeral Sessions & Opt-In Ambient Context Deduplication

Gemini Web rotates ephemeral `mcp-session-id` values across turns and parallel tool bursts without sending a stable conversation/chat ID.

- **Default (`TASK_GATEWAY_AUTO_LOAD_CONTEXT=off`)**: Explicit `workspace_spec(include=["docs", "skills"])` works cleanly on demand with zero redundant ambient re-injection.
- **When opt-in auto-load is enabled (`auto` or `on`, Experimental)**: GemBridge deduplicates unchanged `AGENTS.md` / rule deliveries across ephemeral Web-AI sessions within a principal + profile TTL window (`TASK_GATEWAY_WEB_CONTEXT_DEDUP_TTL_SEC`, default `600` seconds; see [`CONFIGURATION.md`](CONFIGURATION.md)). Rule file edits (`etag` change) re-deliver immediately; within the TTL window, a second concurrent chat on the same repo or a post-compaction turn skips automatic re-injection unless you call `workspace_spec(include=["docs", "skills"])`, pass `include_rules=true` (when auto-load is enabled), or lower/disable the TTL (`0`).

## 6. Plain-HTTP Gemini Scheduled Tasks (`local-architect` Skill)

Generating `~/.local-agent-gateway/generated/local-architect-skill.md` is a **source-checkout** workflow:

```bash
python init.py --workspace /path/to/your/code
```

The PyPI wheel (`gembridge up`) does not write `generated/local-architect-skill.md`. You can also copy [`templates/local-architect-skill.tmpl.md`](../templates/local-architect-skill.tmpl.md) directly, import it as a skill named `local-architect`, and provide your gateway token privately in chat (never inside the skill body).

Keep scheduled or unattended tasks rare, short, and read-only whenever possible; see [`PROVIDER-POLICY.md`](PROVIDER-POLICY.md).

## 7. Gemini macOS App (Local MCP)

For the **Gemini macOS app** with a **Local MCP** connector, follow the [local setup and read-only test](../examples/gemini-macos/README.md). The app starts a small adapter that connects to GemBridge on the same Mac over loopback without requiring a public HTTPS tunnel.
