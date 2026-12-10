# Contributing to GemBridge

Thanks for contributing to GemBridge. This guide summarizes the modular codebase layout, architectural boundaries, and verification commands so human contributors and coding agents can make changes without merge conflicts or regressions.

## Module Map

Edit canonical submodules rather than backward-compatible facades:

| Path | Responsibility |
| :--- | :--- |
| `gateway/routes/_common.py` | Shared helpers across REST route domains (verify/compact helpers, activity scope derivation) |
| `gateway/routes/files.py` | File list/glob/search/batch_search, symbol outline, read/batch/image, patch/write/move/delete, checkpoints |
| `gateway/routes/exec_jobs.py` | Allowlisted `exec`, workspace-jailed `shell`, persistent `proc_manage`, async `jobs` |
| `gateway/routes/state.py` | `/health`, `/v1/spec`, `memory_*`, `collab_*` |
| `gateway/routes/extras.py` | Optional `[office]` read/write, loopback `local_http`, opt-in `desktop_handoff` |
| `gateway/routes/__init__.py` | `build_rest_routes(ctx)` assembling REST `Route`s and internal `mcp_handlers` |
| `gateway/mcp/schemas.py` | Native MCP tool definitions, optional toolsets, and schema token/quota-saver helpers |
| `gateway/mcp/instructions.py` | Priority-preserving Turn-0 `initialize.instructions` builder (`<= 1400` chars) |
| `gateway/mcp/dispatch.py` | JSON-RPC 2.0 dispatch, `call_mcp_tool`, internal routing, and metrics |
| `gateway/mcp/transport.py` | `MCPNotificationHub`, SSE streams, Streamable HTTP (`POST`/`GET`/`DELETE`/`OPTIONS`), OAuth challenge helpers |
| `gateway/mcp/__init__.py` | Per-app `MCPServerRuntime` container and `build_mcp_and_oauth_routes(...)` |
| `gateway/rest_routes.py`, `gateway/mcp_server.py` | **Thin compatibility facades only** — do not add new handler logic or new symbols here |
| `gateway/task_gateway.py` | ASGI `create_app(...)`, runtime config, and server startup |
| `gateway/security.py`, `exec_policy.py`, `file_ops.py` | Auth, path/secret guards, allowlisted command policy, atomic file ops, and checkpoints |
| `gateway/oauth_server.py`, `mcp_hub.py`, `local_ui.py` | OAuth 2.1 PKCE/DCR, `stdio` MCP Hub, and loopback `/ui` console (`gateway/ui_assets/`) |
| `gateway/collab_store.py`, `memory_store.py`, `jobs_store.py` | SQLite WAL collaboration board, external memory, and async job persistence |

## Architectural Boundaries (CI-Enforced)

`tests/test_modularization_smoke.py` enforces these import boundaries automatically on every CI run:

1. **One-way MCP boundary**: `gateway/mcp/*` must never import `gateway.context`, `gateway.routes`, or `gateway.rest_routes`.
2. **Strict MCP internal layering**: `schemas.py` -> `instructions.py` -> `dispatch.py` -> `transport.py` -> `__init__.py` (no upward imports).
3. **REST domain isolation**: Domain modules under `gateway/routes/` (`files.py`, `exec_jobs.py`, `state.py`, `extras.py`, and any future domain file) must not import each other laterally. Place shared route helpers in `gateway/routes/_common.py`.
4. **Automatic package discovery**: `pyproject.toml` uses `[tool.setuptools.packages.find]` (`include = ["gateway*"]`), so new subpackages under `gateway/` with `__init__.py` are packaged automatically and verified by unit tests.
5. **Testing & monkeypatching**: Write new tests against canonical submodules (or inject dependencies via `GatewayContext`) instead of adding new monkeypatch shims to `gateway/rest_routes.py` or `gateway/mcp_server.py`.

## Core Invariants

- **Dependencies**: Keep strictly 2 runtime dependencies (`starlette`, `uvicorn`) and Python 3.11+ compatibility. Optional heavy packages belong under `[project.optional-dependencies]`.
- **Neutral framing**: Describe coordination features neutrally as multi-client / multi-agent workflows. Never bundle browser-automation scripts targeting third-party web UIs.
- **Secret hygiene**: Never put literal token/webhook patterns (such as `ghp_` or real webhook URLs) in test files; construct synthetic test strings dynamically at runtime.
- **Cross-OS CI safety**: Unit tests calling `exec_policy._build_rg_argv` directly must mock `gateway.exec_policy._resolve_rg_exec` because Linux unit-test runners do not install `rg`.

## Local Verification

Run all applicable checks before opening a PR:

```bash
# 1. Frontend JS syntax (when touching gateway/ui_assets/)
node --check gateway/ui_assets/app.js
node --check gateway/ui_assets/i18n.js

# 2. Fast unit suite (includes AST import-boundary & packaging checks)
python -m unittest discover -s tests -v

# 3. Full isolated E2E security suite
python -u verify.py --spawn-temp
```
