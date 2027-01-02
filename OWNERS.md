# OWNERS.md — GemBridge Module Ownership & Frozen Contracts

Machine-verifiable ownership authority for `GemBridge` (`project_id: gembridge`, `collab_scope: project:GemBridge`, `default_base_branch: main`, `github_owners: @mingzi206-gh @JingYao152`). All worktree `check-scope` checks, `.github/CODEOWNERS` compilation (`./scripts/sync-codeowners.py`), and parallel lane assignments defer to this file, `CONTRIBUTING.md`, and `AGENTS.md`.

## 1. Parallel Module Seams (Mutually Exclusive Lanes)

| Lane | Allowed Path Prefixes | Scope Notes |
| :--- | :--- | :--- |
| `lane-routes` | `gateway/routes/**` | Domain-isolated REST route modules (`files.py`, `exec_jobs.py`, `state.py`, `extras.py`, `_common.py`) |
| `lane-mcp` | `gateway/mcp/**` | Strict 1-way layered MCP server (`schemas` -> `instructions` -> `dispatch` -> `transport` -> `__init__`) |
| `lane-hub` | `gateway/hub/**` | Local stdio & remote Streamable HTTP MCP Hub, OAuth 2.1 PKCE, SSRF guard, and multi-device federation |
| `lane-ui-oauth` | `gateway/local_ui.py`, `gateway/oauth_server.py`, `gateway/oauth_i18n.py`, `gateway/ui_assets/**` | Loopback/LAN `/ui` console, 6-locale parity (`en`, `zh`, `zh-TW`, `ja`, `es`, `ko`), and OAuth 2.1 UI |
| `lane-core-tests` | `gateway/cli.py`, `gateway/doctor.py`, `gateway/service.py`, `gateway/config.py`, `gateway/context*.py`, `gateway/collab_*.py`, `gateway/*_store.py`, `gateway/rtk_adapter.py`, `gateway/verify_and_compact.py`, `gateway/worktree_ops.py`, `gateway/wt.py`, `native/**`, `tests/**` | CLI, doctor, OS services, SQLite WAL stores, RTK compactor, worktree helpers, and unit tests |
| `lane-docs` | `docs/**`, `examples/**`, `templates/**`, `assets/**`, `CHANGELOG.md` | Documentation, examples, and release changelog |

Governance root files (`AGENTS.md`, `OWNERS.md`, `CONTRIBUTING.md`, `SECURITY.md`, `justfile`, `.github/**`, `.githooks/**`, `brain/**`, `.agents/skills/**`, `scripts/{check-brain-integrity.sh,agent-lane.sh,sync-codeowners.py}`) are owned by the Matcha Coordinator or dedicated governance tasks.

## 2. Frozen Shared Contracts (GembridgeCF Lease Required)

The following paths are **read-only during parallel lane execution**. Any edit requires a single-owner task and an active `collab_board(action="claim_lease", scope="project:GemBridge", paths=[...], ttl_sec=1800)` lease:

- `pyproject.toml`
- `requirements.txt`
- `gateway/__init__.py`
- `gateway/task_gateway.py`
- `gateway/security.py`
- `gateway/exec_policy.py`
- `gateway/file_ops.py`
- `gateway/rest_routes.py`
- `gateway/mcp_server.py`
- `gateway/mcp_hub.py`
- `README.md`
- `README_zh.md`

## 3. Human-Approval-Gated Surfaces

Changes touching these areas require explicit human approval before execution and before merge:

- Security profiles (`power` / `standard` / `readonly`), PathJail, allowlisted command policies, OAuth 2.1 token validation, and SSRF net guards
- Runtime dependency count (`pyproject.toml` strictly 2 core dependencies: `starlette`, `uvicorn`) and PyPI publishing workflows (`.github/workflows/publish-pypi.yml`)
- Remote `git push`, PR merges to `main`, live macOS LaunchAgent (`com.lagk.task-gateway`) restarts, and remote tunnel configuration
