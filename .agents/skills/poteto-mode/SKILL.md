---
name: poteto-mode
description: >-
  End-to-end rigorous engineering workflow adapted from poteto's pstack/brainmaxxing/how/noodle
  methodology for Gemini App + GembridgeCF + Hindsight + Mira Terminal / Codex.
  Use for non-trivial features, bug fixes, refactors, or parallel multi-agent delivery.
---

# Poteto Mode (Gemini + GembridgeCF + Hindsight + Mira / Codex)

High-rigor engineering loop focused on deep quality, isolated parallel execution, verifiable proof of work, and zero recurring regressions.

## 1. Read Before Acting
- Read `AGENTS.md` (including its fixed `project_id`, `hindsight_bank`, and `collab_scope` block) and `brain/index.md` first; follow `[[wikilink]]` notes relevant to the task. Never infer `hindsight_bank` or `collab_scope` from a worktree directory basename.
- Query Hindsight (`hindsight` MCP `recall`, `list_mental_models` + `get_mental_model` on the repo's configured `hindsight_bank` and `global`) when cross-session context or historical pitfalls apply.
- If exploring an unfamiliar subsystem, run `.agents/skills/how/SKILL.md` first (Explain mode, or Critique mode before architectural changes).

## 2. Authority & Conflict Precedence
Resolve conflicts strictly in this order:
`User & Human-Approval Gates > AGENTS.md / OWNERS.md > OpenSpec / ADR > brain/ > Hindsight`
GembridgeCF `collab_board` coordinates active DAG tasks, handoffs, and leases strictly within upper-layer bounds.

## 3. Matcha Orchestration, DAG Mapping & State Machine
- Keep the coordinator (Matcha) focused on task decomposition, boundary enforcement, independent read-only review, and merge gating.
- Split multi-part work along clean module seams so parallel workers never edit the same files. Frozen shared contracts require an active `collab_board` lease (`ttl_sec` 60-3600s); re-verify lease validity before sustained writes, after pauses, and before merge, and release by exact `lease_id` (never `all_mine=true`).
- When OpenSpec is enabled, `openspec/changes/<change-id>/tasks.md` is the sole authoritative task list; `brain/plans/` holds only architectural trade-offs and links.
- Run parallel coding workers in isolated worktrees via `./scripts/agent-lane.sh`.

### Task Record & GembridgeCF `dag_plan` Field Mapping
Map logical task fields cleanly onto GembridgeCF `dag_plan` + structured handoff payloads:

| Logical Field | Storage Location | Purpose |
| :--- | :--- | :--- |
| `task_id`, `title`, `goal`, `depends_on`, `owner` | `dag_plan` (`id`, `title`, `goal`, `depends_on`, `assigned_agent`) | Native DAG scheduling & dependency edges |
| `acceptance_commands`, `criteria`, `write_scope` | `dag_plan` (`verify_cmd`, `criteria`, `changes`) | Automated verification & write boundary |
| `base_commit`, `change_id`, `worktree`, `read_only_scope` | Structured `collab_board` handoff / task metadata | Scope diff anchor & OpenSpec link |
| `lease_id`, `lease_expires_at`, `approval_required`, `reviewer`, `verified_commit_sha`, `evidence` | Structured `collab_board` handoff / review record | Lease validity, approval & SHA-bound proof |

### Task Lifecycle & Loopback Transitions
- Primary flow: `planned -> claimed -> executing -> verifying -> reviewing -> approved -> merged -> reflected`
- Non-happy paths:
  - `verifying -> executing` (verification failed; fix and re-verify)
  - `reviewing -> changes_requested -> executing` (open `P0` or unwaived `P1`; fix, re-verify, and re-review; cap 2 rounds before escalating)
  - `any -> awaiting_approval` (Human-Approval Gate triggered before execution or merge)
  - `any -> blocked` (lease expired/conflict, upstream dependency failed, or repeated failure)
  - `any -> cancelled` (explicitly cancelled by user/coordinator)
- **Commit-SHA Binding**: Verification evidence and review/human approvals bind to an exact `verified_commit_sha`. Any subsequent code edit invalidates prior approval and requires re-verification and re-review.
- **Hard Merge Blocks**: Transitioning to `merged` is forbidden when any acceptance gate fails, `check-scope` fails, a required lease is missing/expired, any open `P0` or unwaived `P1` exists, or any required human approval is missing.

## 4. Three-Tier Verification Discipline
1. **Static Zero-Write Review Checks**: Safe for independent read-only reviewers (`./scripts/check-brain-integrity.sh`, check-only linters).
2. **Isolated Execution Verification**: Worker runs CI-aligned tests/builds inside its isolated worktree and records raw command outputs + concrete UI/behavioral success evidence (0 unintended skips).
3. **Implementation / Mutation Operations**: Formatters, `--fix`, codegen, signing — never run by read-only reviewers.

## 5. Three-Step Anti-Regression Closure
After every non-trivial bug fix or correction, record concrete closure evidence before merge:

| Step | Required Closure Evidence |
| :--- | :--- |
| 1. Remove flawed examples | Deleted/refactored paths + repo-wide scan confirming zero remaining copies |
| 2. Encode automated guardrail | Added test name, lint/type rule, or preflight check + passing command output |
| 3. Persist durable knowledge | Repo-specific non-automatable rule MUST be in Git-tracked `brain/` with valid index link (or explicitly note full automated coverage); cross-session lessons may also be retained in Hindsight (`sync_retain` + bank/memory ID) |

## 6. Minimum Non-Reducible Human-Approval Gates (Overrides `never-block-on-the-human`)
Project `AGENTS.md` may tighten these gates, never weaken them. Pause for explicit human approval **before executing and before merging**:
- Normal or forced remote `git push`, branch deletion, or destructive data/git operations
- Authentication, authorization, billing/credits/quotas, paid live external API calls, or sensitive user data
- Persistent database schema migrations or production deployments
- OS entitlements, privacy/TCC permissions, host-level system state changes, real hardware write/control reports, formal code signing (Developer ID), notarization, or public releases
- Cross-repo template syncs or `global` Hindsight memory mutations/invalidations
- Additional project-specific gates declared in `AGENTS.md`
