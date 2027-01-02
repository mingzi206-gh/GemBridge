---
name: plan
description: >-
  Break down medium-to-large tasks into phased plans in brain/plans/ (or OpenSpec design
  summaries when openspec/ is enabled). Planning only — does not implement.
  Triggers: "plan this", "break this down".
---

# Plan

Produce implementation plans grounded in project principles. **Do NOT implement anything — the plan is the deliverable.**

Track progress using GembridgeCF `collab_board` DAG (`dag_plan` / `dag_list`) for multi-worker tasks, or the host's native session task checklist for single-agent planning.

## Step 0 — Triage Complexity (Risk & User Intent First)

Apply classification priority strictly in this order:
**1. Human-Approval Gates / Frozen Contracts / Architecture Boundaries -> ALWAYS plan**
**2. Explicit user request ("plan this") -> ALWAYS plan (never early-exit)**
**3. Change size & ambiguity:**
- **Needs planning (proceed to Step 1)**: Touches 2+ files with non-trivial logic, >15 lines, cross-module dependencies, multiple valid approaches, or unclear scope.
- **Trivially small (1 file, `<= 15` lines, obvious approach, ZERO approval gates or frozen contracts, and user did not explicitly demand a plan)**: Suggest implementing directly without a separate plan file and stop without implementing.

## Step 1 — Load Principles & Authority Context

Read `AGENTS.md` (including its fixed `project_id`, `hindsight_bank`, and `collab_scope`), `OWNERS.md` (if present), `openspec/config.yaml` (if present), and `brain/principles.md` along with every linked `[[wikilink]]` principle file.

**Do NOT skip this. Always read fresh.**

### OpenSpec Single-Authority Rule (Zero Dual-Track Task Lists)
- **When `openspec/` is enabled in the repository**: `openspec/changes/<change-id>/tasks.md` is the **sole authoritative execution task list** and `openspec/changes/<change-id>/design.md` holds the technical design. In `brain/plans/`, write ONLY a single concise summary note (`brain/plans/NN-slug-name.md`) capturing durable architectural trade-offs, cross-cutting risks, and a direct pointer to `openspec/changes/<change-id>/`. Do NOT duplicate phase task checklists in `brain/plans/`.
- **When `openspec/` is NOT enabled**: Create the full phased plan directory under `brain/plans/` as described in Step 5.

## Step 2 — Define Scope and Constraints

Use the host's native clarifying question flow to resolve genuine ambiguity before exploring:
- What is in scope vs explicitly out of scope?
- Which frozen shared contracts, approval gates, or platform constraints apply?
- What does verifiable "done" look like?

If the request is already clear, state scope boundaries briefly and proceed.

## Step 3 — Explore Context (Capability-Probed Read-Only Delegation)

Check whether the current host supports read-only parallel subagents (for example, Gemini `invoke_subagent` or parallel read-only workers via GembridgeCF).
- **If supported**: Delegate independent codebase slices to read-only subagents in parallel.
- **If unavailable**: Execute staged read-only exploration sequentially in the coordinator context without dumping raw files into the plan.

Each exploration pass maps affected code, patterns, frozen shared contracts, tests, and CI verification gates.

## Step 4 — Gather Domain Skills

Check project-local skills in `.agents/skills/` for any matching the plan's domain and incorporate their constraints into the plan.

## Step 5 — Write the Plan

### Mode A: OpenSpec-Enabled Repo
1. Create a single concise `brain/plans/NN-slug-name.md` containing: Context, Architectural Alternatives & Chosen Trade-Off, Frozen Contracts & Human-Approval Gates, and a link to `openspec/changes/<change-id>/tasks.md`.
2. Update `brain/plans/index.md` with a `[[plans/NN-slug-name]]` wikilink.

### Mode B: Non-OpenSpec Repo
1. Create `brain/plans/NN-slug-name/overview.md` (or a single `brain/plans/NN-plan-name.md` for small plans).
2. Create phase files sized to 1 function/type + tests (or 1 bug fix), targeting 2-3 files max per phase.
3. **Mandatory Reachability**: Every file created in `brain/plans/NN-slug-name/` (including auxiliary files such as `testing.md` or `migration.md`) MUST be linked via `[[plans/NN-slug-name/...]]` from `overview.md`.
4. Update `brain/plans/index.md` with a wikilink to `overview.md`.

Each overview must include Context, Scope (in/out/frozen), Constraints (including 2-3 alternatives considered and Human-Approval Gates), Applicable Skills, Phases (and all auxiliary file links), and Verification aligned with `brain/verification.md`.
Each phase file must include a back-link to `overview.md`, Goal, Write Scope vs Read-Only Scope, high-level Changes, key Data Structures (one-line sketch), and Verification.

Apply `redesign-from-first-principles` when touching existing code. If a phase edits `.agents/skills/`, require `./scripts/check-brain-integrity.sh` to pass.

## Step 6 — Three-Tier Verification Strategy

Every plan must specify verification aligned with `brain/verification.md`:
1. **Static Zero-Write Checks**: Check-only linters, typechecks, and `./scripts/check-brain-integrity.sh`.
2. **Isolated Execution Verification**: Unit/integration/E2E tests and builds inside the worker's isolated worktree.
3. **Behavioral Success Evidence**: Concrete passing E2E counts (0 unintended skips), screenshots/recordings, or sanitized logs bound to `verified_commit_sha`.

## Step 7 — Update Indexes & Verify Integrity

1. Update `brain/plans/index.md` with the new plan's `[[wikilink]]`.
2. Run `./scripts/check-brain-integrity.sh` and confirm exit code `0` (zero broken links, zero orphans).

## Step 8 — Present to User

Summarize scope boundaries, alternatives, approval gates, and verification plan. **Stop here — do not begin implementation.**
