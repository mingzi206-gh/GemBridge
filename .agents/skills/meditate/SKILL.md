---
name: meditate
description: >-
  Audit and evolve the brain vault, AGENTS.md, skills, and Hindsight project memory — prune
  outdated content, discover cross-cutting principles, and promote textual rules into structural
  checks. Triggers: "meditate", "audit the brain".
---

# Meditate

**Quality bar:** A note earns its place by being **high-signal** (an agent would reliably get this wrong without it), **high-frequency** (comes up in most sessions or tasks of a type), or **high-impact** (getting it wrong causes real damage or wasted work). Everything else is noise.

## Operation Modes (Strict Separation)
Always respect the requested mode; never treat "displayed" as "approved":
- **`audit` (default when user asks to audit/review)**: Read-only report only. Zero edits to files, skills, or Hindsight.
- **`propose`**: Produce concrete edit diffs and an explicit Hindsight invalidation manifest, then pause for user approval.
- **`apply`**: Execute ONLY the specific items explicitly approved by the user. Cross-repo template syncs, deletions of durable notes, and any `global` Hindsight mutations require separate explicit authorization.

## Authority & Data Safety Boundary
- Read `project_id`, `hindsight_bank`, and `collab_scope` from `AGENTS.md` (never infer from a worktree basename).
- **In-repo `brain/` + `AGENTS.md` + `.agents/skills/`**: Git-tracked repository truth.
- **Hindsight (`hindsight_bank` & `global`)**: Cross-session & cross-project memory. Default writes to `hindsight_bank`; `global` is strictly for cross-project stable rules/preferences (never store secrets, tokens, raw sensitive logs, PII, or private repo architecture in `global`).
- **GembridgeCF `collab_board`**: Ephemeral DAG, leases, and handoffs (never duplicate into `brain/`).

## Process

### 1. Build isolated private snapshots & gather read-only inputs
Each invocation creates its own private `0700` temp directory via `snapshot.sh` (never use fixed shared `/tmp/*.md` paths):

```bash
BRAIN_SNAP="$(.agents/skills/meditate/scripts/snapshot.sh brain/)"
SKILLS_SNAP="$(.agents/skills/meditate/scripts/snapshot.sh .agents/skills/)"
./scripts/check-brain-integrity.sh
```

Record the exact `$BRAIN_SNAP` and `$SKILLS_SNAP` paths to pass explicitly to Auditor/Reviewer, and clean up ONLY those two temporary directories on exit.

Also gather read-only inputs:
- `AGENTS.md` (plus `OWNERS.md` and `openspec/config.yaml` if present)
- Hindsight read-only snapshot from the configured `hindsight_bank`: call `list_memories`, `list_mental_models`, and `get_mental_model` (required to read model body; `list_mental_models` returns metadata only). If Hindsight is unavailable, report the degradation explicitly and continue auditing in-repo files without substituting other layers.

### 2. Auditor (read-only)
Run a read-only Auditor subagent (or staged read-only pass if subagents are unavailable). See `references/agents.md`.
Pass exact `$BRAIN_SNAP`, `AGENTS.md`, `openspec/config.yaml` (if present), and the Hindsight read-only snapshot.

### 3. Reviewer & Mandatory Skill Review (read-only)
Run a read-only Reviewer pass using `$BRAIN_SNAP`, `$SKILLS_SNAP`, the Auditor report, and `brain/principles.md`:
- **Skill review (ALWAYS runs, even if Auditor finds < 3 brain issues)**: Cross-reference `.agents/skills/` against `brain/principles/`, host lock-in rules, and structural enforcement opportunities.
- **Synthesis & Distillation** (skip only if Auditor found < 3 brain issues and no new notes were added since last meditate): Propose missing `[[wikilinks]]`, boundary clarifications, and genuinely independent principles evidenced by 2+ notes.

### 4. Present consolidated report (`audit` / `propose` stops here)
Present the consolidated report using `references/agents.md`.
For every Hindsight memory candidate proposed for soft-invalidation, include the full recoverable manifest:

```yaml
bank_id: <exact bank_id from AGENTS.md>
memory_id: <exact memory_id>
fact_type: <world | experience>   # NEVER derived observations (not directly invalidatable)
reason: <concise verified reason>
superseded_by: <brain path or new memory_id>
restore_supported: true           # recoverable via invalidate_memory(bank_id, memory_id, restore=true)
approval: pending
```

**Stop here unless the user explicitly requested `apply` and approved the specific changes.**

### 5. Apply explicitly approved changes (`apply` mode only)
- **In-repo `brain/`, `AGENTS.md`, `.agents/skills/`**: Apply only approved edits cleanly so `git diff` is minimal and reviewable. Never auto-sync changes to an external template repo without separate explicit approval.
- **Hindsight soft-invalidation**: Before calling `invalidate_memory`, re-read the target with `get_memory` to confirm `memory_id` and `fact_type` (world/experience only; skip derived observations). Never bulk-wipe banks or invalidate by fuzzy keyword search. Record `bank_id` + `memory_id` so every invalidation can be restored via `invalidate_memory(..., restore=true)`.
- **Hindsight mental model refresh**: After `refresh_mental_model`, track async operation status (`pending` / `succeeded` / `failed`) and re-read via `get_mental_model` before claiming refresh succeeded.

### 6. Housekeep & verify
1. Update `brain/index.md` for any files added or removed.
2. Run `./scripts/check-brain-integrity.sh` and confirm exit code `0`.
3. Remove ONLY the private snapshot directories created in Step 1.

## Summary

```
## Meditate Summary
- Mode: [audit | propose | apply]
- Brain / AGENTS: [N deleted, M condensed, K merged; AGENTS sections updated]
- Hindsight: [bank_id, invalidated memory_ids (reversible via restore=true), mental model status: pending/succeeded/failed]
- Skills: [N findings, M applied]
- Integrity check: [./scripts/check-brain-integrity.sh PASS/FAIL]
```
