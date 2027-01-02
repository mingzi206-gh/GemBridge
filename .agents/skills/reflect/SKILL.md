---
name: reflect
description: >-
  Reflect on the conversation and persist learnings to structural checks, brain/, skills, or
  Hindsight. Use when wrapping up, after mistakes or corrections, or when significant knowledge
  was gained. Triggers: "reflect", "remember this".
---

# Reflect

Review the conversation and persist learnings — to structural checks first, then Git-tracked `brain/`, `.agents/skills/`, or Hindsight.

## Process

1. **Read `AGENTS.md` and `brain/index.md`** to get the fixed `project_id` / `hindsight_bank` / `collab_scope` and see what repo notes already exist. Never derive `hindsight_bank` from a worktree basename.
2. **Scan the conversation** for mistakes, corrections, workflow preferences, codebase gotchas, tool quirks, architectural decisions, and repeated manual steps.
3. **Skip** anything trivial or already captured in `brain/`, automated checks, or Hindsight.
4. **Route each learning** to the right destination (see Routing below).
5. **Update `brain/index.md`** if any `brain/` files were added or removed, then run `./scripts/check-brain-integrity.sh`.

## Routing

### 1. Structural enforcement check (Highest Priority)
Before writing prose to `brain/`, ask: can this be a lint rule, type constraint, preflight script, or regression test? If yes, encode it structurally and skip duplicating it in `brain/` (see `brain/principles/encode-lessons-in-structure.md`).

### 2. Repo-tracked knowledge (`brain/`)
Repo-specific gotchas, non-automatable invariants, verification matrices, and architecture pointers that every worktree and agent must inherit from Git. Follow `.agents/skills/brain/SKILL.md`. Hindsight cannot substitute for Git-inherited repo knowledge.

### 3. Cross-session & cross-project memory (Hindsight)
- **Default bank**: Always target the configured `hindsight_bank` from `AGENTS.md`.
- **`global` bank promotion (Restricted)**: Only cross-project stable rules or general user preferences may enter `global`, and ONLY with explicit user authorization. Never write secrets, tokens, raw sensitive logs, PII, or private repo architecture into `global`.
- **Idempotency & completion**: Query existing memories with `recall` before writing to avoid duplicates. Use `sync_retain` for critical facts (or explicitly check async completion if using `retain`). Record `bank_id` and status (`succeeded` / `pending` / `failed`).
- **Degradation rule**: If Hindsight is unavailable, report the failure explicitly — never silently dump Hindsight-scoped notes into `brain/` or `AGENTS.md` as a substitute.

### 4. Skill improvements (`.agents/skills/<skill>/`)
Update local project skills only when directly relevant to this repo. **Never auto-sync changes to an external shared template repository without explicit user approval.**

### 5. Backlog items
Follow-up work that cannot be done during reflection belongs in `openspec/changes/` or GembridgeCF `collab_board`.

## Summary

```
## Reflect Summary
- Structural: [rules/scripts/tests added]
- Brain: [files created/updated, one-line each]
- Hindsight: [bank_id, dedup check, sync_retain status: succeeded/pending/failed/degraded]
- Skills: [local skill files modified, one-line each]
- Integrity check: [./scripts/check-brain-integrity.sh PASS/FAIL]
```
