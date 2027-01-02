---
name: review
description: >-
  Principle-grounded independent read-only review of code changes, PRs, or plans. Use when asked
  to review, critique, or assess quality of work — "review", "review this", "code review", "check this".
---

# Review

Thorough independent read-only review grounded in project principles. **Do NOT make code edits or run mutating build/codegen/signing commands — the review verdict is the deliverable.**

Track review steps using the host's native task checklist or GembridgeCF `collab_board` review notes.

## Step 1 — Load Principles & Repo Rules

Read `AGENTS.md`, `OWNERS.md` (if present), and `brain/principles.md` along with every linked `[[wikilink]]` principle file.

**Do NOT skip this. Always read fresh.**

## Step 2 — Determine Scope

Infer what to review from context (`git diff <base_commit>...HEAD`, verification outputs, evidence bound to `verified_commit_sha`, or referenced plans/PRs). If genuinely ambiguous, ask.

Auto-detect depth:
- **BIG CHANGE** (3+ files, 50+ lines, new architecture, frozen contracts, or approval-gated area) — full pipeline.
- **SMALL CHANGE** (under those thresholds, zero approval gates/frozen contracts) — focused pipeline.

## Step 3 — Gather Context (Strictly Read-Only)

For **SMALL CHANGE** reviews, read files directly in the current read-only context.
For **BIG CHANGE** reviews, use host-supported read-only subagents if available, or staged read-only reads in the coordinator context, to inspect:
- Diff, callers, frozen shared contracts, and downstream impact
- Worker-supplied raw verification outputs and acceptance evidence (bound to the exact current commit SHA)
- Static zero-write checks only (for example `./scripts/check-brain-integrity.sh` or read-only `git diff`/`check-scope`). Never run commands that generate code, mutate build directories, or sign artifacts.

## Step 4 — Gather Domain Skills

Check `.agents/skills/` for skills matching the review's domain and apply their rules.

## Step 5 — Assessment Pipeline

Work through all sections in order against loaded principles:

### 1. Scope, Lease & Approval-Gate Check
- Inspect `git diff --stat` and `check-scope` results against assigned `write_scope` and `OWNERS.md`. Any out-of-scope edit or missing/expired `collab_board` lease on frozen contracts is a **`P0`** violation.
- Verify every triggered Human-Approval Gate in `AGENTS.md` and `poteto-mode/SKILL.md` (including normal remote `git push`) has explicit user approval bound to the current commit SHA.

### 2. Architecture
- Component boundaries, dependency graph, frozen shared contracts, security, privacy, entitlements, and external-call boundaries.

### 3. Code Quality
- DRY discipline, error handling, missing edge cases, bolted-on patches vs `redesign-from-first-principles`.

### 4. Proof-of-Work & Three-Step Anti-Regression Closure
- Verify worker-provided execution verification outputs match `brain/verification.md` and exited `0` with zero unintended skips on the current commit SHA.
- Verify UI/hardware/system changes include concrete success evidence (screenshots, recordings, or sanitized logs).
- For bug fixes, verify all three closure steps:
  1. Flawed example patterns deleted/refactored across the repo
  2. Regression test, lint rule, or preflight check added and passing
  3. Repo-specific non-automatable rule recorded in Git-tracked `brain/` with valid index reachability (Hindsight alone cannot substitute for Git-inherited repo knowledge), or explicitly covered by an automated check

### 5. Performance
- Query/I/O patterns, memory usage, caching, and hot-path complexity.

## Step 6 — Issue Format (Unified P0 / P1 / P2)

**Report ALL `P0` and `P1` issues without artificial per-section caps.** Group `P2` items concisely.
Number each issue (`1`, `2`, `3`...) with:
- Concrete problem and exact `file:line` references
- Unified severity:
  - **P0 (Blocker — Never Waivable)**: Broken behavior, security/privacy/approval-gate violation, scope or lease violation, missing/stale proof-of-work, failing or skipped required checks, or uncleaned root cause.
  - **P1 (Major — Blocks by Default)**: Missing regression tests, architectural boundary violation, incomplete three-step closure, or major correctness/maintainability risk. Blocks merge unless the user explicitly records a waiver (`waived` status, approver, scope, rationale, and follow-up task).
  - **P2 (Minor — Non-Blocking)**: Style, naming, minor docs, or polish.
- Recommended fix mapped to principles (include 2-3 alternatives only when genuine architectural trade-offs exist; do not fabricate filler options for obvious bug fixes).

## Step 7 — Verdict (Aligned with Merge Gating)

- **LGTM / Accept**: Zero open `P0`, zero open unwaived `P1`, all verification gates exit `0` on current commit SHA, scope and leases verified.
- **Accept with P2 Notes**: Zero open `P0` and zero open unwaived `P1`; only non-blocking `P2` noted.
- **Revise (Blocked)**: Any open `P0` or open unwaived `P1` found. List exact blocking items with `file:line` references. (Review cap: 2 rounds; escalate if the same blocker repeats twice without new evidence.)

## Interaction Rules
- Never edit code or run mutating commands — present findings and wait for direction
- Present all sections together, then ask for feedback once at the end
- Per `prove-it-works`: never approve unverified claims or stale commit evidence
