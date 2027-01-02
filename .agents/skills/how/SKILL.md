---
name: how
description: Explain how something works in this codebase by exploring code and producing a clear architectural explanation. Optionally critique the architecture for issues.
---

# How

Explore the codebase to answer "how does X work?" questions. Produce clear architectural explanations at the level of a senior engineer onboarding onto a subsystem — enough to build a working mental model, not so much that it reads like annotated source code.

Two modes:
1. **Explain** (default) — explore the codebase and produce a clear explanation
2. **Critique** — explain first, then run independent architectural critiques to identify real issues

## Host Capability Probe (Mandatory Before Delegating)
Check whether the current host supports spawning parallel read-only subagents or separate model contexts:
- **Parallel subagents available**: Fan out independent exploration angles / critic lenses in parallel (read-only).
- **Single-context host (no subagent spawning)**: Execute the same exploration angles or critic lenses sequentially as distinct read-only passes in the coordinator context, explicitly labeling each pass before synthesizing.

## Explain Mode

### Step 1 — Understand the Question and Assess Complexity
Parse what the user is asking about and identify the scope. If ambiguous, state your best interpretation before exploring.

**Assess complexity:**
- **Simple** (single module, small utility, narrow function question): Explore and explain in a single read-only pass (Step 2b).
- **Complex** (multi-file subsystem, cross-cutting feature, architectural overview): Split into 2-4 orthogonal exploration angles first (Step 2a), then synthesize (Step 3).

### Step 2a — Explore (complex questions only)
Decompose the question into 2-4 distinct slices (for example: data model/state, execution pipeline, external boundaries). Run them in parallel if the host supports read-only subagents, or sequentially if single-context.

Give each pass `references/explorer-prompt.md` plus its angle. Each pass uses the host's read-only file enumeration, search, and file reading tools (for example, GembridgeCF `files_glob`, `files_search_batch`, `files_read_batch`), traces the real call chain without guessing, and returns structured findings.

### Step 2b — Direct Explain (simple questions)
Run a single read-only pass following `references/explainer-prompt.md` to explore and write the explanation directly. Proceed to Step 4.

### Step 3 — Synthesize (complex questions only)
Reconcile overlapping findings, resolve contradictions against actual code, and weave the slices into one coherent explanation following `references/explainer-prompt.md`.

### Step 4 — Present
Present the explanation directly using the relevant sections: **Overview**, **Key Concepts**, **How It Works**, **Where Things Live**, and **Gotchas**.

## Critique Mode

Triggered when the user asks for architectural issues, problems, or improvements.

### Step 1 — Explain First
Run the full Explain flow (Steps 1-4) before critiquing.

### Step 2 — Run Independent Critics
Run 2-3 independent read-only architectural critiques using distinct models/subagents if available in the current host, or 2-3 sequential read-only passes with distinct lenses (correctness & boundaries, concurrency & failure modes, simplicity & maintainability) if single-context.

Pass each critic `references/critic-prompt.md`, `references/critique-rubric.md`, the Step 1 explanation, and the relevant file paths.

### Step 3 — Lead Judgment & Review Severity Mapping
Act as a pragmatic lead, not a passive aggregator:
- **Act on** — Architectural problems worth fixing now (maps to `P0` if correctness/security-breaking, or `P1` if structural blocker when carried into merge review)
- **Consider** — Real concerns needing cost/benefit judgment (maps to `P1` or `P2` depending on impact)
- **Noted** — Valid low-priority observations (maps to non-blocking `P2`; never blocks merge on its own)
- **Dismissed** — Incorrect, missing context, or pure style preference

Present the explanation first, then the critique verdict below it.
