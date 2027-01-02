---
name: brain
description: >-
  Read/write Git-tracked brain files (vault at brain/). Use for any task that persists repo-level
  knowledge — reflection, planning, or direct edits. Triggers: brain/ modifications, "add to brain".
---

# Brain

Git-tracked persistent project knowledge at `brain/`. Every agent, skill, and worktree inherits it directly from the repository commit tree.

Before adding anything, ask: "Does this genuinely improve how future tasks in this repo operate?" If the answer isn't a clear yes, don't write it.

## Brain vs Hindsight Boundary
- **Write to `brain/`** (Git-tracked): Repo-specific architecture pointers, verification matrices, engineering principles, plan summaries, and non-automatable codebase gotchas that every worktree and collaborator must inherit.
- **Write to Hindsight** (`hindsight` MCP `sync_retain` / `retain` on the repo's configured `hindsight_bank` from `AGENTS.md`, or `global` only with explicit user approval): Cross-session context, user workflow preferences, cross-project stable rules, and mental models. Never copy full `brain/` files into Hindsight, never store secrets/tokens/PII/private repo data in `global`, and never use Hindsight to replace Git-inherited repo knowledge.

## Before Writing

Read `AGENTS.md` and `brain/index.md` first, then read the relevant entrypoint for your topic:
- `brain/principles.md` for principle updates
- `brain/plans/index.md` for plan updates
- `brain/verification.md` for verification gates

## Structure

```
brain/
├── index.md              <- root entry point, links to everything
├── principles.md         <- index for principles/
├── principles/           <- 16 engineering and design principles
├── verification.md       <- 3-tier CI-aligned automated & interactive proof-of-work gates
├── codebase/             <- optional project-specific pointers and gotchas
└── plans/                <- phased plans (or concise OpenSpec trade-off summaries)
```

**Rules:**
- One topic per file. `brain/codebase/deploy-gotchas.md`, not a mega-file.
- Maintain existing index entrypoints: `brain/index.md`, `brain/principles.md`, `brain/plans/index.md`.
- If you introduce a new top-level category, add a link-only index entrypoint for it.
- `brain/index.md` is the root. Every `.md` file in `brain/` must be reachable from it.
- File names: lowercase, hyphenated. `worktree-gotchas.md`. No symlinks inside `brain/`.

## Wikilinks

Format: `[[section/file-name]]`. Resolution order: same directory, then relative path, then vault root. Heading anchors (`[[file#heading]]`) are stripped during resolution.

## Writing Style

- Bullets over prose. No preamble.
- Plain markdown with `# Title`. No Obsidian frontmatter.
- Keep notes under ~50 lines. Split if longer.
- Prefer linking authoritative repo docs (`AGENTS.md`, `OWNERS.md`, `openspec/specs/`, `docs/adr/`) over duplicating them.

## After Writing

1. Update `brain/index.md` and any relevant sub-index for files added or removed.
2. Run `./scripts/check-brain-integrity.sh` to verify zero broken links and zero orphans.

## Durability Test

Ask: "Would I include this in a prompt for a *different* task in this repository?"
- **Yes, repo-specific & non-automatable** -> write to `brain/`.
- **Yes, cross-session or cross-project** -> retain in Hindsight (`hindsight_bank`, or `global` only if approved and sanitized).
- **No, it's automatable** -> encode as a test, lint rule, or preflight check instead.
- **No, it's a skill issue** -> update `.agents/skills/<skill>/` directly.
- **No, it's ephemeral task state** -> track in GembridgeCF `collab_board` or `openspec/changes/`.
