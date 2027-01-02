## Summary & Motivation
- **What & Why**: 

## Spec, Lane & Contract Scope
- **OpenSpec Change / Issue**: `openspec/changes/<change-id>` or `Closes #<issue>` (or `N/A — Trivial`)
- **Assigned Parallel Lane**: `<lane-name from OWNERS.md>`
- **Frozen Shared Contracts Touched**: `None` (or `collab_board` `lease_id`: `<lease_id>`)

## Blast Radius & Rollback Plan
- **Tier**: `Trivial` | `Rigorous`
- **Breaking Changes / Migration**: `None`
- **Rollback Plan**: `git revert <squash-commit-sha>` (add service/config rollback steps if touching daemon or persistent state)

## Three-Tier Verification Evidence
- **Verified Commit SHA**: `<full-or-short-sha>`
- [ ] **Tier 1 (Zero-Write Static & Governance)**: `just lint` (`check-brain-integrity.sh` + `sync-codeowners.py --check` + linter/typecheck) exited `0`
- [ ] **Tier 2 (Isolated Unit / Integration / E2E)**: `just test` exited `0`
- [ ] **Independent Read-Only Review**: `0` open `P0` and `0` open unwaived `P1`

## Hygiene Checklist
- [ ] PR title follows **Conventional Commits** (`feat(scope): ...`, `fix(scope): ...`, etc.) for Squash Merge & SemVer changelog
- [ ] Zero hardcoded secrets, `.env` files, SQLite runtime databases, or OS/index cache files staged
