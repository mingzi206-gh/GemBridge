# Verification & Acceptance Evidence — GemBridge

## 1. Static Zero-Write Review Checks (`just lint` — Safe for Independent Reviewers)
Read-only checks that never mutate source files, build artifacts, or signing state:
1. Governance, Brain wikilink & CODEOWNERS drift integrity:
   ```bash
   ./scripts/check-brain-integrity.sh --mode project
   python3 ./scripts/sync-codeowners.py --check
   ```
2. Check-only linters / typechecks (no `--fix` or `--write`):
   ```bash
   just lint
   ```

## 2. Isolated Execution Verification (`just test` — Run by Worker in Isolated Worktree)
Commands that may create build caches or test artifacts inside the worker's isolated worktree (aligned with CI; reviewers verify raw outputs and `VERIFIED_COMMIT_SHA` rather than re-running mutating builds):
```bash
just test
just verify
```

## 3. Implementation & Release Mutation Operations (`just fmt` & Release Packaging)
Commands that modify source files, generate code/projects, compile `.github/CODEOWNERS`, sign binaries, or package releases — restricted to implementation or human-approved release stages:
```bash
just fmt
just sync-owners
```

## 4. Interactive & Behavioral Acceptance Evidence Matrix
For user-facing UI, API, or system-integration changes, bind concrete success evidence to `VERIFIED_COMMIT_SHA` in `.github/pull_request_template.md` (never rely on failure-only traces or skipped tests):

| Scenario | Required Evidence |
| :--- | :--- |
| Primary user flow | Passing E2E / behavioral test count (0 unintended skips) + screenshot or recording |
| Error & recovery path | Expected UI/API state + sanitized diagnostic log |
| Build / packaging gate | Clean build output + artifact / `/health` probe verification |
