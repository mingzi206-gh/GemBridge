#!/usr/bin/env bash
# Generalized Multi-Agent Parallel Worktree & OpenSpec Lane Manager.
# POTETO_LANE_VERSION=2
# Requires: git, python3 (3.10+)
# Usage:
#   ./scripts/agent-lane.sh list
#   ./scripts/agent-lane.sh spawn <gemini|codex|human> <lane-slug> [--change <change-id>] [--kind <feat|fix|refactor|docs|chore|spike>] [--base <ref>]
#   ./scripts/agent-lane.sh check-scope <lane-slug> [--base <ref-or-sha>] -- <allowed-prefix> [allowed-prefix ...]
#   ./scripts/agent-lane.sh teardown <lane-slug> [--base <ref>] [--allow-unmerged] [--allow-detached]

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERR] python3 (3.10+) is required." >&2
  exit 1
fi

python3 - "${ROOT_DIR}" "$@" <<'PY'
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

if sys.version_info < (3, 10):
    print("[ERR] Python 3.10+ required.", file=sys.stderr)
    sys.exit(1)

root_arg = Path(sys.argv[1]).resolve()
args = sys.argv[2:]
cmd = args[0] if args else "list"

def run(cmd_list: list[str], cwd: Path, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(cmd_list, cwd=str(cwd), capture_output=True, text=True, check=check)

def run_bytes(cmd_list: list[str], cwd: Path) -> bytes:
    proc = subprocess.run(cmd_list, cwd=str(cwd), capture_output=True)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Command failed ({' '.join(cmd_list)}): {err}")
    return proc.stdout

# Resolve real Git top-level and common dir
try:
    top_dir = Path(run(["git", "rev-parse", "--show-toplevel"], root_arg).stdout.strip()).resolve()
    common_dir = Path(run(["git", "rev-parse", "--git-common-dir"], top_dir).stdout.strip())
    if not common_dir.is_absolute():
        common_dir = (top_dir / common_dir).resolve()
    else:
        common_dir = common_dir.resolve()
except subprocess.CalledProcessError as exc:
    print(f"[ERR] Not a valid Git repository: {root_arg} ({exc.stderr.strip()})", file=sys.stderr)
    sys.exit(1)

repo_name = top_dir.name
wt_root = (top_dir.parent / f"{repo_name}-worktrees").resolve()

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
CHANGE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$")
VALID_AGENTS = {"gemini", "codex", "human"}
VALID_KINDS = {"feat", "fix", "refactor", "docs", "chore", "spike"}

def validate_slug(slug: str) -> str:
    if not SLUG_RE.match(slug) or ".." in slug or "/" in slug:
        print(f"[ERR] Invalid lane slug '{slug}'. Expected single segment matching {SLUG_RE.pattern}", file=sys.stderr)
        sys.exit(1)
    return slug

def registered_worktrees() -> dict[Path, dict[str, str]]:
    out = run(["git", "worktree", "list", "--porcelain"], top_dir).stdout
    entries: dict[Path, dict[str, str]] = {}
    cur: dict[str, str] = {}
    for line in out.splitlines() + [""]:
        if not line.strip():
            if "worktree" in cur:
                entries[Path(cur["worktree"]).resolve()] = cur
            cur = {}
            continue
        parts = line.split(" ", 1)
        cur[parts[0]] = parts[1] if len(parts) > 1 else "true"
    return entries

def verify_existing_lane(slug: str) -> tuple[Path, dict[str, str]]:
    validate_slug(slug)
    target = (wt_root / slug).resolve()
    try:
        target.relative_to(wt_root)
    except ValueError:
        print(f"[ERR] Lane path escapes worktree root: {target}", file=sys.stderr)
        sys.exit(1)
    if target == top_dir:
        print("[ERR] Refusing to operate on main repository worktree.", file=sys.stderr)
        sys.exit(1)
    if not target.is_dir():
        print(f"[ERR] Worktree directory not found: {target}", file=sys.stderr)
        sys.exit(1)
    wts = registered_worktrees()
    if target not in wts:
        print(f"[ERR] Directory is not a registered git worktree of {repo_name}: {target}", file=sys.stderr)
        sys.exit(1)
    wt_common = Path(run(["git", "rev-parse", "--git-common-dir"], target).stdout.strip())
    if not wt_common.is_absolute():
        wt_common = (target / wt_common).resolve()
    else:
        wt_common = wt_common.resolve()
    if wt_common != common_dir:
        print(f"[ERR] Worktree {target} belongs to a different Git repository.", file=sys.stderr)
        sys.exit(1)
    return target, wts[target]

def verify_base_ref(base_ref: str) -> str:
    proc = run(["git", "rev-parse", "--verify", "--quiet", f"{base_ref}^{{commit}}"], top_dir, check=False)
    if proc.returncode != 0:
        print(f"[ERR] Base ref '{base_ref}' does not resolve to a valid commit.", file=sys.stderr)
        sys.exit(1)
    return proc.stdout.strip()

if cmd == "list":
    print(f"=== Active Git Worktrees ({repo_name}) ===")
    print(run(["git", "worktree", "list"], top_dir).stdout.rstrip())
    if (top_dir / "openspec").is_dir():
        if shutil.which("openspec"):
            print("\n=== Active OpenSpec Changes ===")
            proc = run(["openspec", "list"], top_dir, check=False)
            print(proc.stdout.rstrip())
        else:
            print("\n[WARN] openspec/ exists but 'openspec' CLI is not on PATH.", file=sys.stderr)
    sys.exit(0)

if cmd == "spawn":
    if len(args) < 3:
        print("Usage: agent-lane.sh spawn <gemini|codex|human> <lane-slug> [--change <id>] [--kind <kind>] [--base <ref>]", file=sys.stderr)
        sys.exit(1)
    agent = args[1]
    slug = validate_slug(args[2])
    if agent not in VALID_AGENTS:
        print(f"[ERR] Invalid agent '{agent}'. Allowed: {', '.join(sorted(VALID_AGENTS))}", file=sys.stderr)
        sys.exit(1)
    change_id = ""
    kind = "feat"
    base_ref = "main"
    i = 3
    while i < len(args):
        if args[i] == "--change" and i + 1 < len(args):
            change_id = args[i + 1]; i += 2
        elif args[i] == "--kind" and i + 1 < len(args):
            kind = args[i + 1]; i += 2
        elif args[i] == "--base" and i + 1 < len(args):
            base_ref = args[i + 1]; i += 2
        else:
            print(f"[ERR] Unknown or incomplete argument: {args[i]}", file=sys.stderr)
            sys.exit(1)
    if kind not in VALID_KINDS:
        print(f"[ERR] Invalid kind '{kind}'. Allowed: {', '.join(sorted(VALID_KINDS))}", file=sys.stderr)
        sys.exit(1)
    if change_id and not CHANGE_RE.match(change_id):
        print(f"[ERR] Invalid change_id '{change_id}'.", file=sys.stderr)
        sys.exit(1)

    base_sha = verify_base_ref(base_ref)
    branch = f"{agent}/{kind}/{slug}"
    target = (wt_root / slug).resolve()
    wt_root.mkdir(parents=True, exist_ok=True)

    if target.exists():
        verified_target, info = verify_existing_lane(slug)
        cur_ref = run(["git", "symbolic-ref", "-q", "--short", "HEAD"], verified_target, check=False).stdout.strip()
        if cur_ref != branch:
            print(f"[ERR] Worktree {verified_target} is on '{cur_ref or 'DETACHED'}', expected '{branch}'.", file=sys.stderr)
            sys.exit(1)
        print(f"[INFO] Reusing verified worktree: {verified_target} (branch: {cur_ref})")
    else:
        proc = run(["git", "worktree", "add", "-b", branch, str(target), base_ref], top_dir, check=False)
        if proc.returncode != 0:
            print(f"[ERR] Failed to create worktree: {proc.stderr.strip()}", file=sys.stderr)
            sys.exit(1)
        print(f"[OK] Spawned isolated worktree: {target} (branch: {branch}, base: {base_sha[:12]})")

    # Validate OpenSpec inside the TARGET worktree when change_id is supplied
    if change_id:
        if not (target / "openspec").is_dir():
            print(f"[ERR] --change '{change_id}' requested, but openspec/ does not exist in target worktree {target}.", file=sys.stderr)
            sys.exit(1)
        if not (target / "openspec" / "changes" / change_id).is_dir():
            print(f"[ERR] OpenSpec change '{change_id}' not found inside target worktree (commit or create it in branch first).", file=sys.stderr)
            sys.exit(1)
        if not shutil.which("openspec"):
            print("[ERR] OpenSpec change validation requested, but 'openspec' CLI is not installed.", file=sys.stderr)
            sys.exit(1)
        val = run(["openspec", "validate", change_id, "--strict"], target, check=False)
        if val.returncode != 0:
            print(f"[ERR] OpenSpec strict validation failed in {target}:\n{val.stdout}\n{val.stderr}", file=sys.stderr)
            sys.exit(1)
        print(f"[OK] OpenSpec change '{change_id}' strictly validated in {target}")
    sys.exit(0)

if cmd == "check-scope":
    if len(args) < 3:
        print("Usage: agent-lane.sh check-scope <lane-slug> [--base <ref-or-sha>] -- <prefix...>", file=sys.stderr)
        sys.exit(1)
    slug = args[1]
    base_ref = "main"
    prefixes: list[str] = []
    i = 2
    after_sep = False
    while i < len(args):
        if not after_sep and args[i] == "--":
            after_sep = True; i += 1; continue
        if not after_sep and args[i] == "--base" and i + 1 < len(args):
            base_ref = args[i + 1]; i += 2; continue
        prefixes.append(args[i]); i += 1

    if not prefixes:
        print("[ERR] Provide at least one allowed path prefix.", file=sys.stderr)
        sys.exit(1)

    norm_prefixes: list[str] = []
    for raw_p in prefixes:
        p = raw_p.strip()
        if not p or p.startswith("/") or ".." in Path(p).parts or any(ch in p for ch in "*?[]"):
            print(f"[ERR] Invalid scope prefix '{raw_p}' (must be non-empty relative path without '..' or globs).", file=sys.stderr)
            sys.exit(1)
        norm_prefixes.append(p.rstrip("/"))

    target, _ = verify_existing_lane(slug)
    base_sha = verify_base_ref(base_ref)

    try:
        raw_sets = [
            run_bytes(["git", "diff", "-z", "--no-renames", "--name-only", f"{base_sha}...HEAD"], target),
            run_bytes(["git", "diff", "-z", "--no-renames", "--cached", "--name-only"], target),
            run_bytes(["git", "diff", "-z", "--no-renames", "--name-only"], target),
            run_bytes(["git", "ls-files", "-z", "--others", "--exclude-standard"], target),
        ]
    except RuntimeError as exc:
        print(f"[ERR] {exc}", file=sys.stderr)
        sys.exit(1)

    changed_paths: set[str] = set()
    for blob in raw_sets:
        for item in blob.split(b"\x00"):
            if item:
                changed_paths.add(item.decode("utf-8", errors="surrogateescape"))

    violations: list[str] = []
    for rel_path in sorted(changed_paths):
        allowed = any(rel_path == pref or rel_path.startswith(pref + "/") for pref in norm_prefixes)
        if not allowed:
            violations.append(rel_path)

    if violations:
        print(f"[SCOPE VIOLATION] Out-of-scope files in lane '{slug}' (allowed: {', '.join(norm_prefixes)}):", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        sys.exit(1)

    print(f"[OK] All {len(changed_paths)} changed/untracked files in '{slug}' stay within allowed write scope.")
    sys.exit(0)

if cmd == "teardown":
    if len(args) < 2:
        print("Usage: agent-lane.sh teardown <lane-slug> [--base <ref>] [--allow-unmerged] [--allow-detached]", file=sys.stderr)
        sys.exit(1)
    slug = args[1]
    base_ref = "main"
    allow_unmerged = False
    allow_detached = False
    i = 2
    while i < len(args):
        if args[i] == "--base" and i + 1 < len(args):
            base_ref = args[i + 1]; i += 2
        elif args[i] == "--allow-unmerged":
            allow_unmerged = True; i += 1
        elif args[i] == "--allow-detached":
            allow_detached = True; i += 1
        else:
            print(f"[ERR] Unknown argument: {args[i]}", file=sys.stderr)
            sys.exit(1)

    target, _ = verify_existing_lane(slug)
    cwd_real = Path.cwd().resolve()
    try:
        cwd_real.relative_to(target)
        print(f"[ERR] Refusing to teardown current working directory ({cwd_real}).", file=sys.stderr)
        sys.exit(1)
    except ValueError:
        pass

    status_out = run_bytes(["git", "status", "--porcelain=v1", "-z"], target)
    if status_out:
        print(f"[ERR] Worktree {target} has uncommitted or untracked changes; refusing teardown.", file=sys.stderr)
        sys.exit(1)

    base_sha = verify_base_ref(base_ref)
    target_sha = run(["git", "rev-parse", "--verify", "HEAD^{commit}"], target).stdout.strip()
    sym_proc = run(["git", "symbolic-ref", "-q", "--short", "HEAD"], target, check=False)
    branch_name = sym_proc.stdout.strip() if sym_proc.returncode == 0 else ""

    if not branch_name:
        if not allow_detached:
            print(f"[ERR] Worktree {target} is on detached HEAD ({target_sha[:12]}); refusing teardown. Pass --allow-detached only if you intend to discard detached worktree state.", file=sys.stderr)
            sys.exit(1)

    anc = run(["git", "merge-base", "--is-ancestor", target_sha, base_sha], top_dir, check=False)
    if anc.returncode == 1:
        if not allow_unmerged:
            print(f"[ERR] Commit {target_sha[:12]} (branch '{branch_name or 'DETACHED'}') is NOT merged into {base_ref}. Pass --allow-unmerged to remove worktree while keeping branch.", file=sys.stderr)
            sys.exit(1)
        if not branch_name:
            print(f"[ERR] Cannot preserve unmerged detached HEAD ({target_sha[:12]}) without a branch ref; create a branch first or pass --allow-detached.", file=sys.stderr)
            sys.exit(1)
    elif anc.returncode != 0:
        print(f"[ERR] Git merge-base check failed: {anc.stderr.strip()}", file=sys.stderr)
        sys.exit(1)

    rem = run(["git", "worktree", "remove", str(target)], top_dir, check=False)
    if rem.returncode != 0:
        print(f"[ERR] Failed to remove worktree: {rem.stderr.strip()}", file=sys.stderr)
        sys.exit(1)
    print(f"[OK] Removed worktree {target} (commit {target_sha[:12]}, branch {branch_name or 'DETACHED'}).")
    sys.exit(0)

print(f"[ERR] Unknown command: {cmd}", file=sys.stderr)
sys.exit(1)
PY
