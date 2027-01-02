#!/usr/bin/env bash
# Deterministic Poteto v3 governance, brain wikilink, core skill, Git hooks, CODEOWNERS, and de-Claude integrity checker.
# POTETO_TEMPLATE_VERSION=3
# Requires: Python 3.10+
# Usage:
#   ./scripts/check-brain-integrity.sh [--mode project|template] [--root /path/to/dir]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
MODE="project"
ROOT_DIR="${DEFAULT_ROOT}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="${2:?Missing value for --mode}"; shift 2 ;;
    --root) ROOT_DIR="${2:?Missing value for --root}"; shift 2 ;;
    *) echo "[ERR] Unknown argument: $1" >&2; exit 1 ;;
  esac
done

if [[ "${MODE}" != "project" && "${MODE}" != "template" ]]; then
  echo "[ERR] --mode must be 'project' or 'template'" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERR] python3 (>= 3.10) is required." >&2
  exit 1
fi

python3 - "${ROOT_DIR}" "${MODE}" <<'PY'
import os
import posixpath
import re
import subprocess
import sys
from pathlib import Path

if sys.version_info < (3, 10):
    print(f"[ERR] Python 3.10+ required, found {sys.version_info.major}.{sys.version_info.minor}", file=sys.stderr)
    sys.exit(1)

root = Path(sys.argv[1]).resolve()
mode = sys.argv[2]
errors: list[str] = []

def is_within(path: Path, base: Path) -> bool:
    try:
        path.resolve().relative_to(base.resolve())
        return True
    except ValueError:
        return False

def strip_code_blocks(text: str) -> str:
    text = re.sub(r"```[\s\S]*?```", "", text)
    text = re.sub(r"`[^`\n]*`", "", text)
    return text

brain_dir = root / "brain"
index_file = brain_dir / "index.md"
md_files: dict[str, Path] = {}

if not brain_dir.is_dir() or not index_file.is_file():
    errors.append("Missing brain/ directory or brain/index.md")
else:
    if brain_dir.is_symlink() or not is_within(brain_dir, root):
        errors.append("brain/ must be a regular directory inside repository root")

    for p in sorted(brain_dir.rglob("*")):
        if not p.is_file() and not p.is_symlink():
            continue
        rel = p.relative_to(brain_dir).as_posix()
        if p.is_symlink():
            errors.append(f"Symlink not allowed inside brain/: brain/{rel}")
            continue
        if not is_within(p, brain_dir):
            errors.append(f"Path escapes brain/: brain/{rel}")
            continue
        if p.suffix == ".md":
            md_files[rel] = p
        elif mode == "template" and rel == "verification.md.tmpl":
            md_files["verification.md"] = p

    link_re = re.compile(r"\[\[([^\]]+)\]\]")

    def resolve_link(src_rel: str, raw: str) -> str | None:
        target = raw.split("|", 1)[0].strip()
        if not target:
            return None
        if target.startswith("#"):
            return src_rel
        target = target.split("#", 1)[0].strip()
        if not target:
            return src_rel
        cand_names = [target] if target.endswith(".md") else [f"{target}.md"]
        src_parent = posixpath.dirname(src_rel)
        for name in cand_names:
            for candidate in (
                posixpath.normpath(posixpath.join(src_parent, name)) if src_parent else posixpath.normpath(name),
                posixpath.normpath(name),
            ):
                if candidate.startswith("../") or candidate == ".." or candidate.startswith("/"):
                    continue
                if candidate in md_files:
                    return candidate
        return None

    adj: dict[str, set[str]] = {f: set() for f in md_files}
    for rel, real_path in sorted(md_files.items()):
        try:
            text = real_path.read_text(encoding="utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"Invalid UTF-8 in brain/{rel}: {exc}")
            continue
        if not text.strip():
            errors.append(f"Empty brain file: brain/{rel}")
            continue
        cleaned = strip_code_blocks(text)
        for m in link_re.finditer(cleaned):
            raw = m.group(1)
            resolved = resolve_link(rel, raw)
            if resolved is None:
                errors.append(f"Broken wikilink in brain/{rel}: [[{raw}]]")
            else:
                adj[rel].add(resolved)

    visited: set[str] = set()
    queue = ["index.md"]
    while queue:
        cur = queue.pop(0)
        if cur in visited:
            continue
        visited.add(cur)
        for nxt in adj.get(cur, ()):
            if nxt not in visited:
                queue.append(nxt)

    for orph in sorted(set(md_files.keys()) - visited):
        errors.append(f"Orphaned brain file unreachable from brain/index.md: brain/{orph}")

    expected_principles = [
        "boundary-discipline.md",
        "cost-aware-delegation.md",
        "encode-lessons-in-structure.md",
        "exhaust-the-design-space.md",
        "experience-first.md",
        "fix-root-causes.md",
        "foundational-thinking.md",
        "guard-the-context-window.md",
        "make-operations-idempotent.md",
        "migrate-callers-then-delete-legacy-apis.md",
        "never-block-on-the-human.md",
        "outcome-oriented-execution.md",
        "prove-it-works.md",
        "redesign-from-first-principles.md",
        "serialize-shared-state-mutations.md",
        "subtract-before-you-add.md",
    ]
    for pname in expected_principles:
        p = brain_dir / "principles" / pname
        if not p.is_file() or not p.read_text(encoding="utf-8", errors="strict").strip():
            errors.append(f"Missing or empty required principle: brain/principles/{pname}")

# Required AGENTS file
agents_file = root / ("AGENTS.md.tmpl" if mode == "template" else "AGENTS.md")
if not agents_file.is_file() or not agents_file.read_text(encoding="utf-8", errors="strict").strip():
    errors.append(f"Missing or empty required file: {agents_file.name}")

# Check 7 core skills and required support files
core_skill_dirs = ["brain", "how", "meditate", "plan", "poteto-mode", "reflect", "review"]
required_core_assets = [
    ".agents/skills/brain/SKILL.md",
    ".agents/skills/how/SKILL.md",
    ".agents/skills/how/references/critic-prompt.md",
    ".agents/skills/how/references/critique-rubric.md",
    ".agents/skills/how/references/explainer-prompt.md",
    ".agents/skills/how/references/explorer-prompt.md",
    ".agents/skills/meditate/SKILL.md",
    ".agents/skills/meditate/references/agents.md",
    ".agents/skills/meditate/scripts/snapshot.sh",
    ".agents/skills/plan/SKILL.md",
    ".agents/skills/poteto-mode/SKILL.md",
    ".agents/skills/reflect/SKILL.md",
    ".agents/skills/review/SKILL.md",
]
for rel in required_core_assets:
    p = root / rel
    if p.is_symlink() or not p.is_file() or not is_within(p, root):
        errors.append(f"Missing or invalid core skill asset: {rel}")
    elif not p.read_text(encoding="utf-8", errors="strict").strip():
        errors.append(f"Empty core skill asset: {rel}")

snap = root / ".agents/skills/meditate/scripts/snapshot.sh"
if snap.is_file() and not os.access(snap, os.X_OK):
    errors.append("meditate/scripts/snapshot.sh is not executable (expected chmod +x)")

# Poteto v3 template & installed hook/CODEOWNERS checks
hook_names = [".githooks/pre-commit", ".githooks/commit-msg", ".githooks/pre-push"]
if mode == "template":
    v3_required_files = [
        *hook_names,
        "OWNERS.md.tmpl",
        "justfile.tmpl",
        ".github/pull_request_template.md",
        "scripts/agent-lane.sh",
        "scripts/apply-template.sh",
        "scripts/check-brain-integrity.sh",
        "scripts/sync-codeowners.py",
    ]
    v3_exec_files = [
        *hook_names,
        "scripts/agent-lane.sh",
        "scripts/apply-template.sh",
        "scripts/check-brain-integrity.sh",
        "scripts/sync-codeowners.py",
    ]
    for rel in v3_required_files:
        p = root / rel
        if p.is_symlink() or not p.is_file() or not is_within(p, root):
            errors.append(f"Missing or invalid v3 template asset: {rel}")
        elif not p.read_text(encoding="utf-8", errors="strict").strip():
            errors.append(f"Empty v3 template asset: {rel}")
    for rel in v3_exec_files:
        p = root / rel
        if p.is_file() and not os.access(p, os.X_OK):
            errors.append(f"Template script/hook is not executable (expected chmod +x): {rel}")

    sync_co = root / "scripts/sync-codeowners.py"
    if sync_co.is_file():
        st = subprocess.run([sys.executable, str(sync_co), "--self-test"], capture_output=True, text=True)
        if st.returncode != 0:
            errors.append(f"sync-codeowners.py --self-test failed: {st.stderr.strip() or st.stdout.strip()}")
else:
    if (root / ".githooks").is_dir():
        for rel in hook_names:
            hp = root / rel
            if not hp.is_file() or hp.is_symlink() or not is_within(hp, root):
                errors.append(f"Missing or invalid git hook in .githooks/: {rel}")
            elif not os.access(hp, os.X_OK):
                errors.append(f"Git hook is not executable (expected chmod +x): {rel}")

    sync_co = root / "scripts/sync-codeowners.py"
    if sync_co.is_file() and (root / "OWNERS.md").is_file() and (root / ".github/CODEOWNERS").is_file():
        co = subprocess.run([sys.executable, str(sync_co), "--check", "--root", str(root)], capture_output=True, text=True)
        if co.returncode != 0:
            errors.append(f"CODEOWNERS drift: {co.stderr.strip() or co.stdout.strip()}")

# Scan all text files inside the 7 core skill dirs + AGENTS/OWNERS files for host lock-in
forbidden_patterns = [
    (r"~/\.claude/", "Hardcoded ~/.claude/ path"),
    (r"\.claude/skills/", "Hardcoded .claude/skills/ directory"),
    (r"\.cursor/", "Hardcoded .cursor/ directory"),
    (r"\bTaskCreate\b|\bTaskUpdate\b|\bTaskList\b", "Claude Tasks tool reference"),
    (r"\bAskUserQuestion\b", "Claude AskUserQuestion tool reference"),
    (r"claude-opus-4\.6|claude-sonnet-4|composer-2|\bgeneralPurpose\b", "Hardcoded Claude/Cursor model or subagent_type"),
    (r"auto-index hook", "Non-existent auto-index hook assumption"),
    (r"\bmemory_manage\b", "Deprecated GemBridge builtin memory_manage reference (use Hindsight)"),
]

scan_targets: list[Path] = []
for sdir in core_skill_dirs:
    base = root / ".agents" / "skills" / sdir
    if base.is_dir():
        for p in sorted(base.rglob("*")):
            if p.is_file() and not p.is_symlink():
                scan_targets.append(p)
if agents_file.is_file() and not agents_file.is_symlink():
    scan_targets.append(agents_file)
owners_file = root / ("OWNERS.md.tmpl" if mode == "template" else "OWNERS.md")
if owners_file.is_file() and not owners_file.is_symlink():
    scan_targets.append(owners_file)

for target in scan_targets:
    rel = target.relative_to(root).as_posix()
    try:
        text = target.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"Invalid UTF-8 in {rel}: {exc}")
        continue
    for pat, label in forbidden_patterns:
        for m in re.finditer(pat, text, flags=re.IGNORECASE):
            line_no = text.count("\n", 0, m.start()) + 1
            errors.append(f"Forbidden host lock-in ({label}) in {rel}:{line_no}")

if errors:
    print(f"[FAIL] Poteto v3 governance & brain integrity check failed (mode={mode}):", file=sys.stderr)
    for err in errors:
        print(f"  - {err}", file=sys.stderr)
    sys.exit(1)

v3_extras = []
if (root / ".githooks").is_dir():
    v3_extras.append("3 git hooks")
if mode == "template" or (root / ".github/CODEOWNERS").is_file():
    v3_extras.append("CODEOWNERS compiler")
extra_str = (", " + ", ".join(v3_extras)) if v3_extras else ""
print(f"[OK] Poteto v3 governance & brain integrity passed (mode={mode}, {len(md_files)} brain files, 0 broken links, 0 orphans, 7 core skills clean{extra_str}).")
PY
