#!/usr/bin/env python3
"""Compile OWNERS.md into .github/CODEOWNERS and verify zero drift.

Supports both Poteto v2 and v3 OWNERS.md files.
Usage:
  ./scripts/sync-codeowners.py --check [--root /path/to/repo] [--owner @Handle] [--require-owners]
  ./scripts/sync-codeowners.py --write [--root /path/to/repo] [--owner @Handle]
  ./scripts/sync-codeowners.py --self-test
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path

OWNER_TOKEN_RE = re.compile(r"^@[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?$")


def expand_brace_pattern(pat: str) -> list[str]:
    m = re.search(r"\{([^{}]+)\}", pat)
    if not m:
        return [pat]
    prefix, suffix = pat[: m.start()], pat[m.end() :]
    items = [part.strip() for part in m.group(1).split(",") if part.strip()]
    out: list[str] = []
    for item in items:
        out.extend(expand_brace_pattern(f"{prefix}{item}{suffix}"))
    return out


def to_codeowners_pattern(raw_pat: str) -> list[str]:
    cleaned = raw_pat.strip().strip("`").strip()
    if not cleaned:
        return []
    expanded = expand_brace_pattern(cleaned)
    normalized: list[str] = []
    for p in expanded:
        p = p.lstrip("/")
        if p.endswith("/**/*"):
            p = p[: -len("/**/*")] + "/"
        elif p.endswith("/**"):
            p = p[: -len("/**")] + "/"
        if not p:
            continue
        co_pat = "/" + p
        if co_pat not in normalized:
            normalized.append(co_pat)
    return normalized


def infer_default_owners(root: Path, owners_text: str, cli_owner: str | None) -> list[str]:
    if cli_owner:
        tokens = [t.strip() for t in cli_owner.split() if t.strip()]
        if tokens and all(OWNER_TOKEN_RE.match(t) for t in tokens):
            return tokens
        raise ValueError(f"Invalid --owner value '{cli_owner}' (expected GitHub @user or @org/team)")

    m = re.search(r"github_owners\s*:\s*([^\n`]+)", owners_text, re.I)
    if m:
        raw_val = m.group(1).strip()
        if "{{" not in raw_val:
            tokens = [t.strip().strip(",") for t in raw_val.split() if t.strip().strip(",")]
            valid = [t if t.startswith("@") else f"@{t}" for t in tokens]
            if valid and all(OWNER_TOKEN_RE.match(t) for t in valid):
                return valid

    # Infer from git remote origin/upstream URL if hosted on GitHub
    for rem in ("origin", "fork"):
        proc = subprocess.run(
            ["git", "-C", str(root), "remote", "get-url", rem],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            url = proc.stdout.strip()
            gm = re.search(r"github\.com[:/]([A-Za-z0-9_.-]+)/", url)
            if gm:
                return [f"@{gm.group(1)}"]

    return ["@JingYao152"]


def parse_owners_md(owners_text: str, default_owners: list[str]) -> tuple[list[tuple[str, list[str], list[str]]], list[str]]:
    lanes: list[tuple[str, list[str], list[str]]] = []
    frozen: list[str] = []

    section = 0
    for raw_line in owners_text.splitlines():
        line = raw_line.strip()
        if line.startswith("## "):
            low = line.lower()
            if "parallel module" in low or "lane" in low:
                section = 1
            elif "frozen" in low:
                section = 2
            else:
                section = 3
            continue

        if section == 1 and line.startswith("|") and line.endswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if len(cells) < 2:
                continue
            c0_low = cells[0].lower().replace("`", "").strip()
            if not c0_low or c0_low in ("lane", ":---", "---") or set(c0_low) <= {":", "-", " "}:
                continue
            lane_name = cells[0].strip("` ").strip()
            raw_prefixes = re.findall(r"`([^`]+)`", cells[1])
            if not raw_prefixes:
                raw_prefixes = [p.strip() for p in cells[1].split(",") if p.strip()]
            co_pats: list[str] = []
            for rp in raw_prefixes:
                for cp in to_codeowners_pattern(rp):
                    if cp not in co_pats:
                        co_pats.append(cp)

            row_owners = list(default_owners)
            if len(cells) >= 4:
                cand = [t.strip("`, ") for t in cells[3].split() if t.strip("`, ").startswith("@")]
                if cand and all(OWNER_TOKEN_RE.match(t) for t in cand):
                    row_owners = cand
            if co_pats:
                lanes.append((lane_name, co_pats, row_owners))

        elif section == 2 and line.startswith(("- ", "* ")):
            code_spans = re.findall(r"`([^`]+)`", line)
            target_raw = code_spans[0] if code_spans else line[2:].strip()
            for cp in to_codeowners_pattern(target_raw):
                if cp not in frozen:
                    frozen.append(cp)

    return lanes, frozen


def compile_codeowners(root: Path, owners_path: Path, cli_owner: str | None = None) -> str:
    text = owners_path.read_text(encoding="utf-8")
    default_owners = infer_default_owners(root, text, cli_owner)
    lanes, frozen = parse_owners_md(text, default_owners)
    owners_str = " ".join(default_owners)

    lines = [
        "# AUTO-GENERATED FROM OWNERS.md BY scripts/sync-codeowners.py",
        "# DO NOT EDIT MANUALLY — update OWNERS.md and run `just sync-owners` (or `./scripts/sync-codeowners.py --write`).",
        "",
        "# Default repository owners",
        f"* {owners_str}",
    ]

    if lanes:
        lines.append("")
        lines.append("# 1. Parallel Module Seams (from OWNERS.md)")
        for lane_name, pats, row_owners in lanes:
            ro_str = " ".join(row_owners)
            lines.append(f"# Lane: {lane_name}")
            for pat in pats:
                lines.append(f"{pat} {ro_str}")

    gov_paths = [
        "/AGENTS.md",
        "/OWNERS.md",
        "/.github/",
        "/.githooks/",
        "/brain/",
        "/.agents/",
        "/justfile",
        "/Justfile",
        "/scripts/check-brain-integrity.sh",
        "/scripts/agent-lane.sh",
        "/scripts/sync-codeowners.py",
    ]
    lines.extend([
        "",
        "# 2. Governance & Engineering Workflow Root Surfaces",
        *[f"{gp} {owners_str}" for gp in gov_paths],
    ])

    if frozen:
        lines.extend([
            "",
            "# 3. Frozen Shared Contracts (Last-match-wins; GembridgeCF lease + owner review required)",
            *[f"{fp} {owners_str}" for fp in frozen],
        ])

    return "\n".join(lines) + "\n"


def run_self_test() -> int:
    sample = """# OWNERS.md — Demo
github_owners: @JingYao152

## 1. Parallel Module Seams (Mutually Exclusive Lanes)
| Lane | Allowed Path Prefixes | Scope Notes |
| :--- | :--- | :--- |
| `lane-core` | `src/core/**`, `scripts/{a,b}.sh` | Core logic |
| `lane-docs` | `docs/**` | Docs |

## 2. Frozen Shared Contracts
- `src/core/schema.json`
- `pyproject.toml`
"""
    with tempfile.TemporaryDirectory(prefix="poteto-co-test-") as td:
        root = Path(td)
        (root / "OWNERS.md").write_text(sample, encoding="utf-8")
        rendered = compile_codeowners(root, root / "OWNERS.md")
        assert "/src/core/ @JingYao152" in rendered, rendered
        assert "/scripts/a.sh @JingYao152" in rendered and "/scripts/b.sh @JingYao152" in rendered, rendered
        assert "/src/core/schema.json @JingYao152" in rendered, rendered
        # Verify frozen contract appears AFTER module lane so last-match-wins holds
        assert rendered.index("/src/core/schema.json") > rendered.index("/src/core/"), rendered
    print("[OK] sync-codeowners.py --self-test passed.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Compile OWNERS.md to .github/CODEOWNERS and check drift.")
    ap.add_argument("--root", default=".", help="Repository root directory")
    ap.add_argument("--owner", default=None, help="Explicit GitHub @owner handle(s)")
    ap.add_argument("--write", action="store_true", help="Write .github/CODEOWNERS from OWNERS.md")
    ap.add_argument("--check", action="store_true", help="Check .github/CODEOWNERS matches OWNERS.md")
    ap.add_argument("--require-owners", action="store_true", help="Fail if OWNERS.md is absent")
    ap.add_argument("--self-test", action="store_true", help="Run internal self-test")
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    if not args.write and not args.check:
        args.check = True

    root = Path(args.root).resolve()
    owners_path = root / "OWNERS.md"
    codeowners_path = root / ".github" / "CODEOWNERS"

    if not owners_path.is_file():
        if args.require_owners:
            print(f"[FAIL] Missing required OWNERS.md in {root}", file=sys.stderr)
            return 1
        print(f"[SKIP] No OWNERS.md in {root}; skipping CODEOWNERS sync.")
        return 0

    expected = compile_codeowners(root, owners_path, args.owner)

    if args.write:
        codeowners_path.parent.mkdir(parents=True, exist_ok=True)
        codeowners_path.write_text(expected, encoding="utf-8")
        print(f"[OK] Wrote {codeowners_path.relative_to(root)} from OWNERS.md.")
        return 0

    if not codeowners_path.is_file():
        print("[FAIL] .github/CODEOWNERS is missing. Run `./scripts/sync-codeowners.py --write` (or `just sync-owners`).", file=sys.stderr)
        return 1

    actual = codeowners_path.read_text(encoding="utf-8")
    if actual != expected:
        print("[FAIL] .github/CODEOWNERS is out of sync with OWNERS.md. Run `./scripts/sync-codeowners.py --write` (or `just sync-owners`).", file=sys.stderr)
        return 1

    print("[OK] .github/CODEOWNERS is in sync with OWNERS.md.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
