#!/usr/bin/env bash
# Safely concatenate all .md files in a directory into a newly created private snapshot file.
# Prevents concurrent collisions, symlink truncation, and self-inclusion.
# Usage:
#   snapshot.sh <dir> [output-file]
# Prints the created snapshot file path on stdout.

set -euo pipefail
umask 077

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERR] python3 (3.10+) is required." >&2
  exit 1
fi

dir="${1:?Usage: snapshot.sh <dir> [output-file]}"
out="${2:-}"

python3 - "${dir}" "${out}" <<'PY'
import os
import sys
import tempfile
from pathlib import Path

src_raw, out_raw = sys.argv[1], sys.argv[2]
src = Path(src_raw)
if not src.exists() or not src.is_dir():
    print(f"[ERR] Input directory does not exist: {src_raw}", file=sys.stderr)
    sys.exit(1)
src_real = src.resolve()

if out_raw:
    out_path = Path(out_raw)
    if out_path.exists() or out_path.is_symlink():
        print(f"[ERR] Refusing to overwrite existing file or symlink: {out_raw}", file=sys.stderr)
        sys.exit(1)
    out_parent = out_path.parent.resolve()
    out_real = out_parent / out_path.name
    try:
        out_real.relative_to(src_real)
        print(f"[ERR] Output path must be outside input directory: {out_raw}", file=sys.stderr)
        sys.exit(1)
    except ValueError:
        pass
else:
    run_dir = Path(tempfile.mkdtemp(prefix="poteto-snapshot-"))
    os.chmod(run_dir, 0o700)
    safe_name = src_real.name.replace("/", "_") or "dir"
    out_real = run_dir / f"{safe_name}-snapshot.md"

md_files: list[Path] = []
for root_dir, dirnames, filenames in os.walk(src_real, followlinks=False):
    dirnames[:] = sorted(d for d in dirnames if d not in ("node_modules", ".git"))
    for fname in sorted(filenames):
        if fname.endswith(".md"):
            p = Path(root_dir) / fname
            if p.is_symlink():
                print(f"[ERR] Refusing to follow symlink inside snapshot source: {p}", file=sys.stderr)
                sys.exit(1)
            md_files.append(p)

chunks: list[str] = []
for p in md_files:
    rel = p.relative_to(src_real).as_posix()
    text = p.read_text(encoding="utf-8")
    chunks.append(f"=== {rel} ===\n{text}\n\n")

fd = os.open(str(out_real), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("".join(chunks))
except Exception:
    try:
        out_real.unlink()
    except OSError:
        pass
    raise

print(str(out_real))
PY
