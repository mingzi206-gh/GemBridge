#!/usr/bin/env python3
"""
Optional host RTK (https://github.com/rtk-ai/rtk) takeover adapter for GemBridge.

When the official `rtk` binary is installed on the host and RTK takeover is enabled
(`TASK_GATEWAY_RTK_COMPACT=auto|1`, default `auto`), GemBridge delegates command
output compression to `rtk` (via `rtk rewrite` for shell commands and direct argv
wrapping for supported allowlisted tools) and skips the built-in compactor for
RTK-handled invocations to prevent double compaction.

Security invariants:
- Never executes a workspace-local `rtk` binary (blocks untrusted repo trojans).
- Runs strictly *after* GemBridge PathJail, mount-mode, and exec_policy checks.
- Disables RTK local tee/recall/telemetry writes (`RTK_TEE=0`, `RTK_RECALL=disabled`,
  `RTK_TELEMETRY_DISABLED=1`) so unredacted output is never persisted outside the
  workspace, while GemBridge's post-run `ctx.redact()` and output caps still apply.
- Caller `compact=false` explicitly bypasses RTK takeover (equivalent to `rtk bypass`).
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time

_RTK_CACHE_LOCK = threading.Lock()
_RTK_CACHE_TTL_SEC = 30.0
_RTK_CACHE: dict[tuple[str, str], tuple[float, str | None]] = {}

# Exempt exact diff/search commands whose verbatim line numbers/hunks must stay intact.
_RTK_EXEMPT_SHELL_RE = re.compile(
    r"^\s*"
    r"(?:(?:cd|chdir|pushd|set-location)\s+(?:\"[^\"]*\"|'[^']*'|[^\s;&|]+)\s*(?:&&|;)\s*)*"
    r"(?:&\s*)?"
    r"(?:"
    r"git(?:\.exe)?\s+(?:(?:--no-pager|--no-optional-locks|-P|-C[^\s;&|]+|(?:-C|-c)\s+(?:\"[^\"]*\"|'[^']*'|[^\s;&|]+))\s+)*(?:diff|show|blame|grep|ls-files)\b"
    r"|gh(?:\.exe)?\s+pr\s+diff\b"
    r"|diff(?:\.exe)?\b"
    r"|rg(?:\.exe)?\b"
    r")",
    re.IGNORECASE,
)

_ALREADY_RTK_RE = re.compile(r"^\s*(?:&\s*)?(?:[\"']?[^\s\"']*[/\\])?rtk(?:\.exe)?(?:\s|$)", re.IGNORECASE)
_RTK_EXEMPT_GIT_SUBS = frozenset({"diff", "show", "blame", "grep", "ls-files"})
_RTK_ALLOWLISTED_WRAPPABLE_TOOLS = frozenset({"git", "pytest", "go_test", "cargo_check", "npm_test", "bun_test"})
_RTK_WRAPPABLE_BASENAMES = frozenset({"git", "pytest", "go", "cargo", "npm", "bun"})


def normalize_rtk_mode(raw: str | None) -> str:
    """Normalize TASK_GATEWAY_RTK_COMPACT into 'auto' or 'off'."""
    val = (raw or "").strip().lower()
    if val in ("0", "false", "off", "no", "disabled"):
        return "off"
    return "auto"


def apply_rtk_safe_env(env: dict[str, str]) -> dict[str, str]:
    """Return a copy of env with RTK tee/recall/telemetry safely disabled."""
    out = dict(env)
    out["RTK_TEE"] = "0"
    out["RTK_RECALL"] = "disabled"
    out["RTK_TELEMETRY_DISABLED"] = "1"
    out["RTK_SUPPRESS_HOOK_WARNING"] = "1"
    out["RTK_REWRITE_HOST"] = "openclaw"
    return out


def _is_inside_dir(candidate: Path, root: Path | None) -> bool:
    if root is None:
        return False
    try:
        cand_res = candidate.resolve()
        root_res = root.resolve()
        return cand_res == root_res or root_res in cand_res.parents
    except OSError:
        return False


def resolve_rtk_binary(
    mode: str = "auto",
    *,
    workspace_root: Path | None = None,
    bin_override: str = "",
) -> str | None:
    """Locate a safe host `rtk` binary outside workspace_root, or None if unavailable/off."""
    if normalize_rtk_mode(mode) == "off":
        return None
    override = (bin_override or "").strip()
    if override:
        p = Path(override).expanduser()
        if p.is_file() and os.access(str(p), os.X_OK):
            return str(p.resolve())
        found_override = shutil.which(override)
        return found_override if found_override else None

    ws_key = str(workspace_root.resolve()) if workspace_root is not None else ""
    path_key = os.environ.get("PATH", "")
    cache_key = (ws_key, path_key)
    now = time.monotonic()
    with _RTK_CACHE_LOCK:
        cached = _RTK_CACHE.get(cache_key)
        if cached is not None and (now - cached[0]) < _RTK_CACHE_TTL_SEC:
            return cached[1]

    resolved: str | None = None
    found = shutil.which("rtk")
    if found:
        cand = Path(found)
        # Never execute a repo-local `rtk` inside workspace_root unless workspace_root is broad home/drive
        # and the binary lives in standard user bin directories (e.g. ~/.local/bin, ~/.cargo/bin).
        in_ws = _is_inside_dir(cand, workspace_root)
        if not in_ws:
            resolved = str(cand)
        else:
            # Allow standard user-installed bin dirs when workspace_root is the user's home dir.
            home_dir = Path.home().resolve()
            std_bins = (
                home_dir / ".local" / "bin",
                home_dir / ".cargo" / "bin",
                home_dir / "bin",
            )
            if workspace_root is not None and workspace_root.resolve() == home_dir and any(
                _is_inside_dir(cand, b) for b in std_bins
            ):
                resolved = str(cand)

    with _RTK_CACHE_LOCK:
        if len(_RTK_CACHE) > 32:
            _RTK_CACHE.clear()
        _RTK_CACHE[cache_key] = (now, resolved)
    return resolved


def clear_rtk_binary_cache() -> None:
    """Clear cached `rtk` binary lookups (used in tests)."""
    with _RTK_CACHE_LOCK:
        _RTK_CACHE.clear()


def extract_git_subcommand(args: list[str]) -> str:
    """Extract the git subcommand from raw args, skipping leading flags like -C/-c."""
    i = 0
    while i < len(args):
        tok = str(args[i]).strip()
        if tok in ("-C", "-c") and i + 1 < len(args):
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        return tok.lower()
    return ""


def rewrite_shell_command(
    rtk_bin: str,
    command: str,
    *,
    env: dict[str, str] | None = None,
    timeout_sec: float = 2.0,
) -> tuple[str, bool]:
    """
    Ask `rtk rewrite` to rewrite a shell command.

    Returns `(effective_command, rtk_used)`:
    - If already an `rtk` command: `(command, True)` so built-in compactor is skipped.
    - If exempt (`git diff/show/blame/grep/ls-files`, `rg`, `diff`, `gh pr diff`): `(command, False)`.
    - If `rtk rewrite` exits 0 or 3 with a non-empty rewrite: `(rewritten, True)`.
    - Otherwise (exit 1/2/error/timeout): fails open to `(command, False)`.
    """
    stripped = (command or "").strip()
    if not stripped:
        return command, False
    if _ALREADY_RTK_RE.match(stripped):
        return command, True
    if _RTK_EXEMPT_SHELL_RE.match(stripped):
        return command, False

    run_env = apply_rtk_safe_env(env if env is not None else dict(os.environ))
    try:
        proc = subprocess.run(
            [rtk_bin, "rewrite", command],
            capture_output=True,
            text=True,
            env=run_env,
            timeout=timeout_sec,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return command, False

    if proc.returncode in (0, 3):
        rewritten = (proc.stdout or "").strip()
        if rewritten:
            return rewritten, True
    return command, False


def wrap_allowlisted_argv(
    rtk_bin: str,
    tool: str,
    argv: list[str],
    args: list[str],
) -> tuple[list[str], bool]:
    """
    Wrap an already-validated allowlisted tool argv with `rtk` when supported.

    Never wraps internal tools (`session_sync`, `wt`), `rg` (requires raw output for
    sensitive-file filtering), `python_check`, or lossless git subcommands.
    """
    if not argv or tool not in _RTK_ALLOWLISTED_WRAPPABLE_TOOLS:
        return argv, False
    if tool == "git" and extract_git_subcommand(args) in _RTK_EXEMPT_GIT_SUBS:
        return argv, False

    exe_base = os.path.basename(argv[0]).lower()
    if exe_base.endswith(".exe"):
        exe_base = exe_base[:-4]
    if exe_base not in _RTK_WRAPPABLE_BASENAMES:
        return argv, False

    return [rtk_bin, exe_base, *argv[1:]], True
