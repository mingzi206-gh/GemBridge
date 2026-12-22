#!/usr/bin/env python3
"""
Optional host RTK (https://github.com/rtk-ai/rtk) takeover adapter for GemBridge.

When the official `rtk` binary is installed on the host and RTK takeover is enabled
(`TASK_GATEWAY_RTK_COMPACT=auto`, default `auto`), GemBridge delegates supported CLI
commands across `shell_exec`, `exec_tool`, and `job_submit` to `rtk` and skips the
built-in compactor for RTK-handled invocations to avoid double compaction.

Security invariants:
- Never executes a workspace-local `rtk` binary or symlink (blocks repo trojans).
- Runs strictly *after* GemBridge PathJail, mount-mode (`:ro`), and `exec_policy` checks.
- Pins rewritten bare `rtk` shell tokens to the resolved trusted `rtk_bin` executable.
- Disables RTK local tee/recall/telemetry writes (`RTK_TEE=0`, `RTK_RECALL=disabled`,
  `RTK_TELEMETRY_DISABLED=1`, `RTK_SUPPRESS_HOOK_WARNING=1`, `RTK_REWRITE_HOST=openclaw`)
  so unredacted output is never persisted outside the workspace.
- Preserves lossless exemptions (`rg`, `wt`, `session_sync`, `python_check`,
  `git diff/show/blame/grep/ls-files`, `gh pr diff`, `diff`), post-run `ctx.redact()`,
  hard output truncation caps, and explicit `compact=false` bypass (`rtk bypass`).
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import threading
import time

_RTK_CACHE_LOCK = threading.Lock()
_RTK_CACHE_TTL_SEC = 30.0
_RTK_CACHE: dict[tuple[str, str, str], tuple[float, str | None]] = {}

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=(?:\"[^\"]*\"|'[^']*'|[^\s]*)\s+")
_WRAPPER_PREFIX_RE = re.compile(r"^(?:command|env)\s+(?:-[A-Za-z]+\s+)*", re.IGNORECASE)

# Exempt lossless diff/search commands whose exact line numbers/hunks/paths must stay intact.
_RTK_EXEMPT_SEGMENT_RE = re.compile(
    r"^(?:&\s*)?"
    r"(?:"
    r"git(?:\.exe)?\s+"
    r"(?:(?:--no-pager|--no-optional-locks|-P|--literal-pathspecs|-C[^\s;&|]+"
    r"|(?:-C|-c|--git-dir|--work-tree)\s+(?:\"[^\"]*\"|'[^']*'|[^\s;&|]+))\s+)*"
    r"(?:diff|show|blame|grep|ls-files)(?:\s|$)"
    r"|gh(?:\.exe)?\s+pr\s+diff(?:\s|$)"
    r"|diff(?:\.exe)?(?:\s|$)"
    r"|rg(?:\.exe)?(?:\s|$)"
    r")",
    re.IGNORECASE,
)

_ALREADY_RTK_RE = re.compile(
    r"^\s*(?:&\s*)?(?:[\"']?[^\s\"']*[/\\])?rtk(?:\.(?:exe|cmd|bat))?(?:[\"'])?(?:\s|$)",
    re.IGNORECASE,
)
_BARE_RTK_HEAD_RE = re.compile(
    r"^(\s*\(*\s*(?:[A-Za-z_][A-Za-z0-9_]*=(?:\"[^\"]*\"|'[^']*'|[^\s]*)\s+)*)"
    r"rtk(?:\.(?:exe|cmd|bat))?(?=\s|$)",
    re.IGNORECASE,
)

_RTK_EXEMPT_GIT_SUBS = frozenset({"diff", "show", "blame", "grep", "ls-files"})
_RTK_ALLOWLISTED_WRAPPABLE_TOOLS = frozenset(
    {"git", "pytest", "go_test", "cargo_check", "npm_test", "bun_test"}
)
_RTK_WRAPPABLE_BASENAMES = frozenset({"git", "pytest", "go", "cargo", "npm", "bun"})


def normalize_rtk_mode(raw: str | None) -> str:
    """Normalize `TASK_GATEWAY_RTK_COMPACT` into `'auto'` or `'off'`."""
    val = (raw or "").strip().lower()
    if val in ("0", "false", "off", "no", "disabled"):
        return "off"
    return "auto"


def apply_rtk_safe_env(env: dict[str, str]) -> dict[str, str]:
    """Return a copy of `env` with RTK tee/recall/telemetry safely disabled."""
    out = dict(env)
    out["RTK_TEE"] = "0"
    out["RTK_RECALL"] = "disabled"
    out["RTK_TELEMETRY_DISABLED"] = "1"
    out["RTK_SUPPRESS_HOOK_WARNING"] = "1"
    out["RTK_REWRITE_HOST"] = "openclaw"
    return out


def _is_same_or_inside(candidate: Path, root: Path) -> bool:
    if os.name == "nt":
        c_norm = os.path.normcase(os.path.normpath(str(candidate)))
        r_norm = os.path.normcase(os.path.normpath(str(root))).rstrip("\\/")
        if not r_norm:
            return True
        return c_norm == r_norm or c_norm.startswith(r_norm + "\\")
    return candidate == root or root in candidate.parents


def _is_executable_file(path: Path) -> bool:
    try:
        if not path.is_file():
            return False
        return True if os.name == "nt" else os.access(str(path), os.X_OK)
    except OSError:
        return False


def _is_trusted_host_rtk(cand: Path, workspace_root: Path | None) -> bool:
    """Verify `cand` is an executable outside `workspace_root` (except standard home/system bins under broad roots)."""
    if not _is_executable_file(cand):
        return False
    if workspace_root is None:
        return True
    try:
        cand_abs = Path(os.path.abspath(str(cand)))
        cand_res = cand.resolve()
        ws_abs = Path(os.path.abspath(str(workspace_root)))
        ws_res = workspace_root.resolve()
    except OSError:
        return False

    in_ws = (
        _is_same_or_inside(cand_abs, ws_abs)
        or _is_same_or_inside(cand_res, ws_res)
        or _is_same_or_inside(cand_abs, ws_res)
        or _is_same_or_inside(cand_res, ws_abs)
    )
    if not in_ws:
        return True

    # Allow standard user bin directories ONLY when workspace_root is the broad user home directory
    # (or a filesystem ancestor of home_dir under allow_broad_roots).
    try:
        home_dir = Path.home().resolve()
    except OSError:
        return False

    if not (_is_same_or_inside(home_dir, ws_res) or _is_same_or_inside(home_dir, ws_abs)):
        return False

    allowed_bins: list[Path] = [
        home_dir / ".local" / "bin",
        home_dir / ".cargo" / "bin",
        home_dir / "bin",
    ]
    if os.name == "nt":
        allowed_bins.append(home_dir / "scoop" / "shims")
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            allowed_bins.append(Path(local_app) / "Microsoft" / "WinGet" / "Links")
    if ws_res.parent == ws_res:
        for sys_bin in ("/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"):
            allowed_bins.append(Path(sys_bin))

    for b in allowed_bins:
        try:
            b_abs = Path(os.path.abspath(str(b)))
            b_res = b.resolve()
        except OSError:
            continue
        abs_ok = _is_same_or_inside(cand_abs, b_abs) or _is_same_or_inside(cand_abs, b_res)
        res_ok = _is_same_or_inside(cand_res, b_res) or _is_same_or_inside(cand_res, b_abs)
        if abs_ok and res_ok:
            return True
    return False


def resolve_rtk_binary(
    mode: str = "auto",
    *,
    workspace_root: Path | None = None,
    bin_override: str = "",
) -> str | None:
    """Locate a safe host `rtk` binary outside `workspace_root` (with 30s TTL cache), or None."""
    if normalize_rtk_mode(mode) == "off":
        return None

    override = (bin_override or "").strip()
    if override:
        p = Path(override).expanduser()
        if _is_executable_file(p):
            try:
                return str(p.resolve())
            except OSError:
                return str(p)
        found_override = shutil.which(override)
        if found_override:
            fp = Path(found_override)
            if _is_executable_file(fp):
                try:
                    return str(fp.resolve())
                except OSError:
                    return found_override
        return None

    try:
        ws_key = str(workspace_root.resolve()) if workspace_root is not None else ""
    except OSError:
        ws_key = str(workspace_root or "")
    path_key = os.environ.get("PATH", "")
    pathext_key = os.environ.get("PATHEXT", "") if os.name == "nt" else ""
    cache_key = (ws_key, path_key, pathext_key)
    now = time.monotonic()
    with _RTK_CACHE_LOCK:
        cached = _RTK_CACHE.get(cache_key)
        if cached is not None and (now - cached[0]) < _RTK_CACHE_TTL_SEC:
            return cached[1]

    names = ("rtk.exe", "rtk.cmd", "rtk.bat", "rtk") if os.name == "nt" else ("rtk",)
    resolved: str | None = None
    for raw_dir in path_key.split(os.pathsep):
        cleaned = raw_dir.strip().strip('"')
        if not cleaned or cleaned in (".", "./", ".\\"):
            continue
        dir_path = Path(cleaned).expanduser()
        if not dir_path.is_absolute():
            continue
        for name in names:
            cand = dir_path / name
            if _is_trusted_host_rtk(cand, workspace_root):
                try:
                    resolved = str(cand.resolve())
                except OSError:
                    resolved = str(cand)
                break
        if resolved is not None:
            break

    with _RTK_CACHE_LOCK:
        if len(_RTK_CACHE) > 32:
            _RTK_CACHE.clear()
        _RTK_CACHE[cache_key] = (now, resolved)
    return resolved


def clear_rtk_binary_cache() -> None:
    """Clear cached `rtk` binary lookups (used in tests)."""
    with _RTK_CACHE_LOCK:
        _RTK_CACHE.clear()


def _split_shell_segments_with_seps(cmd: str) -> list[tuple[str, str]]:
    """Split a shell command on unquoted top-level separators (`&&`, `||`, `;`, `|`, `\\n`)."""
    parts: list[tuple[str, str]] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if ch == "\\" and not in_single and i + 1 < n:
            buf.append(ch)
            buf.append(cmd[i + 1])
            i += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            i += 1
            continue
        if not in_single and not in_double:
            if cmd[i : i + 2] in ("&&", "||"):
                parts.append(("".join(buf), cmd[i : i + 2]))
                buf = []
                i += 2
                continue
            if ch in (";", "|", "\n"):
                parts.append(("".join(buf), ch))
                buf = []
                i += 1
                continue
        buf.append(ch)
        i += 1
    parts.append(("".join(buf), ""))
    return parts


def _is_exempt_shell_command(command: str) -> bool:
    """Return True if any unquoted top-level shell segment invokes a lossless-exempt command."""
    for seg, _sep in _split_shell_segments_with_seps(command):
        cur = seg.strip().lstrip("(").strip()
        while cur:
            m_env = _ENV_ASSIGN_RE.match(cur)
            if m_env:
                cur = cur[m_env.end() :].lstrip()
                continue
            m_wrap = _WRAPPER_PREFIX_RE.match(cur)
            if m_wrap:
                cur = cur[m_wrap.end() :].lstrip()
                continue
            break
        if cur and _RTK_EXEMPT_SEGMENT_RE.match(cur):
            return True
    return False


def _format_shell_rtk_invocation(rtk_bin: str) -> str:
    if os.name == "nt":
        escaped = rtk_bin.replace("'", "''")
        return f"& '{escaped}'"
    return shlex.quote(rtk_bin)


def _pin_rtk_executable_in_shell(rewritten: str, rtk_bin: str) -> str:
    """Replace bare leading `rtk` tokens in unquoted command segments with the resolved `rtk_bin` path."""
    pinned_exec = _format_shell_rtk_invocation(rtk_bin)
    out_chunks: list[str] = []
    for seg, sep in _split_shell_segments_with_seps(rewritten):
        replaced = _BARE_RTK_HEAD_RE.sub(lambda m: f"{m.group(1)}{pinned_exec}", seg, count=1)
        out_chunks.append(replaced)
        if sep:
            out_chunks.append(sep)
    return "".join(out_chunks)


def extract_git_subcommand(args: list[str]) -> str:
    """Extract the git subcommand from raw args, skipping leading flags like `-C`/`-c`."""
    i = 0
    while i < len(args):
        tok = str(args[i]).strip()
        if tok in ("-C", "-c", "--git-dir", "--work-tree") and i + 1 < len(args):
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
    Ask `rtk rewrite` (`RTK_REWRITE_HOST=openclaw`) to rewrite a shell command.

    Returns `(effective_command, rtk_used)`:
    - Already starts with `rtk`: `(command, True)` without double-wrapping.
    - Lossless-exempt (`git diff/show/blame/grep/ls-files`, `rg`, `diff`, `gh pr diff`): `(command, False)`.
    - `rtk rewrite` exits `0` or `3` with a non-empty rewrite: `(pinned_rewritten, True)`.
    - Exit `1`, `2`, timeout, or subprocess error: fails open to `(command, False)`.
    """
    stripped = (command or "").strip()
    if not stripped:
        return command, False
    if _ALREADY_RTK_RE.match(stripped):
        return command, True
    if _is_exempt_shell_command(stripped):
        return command, False

    run_env = apply_rtk_safe_env(env if env is not None else dict(os.environ))
    run_kwargs: dict[str, object] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "env": run_env,
        "timeout": timeout_sec,
        "check": False,
    }
    if os.name == "nt":
        run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run([rtk_bin, "rewrite", command], **run_kwargs)  # type: ignore[arg-type]
    except (OSError, subprocess.SubprocessError):
        return command, False

    if proc.returncode in (0, 3):
        rewritten = (proc.stdout or "").strip()
        if rewritten:
            return _pin_rtk_executable_in_shell(rewritten, rtk_bin), True
    return command, False


def wrap_allowlisted_argv(
    rtk_bin: str,
    tool: str,
    argv: list[str],
    args: list[str],
) -> tuple[list[str], bool]:
    """
    Wrap an already-validated allowlisted tool `argv` with `rtk` when supported.

    Never wraps `rg` (needs raw format for `filter_rg_sensitive_output`), `wt`,
    `session_sync`, `python_check`, non-supported interpreter basenames (e.g. `.venv/bin/python -m pytest`),
    or lossless git subcommands (`diff`, `show`, `blame`, `grep`, `ls-files`).
    """
    if not argv or tool not in _RTK_ALLOWLISTED_WRAPPABLE_TOOLS:
        return argv, False
    if tool == "git" and extract_git_subcommand(args) in _RTK_EXEMPT_GIT_SUBS:
        return argv, False

    exe_base = re.split(r"[/\\]", argv[0])[-1].lower()
    for ext in (".exe", ".cmd", ".bat"):
        if exe_base.endswith(ext):
            exe_base = exe_base[: -len(ext)]
            break
    if exe_base not in _RTK_WRAPPABLE_BASENAMES:
        return argv, False

    return [rtk_bin, exe_base, *argv[1:]], True
