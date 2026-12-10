#!/usr/bin/env python3
"""
Smart test/build log compactor and atomic inline verification runner for GemBridge v0.8.0+.

Zero external dependencies (Python 3.11+ stdlib + internal gateway modules).
- `compact_command_output`: Framework-aware high-signal extraction for pytest, unittest,
  tsc/npm/bun (Vitest/Jest), go test, cargo check/test, and generic CLI output.
- `validate_verify_spec` / `run_inline_verify`: Pre-validates and executes an inline
  verification command inside `files_patch` / `files_patch_multi` using the gateway's
  existing PathJail and exec_policy guardrails (supporting both `power` and `standard` profiles).
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import time
from typing import Any

from . import code_tools, exec_policy
from .context import GatewayContext
from .security import (
    GatewayPermissionError,
    _format_display_rel,
    _get_mount_mode,
    resolve_workspace_path_with_root,
)

MAX_VERIFY_CMD_CHARS = 2048
MAX_COMPACT_OUTPUT_CHARS = 4000
_SHELL_META_RE = re.compile(r"[;&|<>`$()\r\n\x00]")


def _clean_lines(raw: str) -> list[str]:
    if not raw:
        return []
    cleaned = code_tools.clean_terminal_output(raw)
    return [ln.rstrip() for ln in cleaned.replace("\r\n", "\n").replace("\r", "\n").split("\n")]


def _detect_framework(tool: str, combined: str) -> str:
    t = (tool or "").strip().lower()
    if (
        t == "pytest"
        or "=== test session starts ===" in combined
        or re.search(r"(?m)^=+ .*passed.* in [0-9.]+s =+$", combined)
        or re.search(r"(?m)^\d+\s+(?:passed|failed|error|errors|skipped)\b.*\bin\s+[0-9.]+s\b", combined)
    ):
        return "pytest"
    if t == "go_test" or re.search(r"(?m)^(ok|\?|FAIL)\s+\S+\s+([0-9.]+s|\(cached\))", combined) or "--- FAIL:" in combined:
        return "go_test"
    if t == "cargo_check" or re.search(r"(?m)^\s*(Compiling|Checking|Finished)\s+\S+", combined) or re.search(r"(?m)^error(\[E\d+\])?:", combined):
        return "cargo"
    if re.search(r"(?m)^Ran \d+ tests? in [0-9.]+s$", combined):
        return "unittest"
    if re.search(r"(?m)error TS\d+:", combined):
        return "tsc"
    if t in ("npm_test", "bun_test") or re.search(r"(?m)^\s*(FAIL|PASS)\s+\S+", combined):
        return "npm"
    return "generic"


def _join_bounded(lines: list[str], max_chars: int) -> str:
    out: list[str] = []
    total = 0
    for ln in lines:
        add = len(ln) + (1 if out else 0)
        if total + add > max_chars:
            rem = max_chars - total - (1 if out else 0)
            if rem > 40:
                out.append(ln[: rem - 16] + "... [compacted]")
            break
        out.append(ln)
        total += add
    return "\n".join(out).strip()


def _compact_pytest(lines: list[str], exit_code: int, max_chars: int) -> str:
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return ""
    if exit_code == 0:
        # Keep summary footer lines (e.g. "39 passed in 7.12s") and any warning count.
        kept = [
            ln for ln in non_empty
            if re.search(r"\b(passed|skipped|xfailed|xpassed|warnings? summary|no tests ran)\b", ln, re.I)
            and not ln.startswith("collecting ")
        ]
        if not kept:
            kept = non_empty[-4:]
        return _join_bounded(kept[-6:], max_chars)

    # Failure: keep short test summary, FAILED/ERROR lines, E-prefixed assertion lines, and local file:line pointers.
    kept: list[str] = []
    in_short_summary = False
    for ln in non_empty:
        s = ln.strip()
        if "short test summary info" in s.lower():
            in_short_summary = True
            kept.append(ln)
            continue
        if in_short_summary:
            kept.append(ln)
            continue
        if (
            s.startswith(("FAILED ", "ERROR ", "E   ", "AssertionError", ">       "))
            or re.match(r"^_{3,}\s+.+\s+_{3,}$", s)
            or (re.search(r"\.py:\d+:", s) and "site-packages" not in s and "_pytest" not in s)
            or re.match(r"^=+ .*(failed|error|passed).* =+$", s, re.I)
        ):
            kept.append(ln)
    if not kept:
        kept = non_empty[-30:]
    return _join_bounded(kept, max_chars)


def _compact_unittest(lines: list[str], exit_code: int, max_chars: int) -> str:
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return ""
    if exit_code == 0:
        kept = [ln for ln in non_empty if re.match(r"^(Ran \d+ tests?|OK\b)", ln.strip())]
        return _join_bounded(kept or non_empty[-4:], max_chars)

    kept: list[str] = []
    for ln in non_empty:
        s = ln.strip()
        if (
            s.startswith(("FAIL:", "ERROR:", "FAILED ", "AssertionError", "ValueError", "TypeError", "RuntimeError", "Ran "))
            or (s.startswith('File "') and "unittest" not in s and "site-packages" not in s)
            or re.match(r"^[A-Za-z_][A-Za-z0-9_]*Error:", s)
        ):
            kept.append(ln)
    if not kept:
        kept = non_empty[-30:]
    return _join_bounded(kept, max_chars)


def _compact_go_test(lines: list[str], exit_code: int, max_chars: int) -> str:
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return ""
    if exit_code == 0:
        kept = [ln for ln in non_empty if ln.startswith(("ok", "PASS", "?"))]
        return _join_bounded(kept or non_empty[-6:], max_chars)

    kept = [
        ln for ln in non_empty
        if ln.lstrip().startswith(("--- FAIL:", "FAIL", "panic:", "Error:"))
        or re.search(r"\.go:\d+:", ln)
    ]
    return _join_bounded(kept or non_empty[-30:], max_chars)


def _compact_cargo(lines: list[str], exit_code: int, max_chars: int) -> str:
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return ""
    if exit_code == 0:
        kept = [
            ln for ln in non_empty
            if ln.lstrip().startswith(("Finished", "test result:", "warning:"))
        ]
        return _join_bounded(kept[-8:] or non_empty[-5:], max_chars)

    kept: list[str] = []
    for ln in non_empty:
        s = ln.lstrip()
        if s.startswith(("Compiling ", "Checking ", "Downloading ", "Downloaded ", "Updating ", "Fresh ")):
            continue
        if s.startswith(("error", "-->", "|", "=", "test ", "failures:", "thread ")) or re.match(r"^\d+\s*\|", s):
            kept.append(ln)
    return _join_bounded(kept or non_empty[-35:], max_chars)


def _compact_tsc_or_npm(lines: list[str], exit_code: int, max_chars: int) -> str:
    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return ""
    if exit_code == 0:
        kept = [
            ln for ln in non_empty
            if not ln.lstrip().startswith(("> ", "npm warn", "npm notice"))
        ]
        return _join_bounded(kept[-8:] or non_empty[-4:], max_chars)

    kept: list[str] = []
    for ln in non_empty:
        s = ln.strip()
        if s.startswith(("> ", "npm warn", "npm notice")):
            continue
        if (
            "error TS" in s
            or s.startswith(("FAIL ", "✕", "×", "AssertionError", "Expected", "Received", "Error:", "TypeError:", "ReferenceError:", "Test Files", "Tests "))
            or re.search(r"\.(ts|tsx|js|jsx|mjs|cjs)[:(]\d+", s)
        ):
            kept.append(ln)
    return _join_bounded(kept or non_empty[-35:], max_chars)


def _compact_generic(lines: list[str], exit_code: int, max_chars: int, raw_combined: str = "") -> str:
    stripped = (raw_combined or "").strip()
    # Preserve structured JSON payloads (never slice off the top of valid JSON!)
    if stripped and stripped[0] in ("{", "["):
        try:
            parsed = json.loads(stripped)
            minified = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
            if len(minified) <= max_chars:
                return minified
            notice = f"\n... [json truncated: {len(minified)} chars > max_chars={max_chars}; rerun with compact=false]"
            head_budget = max(80, max_chars - len(notice))
            return minified[:head_budget] + notice
        except Exception:
            pass

    non_empty = [ln for ln in lines if ln.strip()]
    if not non_empty:
        return ""
    if exit_code == 0:
        # Never chop short healthy outputs that already fit comfortably within the budget.
        if stripped and len(stripped) <= min(max_chars, 2400):
            return stripped
        if len(non_empty) <= 40:
            return _join_bounded(non_empty, max_chars)
        head_lines = non_empty[:15]
        tail_lines = non_empty[-25:]
        omitted = len(non_empty) - len(head_lines) - len(tail_lines)
        marker = f"... [{omitted} middle lines omitted; pass compact=false for full output] ..."
        return _join_bounded([*head_lines, marker, *tail_lines], max_chars)

    signal_re = re.compile(r"(error|exception|failed|traceback|assertion|fatal|denied|refused|cannot|invalid)", re.I)
    selected_idx: set[int] = set()
    for idx, ln in enumerate(non_empty):
        if signal_re.search(ln):
            for k in range(max(0, idx - 1), min(len(non_empty), idx + 2)):
                selected_idx.add(k)
    for idx in range(max(0, len(non_empty) - 10), len(non_empty)):
        selected_idx.add(idx)
    kept = [non_empty[i] for i in sorted(selected_idx)]
    return _join_bounded(kept, max_chars)


def compact_command_output(
    stdout: str,
    stderr: str,
    *,
    tool: str = "",
    exit_code: int = 0,
    max_chars: int = MAX_COMPACT_OUTPUT_CHARS,
) -> dict[str, Any]:
    """
    Distill verbose test/build output into high-signal summary text.
    Pure Python, zero external dependencies, deterministic.
    """
    out_s = stdout or ""
    err_s = stderr or ""
    combined_parts = [p for p in (out_s.strip(), err_s.strip()) if p]
    combined = "\n".join(combined_parts)
    orig_len = len(combined)
    cap = max(300, min(16000, int(max_chars or MAX_COMPACT_OUTPUT_CHARS)))
    fw = _detect_framework(tool, combined)

    if orig_len == 0:
        return {
            "compacted": False,
            "summary": "",
            "original_chars": 0,
            "compacted_chars": 0,
            "saved_pct": 0.0,
            "framework": fw,
        }

    lines = _clean_lines(combined)
    if fw == "pytest":
        summary = _compact_pytest(lines, exit_code, cap)
    elif fw == "unittest":
        summary = _compact_unittest(lines, exit_code, cap)
    elif fw == "go_test":
        summary = _compact_go_test(lines, exit_code, cap)
    elif fw == "cargo":
        summary = _compact_cargo(lines, exit_code, cap)
    elif fw in ("tsc", "npm"):
        summary = _compact_tsc_or_npm(lines, exit_code, cap)
    else:
        summary = _compact_generic(lines, exit_code, cap, raw_combined=combined)

    if not summary and combined:
        summary = combined[-cap:]
    comp_len = len(summary)
    saved_pct = round(max(0.0, (1.0 - comp_len / orig_len) * 100.0), 1) if orig_len > 0 else 0.0
    compacted = comp_len < orig_len
    return {
        "compacted": compacted,
        "summary": summary,
        "original_chars": orig_len,
        "compacted_chars": comp_len,
        "saved_pct": saved_pct,
        "framework": fw,
    }


# ---------------------------------------------------------------------------
# Inline Verification Spec Validation & Execution (for files_patch / patch_multi)
# ---------------------------------------------------------------------------


def _split_verify_tokens(cmd: str) -> list[str]:
    """Split a verify command string while preserving Windows backslash paths like tests\\test_foo.py."""
    use_non_posix = (os.name == "nt") or ("\\" in cmd)
    raw_tokens = shlex.split(cmd, posix=(not use_non_posix))
    if not use_non_posix:
        return raw_tokens
    cleaned: list[str] = []
    for tok in raw_tokens:
        if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("'", '"'):
            cleaned.append(tok[1:-1])
        else:
            cleaned.append(tok)
    return cleaned


def _try_parse_standard_verify_string(cmd: str) -> tuple[str, list[str]] | None:
    """
    In Standard (non-shell) mode, safely map common single-command verification strings
    (without shell metacharacters) onto allowlisted exec_policy tool builders.
    """
    if _SHELL_META_RE.search(cmd):
        return None
    try:
        tokens = _split_verify_tokens(cmd)
    except ValueError:
        return None
    if not tokens:
        return None

    head = Path(tokens[0]).name.lower()
    rest = tokens[1:]
    if head in ("python_check", "go_test", "cargo_check", "npm_test", "bun_test"):
        return head, rest
    if head in ("pytest", "pytest.exe"):
        return "pytest", rest
    if head in ("ruff", "ruff.exe"):
        return "python_check", ["ruff", *rest]
    if head in ("mypy", "mypy.exe"):
        return "python_check", ["mypy", *rest]
    if head in ("python", "python3", "python.exe", "py", "py.exe") and len(rest) >= 2 and rest[0] == "-m":
        mod = rest[1]
        if mod == "pytest":
            return "pytest", rest[2:]
        if mod in ("py_compile", "unittest", "ruff", "mypy"):
            return "python_check", [mod, *rest[2:]]
        return None
    if head in ("go", "go.exe") and rest and rest[0] in ("test", "vet", "build"):
        return "go_test", rest
    if head in ("cargo", "cargo.exe") and rest and rest[0] in ("check", "test", "clippy", "build"):
        return "cargo_check", rest
    if head in ("npm", "npm.cmd", "npm.exe") and rest:
        if rest[0] == "test":
            return "npm_test", ["test", *rest[1:]]
        if rest[0] == "run" and len(rest) >= 2:
            return "npm_test", rest[1:]
    if head in ("bun", "bun.exe") and rest:
        if rest[0] == "test":
            return "bun_test", ["test", *rest[1:]]
        if rest[0] == "run" and len(rest) >= 2:
            return "bun_test", rest[1:]
    if head in ("git", "git.exe"):
        return "git", rest
    return None


def validate_verify_spec(
    ctx: GatewayContext,
    verify: Any,
    *,
    verify_cwd: str = ".",
    verify_timeout_sec: int = 20,
    effective_profile: str | None = None,
) -> dict[str, Any]:
    """
    Validate and pre-resolve an inline `verify` specification BEFORE mutating workspace files.
    Accepts either:
      - str: e.g. `"pytest tests/test_foo.py -q"` (shell in Power mode; allowlisted map in Standard mode)
      - dict: `{"tool": "pytest", "args": ["tests/test_foo.py", "-q"], "cwd": "."}` (works in Power & Standard)
    """
    if effective_profile is not None:
        eff_prof = effective_profile.strip().lower()
        eff_ro = eff_prof not in ("standard", "power")
        eff_shell = (eff_prof == "power") and ctx.runtime.is_allow_shell()
    else:
        eff_ro = ctx.runtime.is_read_only()
        eff_shell = ctx.runtime.is_allow_shell() and not eff_ro

    if eff_ro:
        raise GatewayPermissionError(
            "Inline verify is blocked in read-only mode",
            hint="Switch to Standard or Power mode to run inline verification commands.",
        )

    timeout_s = max(1, min(ctx.max_sync_timeout, int(verify_timeout_sec or 20)))
    raw_cwd = str(verify_cwd or ".").strip() or "."
    if isinstance(verify, dict) and verify.get("cwd"):
        raw_cwd = str(verify.get("cwd") or ".").strip() or "."

    cwd_resolved, _rel, base_root, root_prefix = resolve_workspace_path_with_root(ctx, raw_cwd, must_exist=True)
    if not cwd_resolved.is_dir():
        raise ValueError("verify_cwd is not a directory")
    if root_prefix and _get_mount_mode(ctx, root_prefix) == "ro":
        raise GatewayPermissionError(
            f"Mount {root_prefix} is read-only (:ro); inline verify execution is blocked there",
            hint=f"Run verify from a writable workspace directory or switch {root_prefix} to :rw in /ui.",
        )

    if isinstance(verify, dict):
        tool = str(verify.get("tool", "")).strip()
        args = verify.get("args") or []
        if not tool:
            raise ValueError("verify object requires non-empty 'tool'")
        if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
            raise ValueError("verify.args must be a list of strings")
        if tool == "shell" and args and exec_policy._is_pure_sleep_command(args[0]):
            raise ValueError("verify command cannot be a pure sleep")
        argv, eff_cwd, eff_root = exec_policy._build_allowlisted_argv(
            ctx,
            tool,
            args,
            cwd_resolved,
            base_root=base_root,
            root_prefix=root_prefix,
            effective_profile=effective_profile,
        )
        return {
            "tool": tool,
            "display": f"{tool} {' '.join(args)}".strip(),
            "argv": argv,
            "cwd": eff_cwd,
            "cwd_rel": _format_display_rel(ctx, eff_cwd),
            "base_root": eff_root,
            "for_internal_tool": tool in ("session_sync", "wt"),
            "timeout_sec": timeout_s,
        }

    if isinstance(verify, str):
        cmd = verify.strip()
        if not cmd:
            raise ValueError("verify command string cannot be empty")
        if len(cmd) > MAX_VERIFY_CMD_CHARS or "\x00" in cmd:
            raise ValueError(f"invalid verify command (max {MAX_VERIFY_CMD_CHARS} chars, no NUL bytes)")
        if exec_policy._is_pure_sleep_command(cmd):
            raise ValueError("verify command cannot be a pure sleep")

        # Try structured allowlist mapping first in Standard mode (safe without raw shell!)
        if not eff_shell:
            mapped = _try_parse_standard_verify_string(cmd)
            if mapped is None:
                raise GatewayPermissionError(
                    "String verify command requires Power mode or a structured allowlisted command "
                    "(e.g. 'pytest ...', 'go test ...', 'cargo check', 'npm test', or {tool, args})",
                    hint="Use structured verify={'tool':'pytest','args':['-q']} in Standard mode, or switch to Power mode.",
                )
            tool, args = mapped
            argv, eff_cwd, eff_root = exec_policy._build_allowlisted_argv(
                ctx,
                tool,
                args,
                cwd_resolved,
                base_root=base_root,
                root_prefix=root_prefix,
                effective_profile=effective_profile,
            )
            return {
                "tool": tool,
                "display": cmd,
                "argv": argv,
                "cwd": eff_cwd,
                "cwd_rel": _format_display_rel(ctx, eff_cwd),
                "base_root": eff_root,
                "for_internal_tool": False,
                "timeout_sec": timeout_s,
            }

        # Power mode: if caller used a GemBridge allowlist alias (e.g. 'python_check py_compile foo.py'),
        # resolve via allowlisted argv builder so Power and Standard modes behave consistently.
        mapped_hint = _try_parse_standard_verify_string(cmd)
        first_tok = cmd.split(None, 1)[0].lower() if cmd else ""
        if mapped_hint is not None and first_tok in ("python_check", "go_test", "cargo_check", "npm_test", "bun_test"):
            tool, args = mapped_hint
            argv, eff_cwd, eff_root = exec_policy._build_allowlisted_argv(
                ctx,
                tool,
                args,
                cwd_resolved,
                base_root=base_root,
                root_prefix=root_prefix,
                effective_profile=effective_profile,
            )
            return {
                "tool": tool,
                "display": cmd,
                "argv": argv,
                "cwd": eff_cwd,
                "cwd_rel": _format_display_rel(ctx, eff_cwd),
                "base_root": eff_root,
                "for_internal_tool": False,
                "timeout_sec": timeout_s,
            }

        # Power mode: execute via hardened shell argv builder
        argv = exec_policy._build_shell_argv(ctx, cmd)
        inferred_tool = mapped_hint[0] if mapped_hint is not None else ""
        return {
            "tool": inferred_tool or "shell",
            "display": cmd,
            "argv": argv,
            "cwd": cwd_resolved,
            "cwd_rel": _format_display_rel(ctx, cwd_resolved),
            "base_root": base_root,
            "for_internal_tool": False,
            "timeout_sec": timeout_s,
        }

    raise ValueError("verify must be a command string or {'tool': ..., 'args': [...]}")


async def run_inline_verify(
    ctx: GatewayContext,
    spec: dict[str, Any],
    *,
    compact: bool = True,
    max_verify_chars: int = MAX_COMPACT_OUTPUT_CHARS,
) -> dict[str, Any]:
    """Execute a pre-validated inline verification command under the sync semaphore."""
    t0 = time.monotonic()
    env = exec_policy._safe_subprocess_env(
        ctx,
        for_internal_tool=bool(spec.get("for_internal_tool", False)),
        base_root=spec["base_root"],
    )
    timed_out = False
    try:
        async with ctx.get_sync_semaphore():
            rc, out_b, err_b = await asyncio.to_thread(
                exec_policy._run_sync_proc,
                spec["argv"],
                spec["cwd"],
                env,
                spec["timeout_sec"],
                max_buf_bytes=ctx.max_sync_proc_buf_bytes,
            )
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        rc = -1
        out_b = exc.stdout if isinstance(exc.stdout, (bytes, bytearray)) else (str(exc.stdout or "").encode("utf-8"))
        err_b = exc.stderr if isinstance(exc.stderr, (bytes, bytearray)) else (str(exc.stderr or "").encode("utf-8"))

    elapsed = round(time.monotonic() - t0, 2)
    out_s, tr1 = exec_policy._format_proc_output(ctx, bytes(out_b))
    err_s, tr2 = exec_policy._format_proc_output(ctx, bytes(err_b))

    res: dict[str, Any] = {
        "ok": (rc == 0) and not timed_out,
        "command": ctx.redact(str(spec["display"])),
        "tool": spec["tool"],
        "cwd": spec["cwd_rel"],
        "exit_code": rc,
        "elapsed_sec": elapsed,
        "timed_out": timed_out,
    }
    if compact:
        comp = compact_command_output(
            out_s,
            err_s,
            tool=spec["tool"],
            exit_code=rc,
            max_chars=max_verify_chars,
        )
        res["framework"] = comp["framework"]
        res["compacted"] = comp["compacted"]
        res["saved_pct"] = comp["saved_pct"]
        res["output"] = comp["summary"]
        res["truncated"] = bool(tr1 or tr2 or comp["compacted"])
    else:
        res["compacted"] = False
        res["stdout"] = out_s
        res["stderr"] = err_s
        res["truncated"] = bool(tr1 or tr2)

    if timed_out:
        res["error"] = f"Inline verify timed out after {spec['timeout_sec']}s"
    return res
