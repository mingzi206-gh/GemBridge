#!/usr/bin/env python3
"""
File system operations, bounded search (rg + pure-Python fallback), streaming file reads,
image inspection, atomic writes, multi-file surgical patching with rollback, recursive delete
validation, checkpoint hooks, shell dialect detection, and workspace_spec collectors.
"""

from __future__ import annotations

import asyncio
import collections
from collections.abc import Sequence
import csv
import fnmatch
import functools
import hashlib
import inspect
import io
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from typing import Any

from starlette.responses import JSONResponse

from . import code_tools
from . import config as cfg
from . import runtime_extras
from .context import (
    MAX_PY_SEARCH_FILE_BYTES,
    MAX_PY_SEARCH_FILES,
    MAX_PY_SEARCH_LINE_CHARS,
    MAX_PY_SEARCH_PREVIEW_CHARS,
    MAX_PY_SEARCH_TIMEOUT_S,
    PY_SEARCH_SKIP_DIRS,
    GatewayContext,
)
from .exec_policy import (
    _RG_DENY_IGLOBS,
    _decode_bytes,
    _find_rg_exec,
    _find_safe_exec,
    _is_inside_workspace_git_repo,
    _run_sync_proc,
    _safe_subprocess_env,
    build_readonly_git_prefix,
)
from .jobs_store import _db_exec
from .project_identity import ENTRY_DOC_ORDER
from .security import (
    ALWAYS_WRITE_PROTECTED_ROOT_FILES,
    SUBDIR_GOVERNANCE_NAMES,
    SUBDIR_GOVERNANCE_SUBPATHS,
    WRITE_PROTECTED_ROOT_FILES,
    BodyTooLargeError,
    GatewayPermissionError,
    _active_write_protected_root_files,
    _error_json,
    _is_link_or_junction,
    _is_sensitive_path,
    audit_event,
    is_protected_rule_dir_path,
    resolve_workspace_path,
    resolve_workspace_path_with_root,
)

_VALID_SEARCH_OUTPUT_MODES = frozenset({"content", "files_with_matches", "count"})
_EXCERPT_ENTRY_DOC_NAMES = frozenset({"agents.md", "claude.md", "gemini.md"})


def _fallback_is_stat_link_or_junction(st: os.stat_result) -> bool:
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == "nt":
        return bool(int(getattr(st, "st_reparse_tag", 0) or 0) & 0x20000000)
    return False


def _get_stat_link_checker():
    fn = getattr(cfg, "is_stat_link_or_junction", None)
    return fn if callable(fn) else _fallback_is_stat_link_or_junction


def _make_resolved_sensitive_checker(ctx: GatewayContext, base_root: Path):
    supports_kw = False
    try:
        supports_kw = "resolved_already" in inspect.signature(_is_sensitive_path).parameters
    except (TypeError, ValueError):
        supports_kw = False
    if supports_kw:
        return lambda p, rel_p: _is_sensitive_path(ctx, p, rel_p, base_root=base_root, resolved_already=True)
    return lambda p, rel_p: _is_sensitive_path(ctx, p, rel_p, base_root=base_root)


def _trim_without_splitting_redaction(text: str, limit: int) -> str:
    """Trim text to <= limit chars without cutting inside a `[REDACTED...]` marker."""
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    cut = text[:limit]
    marker_idx = cut.rfind("[REDACTED")
    if marker_idx >= 0 and "]" not in cut[marker_idx:]:
        cut = cut[:marker_idx]
    return cut


def _extract_rg_match_path(line: str) -> str | None:
    """Extract matched file path prefix from `rg --no-heading --with-filename --line-number` output."""
    m = re.match(r"^([A-Za-z]:[^:\r\n]+|[^:\r\n]+):\d+:", line)
    if m:
        return m.group(1)
    return None


def _is_rg_line_allowed(
    ctx: GatewayContext,
    line: str,
    base_dir: Path,
    *,
    base_root: Path | None = None,
) -> bool:
    eff_root = base_root if base_root is not None else ctx.get_workspace_root()
    raw_p = _extract_rg_match_path(line)
    if not raw_p:
        return True
    try:
        p = Path(raw_p)
        if not p.is_absolute():
            p = base_dir / p
        res = p.resolve(strict=False)
        rel = res.relative_to(eff_root)
        rel_posix = rel.as_posix() if str(rel) != "." else ""
        return not _is_sensitive_path(ctx, res, rel_posix, base_root=eff_root)
    except (ValueError, OSError):
        return False


def _resolve_and_format_rg_path(
    ctx: GatewayContext,
    raw_p: str,
    base_root: Path,
    root_prefix: str,
    path_cache: dict[str, str | None] | None = None,
) -> str | None:
    """Validate an rg-emitted path against base_root + sensitive rules and format with @mount prefix."""
    if path_cache is not None and raw_p in path_cache:
        return path_cache[raw_p]
    try:
        p = Path(raw_p)
        if not p.is_absolute():
            p = base_root / p
        res = p.resolve(strict=False)
        rel = res.relative_to(base_root)
        rel_posix = rel.as_posix() if str(rel) != "." else ""
        if not rel_posix or _is_sensitive_path(ctx, res, rel_posix, base_root=base_root):
            ans = None
        else:
            ans = f"{root_prefix}/{rel_posix}" if root_prefix else rel_posix
    except (ValueError, OSError):
        ans = None
    if path_cache is not None:
        path_cache[raw_p] = ans
    return ans


def _parse_rg_content_line(
    ctx: GatewayContext,
    line: str,
    base_root: Path,
    root_prefix: str,
    *,
    context_lines: int = 0,
    path_cache: dict[str, str | None] | None = None,
    file_exists_cache: dict[str, bool] | None = None,
) -> tuple[str, str, int, str] | None:
    """Parse one `rg` content-mode line into `(kind, disp_path, lineno, normalized_line)`."""
    if line == "--":
        return ("sep", "", 0, "--")

    def _is_real_file(raw_cand: str) -> bool:
        if file_exists_cache is not None and raw_cand in file_exists_cache:
            return file_exists_cache[raw_cand]
        try:
            p_obj = Path(raw_cand)
            full_p = p_obj if p_obj.is_absolute() else (base_root / p_obj)
            ok_f = full_p.is_file()
        except (OSError, ValueError):
            ok_f = False
        if file_exists_cache is not None:
            file_exists_cache[raw_cand] = ok_f
        return ok_f

    m = re.match(r"^([A-Za-z]:[^:\r\n]+|[^:\r\n]+):(\d+):(.*)$", line)
    if m:
        raw_cand = m.group(1)
        if context_lines <= 0 or _is_real_file(raw_cand):
            disp = _resolve_and_format_rg_path(ctx, raw_cand, base_root, root_prefix, path_cache)
            if disp:
                return ("match", disp, int(m.group(2)), f"{disp}:{m.group(2)}:{ctx.redact(m.group(3))}")
            # Real file (or non-context line) was rejected by sensitivity/jail filter: never fall through!
            return None

    if context_lines > 0:
        # Context lines use `<path>-<lineno>-<text>`. Scan longest candidate first so a shorter
        # sibling file (e.g. `foo`) never shadows a longer sensitive/hyphenated path (`foo-1-secret.log`).
        for cm in reversed(list(re.finditer(r"-(\d+)-", line))):
            cand_p = line[: cm.start()]
            if not cand_p:
                continue
            if _is_real_file(cand_p):
                disp = _resolve_and_format_rg_path(ctx, cand_p, base_root, root_prefix, path_cache)
                if not disp:
                    return None
                return ("context", disp, int(cm.group(1)), f"{disp}-{cm.group(1)}-{ctx.redact(line[cm.end():])}")
        # Fallback if file vanished mid-scan (only when prefix has no whitespace/quotes/match-colon spoofing a code line)
        cm_first = re.match(r"^([^\s\"']+?)-(\d+)-(.*)$", line)
        if cm_first and not re.search(r":\d+:", cm_first.group(1)):
            disp = _resolve_and_format_rg_path(ctx, cm_first.group(1), base_root, root_prefix, path_cache)
            if disp:
                return ("context", disp, int(cm_first.group(2)), f"{disp}-{cm_first.group(2)}-{ctx.redact(cm_first.group(3))}")
    return None


def _normalize_rg_output_line(
    ctx: GatewayContext,
    line: str,
    base_root: Path,
    root_prefix: str,
    *,
    output_mode: str = "content",
    context_lines: int = 0,
    path_cache: dict[str, str | None] | None = None,
) -> str | None:
    """Validate and normalize one rg output line consistently with Python fallback (@mount/rel:...)."""
    if output_mode == "files_with_matches":
        disp = _resolve_and_format_rg_path(ctx, line.strip(), base_root, root_prefix, path_cache)
        return ctx.redact(disp) if disp else None

    if output_mode == "count":
        m = re.match(r"^(.+):(\d+)$", line)
        if not m:
            return None
        disp = _resolve_and_format_rg_path(ctx, m.group(1), base_root, root_prefix, path_cache)
        return f"{ctx.redact(disp)}:{m.group(2)}" if disp else None

    parsed = _parse_rg_content_line(
        ctx,
        line,
        base_root,
        root_prefix,
        context_lines=context_lines,
        path_cache=path_cache,
    )
    return parsed[3] if parsed is not None else None


def _expand_simple_braces(glob_pat: str) -> list[str]:
    """Expand a single non-nested `{a,b}` brace group (max 16 branches) for Python fallback globs."""
    m = re.search(r"\{([^{}]+)\}", glob_pat)
    if not m:
        return [glob_pat]
    alts = [a.strip() for a in m.group(1).split(",") if a.strip()][:16]
    if not alts:
        return [glob_pat]
    prefix = glob_pat[: m.start()]
    suffix = glob_pat[m.end() :]
    return [f"{prefix}{alt}{suffix}" for alt in alts]


def _matches_search_glob(name: str, rel_from_target: str, rel_posix: str, glob_pat: str) -> bool:
    if not glob_pat:
        return True
    raw = glob_pat.replace("\\", "/").strip()
    if raw.startswith("./"):
        raw = raw[2:]
    if not raw:
        return True
    negate = False
    if raw.startswith("!"):
        negate = True
        raw = raw[1:]
        if not raw:
            return True

    patterns: list[str] = []
    for expanded in _expand_simple_braces(raw):
        patterns.append(expanded)
        if "/**/" in expanded:
            patterns.append(expanded.replace("/**/", "/"))
        if expanded.startswith("**/"):
            patterns.append(expanded[3:])

    has_slash = "/" in raw
    candidates = (rel_from_target, rel_posix) if has_slash else (name, rel_from_target)
    matched = any(fnmatch.fnmatch(cand, pat) for pat in patterns for cand in candidates)
    return (not matched) if negate else matched


def _python_search_files(
    ctx: GatewayContext,
    resolved: Path,
    pattern: str,
    glob_pat: str,
    max_results: int,
    *,
    base_root: Path | None = None,
    root_prefix: str = "",
    output_mode: str = "content",
    context_lines: int = 0,
    case_sensitive: bool = True,
) -> tuple[list[str], bool, bool]:
    """Built-in pure-Python fallback for POST /v1/files/search when ripgrep (rg) is unavailable."""
    eff_root = (base_root if base_root is not None else ctx.get_workspace_root()).resolve(strict=False)
    base_root = eff_root
    start_res = resolved.resolve(strict=False)
    stat_link_fn = _get_stat_link_checker()
    is_sensitive_fn = _make_resolved_sensitive_checker(ctx, base_root)
    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        regex = re.compile(pattern, flags)
    except re.error as exc:
        raise ValueError(f"Invalid search regex pattern: {exc}") from exc

    ctx_n = max(0, min(3, int(context_lines))) if output_mode == "content" else 0
    deadline = time.monotonic() + MAX_PY_SEARCH_TIMEOUT_S
    matches: list[str] = []
    scanned_files = 0
    per_file_truncated = False
    global_truncated = False
    timed_out = False
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )

    def _fmt_rel(rel_posix: str) -> str:
        return f"{root_prefix}/{rel_posix}" if root_prefix else rel_posix

    def _fmt_snippet(ln: str) -> str:
        safe_ln = ctx.redact(ln)
        return (
            safe_ln[:MAX_PY_SEARCH_PREVIEW_CHARS] + "..."
            if len(safe_ln) > MAX_PY_SEARCH_PREVIEW_CHARS
            else safe_ln
        )

    def _scan_one_file(
        file_path: Path,
        rel_from_target: str,
        rel_posix: str,
        *,
        size_hint: int | None = None,
        link_checked: bool = False,
    ) -> None:
        nonlocal scanned_files, per_file_truncated, global_truncated, timed_out
        if global_truncated or timed_out:
            return
        if time.monotonic() >= deadline:
            timed_out = True
            global_truncated = True
            return
        if not link_checked and _is_link_or_junction(file_path):
            return
        if size_hint is not None and size_hint > MAX_PY_SEARCH_FILE_BYTES:
            return
        if glob_pat and not _matches_search_glob(file_path.name, rel_from_target, rel_posix, glob_pat):
            return
        if scanned_files >= MAX_PY_SEARCH_FILES:
            global_truncated = True
            return

        file_hits = 0
        in_pem = False
        disp_rel = _fmt_rel(rel_posix)
        try:
            fd = os.open(str(file_path), open_flags)
            try:
                fh = os.fdopen(fd, "rb")
            except BaseException:
                os.close(fd)
                raise
            with fh:
                # Hard security invariant: verify st_nlink & st_size on the open handle
                # (Windows DirEntry.stat().st_nlink is always 0; fstat also closes open-TOCTOU).
                fst = os.fstat(fh.fileno())
                if not stat.S_ISREG(fst.st_mode) or fst.st_nlink > 1 or fst.st_size > MAX_PY_SEARCH_FILE_BYTES:
                    return
                scanned_files += 1
                head = fh.read(4096)
                if b"\x00" in head:
                    return
                fh.seek(0)
                if ctx_n > 0:
                    all_lines: list[tuple[int, str, bool]] = []
                    hit_indices: list[int] = []
                    for lineno, raw_ln in enumerate(fh, 1):
                        if (lineno & 255) == 0 and time.monotonic() >= deadline:
                            timed_out = True
                            global_truncated = True
                            return
                        ln = _decode_bytes(raw_ln).rstrip("\r\n")
                        has_begin = ("-----BEGIN " in ln) and bool(cfg.PEM_BEGIN_RE.search(ln))
                        has_end = ("-----END " in ln) and bool(cfg.PEM_END_RE.search(ln))
                        if has_begin:
                            in_pem = True
                        is_pem = in_pem or has_begin or has_end
                        all_lines.append((lineno, ln, is_pem))
                        if is_pem:
                            if has_end:
                                in_pem = False
                            continue
                        if regex.search(ln[:MAX_PY_SEARCH_LINE_CHARS]):
                            if file_hits >= 20:
                                per_file_truncated = True
                                break
                            hit_indices.append(len(all_lines) - 1)
                            file_hits += 1
                    if not hit_indices:
                        return
                    emitted: set[int] = set()
                    hit_set = set(hit_indices)
                    for hi in hit_indices:
                        lo_i = max(0, hi - ctx_n)
                        hi_i = min(len(all_lines) - 1, hi + ctx_n)
                        for idx_i in range(lo_i, hi_i + 1):
                            if idx_i in emitted:
                                continue
                            emitted.add(idx_i)
                            lno, ltxt, lpem = all_lines[idx_i]
                            if lpem:
                                continue
                            if len(matches) >= max_results:
                                global_truncated = True
                                return
                            sep = ":" if idx_i in hit_set else "-"
                            matches.append(f"{disp_rel}{sep}{lno}{sep}{_fmt_snippet(ltxt)}")
                    return

                for lineno, raw_ln in enumerate(fh, 1):
                    if (lineno & 255) == 0 and time.monotonic() >= deadline:
                        timed_out = True
                        global_truncated = True
                        return
                    ln = _decode_bytes(raw_ln).rstrip("\r\n")
                    has_begin = ("-----BEGIN " in ln) and bool(cfg.PEM_BEGIN_RE.search(ln))
                    has_end = ("-----END " in ln) and bool(cfg.PEM_END_RE.search(ln))
                    if has_begin:
                        in_pem = True
                    if in_pem or has_begin or has_end:
                        if has_end:
                            in_pem = False
                        continue
                    if regex.search(ln[:MAX_PY_SEARCH_LINE_CHARS]):
                        if output_mode == "files_with_matches":
                            if len(matches) >= max_results:
                                global_truncated = True
                                return
                            matches.append(disp_rel)
                            return
                        if output_mode == "content":
                            if file_hits >= 20:
                                per_file_truncated = True
                                return
                            if len(matches) >= max_results:
                                global_truncated = True
                                return
                            file_hits += 1
                            matches.append(f"{disp_rel}:{lineno}:{_fmt_snippet(ln)}")
                        else:
                            file_hits += 1
                if output_mode == "count" and file_hits > 0:
                    if len(matches) >= max_results:
                        global_truncated = True
                        return
                    matches.append(f"{disp_rel}:{file_hits}")
        except OSError:
            return

    try:
        start_rel_raw = start_res.relative_to(base_root).as_posix()
    except ValueError:
        return [], False, False
    start_rel = "" if start_rel_raw == "." else start_rel_raw

    if start_res.is_file():
        if not is_sensitive_fn(start_res, start_rel):
            _scan_one_file(start_res, start_res.name, start_rel, link_checked=False)
        return matches, (global_truncated or per_file_truncated or timed_out), timed_out

    stack: list[tuple[Path, str, str]] = [(start_res, start_rel, "")]
    while stack:
        if global_truncated or timed_out:
            break
        if time.monotonic() >= deadline:
            timed_out = True
            global_truncated = True
            break
        cur, cur_rel, cur_trel = stack.pop()
        raw_items: list[tuple[bool, str, int]] = []
        try:
            with os.scandir(cur) as it:
                for ent in it:
                    if global_truncated or timed_out:
                        break
                    try:
                        st = ent.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat_link_fn(st):
                        continue
                    is_dir = stat.S_ISDIR(st.st_mode)
                    if is_dir:
                        if ent.name.lower() in PY_SEARCH_SKIP_DIRS:
                            continue
                        raw_items.append((True, ent.name, 0))
                    elif stat.S_ISREG(st.st_mode):
                        raw_items.append((False, ent.name, int(st.st_size)))
        except OSError:
            continue
        raw_items.sort(key=lambda item: (not item[0], item[1].lower()))
        subdirs: list[tuple[Path, str, str]] = []
        for is_dir, name, st_size in raw_items:
            if global_truncated or timed_out:
                break
            if time.monotonic() >= deadline:
                timed_out = True
                global_truncated = True
                break
            child = cur / name
            c_rel = f"{cur_rel}/{name}" if cur_rel else name
            if is_sensitive_fn(child, c_rel):
                continue
            rel_from_target = f"{cur_trel}/{name}" if cur_trel else name
            if is_dir:
                subdirs.append((child, c_rel, rel_from_target))
            else:
                _scan_one_file(child, rel_from_target, c_rel, size_hint=st_size, link_checked=True)
        if global_truncated or timed_out:
            break
        for sd in reversed(subdirs):
            stack.append(sd)

    return matches, (global_truncated or per_file_truncated or timed_out), timed_out


def _process_rg_search_output(
    ctx: GatewayContext,
    out_b: bytes,
    err_b: bytes,
    *,
    rg_rc: int,
    rg_timed_out: bool,
    rg_buf_truncated: bool,
    base_root: Path,
    root_prefix: str,
    mode: str,
    ctx_n: int,
    cap: int,
) -> tuple[list[str], bool]:
    """Decode, path-filter, and redact `rg` output off the asyncio event loop."""
    if rg_rc == 2 and not rg_timed_out:
        err_msg = ctx.redact(_decode_bytes(err_b).strip())[:300]
        raise ValueError(f"Invalid regex or ripgrep error: {err_msg or 'exit code 2'}")
    allowed_lines: list[str] = []
    rg_path_cache: dict[str, str | None] = {}
    rg_file_cache: dict[str, bool] = {}
    per_file_hits: dict[str, int] = {}
    twentieth_lineno: dict[str, int] = {}
    capped_trail_closed: set[str] = set()
    per_file_truncated = False
    pending_sep = False
    active_file = ""

    for ln in _decode_bytes(out_b).splitlines():
        if not ln.strip():
            continue
        if mode == "content":
            parsed = _parse_rg_content_line(
                ctx,
                ln,
                base_root,
                root_prefix,
                context_lines=ctx_n,
                path_cache=rg_path_cache,
                file_exists_cache=rg_file_cache,
            )
            if parsed is None:
                continue
            kind, disp_p, lno, norm_txt = parsed
            if kind == "sep":
                if active_file and per_file_hits.get(active_file, 0) >= 20:
                    capped_trail_closed.add(active_file)
                if allowed_lines:
                    pending_sep = True
                continue
            if active_file and disp_p != active_file and per_file_hits.get(active_file, 0) >= 20:
                capped_trail_closed.add(active_file)
            active_file = disp_p
            cur_hits = per_file_hits.get(disp_p, 0)
            if kind == "match":
                if cur_hits >= 20:
                    per_file_truncated = True
                    capped_trail_closed.add(disp_p)
                    continue
                new_hits = cur_hits + 1
                per_file_hits[disp_p] = new_hits
                if new_hits == 20:
                    twentieth_lineno[disp_p] = lno
            else:  # kind == "context"
                if cur_hits >= 20:
                    if disp_p in capped_trail_closed or lno > twentieth_lineno.get(disp_p, 0) + ctx_n:
                        capped_trail_closed.add(disp_p)
                        continue
            if pending_sep and allowed_lines:
                allowed_lines.append("--")
            pending_sep = False
            allowed_lines.append(norm_txt)
            if len(allowed_lines) > cap:
                break
        else:
            norm = _normalize_rg_output_line(
                ctx,
                ln,
                base_root,
                root_prefix,
                output_mode=mode,
                context_lines=ctx_n,
                path_cache=rg_path_cache,
            )
            if norm is not None:
                allowed_lines.append(norm)
                if mode != "count" and len(allowed_lines) > cap:
                    break
    truncated = (len(allowed_lines) > cap) or per_file_truncated or rg_timed_out or rg_buf_truncated
    filtered = allowed_lines[:cap]
    while filtered and filtered[-1] == "--":
        filtered.pop()
    return filtered, truncated


async def _execute_single_search(
    ctx: GatewayContext,
    *,
    pattern: str,
    path_raw: str = ".",
    glob_pat: str = "",
    max_results: int = 50,
    output_mode: str = "content",
    context_lines: int = 0,
    case_sensitive: bool = True,
) -> dict[str, Any]:
    if not pattern:
        raise ValueError("pattern is required")
    if glob_pat and (glob_pat.startswith("-") or "\x00" in glob_pat):
        raise ValueError("Invalid glob pattern (must not start with '-' or contain NUL bytes)")
    mode = (output_mode or "content").strip().lower()
    if mode not in _VALID_SEARCH_OUTPUT_MODES:
        raise ValueError(f"Invalid output_mode {output_mode!r}; expected one of: content, files_with_matches, count")
    ctx_n = max(0, min(3, int(context_lines or 0))) if mode == "content" else 0
    cap = max(1, min(200, int(max_results or 50)))

    def _prep_search() -> tuple[Path, str, Path, str, str | None]:
        r_path, r_rel, r_base, r_pref = resolve_workspace_path_with_root(ctx, path_raw or ".", must_exist=True)
        rg_found = None if ctx.search_engine_pref == "python" else _find_rg_exec(ctx)
        return r_path, r_rel, r_base, r_pref, rg_found

    resolved, rel, base_root, root_prefix, rg_bin = await asyncio.to_thread(_prep_search)
    if ctx.search_engine_pref == "rg" and not rg_bin:
        raise RuntimeError("ripgrep (rg) not found on PATH while TASK_GATEWAY_SEARCH_ENGINE=rg")

    engine = "python"
    filtered: list[str] = []
    truncated = False
    timed_out = False
    if rg_bin:
        cmd: list[str] = [rg_bin]
        if mode == "files_with_matches":
            cmd.append("--files-with-matches")
        elif mode == "count":
            cmd.extend(["--count", "--with-filename"])
        else:
            cmd.extend(
                [
                    "--no-heading",
                    "--with-filename",
                    "--line-number",
                    "--max-columns=2048",
                    "--max-columns-preview",
                    "--max-count",
                    "21",
                ]
            )
            if ctx_n > 0:
                cmd.extend(["-C", str(ctx_n)])
        if not case_sensitive:
            cmd.append("-i")
        if glob_pat:
            cmd.extend(["--glob", glob_pat])
        cmd.extend(_RG_DENY_IGLOBS)
        try:
            rel_target = "." if resolved == base_root else resolved.relative_to(base_root).as_posix()
        except ValueError:
            rel_target = str(resolved)
        cmd.extend(["--", pattern, rel_target])

        try:
            rg_timed_out = False
            rg_buf_truncated = False
            trunc_marker = b"\n... [output buffer truncated] ...\n"
            try:
                async with ctx.get_sync_semaphore():
                    rg_rc, out_b, err_b = await asyncio.to_thread(
                        _run_sync_proc,
                        cmd,
                        base_root,
                        _safe_subprocess_env(ctx),
                        20,
                        max_buf_bytes=ctx.max_sync_proc_buf_bytes,
                    )
            except subprocess.TimeoutExpired as exc:
                rg_timed_out = True
                rg_rc = 0
                err_b = b""
                raw_partial = bytes(exc.output) if isinstance(exc.output, (bytes, bytearray)) else b""
                if trunc_marker in raw_partial:
                    rg_buf_truncated = True
                    raw_partial = raw_partial.split(trunc_marker, 1)[0]
                last_nl = raw_partial.rfind(b"\n")
                out_b = raw_partial[:last_nl] if last_nl >= 0 else b""
            else:
                if trunc_marker in out_b:
                    rg_buf_truncated = True
                    head_b = out_b.split(trunc_marker, 1)[0]
                    last_nl = head_b.rfind(b"\n")
                    out_b = head_b[:last_nl] if last_nl >= 0 else b""

            filtered, truncated = await asyncio.to_thread(
                _process_rg_search_output,
                ctx,
                out_b,
                err_b,
                rg_rc=rg_rc,
                rg_timed_out=rg_timed_out,
                rg_buf_truncated=rg_buf_truncated,
                base_root=base_root,
                root_prefix=root_prefix,
                mode=mode,
                ctx_n=ctx_n,
                cap=cap,
            )
            timed_out = rg_timed_out
            engine = "rg"
        except FileNotFoundError:
            if ctx.search_engine_pref == "rg":
                raise
            rg_bin = None

    if not rg_bin:
        async with ctx.get_sync_semaphore():
            filtered, truncated, timed_out = await asyncio.to_thread(
                _python_search_files,
                ctx,
                resolved,
                pattern,
                glob_pat,
                cap,
                base_root=base_root,
                root_prefix=root_prefix,
                output_mode=mode,
                context_lines=ctx_n,
                case_sensitive=case_sensitive,
            )
        engine = "python"

    res_out: dict[str, Any] = {
        "ok": True,
        "path": rel,
        "engine": engine,
        "output_mode": mode,
        "context_lines": ctx_n,
        "count": len(filtered),
        "truncated": truncated,
        "matches": filtered,
    }
    if timed_out:
        res_out["timed_out"] = True
    if truncated or timed_out:
        res_out["read_warning"] = (
            f"Search results {'timed out' if timed_out else 'truncated'} at {len(filtered)} line(s); "
            "narrow path/glob or refine pattern to avoid missing matches."
        )
    return res_out


def list_workspace_tree_bfs(
    ctx: GatewayContext,
    start_dir: Path,
    base_root: Path,
    root_prefix: str,
    depth: int,
    *,
    entry_docs_out: list[str] | None = None,
) -> tuple[list[dict[str, str]], bool, bool]:
    """Bounded BFS directory listing for GET /v1/files/list."""
    entries: list[dict[str, str]] = []
    seen_entries: set[str] = set()
    entry_doc_hits: list[tuple[int, int, str]] = []
    skip_dirs = {
        ".git",
        ".worktrees",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        ".nox",
        ".next",
        ".nuxt",
        ".turbo",
        ".cache",
        "$recycle.bin",
        "system volume information",
    }
    skip_files = {
        "hiberfil.sys",
        "swapfile.sys",
        "pagefile.sys",
        "dumpstack.log.tmp",
    }
    timed_out = False
    truncated = False
    eff_base = base_root.resolve(strict=False)
    start_res = start_dir.resolve(strict=False)
    stat_link_fn = _get_stat_link_checker()
    is_sensitive_fn = _make_resolved_sensitive_checker(ctx, eff_base)

    try:
        start_rel_raw = start_res.relative_to(eff_base).as_posix()
    except ValueError:
        return [], False, False
    start_rel = "" if start_rel_raw == "." else start_rel_raw

    deadline = time.monotonic() + 3.0
    q: collections.deque[tuple[Path, str, int]] = collections.deque([(start_res, start_rel, 1)])
    while q and len(entries) < 300:
        if time.monotonic() >= deadline:
            timed_out = True
            truncated = True
            break
        cur, cur_rel, d = q.popleft()
        raw_items: list[tuple[bool, str, Path]] = []
        scanned = 0
        try:
            with os.scandir(cur) as it:
                for ent in it:
                    scanned += 1
                    if scanned > 1000:
                        truncated = True
                        break
                    if (scanned & 63) == 0 and time.monotonic() >= deadline:
                        timed_out = True
                        truncated = True
                        break
                    try:
                        st = ent.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat_link_fn(st):
                        continue
                    is_dir = stat.S_ISDIR(st.st_mode)
                    raw_items.append((is_dir, ent.name, cur / ent.name))
        except OSError:
            continue
        raw_items.sort(key=lambda item: (not item[0], item[1].lower()))
        for is_dir, name, child in raw_items:
            if len(entries) >= 300:
                truncated = True
                break
            if time.monotonic() >= deadline:
                timed_out = True
                truncated = True
                break
            c_rel = f"{cur_rel}/{name}" if cur_rel else name
            if is_sensitive_fn(child, c_rel):
                continue
            name_low = name.lower()
            if is_dir and (name_low in skip_dirs or name_low.endswith(".egg-info")):
                continue
            if not is_dir and name_low in skip_files:
                continue
            disp = f"{root_prefix}/{c_rel}" if root_prefix else c_rel
            key = os.path.normcase(disp)
            if key in seen_entries:
                continue
            seen_entries.add(key)
            entries.append({"path": disp, "type": "dir" if is_dir else "file"})
            if not is_dir and entry_docs_out is not None and name_low in ENTRY_DOC_ORDER:
                try:
                    # Never read st_nlink from DirEntry.stat() on Windows (always 0).
                    st_doc = os.stat(child, follow_symlinks=False)
                    if stat.S_ISREG(st_doc.st_mode) and st_doc.st_nlink <= 1:
                        entry_doc_hits.append((d, ENTRY_DOC_ORDER[name_low], disp))
                except OSError:
                    pass
            if is_dir and d < depth:
                q.append((child, c_rel, d + 1))

    if entry_docs_out is not None and entry_doc_hits:
        entry_doc_hits.sort(key=lambda item: (item[0], item[1], item[2].lower()))
        entry_docs_out.extend(disp for _, _, disp in entry_doc_hits[:12])
    return entries, truncated or len(entries) >= 300, timed_out


def _stream_read_file_slice(resolved: Path, start_line: int, end_line: int) -> tuple[bool, int, list[str]]:
    """Binary-sniff and stream lines with PEM BEGIN..END state tracking from line 1."""
    selected: list[str] = []
    total = 0
    in_pem = False
    with open(resolved, "rb") as fh:
        head = fh.read(4096)
        if b"\x00" in head:
            return False, 0, []
        fh.seek(0)
        for raw_ln in fh:
            total += 1
            ln = _decode_bytes(raw_ln).rstrip("\r\n")
            has_begin = bool(cfg.PEM_BEGIN_RE.search(ln))
            has_end = bool(cfg.PEM_END_RE.search(ln))
            if has_begin:
                in_pem = True
            if start_line <= total <= end_line:
                if in_pem or has_begin or has_end:
                    selected.append("[REDACTED_SECRET]")
                else:
                    selected.append(ln)
            if has_end:
                in_pem = False
    return True, total, selected


def _atomic_write_bytes(resolved: Path, out_bytes: bytes) -> None:
    resolved.parent.mkdir(parents=True, exist_ok=True)
    orig_mode: int | None = None
    if os.name != "nt":
        try:
            if resolved.exists() and not resolved.is_symlink():
                orig_mode = stat.S_IMODE(resolved.stat().st_mode)
        except OSError:
            orig_mode = None
    tmp = resolved.with_name(f".{resolved.name}.tmp.{secrets.token_hex(6)}")
    try:
        with tmp.open("wb") as fh:
            fh.write(out_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        if orig_mode is not None:
            try:
                os.chmod(tmp, orig_mode)
            except OSError:
                pass
        os.replace(tmp, resolved)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _detect_image_mime(path: Path, raw: bytes) -> str | None:
    ext = path.suffix.lower()
    if ext == ".png" and raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if ext in (".jpg", ".jpeg") and raw.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if ext == ".gif" and raw.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if ext == ".webp" and len(raw) >= 12 and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    return None


_JPEG_SOF_MARKERS = frozenset(
    {
        0xC0,
        0xC1,
        0xC2,
        0xC3,
        0xC5,
        0xC6,
        0xC7,
        0xC9,
        0xCA,
        0xCB,
        0xCD,
        0xCE,
        0xCF,
    }
)


def _parse_image_dimensions(mime: str, raw: bytes) -> tuple[int | None, int | None]:
    """Fail-open stdlib parser returning (width, height) in pixels for PNG/GIF/JPEG/WebP."""
    try:
        if mime == "image/png":
            if len(raw) >= 24 and raw.startswith(b"\x89PNG\r\n\x1a\n") and raw[12:16] == b"IHDR":
                w, h = struct.unpack(">II", raw[16:24])
                if w > 0 and h > 0:
                    return w, h
            return None, None

        if mime == "image/gif":
            if len(raw) >= 10 and raw.startswith((b"GIF87a", b"GIF89a")):
                w, h = struct.unpack("<HH", raw[6:10])
                if w > 0 and h > 0:
                    return w, h
            return None, None

        if mime == "image/jpeg":
            if len(raw) < 4 or raw[:2] != b"\xff\xd8":
                return None, None
            pos = 2
            n = len(raw)
            while pos < n:
                while pos < n and raw[pos] != 0xFF:
                    pos += 1
                while pos < n and raw[pos] == 0xFF:
                    pos += 1
                if pos >= n:
                    break
                marker = raw[pos]
                pos += 1
                if marker in (0x00, 0x01, 0xD8) or (0xD0 <= marker <= 0xD7):
                    continue
                if marker in (0xD9, 0xDA):
                    break
                if pos + 2 > n:
                    break
                seg_len = struct.unpack(">H", raw[pos : pos + 2])[0]
                if seg_len < 2 or pos + seg_len > n:
                    break
                if marker in _JPEG_SOF_MARKERS:
                    if seg_len >= 7 and pos + 7 <= n:
                        h, w = struct.unpack(">HH", raw[pos + 3 : pos + 7])
                        if w > 0 and h > 0:
                            return w, h
                    return None, None
                pos += seg_len
            return None, None

        if mime == "image/webp":
            if len(raw) < 16 or raw[:4] != b"RIFF" or raw[8:12] != b"WEBP":
                return None, None
            chunk = raw[12:16]
            if chunk == b"VP8X":
                if len(raw) >= 30:
                    w = 1 + (raw[24] | (raw[25] << 8) | (raw[26] << 16))
                    h = 1 + (raw[27] | (raw[28] << 8) | (raw[29] << 16))
                    if w > 0 and h > 0:
                        return w, h
                return None, None
            if chunk == b"VP8 ":
                if len(raw) >= 30 and (raw[20] & 0x01) == 0 and raw[23:26] == b"\x9d\x01\x2a":
                    raw_w, raw_h = struct.unpack("<HH", raw[26:30])
                    w = raw_w & 0x3FFF
                    h = raw_h & 0x3FFF
                    if w > 0 and h > 0:
                        return w, h
                return None, None
            if chunk == b"VP8L":
                if len(raw) >= 25 and raw[20] == 0x2F:
                    bits = struct.unpack("<I", raw[21:25])[0]
                    w = (bits & 0x3FFF) + 1
                    h = ((bits >> 14) & 0x3FFF) + 1
                    if w > 0 and h > 0:
                        return w, h
                return None, None
            return None, None
    except Exception:
        return None, None
    return None, None


def _read_bounded_image(ctx: GatewayContext, path: Path) -> bytes:
    with open(path, "rb") as fh:
        raw = fh.read(ctx.max_image_read_bytes + 1)
    if len(raw) > ctx.max_image_read_bytes:
        raise BodyTooLargeError(f"Image exceeds {ctx.max_image_read_bytes // (1024 * 1024)} MiB read limit")
    return raw


def _effective_write_protected_root_files(
    ctx: GatewayContext,
    *,
    effective_profile: str | None = None,
) -> set[str]:
    if effective_profile is None:
        return _active_write_protected_root_files(ctx)
    if effective_profile.strip().lower() == "power":
        return set(ALWAYS_WRITE_PROTECTED_ROOT_FILES)
    return set(WRITE_PROTECTED_ROOT_FILES)


def _checkpoint_sensitive_filter(
    ctx: GatewayContext,
    target: Path,
    *,
    effective_profile: str | None = None,
) -> bool:
    """Return True if target is sensitive, protected, or outside active workspace/mounts."""
    try:
        if _is_link_or_junction(target):
            return True
        resolved = target.resolve(strict=False)
        ws = ctx.get_workspace_root()
        matched_root: Path | None = None
        matched_prefix = ""
        try:
            resolved.relative_to(ws)
            matched_root = ws
        except ValueError:
            for m in ctx.runtime.get_extra_mounts():
                eroot = m["path"]
                try:
                    resolved.relative_to(eroot)
                    matched_root = eroot
                    matched_prefix = f"@{m['alias']}"
                    break
                except ValueError:
                    continue
        if matched_root is None:
            return True
        rel = resolved.relative_to(matched_root)
        rel_posix = rel.as_posix() if str(rel) != "." else ""
        if not rel_posix:
            return True
        if _is_sensitive_path(ctx, resolved, rel_posix, base_root=matched_root):
            return True
        if (
            effective_profile is not None
            and not matched_prefix
            and rel_posix.lower() in _effective_write_protected_root_files(ctx, effective_profile=effective_profile)
        ):
            return True
        return False
    except Exception:
        return True


def _checkpoint_path_validator(
    ctx: GatewayContext,
    target: Path,
    *,
    effective_profile: str | None = None,
) -> bool:
    """Validate that a checkpoint target stays inside live workspace or a writable (:rw) mount with safe ancestors."""
    try:
        if runtime_extras._has_link_or_junction_ancestor(target):
            return False
        resolved = target.resolve(strict=False)
        ws = ctx.get_workspace_root()
        matched_root: Path | None = None
        matched_prefix = ""
        try:
            resolved.relative_to(ws)
            matched_root = ws
        except ValueError:
            for m in ctx.runtime.get_extra_mounts():
                if str(m.get("mode", "rw")) == "ro":
                    continue
                eroot = m["path"]
                try:
                    resolved.relative_to(eroot)
                    matched_root = eroot
                    matched_prefix = f"@{m['alias']}"
                    break
                except ValueError:
                    continue
        if matched_root is None:
            return False
        rel = resolved.relative_to(matched_root)
        rel_posix = rel.as_posix() if str(rel) != "." else ""
        if not rel_posix:
            return False
        if _is_sensitive_path(ctx, resolved, rel_posix, base_root=matched_root):
            return False
        low_rel = rel_posix.lower()
        if not matched_prefix and low_rel in _effective_write_protected_root_files(ctx, effective_profile=effective_profile):
            return False
        eff_prof = (
            effective_profile if effective_profile is not None else ctx.runtime.get_security_profile()
        ).strip().lower()
        if eff_prof != "power" and is_protected_rule_dir_path(low_rel):
            return False
        if ctx.protect_subdir_governance:
            if resolved.name.lower() in SUBDIR_GOVERNANCE_NAMES or any(
                low_rel == sub or low_rel.endswith("/" + sub) for sub in SUBDIR_GOVERNANCE_SUBPATHS
            ):
                return False
        return True
    except Exception:
        return False


def _safe_create_checkpoint(
    ctx: GatewayContext,
    action: str,
    targets: Sequence[tuple[Path, ...] | Path],
    *,
    effective_profile: str | None = None,
) -> str | None:
    try:
        cp = ctx.checkpoints.create_checkpoint(
            action,
            targets,
            sensitive_filter=lambda target: _checkpoint_sensitive_filter(
                ctx, target, effective_profile=effective_profile
            ),
        )
        return str(cp["id"]) if cp else None
    except Exception as exc:
        ctx.log.warning("Checkpoint creation failed for %s: %s", action, exc)
        return None


def _checkpoint_target_paths(ctx: GatewayContext, cp_id: str) -> list[Path]:
    """Read target abs_paths stored in a checkpoint's meta.json so restores can acquire path locks."""
    try:
        cp_dir = ctx.checkpoints._cp_dir(cp_id)
        meta = ctx.checkpoints._read_meta(cp_dir)
    except Exception:
        return []
    if not isinstance(meta, dict):
        return []
    files = meta.get("files")
    if not isinstance(files, list):
        return []
    out: list[Path] = []
    for entry in files:
        if isinstance(entry, dict) and entry.get("abs_path"):
            out.append(Path(str(entry["abs_path"])))
    return out


def _collect_write_advisories(
    ctx: GatewayContext,
    rel_paths: list[str],
    abs_paths: list[Path],
    caller: Any | None,
) -> dict[str, Any]:
    """Check advisory leases and recent cross-principal writes; never hard-blocks."""
    if caller is None:
        return {}
    pid = str(getattr(caller, "principal_id", "") or "")
    auth = str(getattr(caller, "author", "") or "")
    extra: dict[str, Any] = {}
    if ctx.collab is not None and rel_paths:
        try:
            conflicts = ctx.collab.check_write_conflicts(rel_paths, pid)
            if conflicts:
                extra["lease_warning"] = conflicts
        except Exception:
            pass
    if abs_paths:
        try:
            recent = ctx.check_and_record_recent_write(abs_paths, pid, auth)
            if recent:
                extra["concurrent_edit_warning"] = recent
        except Exception:
            pass
    return extra


def _decode_file_preserving_meta(raw: bytes) -> tuple[str, str, str, bool]:
    """Decode text file bytes returning `(lf_text, native_eol, encoding, has_utf8_bom)`."""
    if b"\x00" in raw[:4096]:
        raise ValueError("Binary file cannot be patched")
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    if has_bom:
        decoded = raw[3:].decode("utf-8", errors="strict")
        encoding = "utf-8"
    else:
        try:
            decoded = raw.decode("utf-8", errors="strict")
            encoding = "utf-8"
        except UnicodeDecodeError:
            try:
                decoded = raw.decode("gb18030", errors="strict")
                encoding = "gb18030"
            except UnicodeDecodeError as exc:
                raise ValueError(
                    "File contains bytes that are neither valid UTF-8 nor GB18030; refusing lossy patch"
                ) from exc
    crlf_cnt = decoded.count("\r\n")
    lf_only_cnt = decoded.count("\n") - crlf_cnt
    native_eol = "\r\n" if (crlf_cnt > 0 and crlf_cnt >= lf_only_cnt) else "\n"
    lf_text = decoded.replace("\r\n", "\n")
    return lf_text, native_eol, encoding, has_bom


def _encode_file_preserving_meta(lf_text: str, native_eol: str, encoding: str, has_bom: bool) -> bytes:
    out_text = lf_text.replace("\n", "\r\n") if native_eol == "\r\n" else lf_text
    try:
        encoded = out_text.encode(encoding)
    except UnicodeEncodeError:
        encoded = out_text.encode("utf-8")
    return (b"\xef\xbb\xbf" + encoded) if has_bom else encoded


class _PatchPlanError(Exception):
    def __init__(self, status: int, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.hint = hint


def _collect_missing_ancestor_dirs(target_path: Path, base_root: Path) -> list[Path]:
    """Return non-existent ancestor directories strictly below base_root in bottom-up order."""
    missing: list[Path] = []
    root_key = cfg._canonical_key(base_root, already_resolved=True)
    cur = target_path.parent
    while cur != cur.parent:
        cur_key = cfg._canonical_key(cur, already_resolved=True)
        if cur_key == root_key or not cfg._canonical_same_or_inside(cur_key, root_key):
            break
        if os.path.lexists(cur):
            break
        missing.append(cur)
        cur = cur.parent
    return missing


def _prune_empty_created_dirs(dir_root_pairs: Sequence[tuple[Path, Path]]) -> None:
    """Safely prune newly created empty directories bottom-up via os.rmdir strictly below base_root."""
    unique: dict[str, tuple[Path, Path]] = {}
    for d, root in dir_root_pairs:
        key = cfg._canonical_key(d, already_resolved=True)
        if key not in unique:
            unique[key] = (d, root)
    ordered = sorted(unique.values(), key=lambda pair: len(pair[0].parts), reverse=True)
    for d, root in ordered:
        try:
            d_key = cfg._canonical_key(d, already_resolved=True)
            root_key = cfg._canonical_key(root, already_resolved=True)
            if d_key == root_key or not cfg._canonical_same_or_inside(d_key, root_key):
                continue
            if not os.path.lexists(d) or _is_link_or_junction(d):
                continue
            if runtime_extras._has_link_or_junction_ancestor(d):
                continue
            if d.is_dir():
                os.rmdir(d)
        except OSError:
            pass


def _plan_single_file_patch(
    ctx: GatewayContext,
    raw_path: str,
    edits: Any,
    *,
    effective_profile: str | None = None,
    create_if_missing: bool = False,
    content: Any = None,
    pre_resolved: tuple[Path, str] | None = None,
) -> dict[str, Any]:
    if create_if_missing:
        # Red-team safeguard #3: always re-run full path/link resolution (including _check_pre_resolve_links)
        # and existence check inside the caller's path lock.
        resolved, rel, base_root, _root_prefix = resolve_workspace_path_with_root(
            ctx,
            raw_path,
            for_write=True,
            must_exist=False,
            reject_links=True,
            effective_profile=effective_profile,
        )
        exists_now = os.path.lexists(resolved) or resolved.exists()
        if not exists_now:
            # Red-team safeguard #1: require explicit content string (reject ambiguous empty-edits create tricks).
            if not isinstance(content, str):
                raise _PatchPlanError(
                    400,
                    f"create_if_missing requires an explicit 'content' string ({rel})",
                    hint="Pass 'content': '...' when creating a new file with create_if_missing=true.",
                )
            if "\x00" in content:
                raise _PatchPlanError(400, f"Binary/NUL content cannot be created via files_patch: {rel}")
            out_bytes = content.encode("utf-8")
            # Red-team safeguard #2: enforce max_file_write_bytes (NOT max_file_patch_bytes!) on created files.
            if len(out_bytes) > ctx.max_file_write_bytes:
                raise _PatchPlanError(
                    413,
                    f"Created file exceeds {ctx.max_file_write_bytes // 1024} KiB write limit ({len(out_bytes)} bytes): {rel}",
                    hint=f"Keep newly created files <= {ctx.max_file_write_bytes // 1024} KiB.",
                )
            native_eol = "\r\n" if "\r\n" in content else "\n"
            created_dirs = _collect_missing_ancestor_dirs(resolved, base_root)
            return {
                "resolved": resolved,
                "rel": rel,
                "base_root": base_root,
                "created_dirs": created_dirs,
                "orig_bytes": None,
                "out_bytes": out_bytes,
                "edits_applied": 0,
                "created": True,
                "eol": "crlf" if native_eol == "\r\n" else "lf",
                "encoding": "utf-8",
                "bom": False,
            }
        if _is_link_or_junction(resolved):
            raise GatewayPermissionError(
                f"Refusing symlink/junction path: {raw_path}",
                hint="Target the canonical path inside the allowed workspace root without symlinks or junctions.",
            )
        if not resolved.is_file():
            raise _PatchPlanError(400, f"Target path is not a regular file: {rel}")
        if not isinstance(edits, list) or not edits:
            raise _PatchPlanError(
                409,
                f"File already exists ({rel}); pass 'edits' to patch it or use files_write(overwrite=true)",
                hint="Provide non-empty 'edits' to patch an existing file, or use files_write with overwrite=true.",
            )
    else:
        if not isinstance(edits, list) or not edits:
            raise _PatchPlanError(400, f"edits must be a non-empty list ({raw_path})")
        if pre_resolved is not None:
            resolved, rel = pre_resolved
            if _is_link_or_junction(resolved):
                raise GatewayPermissionError(
                    f"Refusing symlink/junction path: {raw_path}",
                    hint="Target the canonical path inside the allowed workspace root without symlinks or junctions.",
                )
            if not resolved.exists():
                raise FileNotFoundError(f"Path not found: {raw_path}")
        else:
            resolved, rel = resolve_workspace_path(
                ctx, raw_path, for_write=True, must_exist=True, effective_profile=effective_profile
            )
        if not resolved.is_file():
            raise _PatchPlanError(400, f"Target path is not a regular file: {rel}")

    st = os.stat(resolved, follow_symlinks=False)
    if st.st_nlink > 1:
        raise GatewayPermissionError(
            f"Refusing hardlinked file: {raw_path}",
            hint="Hardlinked files (st_nlink > 1) are blocked to prevent aliasing outside the workspace.",
        )
    st_size = st.st_size
    if st_size > ctx.max_file_patch_bytes:
        raise _PatchPlanError(
            413,
            f"File exceeds {ctx.max_file_patch_bytes // (1024 * 1024)} MiB patch limit ({st_size} bytes): {rel}",
            hint=f"Patch files <= {ctx.max_file_patch_bytes // (1024 * 1024)} MiB, or split large generated assets before editing.",
        )
    raw = resolved.read_bytes()
    text, native_eol, encoding, has_bom = _decode_file_preserving_meta(raw)
    for idx, ed in enumerate(edits):
        if not isinstance(ed, dict):
            raise _PatchPlanError(400, f"invalid edit at index {idx} in {rel}: must be an object")
        target, replacement = ed.get("target"), ed.get("replacement")
        if not isinstance(target, str) or not isinstance(replacement, str) or not target:
            raise _PatchPlanError(400, f"invalid edit at index {idx} in {rel}")
        norm_target = target.replace("\r\n", "\n")
        norm_repl = replacement.replace("\r\n", "\n")
        cnt = text.count(norm_target)
        if cnt == 0:
            fuzzy_hint = ctx.redact(code_tools.find_closest_patch_hint(text, norm_target))
            raise _PatchPlanError(409, f"target not found at index {idx} in {rel}", hint=fuzzy_hint)
        if cnt > 1 and not ed.get("replace_all", False):
            raise _PatchPlanError(
                409,
                f"target matched {cnt} times at index {idx} in {rel}",
                hint="Add surrounding context or pass replace_all: true.",
            )
        text = text.replace(norm_target, norm_repl) if ed.get("replace_all", False) else text.replace(norm_target, norm_repl, 1)
        if len(text) * 4 > ctx.max_file_patch_bytes:
            out_probe = _encode_file_preserving_meta(text, native_eol, encoding, has_bom)
            if len(out_probe) > ctx.max_file_patch_bytes:
                raise _PatchPlanError(
                    413,
                    f"Resulting file exceeds {ctx.max_file_patch_bytes // (1024 * 1024)} MiB limit at edit index {idx} in {rel}",
                    hint=f"Keep patched file size <= {ctx.max_file_patch_bytes // (1024 * 1024)} MiB.",
                )
    out_bytes = _encode_file_preserving_meta(text, native_eol, encoding, has_bom)
    if len(out_bytes) > ctx.max_file_patch_bytes:
        raise _PatchPlanError(
            413,
            f"Resulting file exceeds {ctx.max_file_patch_bytes // (1024 * 1024)} MiB limit in {rel}",
            hint=f"Keep patched file size <= {ctx.max_file_patch_bytes // (1024 * 1024)} MiB.",
        )
    return {
        "resolved": resolved,
        "rel": rel,
        "orig_bytes": raw,
        "out_bytes": out_bytes,
        "edits_applied": len(edits),
        "created": False,
        "eol": "crlf" if native_eol == "\r\n" else "lf",
        "encoding": encoding,
        "bom": has_bom,
    }


async def _execute_multi_file_patch(
    ctx: GatewayContext,
    ip: str,
    endpoint: str,
    files_spec: Any,
    *,
    caller: Any | None = None,
    post_hashes_out: dict[Path, str] | None = None,
    effective_profile: str | None = None,
) -> JSONResponse:
    if not isinstance(files_spec, list) or not files_spec:
        return _error_json(ctx, 400, "'files' must be a non-empty list of {path, edits} or {path, create_if_missing, content}")
    if len(files_spec) > ctx.max_multi_patch_files:
        return _error_json(ctx, 400, f"Too many files in multi-file patch (max {ctx.max_multi_patch_files})")

    def _plan_all(
        pre_items: list[tuple[dict[str, Any], str, bool, Path, str]],
    ) -> list[dict[str, Any]]:
        plans: list[dict[str, Any]] = []
        seen_resolved: set[str] = set()
        total_out = 0
        for item, raw_p, item_create, res_p, rel_p in pre_items:
            plan = _plan_single_file_patch(
                ctx,
                raw_p,
                item.get("edits"),
                effective_profile=effective_profile,
                create_if_missing=item_create,
                content=item.get("content"),
                pre_resolved=None if item_create else (res_p, rel_p),
            )
            norm_k = os.path.normcase(str(plan["resolved"]))
            if norm_k in seen_resolved:
                raise _PatchPlanError(
                    400,
                    f"Duplicate target file in multi-file patch: {plan['rel']}",
                    hint="Combine multiple edits for the same file into a single 'edits' list.",
                )
            seen_resolved.add(norm_k)
            total_out += len(plan["out_bytes"])
            if total_out > ctx.max_file_patch_bytes * 4:
                raise _PatchPlanError(413, "Combined multi-file patch output exceeds limit")
            plans.append(plan)
        return plans

    def _commit_all(plans: list[dict[str, Any]]) -> dict[str, Any] | None:
        committed: list[dict[str, Any]] = []
        for p in plans:
            try:
                _atomic_write_bytes(p["resolved"], p["out_bytes"])
                committed.append(p)
            except Exception as commit_exc:
                rolled_back: list[str] = []
                rollback_errors: list[str] = []
                dirs_to_prune: list[tuple[Path, Path]] = []
                if p.get("created") and p.get("created_dirs"):
                    p_root = p.get("base_root") or ctx.get_workspace_root()
                    dirs_to_prune.extend((d, p_root) for d in p["created_dirs"])
                for prev in reversed(committed):
                    try:
                        if prev.get("created"):
                            # Red-team safeguard #4: unlink newly created files only if disk hash matches post-hash.
                            expected_hex = hashlib.sha256(prev["out_bytes"]).hexdigest()
                            target_p = prev["resolved"]
                            if target_p.is_file() and not _is_link_or_junction(target_p):
                                cur_hex = hashlib.sha256(target_p.read_bytes()).hexdigest()
                                if cur_hex == expected_hex:
                                    target_p.unlink()
                                    rolled_back.append(str(prev["rel"]))
                                    if prev.get("created_dirs"):
                                        prev_root = prev.get("base_root") or ctx.get_workspace_root()
                                        dirs_to_prune.extend((d, prev_root) for d in prev["created_dirs"])
                                else:
                                    rollback_errors.append(f"{prev['rel']}: concurrent_modification (kept created file)")
                        else:
                            _atomic_write_bytes(prev["resolved"], prev["orig_bytes"])
                            rolled_back.append(str(prev["rel"]))
                    except Exception as rb_exc:
                        rollback_errors.append(f"{prev['rel']}: {rb_exc}")
                if dirs_to_prune:
                    _prune_empty_created_dirs(dirs_to_prune)
                return {
                    "error": f"Multi-file patch failed while writing {p['rel']}: {commit_exc}",
                    "failed_path": str(p["rel"]),
                    "rolled_back": rolled_back,
                    "rollback_errors": rollback_errors,
                }
        return None

    def _locked_multi_patch() -> tuple[list[dict[str, Any]], str | None, dict[str, Any] | None, dict[Path, str], dict[str, Any]]:
        pre_items: list[tuple[dict[str, Any], str, bool, Path, str]] = []
        lock_paths: list[Path] = []
        for f_idx, item in enumerate(files_spec):
            if not isinstance(item, dict):
                raise _PatchPlanError(400, f"files[{f_idx}] must be an object with 'path' and 'edits' (or 'create_if_missing' + 'content')")
            raw_p = str(item.get("path", "")).strip()
            if not raw_p:
                raise _PatchPlanError(400, f"files[{f_idx}].path is required")
            item_create = bool(item.get("create_if_missing", False))
            res_p, rel_p = resolve_workspace_path(
                ctx,
                raw_p,
                for_write=True,
                must_exist=(not item_create),
                reject_links=True,
                effective_profile=effective_profile,
            )
            pre_items.append((item, raw_p, item_create, res_p, rel_p))
            lock_paths.append(res_p)
        with ctx.acquire_path_locks(lock_paths):
            plans = _plan_all(pre_items)
            # Red-team safeguard #4: pass 2-tuple (resolved, rel) (pre_b=None) for created files so
            # CheckpointStore records kind='created' and restore_checkpoint unlinks them cleanly.
            cp_targets: list[tuple[Path, ...]] = [
                (p["resolved"], p["rel"]) if p.get("created") else (p["resolved"], p["rel"], p["orig_bytes"])
                for p in plans
            ]
            cp_id = _safe_create_checkpoint(
                ctx,
                "files_patch_multi",
                cp_targets,
                effective_profile=effective_profile,
            )
            commit_err = _commit_all(plans)
            post_hashes: dict[Path, str] = {}
            if commit_err is None:
                for p in plans:
                    post_hashes[p["resolved"]] = hashlib.sha256(p["out_bytes"]).hexdigest()
        advisories: dict[str, Any] = {}
        if commit_err is None:
            advisories = _collect_write_advisories(
                ctx,
                [str(p["rel"]) for p in plans],
                [p["resolved"] for p in plans],
                caller,
            )
        return plans, cp_id, commit_err, post_hashes, advisories

    plans, cp_id, commit_err, post_hashes, advisories = await asyncio.to_thread(_locked_multi_patch)
    if post_hashes_out is not None and post_hashes:
        post_hashes_out.update(post_hashes)
    if commit_err is not None:
        audit_event(
            ctx,
            ip,
            "POST",
            endpoint,
            500,
            {
                "files": [p["rel"] for p in plans[:10]],
                "count": len(plans),
                "failed_path": commit_err["failed_path"],
                "rolled_back": commit_err["rolled_back"],
            },
        )
        return JSONResponse(
            {
                "ok": False,
                "error": ctx.redact(commit_err["error"]),
                "failed_path": commit_err["failed_path"],
                "rolled_back": commit_err["rolled_back"],
                "rollback_errors": [ctx.redact(e) for e in commit_err["rollback_errors"]],
                "checkpoint_id": cp_id,
            },
            status_code=500,
        )
    total_edits = sum(int(p["edits_applied"]) for p in plans)
    audit_event(
        ctx,
        ip,
        "POST",
        endpoint,
        200,
        {
            "files": [p["rel"] for p in plans[:10]],
            "count": len(plans),
            "total_files": len(plans),
            "total_edits": total_edits,
        },
    )
    files_out: list[dict[str, Any]] = []
    for p in plans:
        f_item: dict[str, Any] = {
            "path": p["rel"],
            "edits_applied": p["edits_applied"],
            "bytes": len(p["out_bytes"]),
            "eol": p["eol"],
            "encoding": p["encoding"],
        }
        if p.get("created"):
            f_item["created"] = True
        files_out.append(f_item)
    resp_body: dict[str, Any] = {
        "ok": True,
        "total_files": len(plans),
        "total_edits": total_edits,
        "checkpoint_id": cp_id,
        "files": files_out,
    }
    resp_body.update(advisories)
    return JSONResponse(resp_body)


def _validate_recursive_delete_subtree(
    ctx: GatewayContext,
    target_dir: Path,
    base_root: Path,
    *,
    effective_profile: str | None = None,
) -> None:
    """Pre-scan subtree without following links; block symlinks, junctions, sensitive files, hardlinks."""
    seen = 0
    for root_s, dirnames, filenames in os.walk(target_dir, followlinks=False):
        root_p = Path(root_s)
        for name in (*dirnames, *filenames):
            seen += 1
            if seen > ctx.max_recursive_delete_entries:
                raise GatewayPermissionError(
                    f"Recursive delete exceeds maximum entry cap ({ctx.max_recursive_delete_entries})",
                    hint="Delete large build/cache trees via shell or smaller subdirectories.",
                )
            p = root_p / name
            if _is_link_or_junction(p):
                raise GatewayPermissionError(
                    f"Refusing recursive delete containing symlink/junction: {p.name}",
                    hint="Remove symlinks/junctions before deleting the parent directory.",
                )
            p_res = p.resolve(strict=False)
            try:
                p_rel = p_res.relative_to(base_root).as_posix()
            except ValueError as exc:
                raise GatewayPermissionError(
                    f"Refusing recursive delete escaping root: {p.name}",
                    hint="Target directory contains an entry outside the allowed root.",
                ) from exc
            if _is_sensitive_path(ctx, p_res, p_rel, base_root=base_root):
                raise GatewayPermissionError(
                    f"Refusing recursive delete containing sensitive path: {p_rel}",
                    hint="Directories containing .git, .env, keys, or secret configs cannot be deleted recursively.",
                )
            eff_prof_del = (
                effective_profile if effective_profile is not None else ctx.runtime.get_security_profile()
            ).strip().lower()
            if eff_prof_del != "power" and is_protected_rule_dir_path(p_rel):
                raise GatewayPermissionError(
                    f"Refusing recursive delete containing protected rule path: {p_rel}",
                    hint="Path-scoped rule directories are write-protected in Standard/Read-Only mode; switch to Power mode in /ui.",
                )
            if ctx.protect_subdir_governance:
                low_rel = p_rel.lower()
                if p_res.name.lower() in SUBDIR_GOVERNANCE_NAMES or any(
                    low_rel == sub or low_rel.endswith("/" + sub) for sub in SUBDIR_GOVERNANCE_SUBPATHS
                ):
                    raise GatewayPermissionError(
                        f"Refusing recursive delete containing protected governance file: {p_rel}",
                        hint="TASK_GATEWAY_PROTECT_SUBDIR_GOVERNANCE=1 blocks deleting governance files.",
                    )
            if p.is_file():
                try:
                    if os.stat(p).st_nlink > 1:
                        raise GatewayPermissionError(
                            f"Refusing recursive delete containing hardlinked file: {p_rel}",
                            hint="Hardlinked files are blocked from recursive deletion.",
                        )
                except OSError:
                    pass


@functools.lru_cache(maxsize=4)
def _detect_shell_dialect_for_bin(bin_path: str) -> str:
    if os.name == "nt":
        name = Path(bin_path).name.lower() if bin_path else ""
        if name in ("pwsh.exe", "pwsh"):
            ver = ""
            try:
                cp = subprocess.run(
                    [bin_path, "--version"],
                    capture_output=True,
                    timeout=1.5,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                if cp.returncode == 0:
                    m = re.search(r"(\d+\.\d+(?:\.\d+)*)", _decode_bytes(cp.stdout).strip())
                    if m:
                        ver = m.group(1)
            except Exception:
                pass
            ver_tag = f" {ver}" if ver else " 7+"
            return f"PowerShell{ver_tag} (pwsh; supports '&&' and ';' with UTF-8)"
        return "Windows PowerShell 5.1 (use ';' not '&&'; avoid bash-only syntax)"
    base_name = Path(bin_path).name.lower() if bin_path else "sh"
    if sys.platform == "darwin":
        return f"macOS POSIX {base_name}"
    return f"Linux POSIX {base_name}"


_SHELL_DIALECT_TTL_SEC = 3600.0
_SHELL_DIALECT_CACHE_MAX = 32
_SHELL_DIALECT_CACHE_LOCK = threading.Lock()
_SHELL_DIALECT_CACHE: dict[tuple[str, str], tuple[float, str]] = {}


class _ShellDialectFlight:
    __slots__ = ("event", "value", "has_value", "error")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.value: str = ""
        self.has_value: bool = False
        self.error: BaseException | None = None


_SHELL_DIALECT_INFLIGHT: dict[tuple[str, str], _ShellDialectFlight] = {}


def _probe_shell_dialect(ws: Path) -> str:
    if os.name == "nt":
        ps_bin = (
            cfg.find_executable_safe(("pwsh.exe",), exclude_dirs=(ws,))
            or cfg.find_executable_safe(("powershell.exe",), exclude_dirs=(ws,))
            or ""
        )
        return _detect_shell_dialect_for_bin(ps_bin)
    sh_bin = cfg.find_executable_safe(("bash", "sh"), exclude_dirs=(ws,)) or "sh"
    return _detect_shell_dialect_for_bin(sh_bin)


def _get_shell_dialect(ctx: GatewayContext) -> str:
    ws = ctx.get_workspace_root()
    cache_key = (str(ws), os.environ.get("PATH", ""))
    now = time.monotonic()
    leader_flight: _ShellDialectFlight | None = None
    wait_flight: _ShellDialectFlight | None = None
    with _SHELL_DIALECT_CACHE_LOCK:
        hit = _SHELL_DIALECT_CACHE.get(cache_key)
        if hit is not None and (now - hit[0]) < _SHELL_DIALECT_TTL_SEC:
            return hit[1]
        existing = _SHELL_DIALECT_INFLIGHT.get(cache_key)
        if existing is not None:
            if hit is not None:
                return hit[1]
            wait_flight = existing
        else:
            leader_flight = _ShellDialectFlight()
            _SHELL_DIALECT_INFLIGHT[cache_key] = leader_flight

    if wait_flight is not None:
        wait_flight.event.wait()
        if wait_flight.has_value:
            return wait_flight.value
        if wait_flight.error is not None:
            raise wait_flight.error
        return _probe_shell_dialect(ws)

    assert leader_flight is not None
    try:
        dialect = _probe_shell_dialect(ws)
    except BaseException as exc:
        with _SHELL_DIALECT_CACHE_LOCK:
            leader_flight.error = exc
            if _SHELL_DIALECT_INFLIGHT.get(cache_key) is leader_flight:
                _SHELL_DIALECT_INFLIGHT.pop(cache_key, None)
        leader_flight.event.set()
        raise

    with _SHELL_DIALECT_CACHE_LOCK:
        if len(_SHELL_DIALECT_CACHE) >= _SHELL_DIALECT_CACHE_MAX and cache_key not in _SHELL_DIALECT_CACHE:
            oldest_key = min(_SHELL_DIALECT_CACHE.items(), key=lambda item: item[1][0])[0]
            _SHELL_DIALECT_CACHE.pop(oldest_key, None)
        _SHELL_DIALECT_CACHE[cache_key] = (time.monotonic(), dialect)
        leader_flight.value = dialect
        leader_flight.has_value = True
        if _SHELL_DIALECT_INFLIGHT.get(cache_key) is leader_flight:
            _SHELL_DIALECT_INFLIGHT.pop(cache_key, None)
    leader_flight.event.set()
    return dialect


_KNOWN_DEV_PORTS: dict[int, str] = {
    3000: "dev-http",
    3001: "dev-http",
    4173: "vite-preview",
    4200: "angular",
    4321: "astro",
    5000: "flask-dev",
    5173: "vite",
    5174: "vite",
    5432: "postgres",
    6006: "storybook",
    6379: "redis",
    8000: "web-server",
    8080: "web-server",
    8081: "metro-dev",
    8888: "jupyter",
    9000: "dev-server",
    11434: "ollama",
}

_PROTECTED_LOCAL_CONTROL_PORTS = frozenset(
    {2375, 7890, 7897, 8384, 8765, 8766, 9097, 9222, 9223, 9229, 19222, 19223, 19224, 19225, 19226, 19227, 19228, 19229}
)

_FALLBACK_PROBE_PORTS: tuple[int, ...] = (
    3000, 3001, 4173, 5000, 5173, 5174, 5432, 6379, 8000, 8080, 8888, 11434
)


def _spec_collect_tree(
    ctx: GatewayContext,
    ws: Path,
    max_entries: int = 60,
    timeout_sec: float = 1.5,
    *,
    base_root: Path | None = None,
    root_prefix: str = "",
) -> dict[str, Any]:
    """Fast breadth-first workspace tree snapshot with internal wall-clock deadline and broad-root shallow cap."""
    cap = max(10, min(120, int(max_entries)))
    target_dir = ws.resolve(strict=False)
    jail_root = (base_root if base_root is not None else ws).resolve(strict=False)
    clean_root_prefix = str(root_prefix or "").strip().strip("/")
    broad_root = cfg.is_broad_root_dir(target_dir)
    max_depth = 1 if broad_root else 2
    deadline = time.monotonic() + max(0.2, min(5.0, float(timeout_sec)))
    stat_link_fn = _get_stat_link_checker()
    is_sensitive_fn = _make_resolved_sensitive_checker(ctx, jail_root)
    skip_dirs_low = {
        ".git", ".worktrees", "node_modules", "__pycache__", ".venv", "venv",
        "dist", "build", "target", "$recycle.bin", "system volume information",
        "recovery", "msocache", "windows", "program files", "program files (x86)",
        "programdata", ".idea", ".vscode", ".claude", ".cache",
    }
    entries: list[dict[str, str]] = []
    seen_entries: set[str] = set()
    truncated = False
    timed_out = False
    try:
        start_rel_raw = target_dir.relative_to(jail_root).as_posix()
    except ValueError:
        return {
            "count": 0,
            "max_depth": max_depth,
            "broad_root": broad_root,
            "truncated": False,
            "timed_out": False,
            "entries": [],
        }
    start_jail_rel = "" if start_rel_raw == "." else start_rel_raw
    q: collections.deque[tuple[Path, str, int]] = collections.deque([(target_dir, start_jail_rel, 1)])

    while q and len(entries) < cap:
        if time.monotonic() >= deadline:
            timed_out = True
            truncated = True
            break
        cur, cur_jail_rel, depth = q.popleft()
        raw_items: list[tuple[bool, str, Path]] = []
        raw_scanned = 0
        try:
            with os.scandir(cur) as it:
                for ent in it:
                    raw_scanned += 1
                    if raw_scanned > 500:
                        truncated = True
                        break
                    if (raw_scanned & 31) == 0 and time.monotonic() >= deadline:
                        timed_out = True
                        truncated = True
                        break
                    name = ent.name
                    low = name.lower()
                    if broad_root and (name.startswith(".") or name.startswith("$") or low in skip_dirs_low):
                        continue
                    try:
                        st = ent.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if stat_link_fn(st):
                        continue
                    is_dir = stat.S_ISDIR(st.st_mode)
                    raw_items.append((is_dir, name, cur / name))
        except OSError:
            continue

        raw_items.sort(key=lambda item: (not item[0], item[1].lower()))
        for is_dir, name, child in raw_items:
            if len(entries) >= cap:
                truncated = True
                break
            if time.monotonic() >= deadline:
                timed_out = True
                truncated = True
                break
            jail_rel = f"{cur_jail_rel}/{name}" if cur_jail_rel else name
            disp_rel = f"{clean_root_prefix}/{jail_rel}" if clean_root_prefix else jail_rel
            key = os.path.normcase(disp_rel)
            if key in seen_entries:
                continue
            if is_sensitive_fn(child, jail_rel):
                continue
            seen_entries.add(key)
            entries.append({"path": disp_rel, "type": "dir" if is_dir else "file"})
            if is_dir and depth < max_depth and name.lower() not in skip_dirs_low and not name.startswith("."):
                q.append((child, jail_rel, depth + 1))

    return {
        "count": len(entries),
        "max_depth": max_depth,
        "broad_root": broad_root,
        "truncated": truncated or len(entries) >= cap,
        "timed_out": timed_out,
        "entries": entries,
    }


def collect_entry_docs_excerpt(
    ctx: GatewayContext,
    entry_docs: Sequence[dict[str, Any] | str] | None,
    max_chars: int = 2500,
) -> dict[str, Any]:
    """Return bounded, secret-redacted excerpt of AGENTS.md / CLAUDE.md / GEMINI.md only (never README.md)."""
    cap = max(200, min(8000, int(max_chars or 2500)))
    if not entry_docs:
        return {"count": 0, "total_chars": 0, "max_chars": cap, "truncated": False, "files": []}

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    read_byte_cap = min(cap * 4 + 4096, 65536)
    files_out: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    total_chars = 0
    any_truncated = False

    for item in entry_docs:
        raw_p = str(item.get("path", "") if isinstance(item, dict) else item or "").strip()
        if not raw_p:
            continue
        base_name = Path(raw_p.replace("\\", "/")).name.lower()
        if base_name not in _EXCERPT_ENTRY_DOC_NAMES:
            continue
        norm_key = os.path.normcase(raw_p)
        if norm_key in seen_paths:
            continue
        seen_paths.add(norm_key)

        remaining = cap - total_chars
        if remaining <= 32:
            any_truncated = True
            break

        try:
            resolved, disp_rel = resolve_workspace_path(ctx, raw_p, must_exist=True, reject_links=True)
            if not resolved.is_file():
                continue
            fd = os.open(str(resolved), open_flags)
            try:
                fh = os.fdopen(fd, "rb")
            except BaseException:
                os.close(fd)
                raise
            with fh:
                fst = os.fstat(fh.fileno())
                if not stat.S_ISREG(fst.st_mode) or fst.st_nlink > 1:
                    continue
                raw = fh.read(read_byte_cap + 1)
        except (PermissionError, FileNotFoundError, OSError, ValueError):
            continue

        if b"\x00" in raw[:4096]:
            continue
        bytes_truncated = len(raw) > read_byte_cap
        if bytes_truncated:
            raw = raw[:read_byte_cap]

        decoded_lines: list[str] = []
        in_pem = False
        for ln in _decode_bytes(raw).replace("\r\n", "\n").split("\n"):
            has_begin = ("-----BEGIN " in ln) and bool(cfg.PEM_BEGIN_RE.search(ln))
            has_end = ("-----END " in ln) and bool(cfg.PEM_END_RE.search(ln))
            if has_begin:
                in_pem = True
            if in_pem or has_begin or has_end:
                decoded_lines.append("[REDACTED_SECRET]")
            else:
                decoded_lines.append(ln)
            if has_end:
                in_pem = False
        redacted = ctx.redact("\n".join(decoded_lines)).strip()
        etag = hashlib.sha256(redacted.encode("utf-8")).hexdigest()[:16]
        doc_truncated = bytes_truncated
        if len(redacted) > remaining:
            doc_truncated = True
            marker = "\n... [truncated]"
            body_budget = remaining - len(marker)
            if body_budget > 40:
                head = _trim_without_splitting_redaction(redacted, body_budget)
                last_nl = head.rfind("\n")
                if last_nl >= body_budget // 2:
                    head = head[:last_nl]
                excerpt = head.rstrip() + marker
            else:
                excerpt = _trim_without_splitting_redaction(redacted, remaining)
        elif bytes_truncated:
            marker = "\n... [truncated]"
            if len(redacted) + len(marker) <= remaining:
                excerpt = redacted + marker
            else:
                body_budget = max(0, remaining - len(marker))
                excerpt = _trim_without_splitting_redaction(redacted, body_budget).rstrip() + marker
        else:
            excerpt = redacted

        if doc_truncated:
            any_truncated = True
        total_chars += len(excerpt)
        files_out.append(
            {
                "path": disp_rel,
                "etag": etag,
                "chars": len(excerpt),
                "truncated": doc_truncated,
                "content": excerpt,
            }
        )

    return {
        "count": len(files_out),
        "total_chars": total_chars,
        "max_chars": cap,
        "truncated": any_truncated,
        "files": files_out,
    }


def _spec_collect_git(
    ctx: GatewayContext,
    ws: Path,
    timeout_sec: float = 1.5,
    *,
    base_root: Path | None = None,
) -> dict[str, Any]:
    jail_root = base_root if base_root is not None else ws
    if not _is_inside_workspace_git_repo(ctx, ws, base_root=jail_root):
        return {"is_repo": False}
    deadline = time.monotonic() + max(0.5, min(5.0, float(timeout_sec)))
    git_bin = _find_safe_exec(ctx, ("git.exe", "git") if os.name == "nt" else ("git",), "git")
    env = _safe_subprocess_env(ctx, for_internal_tool=False, base_root=jail_root)
    base_cmd = build_readonly_git_prefix(git_bin)
    timed_out = False

    def _run_g(extra: list[str]) -> tuple[int, str]:
        nonlocal timed_out
        rem = deadline - time.monotonic()
        if rem <= 0.15:
            timed_out = True
            return -1, ""
        try:
            rc, out_b, _ = _run_sync_proc(
                base_cmd + extra,
                ws,
                env,
                max(1, int(rem + 0.5)),
                max_buf_bytes=ctx.max_sync_proc_buf_bytes,
            )
            return rc, ctx.redact(_decode_bytes(out_b).strip())
        except subprocess.TimeoutExpired:
            timed_out = True
            return -1, ""

    rc_st, status_raw = _run_g(["status", "--porcelain=v1", "-b"])
    rc_log, log_out = _run_g(["log", "--no-ext-diff", "--no-textconv", "--oneline", "-n", "5"])

    branch = ""
    status_lines: list[str] = []
    for idx, ln in enumerate(status_raw.splitlines()):
        if idx == 0 and ln.startswith("## "):
            hdr = ln[3:].strip()
            if hdr.startswith("No commits yet on "):
                branch = hdr[len("No commits yet on "):].split("...", 1)[0].strip()
            elif hdr.startswith("HEAD ("):
                branch = "HEAD"
            else:
                branch = hdr.split("...", 1)[0].split(" ", 1)[0].strip()
            continue
        if ln.strip():
            status_lines.append(ln)

    recent_commits = [ln for ln in log_out.splitlines() if ln.strip()][:5]
    head_sha = recent_commits[0].split(" ", 1)[0].strip() if recent_commits else ""
    return {
        "is_repo": rc_st == 0 or rc_log == 0 or bool(head_sha) or bool(branch),
        "branch": branch,
        "head": head_sha,
        "dirty_count": len(status_lines),
        "modified": status_lines[:25],
        "recent_commits": recent_commits,
        "timed_out": timed_out,
    }


def _spec_collect_runtime(ctx: GatewayContext, eff_shell: bool) -> dict[str, Any]:
    procs_summary: list[dict[str, Any]] = []
    if eff_shell:
        for p in ctx.procs.list_procs()[:10]:
            procs_summary.append(
                {
                    "proc_id": p.get("proc_id"),
                    "label": p.get("label"),
                    "cwd": p.get("cwd"),
                    "status": p.get("status"),
                    "exit_code": p.get("exit_code"),
                }
            )
    jobs_rows = (
        _db_exec(
            ctx,
            "SELECT job_id, tool, cwd, status, exit_code, created_at, finished_at FROM jobs ORDER BY created_at DESC LIMIT 5",
            (),
            fetchall=True,
        )
        or []
    )
    desktop_clis = [cli for cli in ("agent-desktop",) if shutil.which(cli)] if eff_shell else []
    return {"procs": procs_summary, "recent_jobs": jobs_rows, "desktop_clis": desktop_clis}


_KNOWN_PROCESS_SERVICES: dict[str, str] = {
    "chrome": "chrome",
    "msedge": "edge",
    "firefox": "firefox",
    "node": "node-dev",
    "bun": "bun-dev",
    "deno": "deno-dev",
    "python": "python-dev",
    "pythonw": "python-dev",
    "uvicorn": "uvicorn",
    "ollama": "ollama",
    "postgres": "postgres",
    "redis-server": "redis",
    "mysqld": "mysql",
    "mongod": "mongodb",
    "nginx": "nginx",
    "caddy": "caddy",
    "mihomo": "proxy",
    "clash": "proxy",
    "clash-verge": "proxy",
    "cloudflared": "cloudflared",
    "tailscaled": "tailscale",
    "dockerd": "docker",
    "com.docker.backend": "docker",
    "lm studio": "lm-studio",
    "lmstudio": "lm-studio",
    "code": "vscode",
    "antigravity": "antigravity",
    "magpie-app": "magpie",
    "java": "jvm",
    "javaw": "jvm",
    "go": "go-dev",
}

_WIN_NOISY_EPHEMERAL_PROCS = frozenset(
    {"svchost.exe", "services.exe", "lsass.exe", "wininit.exe", "system", "system idle process"}
)

_NON_DEV_NOISY_PROC_STEMS = frozenset(
    {
        "qq",
        "wechat",
        "weixin",
        "dingtalk",
        "feishu",
        "lark",
        "mihomo",
        "verge-mihomo",
        "clash",
        "clash-verge",
        "clash-meta",
        "syncthing",
        "avservice",
        "avguard",
        "msmpeng",
        "sqlservr",
        "sqlbrowser",
        "sqlwriter",
        "chrome",
        "msedge",
        "firefox",
        "brave",
        "opera",
        "spotify",
        "steam",
        "steamwebhelper",
        "discord",
        "telegram",
        "everything",
        "ditto",
        "cloudflared",
        "tailscaled",
        "antigravity",
    }
)

_DEV_RUNTIME_PROC_STEMS = frozenset(
    {
        "node",
        "bun",
        "deno",
        "python",
        "pythonw",
        "python3",
        "uvicorn",
        "gunicorn",
        "hypercorn",
        "go",
        "cargo",
        "java",
        "javaw",
        "ruby",
        "php",
        "dotnet",
        "postgres",
        "redis-server",
        "redis",
        "mysqld",
        "mongod",
        "nginx",
        "caddy",
        "vite",
        "esbuild",
        "ollama",
        "dockerd",
        "com.docker.backend",
        "lm studio",
        "lmstudio",
        "streamlit",
        "gradio",
        "hugo",
        "mkdocs",
    }
)


def _infer_service_from_process(proc_name: str) -> str:
    if not proc_name:
        return ""
    low = proc_name.strip().lower()
    stem = low[:-4] if low.endswith(".exe") else low
    if stem in _KNOWN_PROCESS_SERVICES:
        return _KNOWN_PROCESS_SERVICES[stem]
    for key, label in _KNOWN_PROCESS_SERVICES.items():
        if key in stem:
            return label
    return stem[:32]


def _win_pid_to_image_map() -> dict[int, str]:
    """Fast (~15ms) zero-subprocess Win32 Toolhelp32 PID -> executable basename lookup."""
    if os.name != "nt":
        return {}
    try:
        import ctypes
        from ctypes import wintypes

        class _PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [
                ("dwSize", wintypes.DWORD),
                ("cntUsage", wintypes.DWORD),
                ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_void_p),
                ("th32ModuleID", wintypes.DWORD),
                ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD),
                ("pcPriClassBase", wintypes.LONG),
                ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260),
            ]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
        k32.Process32FirstW.restype = wintypes.BOOL
        k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
        k32.Process32NextW.restype = wintypes.BOOL
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL

        snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)
        if not snap or snap == wintypes.HANDLE(-1).value:
            return {}
        out: dict[int, str] = {}
        try:
            pe = _PROCESSENTRY32W()
            pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            if k32.Process32FirstW(snap, ctypes.byref(pe)):
                while True:
                    img = Path(str(pe.szExeFile)).name
                    if img:
                        out[int(pe.th32ProcessID)] = img[:64]
                    if not k32.Process32NextW(snap, ctypes.byref(pe)):
                        break
        finally:
            k32.CloseHandle(snap)
        return out
    except Exception:
        return {}


def _spec_collect_ports(ctx: GatewayContext, eff_shell: bool) -> dict[str, Any]:
    """Return safe loopback listening TCP ports (>=1024, strictly excluding bind_port, max 20, zero remote IPs/secrets)."""
    found_ports: set[int] = set()
    port_pids: dict[int, int] = {}
    port_procs: dict[int, str] = {}
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    _ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "0.0.0.0", "[::1]", "::1", "[::]", "::", "*", "localhost"})

    def _try_add_host_port(addr: str, *, pid: int | None = None, proc_name: str = "") -> None:
        s = addr.strip()
        if not s or ":" not in s:
            return
        host, port_s = s.rsplit(":", 1)
        host_low = host.strip().lower()
        if host_low not in _ALLOWED_LOOPBACK_HOSTS:
            return
        if not port_s.isdigit():
            return
        p = int(port_s)
        if 1024 <= p <= 65535 and p != ctx.bind_port:
            found_ports.add(p)
            if pid and pid > 0 and p not in port_pids:
                port_pids[p] = pid
            if proc_name and p not in port_procs:
                port_procs[p] = proc_name[:64]

    try:
        if os.name == "nt":
            proc = subprocess.run(
                ["netstat", "-ano", "-p", "tcp"],
                capture_output=True,
                timeout=1.5,
                creationflags=creationflags,
            )
            if proc.returncode == 0:
                for line in _decode_bytes(proc.stdout).splitlines():
                    parts = line.split()
                    if len(parts) < 4 or parts[0].upper() != "TCP":
                        continue
                    if parts[2].endswith(":0") or (len(parts) >= 4 and parts[3].upper() == "LISTENING"):
                        pid_val = int(parts[4]) if (len(parts) >= 5 and parts[4].isdigit()) else None
                        _try_add_host_port(parts[1], pid=pid_val)
            if port_pids:
                pid_to_img = _win_pid_to_image_map()
                if not pid_to_img:
                    try:
                        tl = subprocess.run(
                            ["tasklist", "/FO", "CSV", "/NH"],
                            capture_output=True,
                            timeout=2.0,
                            creationflags=creationflags,
                        )
                        if tl.returncode == 0:
                            for row in csv.reader(io.StringIO(_decode_bytes(tl.stdout))):
                                if len(row) >= 2 and row[1].strip().isdigit():
                                    img = Path(row[0].strip()).name
                                    if img:
                                        pid_to_img[int(row[1].strip())] = img[:64]
                    except Exception:
                        pass
                for p, pid_v in port_pids.items():
                    img = pid_to_img.get(pid_v, "")
                    if img:
                        port_procs[p] = img
        elif sys.platform == "darwin":
            lsof = shutil.which("lsof")
            if lsof:
                proc = subprocess.run([lsof, "-nP", "-iTCP", "-sTCP:LISTEN"], capture_output=True, timeout=1.5)
                if proc.returncode == 0:
                    for line in _decode_bytes(proc.stdout).splitlines():
                        parts = line.split()
                        pname = parts[0] if parts and parts[0] != "COMMAND" else ""
                        m = re.search(r"TCP\s+(\S+):(\d+)\s+\(LISTEN\)", line)
                        if m:
                            _try_add_host_port(f"{m.group(1)}:{m.group(2)}", proc_name=pname)
        else:
            ss_bin = shutil.which("ss")
            if ss_bin:
                proc = subprocess.run([ss_bin, "-ltnpH"], capture_output=True, timeout=1.5)
                if proc.returncode != 0:
                    proc = subprocess.run([ss_bin, "-ltnH"], capture_output=True, timeout=1.5)
                if proc.returncode == 0:
                    for line in _decode_bytes(proc.stdout).splitlines():
                        parts = line.split()
                        if len(parts) >= 4:
                            pm = re.search(r'users:\(\("([^"]+)"', line)
                            pname = pm.group(1) if pm else ""
                            _try_add_host_port(parts[3], proc_name=pname)
    except Exception:
        pass

    if not found_ports:
        for p in _FALLBACK_PROBE_PORTS:
            if p == ctx.bind_port:
                continue
            try:
                with socket.create_connection(("127.0.0.1", p), timeout=0.06):
                    found_ports.add(p)
            except OSError:
                continue

    running_procs = ctx.procs.list_procs() if eff_shell else []
    candidates: list[tuple[tuple[int, int], dict[str, Any]]] = []
    for p in sorted(found_ports):
        if p in _PROTECTED_LOCAL_CONTROL_PORTS:
            continue
        proc_name = port_procs.get(p, "")
        proc_low = proc_name.strip().lower()
        proc_stem = proc_low[:-4] if proc_low.endswith(".exe") else proc_low
        if os.name == "nt" and p >= 49152 and proc_low in _WIN_NOISY_EPHEMERAL_PROCS:
            continue
        matched_proc_id: str | None = None
        matched_label: str = ""
        p_token = str(p)
        for pr in running_procs:
            if pr.get("status") == "running" and p_token in str(pr.get("command", "")):
                matched_proc_id = str(pr.get("proc_id") or "")
                matched_label = str(pr.get("label") or "")
                break
        # Filter out non-dev desktop apps, proxies, AV, and random OS listeners (privacy & signal).
        if not matched_proc_id:
            if proc_stem and proc_stem in _NON_DEV_NOISY_PROC_STEMS:
                continue
            if proc_stem:
                if p not in _KNOWN_DEV_PORTS and proc_stem not in _DEV_RUNTIME_PROC_STEMS:
                    continue
            elif p not in _KNOWN_DEV_PORTS and p >= 49152:
                continue
        svc = _KNOWN_DEV_PORTS.get(p, "") or _infer_service_from_process(proc_name)
        item: dict[str, Any] = {"port": p, "service": svc}
        if proc_name:
            item["process"] = proc_name
        if matched_proc_id:
            item["proc_id"] = matched_proc_id
        if matched_label:
            item["proc_label"] = matched_label
        prio = 0 if (matched_proc_id or p in _KNOWN_DEV_PORTS) else (1 if p < 49152 else 2)
        candidates.append(((prio, p), item))

    candidates.sort(key=lambda pair: pair[0])
    port_list = [item for _, item in candidates[:20]]
    return {"count": len(port_list), "truncated": len(candidates) > 20, "listening": port_list}


def _spec_collect_hub(ctx: GatewayContext) -> dict[str, Any]:
    init_fn = getattr(ctx.mcp_hub, "get_init_summary", None)
    raw = init_fn() if callable(init_fn) else ctx.mcp_hub.get_ui_summary()
    servers: list[dict[str, Any]] = []
    for srv in raw.get("servers", []):
        if not srv.get("enabled"):
            continue
        raw_cnt = srv.get("tools_count")
        if raw_cnt is None:
            raw_cnt = srv.get("tool_count")
        if raw_cnt is None:
            raw_cnt = len(srv.get("tools") or [])
        servers.append(
            {
                "name": srv.get("name"),
                "mode": srv.get("mode"),
                "tool_count": int(raw_cnt),
                "running": bool(srv.get("running", False)),
                "read_only": bool(srv.get("read_only", False)),
            }
        )
    return {"enabled_count": len(servers), "servers": servers}
