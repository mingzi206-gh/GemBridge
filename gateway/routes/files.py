#!/usr/bin/env python3
"""Workspace file and checkpoint REST handlers."""

from __future__ import annotations

import asyncio
import base64
import errno
import hashlib
import inspect
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse

from .. import code_tools
from .. import rules_loader
from .. import skills_loader
from .. import vision_bridge
from ..context import PY_SEARCH_SKIP_DIRS, GatewayContext
from ..exec_policy import (
    _build_git_argv,
    _decode_bytes,
    _format_proc_output,
    _is_tool_call_readonly,
    _run_sync_proc,
    _safe_subprocess_env,
)
from ..file_ops import (
    _PatchPlanError,
    _atomic_write_bytes,
    _checkpoint_path_validator,
    _checkpoint_sensitive_filter,
    _checkpoint_target_paths,
    _collect_write_advisories,
    _detect_image_mime,
    _execute_multi_file_patch,
    _execute_single_search,
    _parse_image_dimensions,
    _plan_single_file_patch,
    _read_bounded_image,
    _safe_create_checkpoint,
    _stream_read_file_slice,
    _trim_without_splitting_redaction,
    _validate_recursive_delete_subtree,
    list_workspace_tree_bfs,
)
from ..security import (
    BodyTooLargeError,
    GatewayPermissionError,
    _check_auth_async,
    _client_ip,
    _error_json,
    _format_display_rel,
    _is_link_or_junction,
    _is_os_protected_system_path,
    _is_sensitive_path,
    _read_json_body,
    audit_event,
    get_caller_identity,
    resolve_effective_profile,
    resolve_workspace_path,
    resolve_workspace_path_with_root,
)
from ._common import (
    _finalize_patch_with_verify,
    _prevalidate_patch_verify,
    _record_auto_activity_async,
    require_write_access,
)


def _allocate_water_filling(demands: list[int], budget: int) -> list[int]:
    """Exact Max-Min Fair Water-Filling in O(N log N).

    Small items whose demand fits within the current fair share keep 100% of
    their demand and automatically spill surplus budget to heavier items.
    """
    n = len(demands)
    if n == 0:
        return []
    safe_budget = max(0, int(budget))
    clean = [max(0, int(d)) for d in demands]
    if sum(clean) <= safe_budget:
        return clean
    order = sorted(range(n), key=lambda idx: (clean[idx], idx))
    alloc = [0] * n
    rem_budget = safe_budget
    for pos, idx in enumerate(order):
        rem_n = n - pos
        share = rem_budget // rem_n
        if clean[idx] <= share:
            alloc[idx] = clean[idx]
            rem_budget -= clean[idx]
        else:
            tail_indices = sorted(order[pos:])
            base, extra = divmod(rem_budget, rem_n)
            for k, t_idx in enumerate(tail_indices):
                alloc[t_idx] = base + (1 if k < extra else 0)
            break
    return alloc


def _trim_str_to_json_budget(text: str, json_budget: int) -> str:
    """Trim text (redaction-safe) so its JSON string body (without outer quotes) is <= json_budget chars."""
    if json_budget <= 0 or not text:
        return ""
    if len(json.dumps(text, ensure_ascii=False)) - 2 <= json_budget:
        return text
    cand = _trim_without_splitting_redaction(text, json_budget)
    if len(json.dumps(cand, ensure_ascii=False)) - 2 <= json_budget:
        return cand
    lo, hi = 0, len(cand)
    best = ""
    while lo <= hi:
        mid = (lo + hi) // 2
        c = _trim_without_splitting_redaction(text, mid)
        if len(json.dumps(c, ensure_ascii=False)) - 2 <= json_budget:
            best = c
            lo = mid + 1
        else:
            hi = mid - 1
    return best


def _minimal_truncated_envelope(item: dict[str, Any], target_chars: int) -> dict[str, Any]:
    """Fallback minimal envelope when an item's full JSON wrapper exceeds its tight budget allocation."""
    env: dict[str, Any] = {
        "ok": bool(item.get("ok", True)),
        "index": item.get("index"),
        "type": item.get("type"),
        "truncated": True,
    }
    if isinstance(item.get("path"), str) and item["path"]:
        cand = {**env, "path": item["path"]}
        if len(json.dumps(cand, ensure_ascii=False)) <= target_chars:
            env = cand
    if item.get("type") == "read":
        cand = {**env, "has_more": True}
        if len(json.dumps(cand, ensure_ascii=False)) <= target_chars:
            env = cand
    return env


def _build_trimmed_read_warning(
    matched_sym: Any,
    start_line: int,
    end_line: int,
    next_start_line: int,
    total_lines: int,
) -> str:
    if isinstance(matched_sym, dict):
        sym_start = int(matched_sym.get("start_line", start_line))
        sym_end = int(matched_sym.get("end_line", total_lines))
        return (
            f"Partial symbol {matched_sym.get('name', '')!r}: showing lines {start_line}-{end_line} "
            f"of {sym_start}-{sym_end} (batch budget trimmed); "
            f"pass start_line={next_start_line}, end_line={sym_end} to continue."
        )
    return (
        f"Partial file (batch budget trimmed): showing lines {start_line}-{end_line} of {total_lines}; "
        f"pass start_line={next_start_line} to continue."
    )


def _trim_batch_result_to_budget(item: dict[str, Any], target_chars: int) -> dict[str, Any]:
    """Trim one `files_search_batch` result item to fit within `target_chars` serialized JSON chars."""
    trimmed = dict(item)
    trimmed["truncated"] = True

    if isinstance(trimmed.get("matches"), list):
        orig_matches = trimmed["matches"]
        shell_copy = dict(trimmed)
        shell_copy["matches"] = []
        shell_copy["count"] = len(orig_matches)
        overhead = len(json.dumps(shell_copy, ensure_ascii=False))
        if overhead > target_chars and "read_warning" in shell_copy:
            trimmed.pop("read_warning", None)
            shell_copy.pop("read_warning", None)
            overhead = len(json.dumps(shell_copy, ensure_ascii=False))
        if overhead > target_chars:
            return _minimal_truncated_envelope(item, target_chars)
        kept_m: list[Any] = []
        used_m = overhead
        for m_ln in orig_matches:
            elem_len = len(json.dumps(m_ln, ensure_ascii=False)) + (2 if kept_m else 0)
            if used_m + elem_len > target_chars:
                break
            kept_m.append(m_ln)
            used_m += elem_len
        trimmed["matches"] = kept_m
        trimmed["count"] = len(kept_m)
    elif isinstance(trimmed.get("symbols"), list):
        orig_syms = trimmed["symbols"]
        shell_copy = dict(trimmed)
        shell_copy["symbols"] = []
        shell_copy["count"] = len(orig_syms)
        overhead = len(json.dumps(shell_copy, ensure_ascii=False))
        if overhead > target_chars and "read_warning" in shell_copy:
            trimmed.pop("read_warning", None)
            shell_copy.pop("read_warning", None)
            overhead = len(json.dumps(shell_copy, ensure_ascii=False))
        if overhead > target_chars:
            return _minimal_truncated_envelope(item, target_chars)
        kept_s: list[Any] = []
        used_s = overhead
        for sym in orig_syms:
            elem_len = len(json.dumps(sym, ensure_ascii=False)) + (2 if kept_s else 0)
            if used_s + elem_len > target_chars:
                break
            kept_s.append(sym)
            used_s += elem_len
        trimmed["symbols"] = kept_s
        trimmed["count"] = len(kept_s)
    elif isinstance(trimmed.get("entries"), list):
        orig_entries = trimmed["entries"]
        shell_copy = dict(trimmed)
        shell_copy["entries"] = []
        shell_copy["count"] = len(orig_entries)
        overhead = len(json.dumps(shell_copy, ensure_ascii=False))
        if overhead > target_chars and "read_warning" in shell_copy:
            trimmed.pop("read_warning", None)
            shell_copy.pop("read_warning", None)
            overhead = len(json.dumps(shell_copy, ensure_ascii=False))
        if overhead > target_chars and "entry_docs" in shell_copy:
            trimmed.pop("entry_docs", None)
            shell_copy.pop("entry_docs", None)
            overhead = len(json.dumps(shell_copy, ensure_ascii=False))
        if overhead > target_chars:
            return _minimal_truncated_envelope(item, target_chars)
        kept_e: list[Any] = []
        used_e = overhead
        for ent_item in orig_entries:
            elem_len = len(json.dumps(ent_item, ensure_ascii=False)) + (2 if kept_e else 0)
            if used_e + elem_len > target_chars:
                break
            kept_e.append(ent_item)
            used_e += elem_len
        trimmed["entries"] = kept_e
        trimmed["count"] = len(kept_e)
    elif isinstance(trimmed.get("content"), str):
        orig_content = trimmed["content"]
        start_line = int(trimmed.get("start_line") or 1)
        orig_end_line = int(trimmed.get("end_line") or start_line)
        total_lines = max(orig_end_line, int(trimmed.get("total_lines") or orig_end_line))
        matched_sym = trimmed.get("matched_symbol")

        # Estimate upper-bound wrapper overhead for line-snapped content + refreshed ETag + warning.
        shell_copy = dict(trimmed)
        shell_copy["has_more"] = True
        shell_copy["content"] = ""
        shell_copy["end_line"] = total_lines
        shell_copy["next_start_line"] = total_lines + 1
        shell_copy["etag"] = "0" * 16
        if isinstance(matched_sym, dict):
            shell_copy["symbol_truncated"] = True
        include_warning = True
        shell_copy["read_warning"] = _build_trimmed_read_warning(
            matched_sym, start_line, total_lines, total_lines + 1, total_lines
        )
        overhead = len(json.dumps(shell_copy, ensure_ascii=False))
        if overhead + 16 > target_chars:
            include_warning = False
            shell_copy.pop("read_warning", None)
            overhead = len(json.dumps(shell_copy, ensure_ascii=False))
        if overhead + 16 > target_chars and "symbol_saved_chars" in shell_copy:
            trimmed.pop("symbol_saved_chars", None)
            shell_copy.pop("symbol_saved_chars", None)
            overhead = len(json.dumps(shell_copy, ensure_ascii=False))

        lines = orig_content.split("\n")
        avail_json = target_chars - overhead
        kept_count = 0
        if avail_json > 0 and orig_content:
            used_jlen = 0
            for idx_l, ln in enumerate(lines):
                ln_jlen = len(json.dumps(ln, ensure_ascii=False)) - 2
                add = ln_jlen + (2 if idx_l > 0 else 0)
                if used_jlen + add > avail_json:
                    break
                used_jlen += add
                kept_count = idx_l + 1

        if kept_count >= 1:
            new_content = "\n".join(lines[:kept_count])
            new_end_line = min(orig_end_line, start_line + kept_count - 1)
            trimmed["content"] = new_content
            trimmed["end_line"] = new_end_line
            if kept_count < len(lines):
                trimmed["has_more"] = True
                trimmed["next_start_line"] = new_end_line + 1
                if isinstance(matched_sym, dict):
                    trimmed["symbol_truncated"] = True
            trimmed["etag"] = hashlib.sha256(new_content.encode("utf-8")).hexdigest()[:16]
            if include_warning and trimmed.get("has_more") and trimmed.get("next_start_line") is not None:
                trimmed["read_warning"] = _build_trimmed_read_warning(
                    matched_sym,
                    start_line,
                    new_end_line,
                    int(trimmed["next_start_line"]),
                    total_lines,
                )
            else:
                trimmed.pop("read_warning", None)
            if len(json.dumps(trimmed, ensure_ascii=False)) > target_chars:
                trimmed.pop("read_warning", None)
        else:
            # Line 1 alone exceeds available budget (or tight wrapper): fall back to redaction-safe trim
            # and DELETE etag so follow-up known_etag checks can never false-positive as unchanged.
            trimmed.pop("etag", None)
            trimmed["end_line"] = start_line
            trimmed["next_start_line"] = start_line
            trimmed["has_more"] = True
            trimmed["truncated"] = True
            if isinstance(matched_sym, dict):
                trimmed["symbol_truncated"] = True
            trimmed["read_warning"] = (
                f"Line {start_line} truncated by batch char budget; "
                f"pass start_line={start_line} with a larger max_total_chars."
            )
            shell_single = dict(trimmed)
            shell_single["content"] = ""
            overhead_single = len(json.dumps(shell_single, ensure_ascii=False))
            if overhead_single > target_chars:
                trimmed.pop("read_warning", None)
                shell_single.pop("read_warning", None)
                overhead_single = len(json.dumps(shell_single, ensure_ascii=False))
            if overhead_single > target_chars and "symbol_saved_chars" in trimmed:
                trimmed.pop("symbol_saved_chars", None)
                shell_single.pop("symbol_saved_chars", None)
                overhead_single = len(json.dumps(shell_single, ensure_ascii=False))
            if overhead_single > target_chars:
                return _minimal_truncated_envelope(item, target_chars)
            avail_single = max(0, target_chars - overhead_single)
            first_line = lines[0] if lines else orig_content
            trimmed["content"] = _trim_str_to_json_budget(first_line, avail_single)
    elif isinstance(trimmed.get("stdout"), str) or isinstance(trimmed.get("stderr"), str):
        orig_out = str(trimmed.get("stdout") or "")
        orig_err = str(trimmed.get("stderr") or "")
        shell_copy = dict(trimmed)
        shell_copy["stdout"] = ""
        shell_copy["stderr"] = ""
        overhead = len(json.dumps(shell_copy, ensure_ascii=False))
        if overhead > target_chars:
            return _minimal_truncated_envelope(item, target_chars)
        avail = max(0, target_chars - overhead)
        out_jlen = len(json.dumps(orig_out, ensure_ascii=False)) - 2
        err_jlen = len(json.dumps(orig_err, ensure_ascii=False)) - 2
        if not orig_err:
            out_budget = avail
            err_budget = 0
        elif not orig_out:
            out_budget = 0
            err_budget = avail
        else:
            out_want = min(out_jlen, max(0, (avail * 3) // 4))
            err_want = min(err_jlen, avail - out_want)
            out_budget = min(out_jlen, avail - err_want)
            err_budget = min(err_jlen, avail - out_budget)
        trimmed["stdout"] = _trim_str_to_json_budget(orig_out, out_budget)
        trimmed["stderr"] = _trim_str_to_json_budget(orig_err, err_budget)
    elif isinstance(trimmed.get("error"), str):
        orig_err = trimmed["error"]
        for opt_k in ("available_symbols", "hint"):
            if opt_k in trimmed and len(json.dumps(trimmed, ensure_ascii=False)) > target_chars:
                trimmed.pop(opt_k, None)
        shell_copy = dict(trimmed)
        shell_copy["error"] = ""
        overhead = len(json.dumps(shell_copy, ensure_ascii=False))
        if overhead > target_chars:
            return _minimal_truncated_envelope(item, target_chars)
        trimmed["error"] = _trim_str_to_json_budget(orig_err, max(0, target_chars - overhead))

    if len(json.dumps(trimmed, ensure_ascii=False)) > target_chars:
        return _minimal_truncated_envelope(item, target_chars)
    return trimmed


def _read_symbol_slice_sync(
    ctx: GatewayContext,
    resolved: Path,
    symbol_name: str,
    *,
    max_span: int,
    req_start: int | None = None,
    req_end: int | None = None,
) -> tuple[bool, int, int, int, list[str], dict[str, Any]]:
    """Read a symbol's exact line slice safely (binary-refused, size-bounded, 100% lossless)."""
    st_size = resolved.stat().st_size
    if st_size > ctx.max_outline_file_bytes:
        return False, 413, 0, 0, [], {
            "ok": False,
            "error": f"File exceeds {ctx.max_outline_file_bytes // (1024 * 1024)} MiB symbol-read limit ({st_size} bytes)",
        }
    raw = resolved.read_bytes()
    if b"\x00" in raw[:8192]:
        return False, 400, 0, 0, [], {"ok": False, "error": "Binary file refused"}
    text = raw.decode("utf-8", errors="replace")
    res = code_tools.resolve_symbol_range(resolved, text, symbol_name)
    if not res.get("ok"):
        code = 409 if res.get("code") == "symbol_ambiguous" else 404
        return False, code, 0, 0, [], res
    sym = res["symbol"]
    all_lines = text.splitlines()
    total = len(all_lines)
    sym_start = max(1, int(sym["start_line"]))
    sym_end = min(total, max(sym_start, int(sym["end_line"])))
    s_ln = sym_start if req_start is None else min(sym_end, max(sym_start, int(req_start)))
    cap_end = min(sym_end, s_ln + max(1, max_span) - 1)
    # Ignore req_end if it falls before s_ln (e.g. MCP clients materializing start_line=1, end_line=350 on a symbol at line 400).
    e_ln = cap_end if (req_end is None or int(req_end) < s_ln) else max(s_ln, min(cap_end, int(req_end)))
    selected = all_lines[s_ln - 1 : e_ln]
    return True, 200, total, s_ln, selected, {"end_line": e_ln, "sym_end": sym_end, "symbol": sym, "full_file_chars": len(text)}


def _execute_files_read_sync(
    ctx: GatewayContext,
    raw_path: str,
    *,
    symbol_q: str = "",
    start_line_raw: Any = None,
    end_line_raw: Any = None,
    line_numbers: bool = False,
    known_etag: Any = None,
) -> tuple[int, dict[str, Any], dict[str, Any]]:
    """Resolve, read (slice or symbol), redact, and compute ETag off the asyncio event loop."""
    resolved, rel = resolve_workspace_path(ctx, raw_path, must_exist=True, reject_links=True)
    if not resolved.is_file():
        return 400, {"ok": False, "error": "Not a file"}, {}
    matched_symbol: dict[str, Any] | None = None
    sym_full_chars = 0
    sym_end = 0
    if symbol_q:
        sym_req_s = int(start_line_raw) if start_line_raw is not None else None
        sym_req_e = int(end_line_raw) if end_line_raw is not None else None
        ok_sym, sym_sc, total, start_line, selected, sym_info = _read_symbol_slice_sync(
            ctx,
            resolved,
            symbol_q,
            max_span=ctx.max_read_lines,
            req_start=sym_req_s,
            req_end=sym_req_e,
        )
        if not ok_sym:
            return sym_sc, sym_info, {}
        end_line = int(sym_info["end_line"])
        sym_end = int(sym_info.get("sym_end", end_line))
        matched_symbol = sym_info["symbol"]
        sym_full_chars = int(sym_info.get("full_file_chars") or 0)
    else:
        start_line = max(1, int(1 if start_line_raw is None else start_line_raw))
        req_end = (start_line + 349) if end_line_raw is None else int(end_line_raw)
        end_line = max(start_line, min(start_line + ctx.max_read_lines - 1, req_end))
        st_size = resolved.stat().st_size
        if st_size > ctx.max_read_file_bytes:
            return (
                413,
                {
                    "ok": False,
                    "error": f"File exceeds {ctx.max_read_file_bytes // (1024 * 1024)} MiB read limit ({st_size} bytes)",
                    "hint": "Use POST /v1/files/search or tool='rg' to inspect targeted lines in large files.",
                },
                {},
            )
        is_text, total, selected = _stream_read_file_slice(resolved, start_line, end_line)
        if not is_text:
            return 400, {"ok": False, "error": "Binary file refused"}, {}
    actual_end = min(end_line, total)
    has_more = (sym_end > actual_end) if (matched_symbol is not None) else (total > actual_end)
    next_start = (actual_end + 1) if has_more else None
    formatted_lines = (
        [f"L{start_line + off}: {ln}" for off, ln in enumerate(selected)]
        if line_numbers
        else selected
    )
    content = ctx.redact("\n".join(formatted_lines))
    etag = hashlib.sha256(content.encode("utf-8")).hexdigest()[:16]
    audit_meta: dict[str, Any] = {"path": rel, "lines": f"{start_line}-{actual_end}", "_resolved": resolved}
    if matched_symbol is not None:
        audit_meta["symbol"] = matched_symbol.get("name")
    resp_payload: dict[str, Any] = {
        "ok": True,
        "path": rel,
        "total_lines": total,
        "start_line": start_line,
        "end_line": actual_end,
        "has_more": has_more,
        "next_start_line": next_start,
        "etag": etag,
    }
    if isinstance(known_etag, str) and known_etag == etag:
        resp_payload["unchanged"] = True
        resp_payload["saved_chars"] = len(content)
    else:
        resp_payload["content"] = content
        if matched_symbol is not None and has_more:
            resp_payload["symbol_truncated"] = True
            resp_payload["read_warning"] = (
                f"Partial symbol {matched_symbol.get('name', '')!r}: showing lines {start_line}-{actual_end} "
                f"of {int(matched_symbol.get('start_line', start_line))}-{sym_end}; "
                f"pass start_line={next_start}, end_line={sym_end} to continue."
            )
        elif matched_symbol is None and has_more:
            resp_payload["read_warning"] = (
                f"Partial file: showing lines {start_line}-{actual_end} of {total}; "
                f"pass start_line={next_start} or use files_outline/symbol before assuming complete."
            )
    if matched_symbol is not None:
        resp_payload["matched_symbol"] = matched_symbol
        sym_saved = max(0, sym_full_chars - len(content))
        if sym_saved > 0:
            resp_payload["symbol_saved_chars"] = sym_saved
    return 200, resp_payload, audit_meta


async def handle_files_list(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        depth = max(1, min(4, int(request.query_params.get("depth", "2"))))
        path_raw = request.query_params.get("path", ".")

        def _do_list() -> tuple[str, list[dict[str, str]], bool, bool, list[str]] | None:
            resolved, rel, base_root, root_prefix = resolve_workspace_path_with_root(
                ctx, path_raw, must_exist=True
            )
            if not resolved.is_dir():
                return None
            entry_docs: list[str] = []
            entries, truncated, timed_out = list_workspace_tree_bfs(
                ctx,
                resolved,
                base_root,
                root_prefix,
                depth,
                entry_docs_out=entry_docs,
            )
            return rel, entries, truncated, timed_out, entry_docs

        list_res = await asyncio.to_thread(_do_list)
        if list_res is None:
            return _error_json(ctx, 400, "Target path is not a directory")
        rel, entries, truncated, timed_out, entry_docs = list_res
        audit_event(ctx, ip, "GET", "/v1/files/list", 200, {"path": rel, "count": len(entries)})
        resp_body: dict[str, Any] = {
            "ok": True,
            "path": rel,
            "count": len(entries),
            "truncated": truncated,
            "entries": entries,
        }
        if entry_docs:
            resp_body["entry_docs"] = entry_docs
        if timed_out:
            resp_body["timed_out"] = True
        if truncated or timed_out:
            resp_body["read_warning"] = (
                f"Directory listing {'timed out' if timed_out else 'truncated'} at {len(entries)} entries; "
                "narrow path or reduce depth."
            )
        try:
            sk_list = await asyncio.to_thread(
                skills_loader.maybe_attach_skills,
                ctx,
                request,
                target_paths=[rel],
                explicit=False,
            )
            if isinstance(sk_list, tuple):
                sk_items, sk_trunc, sk_total = sk_list
                resp_body["available_skills"] = sk_items
                if sk_trunc:
                    resp_body["skills_truncated"] = True
                    resp_body["skills_total_count"] = sk_total
        except Exception:
            pass
        return JSONResponse(resp_body)
    except PermissionError as e:
        audit_event(ctx, ip, "GET", "/v1/files/list", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check path stays inside WORKSPACE_ROOT."))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_files_search(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        raw_pat = body.get("pattern", "")
        pattern = raw_pat if isinstance(raw_pat, str) else str(raw_pat)
        if not pattern or not pattern.strip():
            return _error_json(ctx, 400, "pattern is required")
        glob_pat = str(body.get("glob", "")).strip()
        if glob_pat and (glob_pat.startswith("-") or "\x00" in glob_pat):
            return _error_json(
                ctx,
                400,
                "Invalid glob pattern",
                hint="Pass a plain glob like '*.py' or 'src/**/*.ts' without leading '-' or NUL bytes.",
            )
        max_results = max(1, min(200, int(body.get("max_results", 50))))
        output_mode = str(body.get("output_mode", "content") or "content").strip().lower()
        context_lines = int(body.get("context_lines", 0) or 0)
        case_sensitive = bool(body.get("case_sensitive", True))
        path_raw = str(body.get("path", ".") or ".")

        res = await _execute_single_search(
            ctx,
            pattern=pattern,
            path_raw=path_raw,
            glob_pat=glob_pat,
            max_results=max_results,
            output_mode=output_mode,
            context_lines=context_lines,
            case_sensitive=case_sensitive,
        )
        audit_event(
            ctx,
            ip,
            "POST",
            "/v1/files/search",
            200,
            {
                "path": res["path"],
                "pattern": ctx.redact(pattern)[:120],
                "engine": res["engine"],
                "output_mode": res["output_mode"],
                "matches": res["count"],
            },
        )
        return JSONResponse(res)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/files/search", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check path stays inside WORKSPACE_ROOT and is not sensitive."))
    except RuntimeError as e:
        return _error_json(
            ctx,
            400,
            str(e),
            hint="Install ripgrep (rg) or leave TASK_GATEWAY_SEARCH_ENGINE=auto to use the built-in Python fallback.",
        )
    except ValueError as e:
        return _error_json(ctx, 400, str(e), hint="Check that pattern is a valid regex and parameters are well-formed.")
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_files_search_batch(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    caller = get_caller_identity(request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        queries = body.get("queries")
        if not isinstance(queries, list) or not queries:
            return _error_json(
                ctx,
                400,
                "'queries' must be a non-empty list of 1..8 search/glob/outline/list/read/git query objects",
            )
        if len(queries) > 8:
            return _error_json(ctx, 400, "Too many batch search queries (max 8)")
        max_total_chars = max(2000, min(120000, int(body.get("max_total_chars", 60000) or 60000)))

        # Upfront fail-closed check for read-only git queries before running any concurrent work.
        for idx, q in enumerate(queries):
            if isinstance(q, dict) and str(q.get("type", "search") or "search").strip().lower() == "git":
                raw_args = q.get("args")
                if isinstance(raw_args, list) and raw_args and all(isinstance(a, str) for a in raw_args):
                    if not _is_tool_call_readonly("git", raw_args):
                        err_msg = f"Mutating or unsafe git command is blocked in files_search_batch: {raw_args[0]}"
                        audit_event(
                            ctx,
                            ip,
                            "POST",
                            "/v1/files/search_batch",
                            403,
                            {"index": idx, "type": "git", "error": err_msg},
                        )
                        return _error_json(
                            ctx,
                            403,
                            err_msg,
                            hint="files_search_batch(type='git') only allows strictly read-only git commands (status without -v, diff, log, show, rev-parse, ls-files, branch read-only, blame, grep, reflog read-only).",
                        )

        async def _run_one(idx: int, q: Any) -> dict[str, Any]:
            if not isinstance(q, dict):
                return {"ok": False, "index": idx, "error": "query item must be an object"}
            qtype = str(q.get("type", "search") or "search").strip().lower()
            try:
                if qtype == "search":
                    raw_p_val = q.get("pattern", "")
                    pat = raw_p_val if isinstance(raw_p_val, str) else str(raw_p_val)
                    if not pat or not pat.strip():
                        return {"ok": False, "index": idx, "type": "search", "error": "pattern is required"}
                    res = await _execute_single_search(
                        ctx,
                        pattern=pat,
                        path_raw=str(q.get("path", ".") or "."),
                        glob_pat=str(q.get("glob", "") or "").strip(),
                        max_results=max(1, min(100, int(q.get("max_results", 30) or 30))),
                        output_mode=str(q.get("output_mode", "content") or "content"),
                        context_lines=int(q.get("context_lines", 0) or 0),
                        case_sensitive=bool(q.get("case_sensitive", True)),
                    )
                    return {"index": idx, "type": "search", "pattern": ctx.redact(pat)[:120], **res}
                if qtype == "glob":
                    pat = str(q.get("pattern", "")).strip()
                    if not pat or "\x00" in pat:
                        return {"ok": False, "index": idx, "type": "glob", "error": "pattern is required"}
                    cap = max(1, min(min(ctx.max_glob_results, 200), int(q.get("max_results", 30) or 30)))
                    path_arg = str(q.get("path", ".") or ".")

                    def _do_batch_glob() -> dict[str, Any]:
                        resolved, rel, base_root, root_prefix = resolve_workspace_path_with_root(
                            ctx, path_arg, must_exist=True
                        )
                        if not resolved.is_dir():
                            return {"ok": False, "index": idx, "type": "glob", "error": "Target path is not a directory"}
                        matches, truncated = code_tools.glob_workspace_files(
                            base_root,
                            resolved,
                            pat,
                            max_results=cap,
                            is_sensitive_fn=lambda p, rp: _is_sensitive_path(ctx, p, rp, base_root=base_root),
                            is_link_fn=_is_link_or_junction,
                            skip_dirs=PY_SEARCH_SKIP_DIRS,
                            rel_prefix=root_prefix,
                        )
                        glob_out: dict[str, Any] = {
                            "ok": True,
                            "index": idx,
                            "type": "glob",
                            "path": rel,
                            "pattern": pat,
                            "count": len(matches),
                            "truncated": truncated,
                            "matches": matches,
                        }
                        if truncated:
                            glob_out["read_warning"] = (
                                f"Glob results truncated at {len(matches)} matches; narrow path or pattern."
                            )
                        return glob_out

                    async with ctx.get_sync_semaphore():
                        return await asyncio.to_thread(_do_batch_glob)
                if qtype == "outline":
                    raw_p = str(q.get("path", "") or "").strip()
                    if not raw_p:
                        return {"ok": False, "index": idx, "type": "outline", "error": "path is required"}
                    max_syms = max(1, min(500, int(q.get("max_symbols", 150) or 150)))

                    def _do_out() -> dict[str, Any]:
                        resolved, rel = resolve_workspace_path(ctx, raw_p, must_exist=True, reject_links=True)
                        if not resolved.is_file():
                            return {"ok": False, "index": idx, "type": "outline", "error": "Target path is not a regular file"}
                        st_size = resolved.stat().st_size
                        if st_size > ctx.max_outline_file_bytes:
                            return {
                                "ok": False,
                                "index": idx,
                                "type": "outline",
                                "path": rel,
                                "error": f"File exceeds {ctx.max_outline_file_bytes // (1024 * 1024)} MiB outline limit",
                            }
                        raw = resolved.read_bytes()
                        if b"\x00" in raw[:4096]:
                            return {"ok": False, "index": idx, "type": "outline", "path": rel, "error": "Binary file refused"}
                        out = code_tools.extract_code_outline(resolved, _decode_bytes(raw), max_symbols=max_syms)
                        for sym in out["symbols"]:
                            sym["signature"] = ctx.redact(str(sym.get("signature", "")))
                        out_item: dict[str, Any] = {"ok": True, "index": idx, "type": "outline", "path": rel, **out}
                        if out.get("truncated"):
                            out_item["read_warning"] = (
                                f"Outline truncated at {out['count']} symbols; pass a higher max_symbols or inspect targeted slices."
                            )
                        return out_item

                    async with ctx.get_sync_semaphore():
                        return await asyncio.to_thread(_do_out)
                if qtype == "list":
                    path_arg = str(q.get("path", ".") or ".")
                    raw_depth = q.get("depth")
                    depth = max(1, min(4, int(2 if raw_depth is None else raw_depth)))

                    def _do_batch_list() -> dict[str, Any]:
                        resolved, rel, base_root, root_prefix = resolve_workspace_path_with_root(
                            ctx, path_arg, must_exist=True
                        )
                        if not resolved.is_dir():
                            return {"ok": False, "index": idx, "type": "list", "error": "Target path is not a directory"}
                        entry_docs: list[str] = []
                        entries, truncated, timed_out = list_workspace_tree_bfs(
                            ctx,
                            resolved,
                            base_root,
                            root_prefix,
                            depth,
                            entry_docs_out=entry_docs,
                        )
                        list_out: dict[str, Any] = {
                            "ok": True,
                            "index": idx,
                            "type": "list",
                            "path": rel,
                            "count": len(entries),
                            "truncated": truncated,
                            "entries": entries,
                        }
                        if entry_docs:
                            list_out["entry_docs"] = entry_docs
                        if timed_out:
                            list_out["timed_out"] = True
                        if truncated or timed_out:
                            list_out["read_warning"] = (
                                f"Directory listing {'timed out' if timed_out else 'truncated'} at {len(entries)} entries; "
                                "narrow path or reduce depth."
                            )
                        return list_out

                    async with ctx.get_sync_semaphore():
                        return await asyncio.to_thread(_do_batch_list)
                if qtype == "read":
                    raw_p = str(q.get("path", "") or "").strip()
                    if not raw_p:
                        return {"ok": False, "index": idx, "type": "read", "error": "path is required"}
                    symbol_q = str(q.get("symbol") or "").strip()
                    line_numbers = bool(q.get("line_numbers", False))
                    known_etag = q.get("known_etag")
                    raw_s = q.get("start_line")
                    raw_e = q.get("end_line")

                    async with ctx.get_sync_semaphore():
                        sc, payload, _audit = await asyncio.to_thread(
                            _execute_files_read_sync,
                            ctx,
                            raw_p,
                            symbol_q=symbol_q,
                            start_line_raw=raw_s,
                            end_line_raw=raw_e,
                            line_numbers=line_numbers,
                            known_etag=known_etag,
                        )
                    if sc >= 400:
                        return {"ok": False, "index": idx, "type": "read", "status": sc, **payload}
                    out_read: dict[str, Any] = {"index": idx, "type": "read", **payload}
                    res_p = _audit.get("_resolved") if isinstance(_audit, dict) else None
                    if isinstance(res_p, Path):
                        out_read["_resolved_path"] = res_p
                    return out_read
                if qtype == "git":
                    raw_args = q.get("args")
                    if not isinstance(raw_args, list) or not raw_args or not all(isinstance(a, str) for a in raw_args):
                        return {"ok": False, "index": idx, "type": "git", "error": "args must be a non-empty list of strings"}
                    if not _is_tool_call_readonly("git", raw_args):
                        raise GatewayPermissionError(
                            f"Mutating or unsafe git command is blocked in files_search_batch: {raw_args[0]}",
                            hint="files_search_batch(type='git') only allows strictly read-only git commands.",
                        )
                    raw_path = str(q.get("path") or q.get("cwd") or ".")
                    timeout_sec = max(1, min(ctx.max_sync_timeout, int(q.get("timeout_sec", 15) or 15)))

                    def _prep_batch_git() -> tuple[list[str], Path, Path, str, dict[str, str]] | dict[str, Any]:
                        cwd_resolved, _rel_cwd, base_root, root_prefix = resolve_workspace_path_with_root(
                            ctx, raw_path, must_exist=True, reject_links=True
                        )
                        if not cwd_resolved.is_dir():
                            return {"ok": False, "index": idx, "type": "git", "error": "Target path is not a directory"}
                        argv, effective_cwd, effective_root = _build_git_argv(
                            ctx,
                            raw_args,
                            cwd_resolved,
                            base_root=base_root,
                            root_prefix=root_prefix,
                            effective_profile="readonly",
                        )
                        rel_eff = _format_display_rel(ctx, effective_cwd)
                        env_git = _safe_subprocess_env(
                            ctx,
                            for_internal_tool=False,
                            base_root=effective_root,
                            caller_author=caller.author,
                        )
                        return argv, effective_cwd, effective_root, rel_eff, env_git

                    try:
                        prep = await asyncio.to_thread(_prep_batch_git)
                    except PermissionError as pexc:
                        return {"_fail_closed_403": pexc, "index": idx, "type": "git"}
                    if isinstance(prep, dict):
                        return prep
                    argv, effective_cwd, _effective_root, rel_eff, env_git = prep
                    try:
                        async with ctx.get_sync_semaphore():
                            rc, out_b, err_b = await asyncio.to_thread(
                                _run_sync_proc,
                                argv,
                                effective_cwd,
                                env_git,
                                timeout_sec,
                                max_buf_bytes=ctx.max_sync_proc_buf_bytes,
                            )
                    except subprocess.TimeoutExpired:
                        return {
                            "ok": False,
                            "index": idx,
                            "type": "git",
                            "path": rel_eff,
                            "timed_out": True,
                            "error": f"git query timed out after {timeout_sec}s",
                        }

                    def _fmt_batch_git() -> dict[str, Any]:
                        out_s, tr1 = _format_proc_output(ctx, out_b)
                        err_s, tr2 = _format_proc_output(ctx, err_b)
                        return {
                            "ok": rc == 0,
                            "index": idx,
                            "type": "git",
                            "path": rel_eff,
                            "args": [ctx.redact(a) for a in raw_args[:10]],
                            "exit_code": rc,
                            "truncated": bool(tr1 or tr2),
                            "stdout": out_s,
                            "stderr": err_s,
                        }

                    return await asyncio.to_thread(_fmt_batch_git)
                return {
                    "ok": False,
                    "index": idx,
                    "type": qtype,
                    "error": f"Unsupported query type {qtype!r}; expected 'search', 'glob', 'outline', 'list', 'read', or 'git'",
                }
            except PermissionError as pexc:
                if qtype == "git":
                    return {"_fail_closed_403": pexc, "index": idx, "type": "git"}
                return {"ok": False, "index": idx, "type": qtype, "error": ctx.redact(str(pexc))}
            except Exception as exc:
                return {"ok": False, "index": idx, "type": qtype, "error": ctx.redact(str(exc))}

        raw_results = list(await asyncio.gather(*(_run_one(i, q) for i, q in enumerate(queries))))
        for item in raw_results:
            if isinstance(item, dict) and "_fail_closed_403" in item:
                pexc = item["_fail_closed_403"]
                audit_event(
                    ctx,
                    ip,
                    "POST",
                    "/v1/files/search_batch",
                    403,
                    {"index": item.get("index"), "type": item.get("type"), "error": str(pexc)},
                )
                return _error_json(
                    ctx,
                    403,
                    str(pexc),
                    hint=getattr(
                        pexc,
                        "hint",
                        "files_search_batch(type='git') only allows strictly read-only git commands inside WORKSPACE_ROOT.",
                    ),
                )

        inc_rules_sb = body.get("include_rules") if isinstance(body.get("include_rules"), bool) else None
        read_targets_sb: list[Path] = []
        for item in raw_results:
            if isinstance(item, dict) and "_resolved_path" in item:
                rp_obj = item.pop("_resolved_path", None)
                if isinstance(rp_obj, Path) and (not item.get("unchanged") or inc_rules_sb is True):
                    read_targets_sb.append(rp_obj)

        raw_sizes = [len(json.dumps(item, ensure_ascii=False)) for item in raw_results]
        budget_truncated = sum(raw_sizes) > max_total_chars
        if not budget_truncated:
            final_results = raw_results
        else:
            allocs = _allocate_water_filling(raw_sizes, max_total_chars)
            final_results = []
            for idx_r, item in enumerate(raw_results):
                if raw_sizes[idx_r] <= allocs[idx_r]:
                    final_results.append(item)
                else:
                    final_results.append(_trim_batch_result_to_budget(item, allocs[idx_r]))

        ok_cnt = sum(1 for r in final_results if r.get("ok"))
        audit_event(
            ctx,
            ip,
            "POST",
            "/v1/files/search_batch",
            200,
            {"count": len(queries), "requested": len(queries), "succeeded": ok_cnt, "budget_truncated": budget_truncated},
        )
        any_sub_truncated = any(
            isinstance(r, dict) and bool(r.get("truncated") or r.get("timed_out"))
            for r in final_results
        )
        resp_batch: dict[str, Any] = {
            "ok": True,
            "count": len(final_results),
            "succeeded": ok_cnt,
            "budget_truncated": budget_truncated,
            "results": final_results,
        }
        if budget_truncated or any_sub_truncated:
            resp_batch["read_warning"] = (
                "One or more batch queries were truncated or timed out; "
                "narrow paths or inspect per-query warnings for full coverage."
            )
        if read_targets_sb and rules_loader.should_auto_load_rules(ctx, request, inc_rules_sb):
            try:
                sid_sb = (request.headers.get("mcp-session-id") or "").strip()
                mem_files_sb = await asyncio.to_thread(
                    rules_loader.collect_applicable_rules, ctx, read_targets_sb, session_id=sid_sb
                )
                if mem_files_sb:
                    resp_batch["applicable_memory_files"] = mem_files_sb
            except Exception as exc:
                ctx.logger.debug("rules_loader failed in files_search_batch: %s", exc)
        return JSONResponse(resp_batch)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_files_glob(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        pattern = str(body.get("pattern", "")).strip()
        if not pattern or "\x00" in pattern:
            return _error_json(ctx, 400, "pattern is required (e.g. '**/*.py' or 'src/**/*.{ts,tsx}')")
        max_results = max(1, min(ctx.max_glob_results, int(body.get("max_results", 200))))
        path_raw = str(body.get("path", "."))

        def _do_glob() -> tuple[str, list[str], bool] | None:
            resolved, rel, base_root, root_prefix = resolve_workspace_path_with_root(
                ctx, path_raw, must_exist=True
            )
            if not resolved.is_dir():
                return None
            matches, truncated = code_tools.glob_workspace_files(
                base_root,
                resolved,
                pattern,
                max_results=max_results,
                is_sensitive_fn=lambda p, rp: _is_sensitive_path(ctx, p, rp, base_root=base_root),
                is_link_fn=_is_link_or_junction,
                skip_dirs=PY_SEARCH_SKIP_DIRS,
                rel_prefix=root_prefix,
            )
            return rel, matches, truncated

        glob_res = await asyncio.to_thread(_do_glob)
        if glob_res is None:
            return _error_json(ctx, 400, "Target path is not a directory")
        rel, matches, truncated = glob_res
        audit_event(ctx, ip, "POST", "/v1/files/glob", 200, {"path": rel, "pattern": pattern[:80], "count": len(matches)})
        glob_resp: dict[str, Any] = {
            "ok": True,
            "path": rel,
            "pattern": pattern,
            "count": len(matches),
            "truncated": truncated,
            "matches": matches,
        }
        if truncated:
            glob_resp["read_warning"] = (
                f"Glob results truncated at {len(matches)} matches; narrow path/pattern or increase max_results."
            )
        return JSONResponse(glob_resp)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/files/glob", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check path stays inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(ctx, 404, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_files_outline(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        max_symbols = max(1, min(500, int(body.get("max_symbols", 200))))
        path_raw = str(body.get("path", ""))

        def _do_outline() -> tuple[int, str, dict[str, Any]]:
            resolved, rel = resolve_workspace_path(ctx, path_raw, must_exist=True, reject_links=True)
            if not resolved.is_file():
                return 400, rel, {"error": "Target path is not a regular file"}
            st_size = resolved.stat().st_size
            if st_size > ctx.max_outline_file_bytes:
                return (
                    413,
                    rel,
                    {"error": f"File exceeds {ctx.max_outline_file_bytes // (1024 * 1024)} MiB outline limit ({st_size} bytes)"},
                )
            raw = resolved.read_bytes()
            if b"\x00" in raw[:4096]:
                return 400, rel, {"error": "Binary file refused"}
            text = _decode_bytes(raw)
            out = code_tools.extract_code_outline(resolved, text, max_symbols=max_symbols)
            for sym in out["symbols"]:
                sym["signature"] = ctx.redact(str(sym.get("signature", "")))
            return 200, rel, out

        status_c, rel, outline = await asyncio.to_thread(_do_outline)
        if status_c != 200:
            return _error_json(ctx, status_c, str(outline.get("error", "Outline failed")))
        audit_event(ctx, ip, "POST", "/v1/files/outline", 200, {"path": rel, "count": outline["count"], "parser": outline["parser"]})
        out_resp: dict[str, Any] = {"ok": True, "path": rel, **outline}
        if outline.get("truncated"):
            out_resp["read_warning"] = (
                f"Outline truncated at {outline['count']} symbols; increase max_symbols (up to 500) for full coverage."
            )
        return JSONResponse(out_resp)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/files/outline", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Target a non-sensitive file inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(ctx, 404, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_files_read_batch(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        items = body.get("items")
        if not isinstance(items, list) or not items:
            return _error_json(ctx, 400, "'items' must be a non-empty list of {path, start_line?, end_line?}")
        if len(items) > ctx.max_batch_read_items:
            return _error_json(ctx, 400, f"Too many batch items (max {ctx.max_batch_read_items})")
        default_line_numbers = bool(body.get("line_numbers", False))

        def _process_batch() -> tuple[list[dict[str, Any]], bool]:
            results: list[dict[str, Any] | None] = [None] * len(items)
            plans: list[dict[str, Any]] = []
            for idx, it in enumerate(items):
                if not isinstance(it, dict):
                    results[idx] = {"ok": False, "index": idx, "error": "item must be an object"}
                    continue
                raw_p = str(it.get("path", "")).strip()
                if not raw_p:
                    results[idx] = {"ok": False, "index": idx, "error": "path is required"}
                    continue
                try:
                    raw_ln_flag = it.get("line_numbers")
                    item_line_numbers = bool(default_line_numbers if raw_ln_flag is None else raw_ln_flag)
                    sym_q = str(it.get("symbol") or "").strip()
                    resolved, rel = resolve_workspace_path(ctx, raw_p, must_exist=True, reject_links=True)
                    if not resolved.is_file():
                        results[idx] = {"ok": False, "path": rel, "error": "Not a file"}
                        continue
                    if sym_q:
                        sym_req_s = int(it["start_line"]) if ("start_line" in it and it.get("start_line") is not None) else None
                        sym_req_e = int(it["end_line"]) if ("end_line" in it and it.get("end_line") is not None) else None
                        if sym_req_s is not None and sym_req_e is not None and sym_req_e >= sym_req_s:
                            demand = max(1, min(ctx.max_read_lines, sym_req_e - sym_req_s + 1))
                        else:
                            demand = ctx.max_read_lines
                        plans.append(
                            {
                                "idx": idx,
                                "raw_p": raw_p,
                                "resolved": resolved,
                                "rel": rel,
                                "line_numbers": item_line_numbers,
                                "sym_q": sym_q,
                                "sym_req_s": sym_req_s,
                                "sym_req_e": sym_req_e,
                                "demand": demand,
                            }
                        )
                    else:
                        raw_s = it.get("start_line")
                        start_line = max(1, int(1 if raw_s is None else raw_s))
                        raw_e = it.get("end_line")
                        req_end = (start_line + 199) if raw_e is None else int(raw_e)
                        st_size = resolved.stat().st_size
                        if st_size > ctx.max_read_file_bytes:
                            results[idx] = {
                                "ok": False,
                                "path": rel,
                                "error": f"File exceeds {ctx.max_read_file_bytes // (1024 * 1024)} MiB limit",
                            }
                            continue
                        planned_end = max(start_line, min(start_line + ctx.max_read_lines - 1, req_end))
                        demand = max(1, planned_end - start_line + 1)
                        plans.append(
                            {
                                "idx": idx,
                                "raw_p": raw_p,
                                "resolved": resolved,
                                "rel": rel,
                                "line_numbers": item_line_numbers,
                                "sym_q": "",
                                "start_line": start_line,
                                "req_end": req_end,
                                "demand": demand,
                            }
                        )
                except PermissionError as exc:
                    results[idx] = {"ok": False, "path": raw_p, "error": ctx.redact(str(exc))}
                except FileNotFoundError as exc:
                    results[idx] = {"ok": False, "path": raw_p, "error": ctx.redact(str(exc))}
                except Exception as exc:
                    results[idx] = {"ok": False, "path": raw_p, "error": ctx.redact(str(exc))}

            # Process in ascending demand order (running symbol reads before equal-demand raw reads)
            # while dynamically re-running exact max-min fair water-filling so short files spill surplus lines.
            plans.sort(key=lambda p: (p["demand"], 0 if p["sym_q"] else 1, p["idx"]))
            remaining_lines = ctx.max_batch_read_total_lines
            budget_exhausted = False
            for pos, plan in enumerate(plans):
                idx = plan["idx"]
                raw_p = plan["raw_p"]
                resolved = plan["resolved"]
                rel = plan["rel"]
                item_line_numbers = plan["line_numbers"]
                rem_demands = [p["demand"] for p in plans[pos:]]
                rem_allocs = _allocate_water_filling(rem_demands, remaining_lines)
                cap_span = min(ctx.max_read_lines, rem_allocs[0] if rem_allocs else 0)
                if cap_span <= 0:
                    budget_exhausted = True
                    results[idx] = {
                        "ok": False,
                        "path": raw_p,
                        "error": f"batch line budget ({ctx.max_batch_read_total_lines}) exhausted",
                    }
                    continue
                try:
                    matched_symbol: dict[str, Any] | None = None
                    sym_full_chars = 0
                    sym_end = 0
                    if plan["sym_q"]:
                        ok_sym, _sc, total, start_line, selected, sym_info = _read_symbol_slice_sync(
                            ctx,
                            resolved,
                            plan["sym_q"],
                            max_span=cap_span,
                            req_start=plan["sym_req_s"],
                            req_end=plan["sym_req_e"],
                        )
                        if not ok_sym:
                            results[idx] = {"ok": False, "path": rel, **sym_info}
                            continue
                        end_line = int(sym_info["end_line"])
                        sym_end = int(sym_info.get("sym_end", end_line))
                        matched_symbol = sym_info["symbol"]
                        sym_full_chars = int(sym_info.get("full_file_chars") or 0)
                    else:
                        start_line = plan["start_line"]
                        req_end = plan["req_end"]
                        end_line = max(start_line, min(start_line + cap_span - 1, req_end))
                        is_text, total, selected = _stream_read_file_slice(resolved, start_line, end_line)
                        if not is_text:
                            results[idx] = {"ok": False, "path": rel, "error": "Binary file refused"}
                            continue
                    actual_end = min(end_line, total)
                    has_more = (sym_end > actual_end) if (matched_symbol is not None) else (total > actual_end)
                    if cap_span < plan["demand"] and has_more:
                        budget_exhausted = True
                    remaining_lines = max(0, remaining_lines - len(selected))
                    formatted_lines = (
                        [f"L{start_line + off}: {ln}" for off, ln in enumerate(selected)]
                        if item_line_numbers
                        else selected
                    )
                    item_res: dict[str, Any] = {
                        "ok": True,
                        "path": rel,
                        "total_lines": total,
                        "start_line": start_line,
                        "end_line": actual_end,
                        "has_more": has_more,
                        "next_start_line": (actual_end + 1) if has_more else None,
                        "content": ctx.redact("\n".join(formatted_lines)),
                    }
                    if matched_symbol is not None:
                        item_res["matched_symbol"] = matched_symbol
                        if has_more:
                            item_res["symbol_truncated"] = True
                        sym_saved = max(0, sym_full_chars - len(item_res["content"]))
                        if sym_saved > 0:
                            item_res["symbol_saved_chars"] = sym_saved
                    results[idx] = item_res
                except PermissionError as exc:
                    results[idx] = {"ok": False, "path": raw_p, "error": ctx.redact(str(exc))}
                except FileNotFoundError as exc:
                    results[idx] = {"ok": False, "path": raw_p, "error": ctx.redact(str(exc))}
                except Exception as exc:
                    results[idx] = {"ok": False, "path": raw_p, "error": ctx.redact(str(exc))}
            read_resolved_paths = [
                p["resolved"]
                for p in plans
                if isinstance(p.get("resolved"), Path)
                and isinstance(results[p["idx"]], dict)
                and results[p["idx"]].get("ok") is True
            ]
            return [r for r in results if r is not None], budget_exhausted, read_resolved_paths

        results, budget_exhausted, read_resolved_paths = await asyncio.to_thread(_process_batch)
        ok_cnt = sum(1 for r in results if r.get("ok"))
        audit_event(ctx, ip, "POST", "/v1/files/read_batch", 200, {"count": len(items), "requested": len(items), "succeeded": ok_cnt})
        resp_batch_read: dict[str, Any] = {"ok": True, "count": len(results), "succeeded": ok_cnt, "results": results}
        if budget_exhausted or any(isinstance(r, dict) and bool(r.get("has_more")) for r in results):
            resp_batch_read["read_warning"] = (
                "One or more batch items returned partial slices or hit the batch line budget; "
                "check per-item has_more/next_start_line before editing."
            )
        inc_rules_rb = body.get("include_rules") if isinstance(body.get("include_rules"), bool) else None
        if read_resolved_paths and rules_loader.should_auto_load_rules(ctx, request, inc_rules_rb):
            try:
                sid_rb = (request.headers.get("mcp-session-id") or "").strip()
                mem_files_rb = await asyncio.to_thread(
                    rules_loader.collect_applicable_rules, ctx, read_resolved_paths, session_id=sid_rb
                )
                if mem_files_rb:
                    resp_batch_read["applicable_memory_files"] = mem_files_rb
            except Exception as exc:
                ctx.logger.debug("rules_loader failed in files_read_batch: %s", exc)
        try:
            ok_paths_rb = [
                str(r.get("path") or "").strip()
                for r in results
                if isinstance(r, dict) and r.get("ok") is True and str(r.get("path") or "").strip()
            ]
            sk_rb = await asyncio.to_thread(
                skills_loader.maybe_attach_skills,
                ctx,
                request,
                target_paths=ok_paths_rb or None,
                explicit=False,
            )
            if isinstance(sk_rb, tuple):
                sk_items, sk_trunc, sk_total = sk_rb
                resp_batch_read["available_skills"] = sk_items
                if sk_trunc:
                    resp_batch_read["skills_truncated"] = True
                    resp_batch_read["skills_total_count"] = sk_total
        except Exception:
            pass
        return JSONResponse(resp_batch_read)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_files_read(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        raw_path = str(body.get("path", ""))
        symbol_q = str(body.get("symbol") or "").strip()
        line_numbers = bool(body.get("line_numbers", False))
        known_etag = body.get("known_etag")
        raw_s = body.get("start_line")
        raw_e = body.get("end_line")

        sc, resp_payload, audit_meta = await asyncio.to_thread(
            _execute_files_read_sync,
            ctx,
            raw_path,
            symbol_q=symbol_q,
            start_line_raw=raw_s,
            end_line_raw=raw_e,
            line_numbers=line_numbers,
            known_etag=known_etag,
        )
        if sc != 200:
            return JSONResponse(resp_payload, status_code=sc)
        resolved_read = audit_meta.pop("_resolved", None)
        inc_rules_r = body.get("include_rules") if isinstance(body.get("include_rules"), bool) else None
        is_unchanged = bool(resp_payload.get("unchanged"))
        if (
            isinstance(resolved_read, Path)
            and (not is_unchanged or inc_rules_r is True)
            and rules_loader.should_auto_load_rules(ctx, request, inc_rules_r)
        ):
            try:
                sid_r = (request.headers.get("mcp-session-id") or "").strip()
                mem_files_r = await asyncio.to_thread(
                    rules_loader.collect_applicable_rules, ctx, [resolved_read], session_id=sid_r
                )
                if mem_files_r:
                    resp_payload["applicable_memory_files"] = mem_files_r
            except Exception as exc:
                ctx.logger.debug("rules_loader failed in files_read: %s", exc)
        try:
            disp_read_path = str(resp_payload.get("path") or "").strip()
            sk_r = await asyncio.to_thread(
                skills_loader.maybe_attach_skills,
                ctx,
                request,
                target_paths=[disp_read_path] if disp_read_path else None,
                explicit=False,
            )
            if isinstance(sk_r, tuple):
                sk_items, sk_trunc, sk_total = sk_r
                resp_payload["available_skills"] = sk_items
                if sk_trunc:
                    resp_payload["skills_truncated"] = True
                    resp_payload["skills_total_count"] = sk_total
        except Exception:
            pass
        audit_event(ctx, ip, "POST", "/v1/files/read", 200, audit_meta)
        return JSONResponse(resp_payload)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/files/read", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Target a non-sensitive file inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(ctx, 404, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_files_patch_multi(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/files/patch_multi")
    if w_err is not None:
        return w_err
    eff_profile = resolve_effective_profile(ctx, request)
    caller = get_caller_identity(request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        verify_spec, rollback_on_fail, compact_flag, max_v_chars = await asyncio.to_thread(
            _prevalidate_patch_verify,
            ctx,
            body,
            effective_profile=eff_profile,
        )
        post_hashes: dict[Path, str] = {}
        resp = await _execute_multi_file_patch(
            ctx,
            ip,
            "/v1/files/patch_multi",
            body.get("files"),
            caller=caller,
            post_hashes_out=post_hashes,
            effective_profile=eff_profile,
        )
        return await _finalize_patch_with_verify(
            ctx,
            ip,
            "/v1/files/patch_multi",
            resp,
            verify_spec,
            rollback_on_fail,
            compact_flag,
            max_v_chars,
            post_hashes=post_hashes,
            caller=caller,
            effective_profile=eff_profile,
        )
    except _PatchPlanError as e:
        return _error_json(ctx, e.status, str(e), hint=e.hint)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/files/patch_multi", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check all target paths are writable inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(ctx, 404, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_files_patch(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/files/patch")
    if w_err is not None:
        return w_err
    eff_profile = resolve_effective_profile(ctx, request)
    caller = get_caller_identity(request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        verify_spec, rollback_on_fail, compact_flag, max_v_chars = await asyncio.to_thread(
            _prevalidate_patch_verify,
            ctx,
            body,
            effective_profile=eff_profile,
        )
        if "files" in body and body.get("files") is not None:
            post_hashes_m: dict[Path, str] = {}
            resp = await _execute_multi_file_patch(
                ctx,
                ip,
                "/v1/files/patch",
                body.get("files"),
                caller=caller,
                post_hashes_out=post_hashes_m,
                effective_profile=eff_profile,
            )
            return await _finalize_patch_with_verify(
                ctx,
                ip,
                "/v1/files/patch",
                resp,
                verify_spec,
                rollback_on_fail,
                compact_flag,
                max_v_chars,
                post_hashes=post_hashes_m,
                caller=caller,
                effective_profile=eff_profile,
            )
        raw_path = str(body.get("path", ""))
        edits = body.get("edits")
        create_if_missing = bool(body.get("create_if_missing", False))
        content = body.get("content")

        def _locked_single_patch() -> tuple[dict[str, Any], str | None, dict[Path, str], dict[str, Any]]:
            if not create_if_missing and (not isinstance(edits, list) or not edits):
                raise _PatchPlanError(400, f"edits must be a non-empty list ({raw_path})")
            pre_res, pre_rel = resolve_workspace_path(
                ctx,
                raw_path,
                for_write=True,
                must_exist=(not create_if_missing),
                reject_links=True,
                effective_profile=eff_profile,
            )
            with ctx.acquire_path_locks([pre_res]):
                plan_local = _plan_single_file_patch(
                    ctx,
                    raw_path,
                    edits,
                    effective_profile=eff_profile,
                    create_if_missing=create_if_missing,
                    content=content,
                    pre_resolved=None if create_if_missing else (pre_res, pre_rel),
                )
                # Created files pass 2-tuple (resolved, rel) so CheckpointStore records kind='created'
                # (unlink on restore); existing files pass 3-tuple with orig_bytes (zero second file read).
                cp_target = (
                    (plan_local["resolved"], plan_local["rel"])
                    if plan_local.get("created")
                    else (plan_local["resolved"], plan_local["rel"], plan_local["orig_bytes"])
                )
                cp_local = _safe_create_checkpoint(
                    ctx,
                    "files_patch",
                    [cp_target],
                    effective_profile=eff_profile,
                )
                _atomic_write_bytes(plan_local["resolved"], plan_local["out_bytes"])
                hashes_local = {plan_local["resolved"]: hashlib.sha256(plan_local["out_bytes"]).hexdigest()}
            advisories_local = _collect_write_advisories(
                ctx,
                [str(plan_local["rel"])],
                [plan_local["resolved"]],
                caller,
            )
            return plan_local, cp_local, hashes_local, advisories_local

        plan, cp_id, post_hashes, advisories = await asyncio.to_thread(_locked_single_patch)
        audit_event(
            ctx,
            ip,
            "POST",
            "/v1/files/patch",
            200,
            {"path": plan["rel"], "edits": plan["edits_applied"], "created": bool(plan.get("created"))},
        )
        base_payload: dict[str, Any] = {
            "ok": True,
            "path": plan["rel"],
            "edits_applied": plan["edits_applied"],
            "bytes": len(plan["out_bytes"]),
            "eol": plan["eol"],
            "encoding": plan["encoding"],
            "checkpoint_id": cp_id,
        }
        if plan.get("created"):
            base_payload["created"] = True
        base_payload.update(advisories)
        base_resp = JSONResponse(base_payload)
        return await _finalize_patch_with_verify(
            ctx,
            ip,
            "/v1/files/patch",
            base_resp,
            verify_spec,
            rollback_on_fail,
            compact_flag,
            max_v_chars,
            post_hashes=post_hashes,
            caller=caller,
            effective_profile=eff_profile,
        )
    except _PatchPlanError as e:
        return _error_json(ctx, e.status, str(e), hint=e.hint)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/files/patch", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check target path is writable inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(ctx, 404, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_files_write(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/files/write")
    if w_err is not None:
        return w_err
    eff_profile = resolve_effective_profile(ctx, request)
    caller = get_caller_identity(request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        content = body.get("content")
        if not isinstance(content, str):
            return _error_json(ctx, 400, "content must be a string")
        raw_path = str(body.get("path", ""))
        overwrite = bool(body.get("overwrite", False))

        def _locked_write() -> tuple[str, int, str | None, int | None, str, str, dict[str, Any]]:
            resolved, rel = resolve_workspace_path(
                ctx, raw_path, for_write=True, effective_profile=eff_profile
            )
            out_bytes = content.encode("utf-8")
            if len(out_bytes) > ctx.max_file_write_bytes:
                return (
                    rel,
                    len(out_bytes),
                    None,
                    413,
                    f"Content exceeds {ctx.max_file_write_bytes // 1024} KiB write limit",
                    f"For edits to existing files up to {ctx.max_file_patch_bytes // (1024 * 1024)} MiB, use POST /v1/files/patch instead of full-file overwrite.",
                    {},
                )
            with ctx.acquire_path_locks([resolved]):
                if resolved.exists() and resolved.is_dir():
                    return rel, len(out_bytes), None, 400, "Cannot overwrite a directory", "", {}
                if resolved.exists() and not overwrite:
                    return rel, len(out_bytes), None, 409, "File already exists (pass overwrite:true)", "", {}
                cp_local = _safe_create_checkpoint(
                    ctx, "files_write", [(resolved, rel)], effective_profile=eff_profile
                )
                _atomic_write_bytes(resolved, out_bytes)
            advisories_local = _collect_write_advisories(ctx, [rel], [resolved], caller)
            return rel, len(out_bytes), cp_local, None, "", "", advisories_local

        rel, out_len, cp_id, err_status, err_msg, err_hint, advisories = await asyncio.to_thread(_locked_write)
        if err_status is not None:
            return _error_json(ctx, err_status, err_msg, hint=err_hint)
        audit_event(ctx, ip, "POST", "/v1/files/write", 200, {"path": rel, "bytes": out_len})
        await _record_auto_activity_async(
            ctx,
            caller,
            "write",
            rel_paths=[rel],
            summary=f"wrote {rel} ({out_len}B)",
            ok=True,
            checkpoint_id=str(cp_id or ""),
        )
        resp_payload: dict[str, Any] = {"ok": True, "path": rel, "bytes": out_len, "checkpoint_id": cp_id}
        resp_payload.update(advisories)
        return JSONResponse(resp_payload)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/files/write", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check target path is writable inside WORKSPACE_ROOT."))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_files_read_image(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        resolved, rel = await asyncio.to_thread(
            resolve_workspace_path, ctx, str(body.get("path", "")), must_exist=True, reject_links=True
        )
        if _is_link_or_junction(resolved) or not resolved.is_file():
            return _error_json(ctx, 400, "Target path is not a regular file")
        st_size = resolved.stat().st_size
        if st_size <= 0:
            return _error_json(ctx, 400, "Image file is empty")
        if st_size > ctx.max_image_read_bytes:
            return _error_json(
                ctx,
                413,
                f"Image exceeds {ctx.max_image_read_bytes // (1024 * 1024)} MiB limit ({st_size} bytes)",
                hint="Resize or compress the image under 4 MiB before reading via files_read_image.",
            )
        raw = await asyncio.to_thread(_read_bounded_image, ctx, resolved)
        mime = _detect_image_mime(resolved, raw)
        if not mime:
            return _error_json(
                ctx,
                400,
                "Unsupported or invalid image file (expected PNG, JPEG, WebP, or GIF matching file signature)",
                hint="Use files_read for text/SVG files, or pass a valid .png/.jpg/.jpeg/.webp/.gif image.",
            )
        b64 = base64.b64encode(raw).decode("ascii")
        width, height = _parse_image_dimensions(mime, raw)
        audit_meta: dict[str, Any] = {"path": rel, "mime_type": mime, "bytes": len(raw)}
        resp_payload: dict[str, Any] = {
            "ok": True,
            "path": rel,
            "mime_type": mime,
            "bytes": len(raw),
            "data_base64": b64,
        }
        if isinstance(width, int) and width > 0 and isinstance(height, int) and height > 0:
            resp_payload["width"] = width
            resp_payload["height"] = height
            audit_meta["width"] = width
            audit_meta["height"] = height
        raw_question = body.get("question")
        question = str(raw_question).strip() if isinstance(raw_question, str) else ""
        raw_describe = body.get("describe")
        describe_opt: bool | None = raw_describe if isinstance(raw_describe, bool) else None
        raw_ocr_lang = body.get("ocr_lang")
        ocr_lang = str(raw_ocr_lang).strip() if isinstance(raw_ocr_lang, str) and raw_ocr_lang.strip() else None
        vcfg = ctx.runtime.get_vision_config()
        v_provider = str(vcfg.get("provider") or "off")
        v_auto = bool(vcfg.get("auto", True))
        raw_ocr_flag = body.get("ocr")
        force_ocr = bool(raw_ocr_flag) if raw_ocr_flag is not None else (
            ocr_lang is not None and v_provider in ("off", "ocr")
        )
        should_run_vision = force_ocr or (
            v_provider != "off"
            and (
                describe_opt is True
                or (describe_opt is None and (v_auto or bool(question)))
            )
        )
        if should_run_vision:
            def _run_vision_for_route() -> dict[str, Any]:
                eff_prov = "ocr" if force_ocr else vision_bridge.normalize_vision_provider(v_provider)
                if eff_prov == "ocr":
                    ocr_meta: dict[str, Any] = {}
                    try:
                        ocr_fn = vision_bridge.run_local_os_ocr
                        call_kwargs: dict[str, Any] = {}
                        try:
                            sig_params = inspect.signature(ocr_fn).parameters
                            has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig_params.values())
                            if has_var_kw or "lang" in sig_params:
                                call_kwargs["lang"] = ocr_lang
                            elif ocr_lang is not None:
                                call_kwargs["lang"] = ocr_lang
                            if has_var_kw or "meta_out" in sig_params:
                                call_kwargs["meta_out"] = ocr_meta
                        except (TypeError, ValueError):
                            call_kwargs = {"lang": ocr_lang, "meta_out": ocr_meta}
                        try:
                            ocr_text, engine = ocr_fn(resolved, **call_kwargs)
                        except TypeError:
                            if ocr_lang is not None:
                                raise
                            ocr_text, engine = ocr_fn(resolved)
                        out_ocr: dict[str, Any] = {
                            "vision_provider": "ocr",
                            "ocr_engine": engine,
                            "ocr_text": ctx.redact(ocr_text),
                        }
                        ocr_language = str(ocr_meta.get("ocr_language") or "").strip()
                        if ocr_language:
                            out_ocr["ocr_language"] = ctx.redact(ocr_language)
                        ocr_warning = str(ocr_meta.get("ocr_warning") or "").strip()
                        if ocr_warning:
                            out_ocr["ocr_warning"] = ctx.redact(ocr_warning)
                        if ocr_meta.get("ocr_preprocessed") is True:
                            out_ocr["ocr_preprocessed"] = True
                        return out_ocr
                    except subprocess.TimeoutExpired:
                        return {"vision_provider": "ocr", "vision_error": "Local OCR timed out"}
                    except Exception as exc:
                        msg = ctx.redact(str(exc)).strip()
                        return {"vision_provider": "ocr", "vision_error": msg[:280] or "Vision analysis failed"}
                return vision_bridge.analyze_image_fallback(
                    image_path=resolved,
                    mime=mime,
                    b64=b64,
                    provider=v_provider,
                    base_url=str(vcfg.get("base_url") or ""),
                    model=str(vcfg.get("model") or ""),
                    api_key=str(vcfg.get("api_key") or ""),
                    question=question or None,
                    force_ocr=force_ocr,
                    redact_fn=ctx.redact,
                )

            v_res = await asyncio.to_thread(_run_vision_for_route)
            if isinstance(v_res, dict) and v_res:
                resp_payload.update(v_res)
                audit_meta["vision_provider"] = v_res.get("vision_provider")
                audit_meta["vision_ok"] = "vision_error" not in v_res
        audit_event(ctx, ip, "POST", "/v1/files/read_image", 200, audit_meta)
        return JSONResponse(resp_payload)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep image files under {ctx.max_image_read_bytes // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/files/read_image", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Target a non-sensitive image inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(ctx, 404, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_files_move(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/files/move")
    if w_err is not None:
        return w_err
    eff_profile = resolve_effective_profile(ctx, request)
    caller = get_caller_identity(request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        src_raw = str(body.get("src", "")).strip()
        dst_raw = str(body.get("dst", "")).strip()
        if not src_raw or not dst_raw:
            return _error_json(ctx, 400, "Both 'src' and 'dst' paths are required")
        overwrite = bool(body.get("overwrite", False))
        src_res, src_rel, src_base_root, _ = await asyncio.to_thread(
            resolve_workspace_path_with_root,
            ctx,
            src_raw,
            for_write=True,
            must_exist=True,
            reject_links=True,
            effective_profile=eff_profile,
        )
        dst_res, dst_rel, _, _ = await asyncio.to_thread(
            resolve_workspace_path_with_root,
            ctx,
            dst_raw,
            for_write=True,
            must_exist=False,
            reject_links=True,
            effective_profile=eff_profile,
        )
        if _is_link_or_junction(src_res):
            return _error_json(ctx, 403, "Refusing to move symlink or junction")
        if src_rel == dst_rel:
            return JSONResponse({"ok": True, "src": src_rel, "dst": dst_rel, "note": "source and destination are identical"})

        def _locked_move() -> tuple[str | None, int | None, str, dict[str, Any]]:
            with ctx.acquire_path_locks([src_res, dst_res]):
                if not src_res.exists():
                    raise FileNotFoundError(f"Source path not found: {src_rel}")
                if _is_link_or_junction(src_res):
                    return None, 403, "Refusing to move symlink or junction", {}
                if src_res.is_dir():
                    try:
                        dst_res.relative_to(src_res)
                        return None, 400, "Cannot move a directory inside itself", {}
                    except ValueError:
                        pass
                    if (
                        src_res == src_res.parent
                        or src_res == Path.home().resolve()
                        or _is_os_protected_system_path(src_res)
                        or (len(src_res.parts) == 2 and src_res.parts[1].lower() in ("users", "home"))
                    ):
                        return None, 403, f"Refusing to move protected system or home directory: {src_rel}", {}
                    _validate_recursive_delete_subtree(ctx, src_res, src_base_root, effective_profile=eff_profile)
                    if eff_profile != "power":
                        for walk_root, walk_dirs, walk_files in os.walk(src_res, followlinks=False):
                            rel_dir = Path(walk_root).relative_to(src_res)
                            for entry_name in (*walk_dirs, *walk_files):
                                mapped_dst = dst_res / rel_dir / entry_name
                                _validate_write_target_policy(
                                    ctx, dst_base_root, mapped_dst, effective_profile=eff_profile
                                )
                if dst_res.exists():
                    if dst_res.is_dir():
                        return None, 409, "Cannot overwrite an existing directory", {}
                    if src_res.is_dir():
                        return None, 409, "Cannot overwrite an existing file with a directory", {}
                    if not overwrite:
                        return None, 409, "Destination already exists (pass overwrite:true)", {}
                cp_local = _safe_create_checkpoint(
                    ctx, "files_move", [(src_res, src_rel), (dst_res, dst_rel)], effective_profile=eff_profile
                )
                dst_res.parent.mkdir(parents=True, exist_ok=True)
                if src_res.is_file() and dst_res.exists() and overwrite:
                    try:
                        os.replace(src_res, dst_res)
                    except OSError as exc:
                        if exc.errno != errno.EXDEV:
                            raise
                        tmp_dst = dst_res.with_name(f".{dst_res.name}.mv.{secrets.token_hex(6)}.tmp")
                        try:
                            shutil.copy2(str(src_res), str(tmp_dst))
                            os.replace(tmp_dst, dst_res)
                            src_res.unlink()
                        except Exception:
                            try:
                                tmp_dst.unlink(missing_ok=True)
                            except OSError:
                                pass
                            raise
                else:
                    shutil.move(str(src_res), str(dst_res))
            advisories_local = _collect_write_advisories(
                ctx,
                [src_rel, dst_rel],
                [src_res, dst_res],
                caller,
            )
            return cp_local, None, "", advisories_local

        cp_id, err_status, err_msg, advisories = await asyncio.to_thread(_locked_move)
        if err_status is not None:
            return _error_json(ctx, err_status, err_msg)
        audit_event(ctx, ip, "POST", "/v1/files/move", 200, {"src": src_rel, "dst": dst_rel, "overwrite": overwrite})
        await _record_auto_activity_async(
            ctx,
            caller,
            "files_move",
            rel_paths=[src_rel, dst_rel],
            summary=f"moved {src_rel} -> {dst_rel}",
            ok=True,
            checkpoint_id=cp_id or "",
        )
        resp_payload: dict[str, Any] = {"ok": True, "src": src_rel, "dst": dst_rel, "checkpoint_id": cp_id}
        resp_payload.update(advisories)
        return JSONResponse(resp_payload)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/files/move", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Both src and dst must be writable paths inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(ctx, 404, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_files_delete(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/files/delete")
    if w_err is not None:
        return w_err
    eff_profile = resolve_effective_profile(ctx, request)
    caller = get_caller_identity(request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        raw_path = str(body.get("path", "")).strip()
        if not raw_path:
            return _error_json(ctx, 400, "'path' is required")
        allow_empty_dir = bool(body.get("allow_empty_dir", False))
        recursive = bool(body.get("recursive", False))
        resolved, rel, base_root, _ = await asyncio.to_thread(
            resolve_workspace_path_with_root,
            ctx,
            raw_path,
            for_write=True,
            must_exist=True,
            reject_links=True,
            effective_profile=eff_profile,
        )
        if _is_link_or_junction(resolved):
            return _error_json(ctx, 403, "Refusing to delete symlink or junction")

        def _locked_delete() -> tuple[str | None, str, int | None, str, str, dict[str, Any]]:
            with ctx.acquire_path_locks([resolved]):
                if not resolved.exists():
                    raise FileNotFoundError(f"Path not found: {rel}")
                if _is_link_or_junction(resolved):
                    return None, "", 403, "Refusing to delete symlink or junction", "", {}
                if resolved.is_dir():
                    if recursive:
                        if (
                            resolved == resolved.parent
                            or resolved == Path.home().resolve()
                            or _is_os_protected_system_path(resolved)
                            or (len(resolved.parts) == 2 and resolved.parts[1].lower() in ("users", "home"))
                        ):
                            return None, "", 403, f"Refusing recursive delete of protected system or home directory: {rel}", "", {}
                        _validate_recursive_delete_subtree(ctx, resolved, base_root, effective_profile=eff_profile)
                        cp_local = _safe_create_checkpoint(
                            ctx, "files_delete", [(resolved, rel)], effective_profile=eff_profile
                        )
                        shutil.rmtree(resolved)
                        del_type = "dir_recursive"
                    elif not allow_empty_dir:
                        return (
                            None,
                            "",
                            400,
                            "Path is a directory; pass allow_empty_dir:true for empty directories or recursive:true to delete recursively",
                            "Specify allow_empty_dir:true for empty directories or recursive:true for non-empty directories.",
                            {},
                        )
                    elif any(resolved.iterdir()):
                        return (
                            None,
                            "",
                            400,
                            "Directory is not empty; pass recursive:true to delete a non-empty directory",
                            "Pass recursive:true (blocks sensitive subtrees/symlinks) or remove child files explicitly first.",
                            {},
                        )
                    else:
                        cp_local = _safe_create_checkpoint(
                            ctx, "files_delete", [(resolved, rel)], effective_profile=eff_profile
                        )
                        resolved.rmdir()
                        del_type = "dir"
                elif resolved.is_file():
                    cp_local = _safe_create_checkpoint(
                        ctx, "files_delete", [(resolved, rel)], effective_profile=eff_profile
                    )
                    resolved.unlink()
                    del_type = "file"
                else:
                    return None, "", 400, "Target path is not a regular file", "", {}
            advisories_local = _collect_write_advisories(ctx, [rel], [resolved], caller)
            return cp_local, del_type, None, "", "", advisories_local

        cp_id, deleted_type, err_status, err_msg, err_hint, advisories = await asyncio.to_thread(_locked_delete)
        if err_status is not None:
            return _error_json(ctx, err_status, err_msg, hint=err_hint)
        audit_event(ctx, ip, "POST", "/v1/files/delete", 200, {"path": rel, "deleted_type": deleted_type})
        await _record_auto_activity_async(
            ctx,
            caller,
            "files_delete",
            rel_paths=[rel],
            summary=f"deleted {deleted_type}: {rel}",
            ok=True,
            checkpoint_id=cp_id or "",
        )
        resp_payload: dict[str, Any] = {"ok": True, "path": rel, "deleted_type": deleted_type, "checkpoint_id": cp_id}
        resp_payload.update(advisories)
        return JSONResponse(resp_payload)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/files/delete", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check target path is deletable inside WORKSPACE_ROOT."))
    except FileNotFoundError as e:
        return _error_json(ctx, 404, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_checkpoints_list(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    try:
        limit = max(1, min(200, int(request.query_params.get("limit", "30"))))
    except ValueError:
        return _error_json(ctx, 400, "Invalid 'limit' query parameter")
    cps = await asyncio.to_thread(ctx.checkpoints.list_checkpoints, limit)
    return JSONResponse({"ok": True, "count": len(cps), "checkpoints": cps})


async def handle_checkpoints_diff(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    cp_id = (request.path_params.get("cp_id") or "").strip()
    try:
        res = await asyncio.to_thread(ctx.checkpoints.diff_checkpoint, cp_id)
        return JSONResponse(res)
    except FileNotFoundError as e:
        return _error_json(ctx, 404, str(e))
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


async def handle_checkpoints_restore(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    cp_id = (request.path_params.get("cp_id") or "").strip()
    w_err = require_write_access(ctx, request, endpoint=f"/v1/checkpoints/{cp_id}/restore")
    if w_err is not None:
        return w_err
    eff_profile = resolve_effective_profile(ctx, request)
    caller = get_caller_identity(request)
    try:
        def _eff_restore_validator(target: Path) -> bool:
            return (
                _checkpoint_path_validator(ctx, target, effective_profile=eff_profile)
                and not _checkpoint_sensitive_filter(ctx, target, effective_profile=eff_profile)
            )

        def _locked_restore() -> dict[str, Any]:
            targets = _checkpoint_target_paths(ctx, cp_id)
            if targets:
                with ctx.acquire_path_locks(targets):
                    return ctx.checkpoints.restore_checkpoint(cp_id, path_validator=_eff_restore_validator)
            return ctx.checkpoints.restore_checkpoint(cp_id, path_validator=_eff_restore_validator)

        res = await asyncio.to_thread(_locked_restore)
        audit_event(ctx, ip, "POST", f"/v1/checkpoints/{cp_id}/restore", 200, {"cp_id": cp_id})
        restored_paths = [
            str(p) for p in (res.get("restored") or res.get("paths") or []) if str(p or "").strip()
        ][:10]
        await _record_auto_activity_async(
            ctx,
            caller,
            "checkpoints_restore",
            rel_paths=restored_paths,
            summary=f"restored checkpoint {cp_id}",
            ok=True,
            checkpoint_id=cp_id,
        )
        return JSONResponse(res)
    except FileNotFoundError as e:
        return _error_json(ctx, 404, str(e))
    except PermissionError as e:
        audit_event(ctx, ip, "POST", f"/v1/checkpoints/{cp_id}/restore", 403, {"cp_id": cp_id, "error": str(e)})
        return _error_json(ctx, 403, str(e))
    except ValueError as e:
        return _error_json(ctx, 400, str(e))
