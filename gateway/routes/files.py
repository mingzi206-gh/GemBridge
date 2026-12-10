#!/usr/bin/env python3
"""Workspace file and checkpoint REST handlers."""

from __future__ import annotations

import asyncio
import base64
import errno
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse

from .. import code_tools
from .. import vision_bridge
from ..context import PY_SEARCH_SKIP_DIRS, GatewayContext
from ..exec_policy import _decode_bytes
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
    _validate_recursive_delete_subtree,
    list_workspace_tree_bfs,
)
from ..security import (
    BodyTooLargeError,
    _check_auth_async,
    _client_ip,
    _error_json,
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
    _record_auto_activity,
    require_write_access,
)


def _read_symbol_slice_sync(
    ctx: GatewayContext,
    resolved: Path,
    symbol_name: str,
    *,
    max_span: int,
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
    s_ln = max(1, int(sym["start_line"]))
    sym_end = min(total, max(s_ln, int(sym["end_line"])))
    e_ln = min(sym_end, s_ln + max(1, max_span) - 1)
    selected = all_lines[s_ln - 1 : e_ln]
    return True, 200, total, s_ln, selected, {"end_line": e_ln, "symbol": sym, "full_file_chars": len(text)}


async def handle_files_list(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        depth = max(1, min(4, int(request.query_params.get("depth", "2"))))
        resolved, rel, base_root, root_prefix = resolve_workspace_path_with_root(
            ctx, request.query_params.get("path", "."), must_exist=True
        )
        if not resolved.is_dir():
            return _error_json(ctx, 400, "Target path is not a directory")
        entries, truncated, timed_out = await asyncio.to_thread(
            list_workspace_tree_bfs, ctx, resolved, base_root, root_prefix, depth
        )
        audit_event(ctx, ip, "GET", "/v1/files/list", 200, {"path": rel, "count": len(entries)})
        resp_body: dict[str, Any] = {
            "ok": True,
            "path": rel,
            "count": len(entries),
            "truncated": truncated,
            "entries": entries,
        }
        if timed_out:
            resp_body["timed_out"] = True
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
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        queries = body.get("queries")
        if not isinstance(queries, list) or not queries:
            return _error_json(ctx, 400, "'queries' must be a non-empty list of 1..8 search/glob/outline query objects")
        if len(queries) > 8:
            return _error_json(ctx, 400, "Too many batch search queries (max 8)")
        max_total_chars = max(2000, min(120000, int(body.get("max_total_chars", 60000) or 60000)))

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
                    resolved, rel, base_root, root_prefix = resolve_workspace_path_with_root(
                        ctx, str(q.get("path", ".") or "."), must_exist=True
                    )
                    if not resolved.is_dir():
                        return {"ok": False, "index": idx, "type": "glob", "error": "Target path is not a directory"}
                    async with ctx.get_sync_semaphore():
                        matches, truncated = await asyncio.to_thread(
                            code_tools.glob_workspace_files,
                            base_root,
                            resolved,
                            pat,
                            max_results=cap,
                            is_sensitive_fn=lambda p, rp: _is_sensitive_path(ctx, p, rp, base_root=base_root),
                            is_link_fn=_is_link_or_junction,
                            skip_dirs=PY_SEARCH_SKIP_DIRS,
                            rel_prefix=root_prefix,
                        )
                    return {
                        "ok": True,
                        "index": idx,
                        "type": "glob",
                        "path": rel,
                        "pattern": pat,
                        "count": len(matches),
                        "truncated": truncated,
                        "matches": matches,
                    }
                if qtype == "outline":
                    raw_p = str(q.get("path", "") or "").strip()
                    if not raw_p:
                        return {"ok": False, "index": idx, "type": "outline", "error": "path is required"}
                    max_syms = max(1, min(500, int(q.get("max_symbols", 150) or 150)))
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

                    def _do_out() -> dict[str, Any] | None:
                        raw = resolved.read_bytes()
                        if b"\x00" in raw[:4096]:
                            return None
                        out = code_tools.extract_code_outline(resolved, _decode_bytes(raw), max_symbols=max_syms)
                        for sym in out["symbols"]:
                            sym["signature"] = ctx.redact(str(sym.get("signature", "")))
                        return out

                    async with ctx.get_sync_semaphore():
                        outline = await asyncio.to_thread(_do_out)
                    if outline is None:
                        return {"ok": False, "index": idx, "type": "outline", "path": rel, "error": "Binary file refused"}
                    return {"ok": True, "index": idx, "type": "outline", "path": rel, **outline}
                return {
                    "ok": False,
                    "index": idx,
                    "type": qtype,
                    "error": f"Unsupported query type {qtype!r}; expected 'search', 'glob', or 'outline'",
                }
            except Exception as exc:
                return {"ok": False, "index": idx, "type": qtype, "error": ctx.redact(str(exc))}

        raw_results = list(await asyncio.gather(*(_run_one(i, q) for i, q in enumerate(queries))))
        budget_used = 0
        budget_truncated = False
        final_results: list[dict[str, Any]] = []
        for item in raw_results:
            if budget_used >= max_total_chars:
                budget_truncated = True
                final_results.append(
                    {
                        "ok": False,
                        "index": item.get("index"),
                        "type": item.get("type"),
                        "truncated": True,
                        "error": f"max_total_chars budget ({max_total_chars}) exhausted",
                    }
                )
                continue
            rem = max_total_chars - budget_used
            ser = json.dumps(item, ensure_ascii=False)
            if len(ser) > rem:
                budget_truncated = True
                trimmed = dict(item)
                trimmed["truncated"] = True
                if isinstance(trimmed.get("matches"), list):
                    kept: list[str] = []
                    used_m = 256
                    for m_ln in trimmed["matches"]:
                        if used_m + len(str(m_ln)) + 4 > rem:
                            break
                        kept.append(m_ln)
                        used_m += len(str(m_ln)) + 4
                    trimmed["matches"] = kept
                    trimmed["count"] = len(kept)
                elif isinstance(trimmed.get("symbols"), list):
                    kept_s: list[Any] = []
                    used_s = 256
                    for sym in trimmed["symbols"]:
                        s_len = len(json.dumps(sym, ensure_ascii=False)) + 2
                        if used_s + s_len > rem:
                            break
                        kept_s.append(sym)
                        used_s += s_len
                    trimmed["symbols"] = kept_s
                    trimmed["count"] = len(kept_s)
                ser = json.dumps(trimmed, ensure_ascii=False)
                budget_used += len(ser)
                final_results.append(trimmed)
            else:
                budget_used += len(ser)
                final_results.append(item)

        ok_cnt = sum(1 for r in final_results if r.get("ok"))
        audit_event(
            ctx,
            ip,
            "POST",
            "/v1/files/search_batch",
            200,
            {"count": len(queries), "requested": len(queries), "succeeded": ok_cnt, "budget_truncated": budget_truncated},
        )
        return JSONResponse(
            {
                "ok": True,
                "count": len(final_results),
                "succeeded": ok_cnt,
                "budget_truncated": budget_truncated,
                "results": final_results,
            }
        )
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
        resolved, rel, base_root, root_prefix = resolve_workspace_path_with_root(
            ctx, str(body.get("path", ".")), must_exist=True
        )
        if not resolved.is_dir():
            return _error_json(ctx, 400, "Target path is not a directory")
        matches, truncated = await asyncio.to_thread(
            code_tools.glob_workspace_files,
            base_root,
            resolved,
            pattern,
            max_results=max_results,
            is_sensitive_fn=lambda p, rp: _is_sensitive_path(ctx, p, rp, base_root=base_root),
            is_link_fn=_is_link_or_junction,
            skip_dirs=PY_SEARCH_SKIP_DIRS,
            rel_prefix=root_prefix,
        )
        audit_event(ctx, ip, "POST", "/v1/files/glob", 200, {"path": rel, "pattern": pattern[:80], "count": len(matches)})
        return JSONResponse({"ok": True, "path": rel, "pattern": pattern, "count": len(matches), "truncated": truncated, "matches": matches})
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
        resolved, rel = resolve_workspace_path(ctx, str(body.get("path", "")), must_exist=True, reject_links=True)
        if not resolved.is_file():
            return _error_json(ctx, 400, "Target path is not a regular file")
        st_size = resolved.stat().st_size
        if st_size > ctx.max_outline_file_bytes:
            return _error_json(
                ctx,
                413,
                f"File exceeds {ctx.max_outline_file_bytes // (1024 * 1024)} MiB outline limit ({st_size} bytes)",
            )

        def _do_outline() -> dict[str, Any] | None:
            raw = resolved.read_bytes()
            if b"\x00" in raw[:4096]:
                return None
            text = _decode_bytes(raw)
            out = code_tools.extract_code_outline(resolved, text, max_symbols=max_symbols)
            for sym in out["symbols"]:
                sym["signature"] = ctx.redact(str(sym.get("signature", "")))
            return out

        outline = await asyncio.to_thread(_do_outline)
        if outline is None:
            return _error_json(ctx, 400, "Binary file refused")
        audit_event(ctx, ip, "POST", "/v1/files/outline", 200, {"path": rel, "count": outline["count"], "parser": outline["parser"]})
        return JSONResponse({"ok": True, "path": rel, **outline})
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

        def _process_batch() -> list[dict[str, Any]]:
            results: list[dict[str, Any]] = []
            remaining_lines = ctx.max_batch_read_total_lines
            for idx, it in enumerate(items):
                if not isinstance(it, dict):
                    results.append({"ok": False, "index": idx, "error": "item must be an object"})
                    continue
                raw_p = str(it.get("path", "")).strip()
                if not raw_p:
                    results.append({"ok": False, "index": idx, "error": "path is required"})
                    continue
                if remaining_lines <= 0:
                    results.append({"ok": False, "path": raw_p, "error": f"batch line budget ({ctx.max_batch_read_total_lines}) exhausted"})
                    continue
                try:
                    item_line_numbers = bool(it.get("line_numbers", default_line_numbers))
                    cap_span = min(ctx.max_read_lines, remaining_lines)
                    sym_q = str(it.get("symbol") or "").strip()
                    resolved, rel = resolve_workspace_path(ctx, raw_p, must_exist=True, reject_links=True)
                    if not resolved.is_file():
                        results.append({"ok": False, "path": rel, "error": "Not a file"})
                        continue
                    matched_symbol: dict[str, Any] | None = None
                    sym_full_chars = 0
                    if sym_q:
                        ok_sym, _sc, total, start_line, selected, sym_info = _read_symbol_slice_sync(
                            ctx, resolved, sym_q, max_span=cap_span
                        )
                        if not ok_sym:
                            err_item = {"ok": False, "path": rel, **sym_info}
                            results.append(err_item)
                            continue
                        end_line = int(sym_info["end_line"])
                        matched_symbol = sym_info["symbol"]
                        sym_full_chars = int(sym_info.get("full_file_chars") or 0)
                    else:
                        start_line = max(1, int(it.get("start_line", 1)))
                        req_end = int(it.get("end_line", start_line + 119))
                        end_line = max(start_line, min(start_line + cap_span - 1, req_end))
                        st_size = resolved.stat().st_size
                        if st_size > ctx.max_read_file_bytes:
                            results.append({"ok": False, "path": rel, "error": f"File exceeds {ctx.max_read_file_bytes // (1024 * 1024)} MiB limit"})
                            continue
                        is_text, total, selected = _stream_read_file_slice(resolved, start_line, end_line)
                        if not is_text:
                            results.append({"ok": False, "path": rel, "error": "Binary file refused"})
                            continue
                    actual_end = min(end_line, total)
                    has_more = total > actual_end
                    remaining_lines -= len(selected)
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
                        sym_saved = max(0, sym_full_chars - len(item_res["content"]))
                        if sym_saved > 0:
                            item_res["symbol_saved_chars"] = sym_saved
                    results.append(item_res)
                except PermissionError as exc:
                    results.append({"ok": False, "path": raw_p, "error": ctx.redact(str(exc))})
                except FileNotFoundError as exc:
                    results.append({"ok": False, "path": raw_p, "error": ctx.redact(str(exc))})
                except Exception as exc:
                    results.append({"ok": False, "path": raw_p, "error": ctx.redact(str(exc))})
            return results

        results = await asyncio.to_thread(_process_batch)
        ok_cnt = sum(1 for r in results if r.get("ok"))
        audit_event(ctx, ip, "POST", "/v1/files/read_batch", 200, {"count": len(items), "requested": len(items), "succeeded": ok_cnt})
        return JSONResponse({"ok": True, "count": len(results), "succeeded": ok_cnt, "results": results})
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
        symbol_q = str(body.get("symbol") or "").strip()
        line_numbers = bool(body.get("line_numbers", False))
        resolved, rel = resolve_workspace_path(ctx, str(body.get("path", "")), must_exist=True, reject_links=True)
        if not resolved.is_file():
            return _error_json(ctx, 400, "Not a file")
        matched_symbol: dict[str, Any] | None = None
        sym_full_chars = 0
        if symbol_q:
            ok_sym, sym_sc, total, start_line, selected, sym_info = await asyncio.to_thread(
                _read_symbol_slice_sync, ctx, resolved, symbol_q, max_span=ctx.max_read_lines
            )
            if not ok_sym:
                return JSONResponse(sym_info, status_code=sym_sc)
            end_line = int(sym_info["end_line"])
            matched_symbol = sym_info["symbol"]
            sym_full_chars = int(sym_info.get("full_file_chars") or 0)
        else:
            start_line = max(1, int(body.get("start_line", 1)))
            end_line = max(start_line, min(start_line + ctx.max_read_lines - 1, int(body.get("end_line", start_line + 199))))
            st_size = resolved.stat().st_size
            if st_size > ctx.max_read_file_bytes:
                return _error_json(
                    ctx,
                    413,
                    f"File exceeds {ctx.max_read_file_bytes // (1024 * 1024)} MiB read limit ({st_size} bytes)",
                    hint="Use POST /v1/files/search or tool='rg' to inspect targeted lines in large files.",
                )
            is_text, total, selected = await asyncio.to_thread(_stream_read_file_slice, resolved, start_line, end_line)
            if not is_text:
                return _error_json(ctx, 400, "Binary file refused")
        actual_end = min(end_line, total)
        has_more = total > actual_end
        next_start = (actual_end + 1) if has_more else None
        formatted_lines = (
            [f"L{start_line + off}: {ln}" for off, ln in enumerate(selected)]
            if line_numbers
            else selected
        )
        content = ctx.redact("\n".join(formatted_lines))
        etag = hashlib.sha256(content.encode("utf-8")).hexdigest()[:16]
        known_etag = body.get("known_etag")
        audit_meta: dict[str, Any] = {"path": rel, "lines": f"{start_line}-{actual_end}"}
        if matched_symbol is not None:
            audit_meta["symbol"] = matched_symbol.get("name")
        audit_event(ctx, ip, "POST", "/v1/files/read", 200, audit_meta)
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
        if matched_symbol is not None:
            resp_payload["matched_symbol"] = matched_symbol
            sym_saved = max(0, sym_full_chars - len(content))
            if sym_saved > 0:
                resp_payload["symbol_saved_chars"] = sym_saved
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
        verify_spec, rollback_on_fail, compact_flag, max_v_chars = _prevalidate_patch_verify(
            ctx, body, effective_profile=eff_profile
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
        verify_spec, rollback_on_fail, compact_flag, max_v_chars = _prevalidate_patch_verify(
            ctx, body, effective_profile=eff_profile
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

        def _locked_single_patch() -> tuple[dict[str, Any], str | None, dict[Path, str], dict[str, Any]]:
            if not isinstance(edits, list) or not edits:
                raise _PatchPlanError(400, f"edits must be a non-empty list ({raw_path})")
            pre_res, _ = resolve_workspace_path(
                ctx, raw_path, for_write=True, must_exist=True, effective_profile=eff_profile
            )
            with ctx.acquire_path_locks([pre_res]):
                plan_local = _plan_single_file_patch(ctx, raw_path, edits, effective_profile=eff_profile)
                cp_local = _safe_create_checkpoint(
                    ctx,
                    "files_patch",
                    [(plan_local["resolved"], plan_local["rel"])],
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
        audit_event(ctx, ip, "POST", "/v1/files/patch", 200, {"path": plan["rel"], "edits": plan["edits_applied"]})
        base_payload: dict[str, Any] = {
            "ok": True,
            "path": plan["rel"],
            "edits_applied": plan["edits_applied"],
            "bytes": len(plan["out_bytes"]),
            "eol": plan["eol"],
            "encoding": plan["encoding"],
            "checkpoint_id": cp_id,
        }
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
        resolved, rel = resolve_workspace_path(
            ctx, str(body.get("path", "")), for_write=True, effective_profile=eff_profile
        )
        overwrite = bool(body.get("overwrite", False))
        out_bytes = content.encode("utf-8")
        if len(out_bytes) > ctx.max_file_write_bytes:
            return _error_json(
                ctx,
                413,
                f"Content exceeds {ctx.max_file_write_bytes // 1024} KiB write limit",
                hint=f"For edits to existing files up to {ctx.max_file_patch_bytes // (1024 * 1024)} MiB, use POST /v1/files/patch instead of full-file overwrite.",
            )

        def _locked_write() -> tuple[str | None, int | None, str, dict[str, Any]]:
            with ctx.acquire_path_locks([resolved]):
                if resolved.exists() and resolved.is_dir():
                    return None, 400, "Cannot overwrite a directory", {}
                if resolved.exists() and not overwrite:
                    return None, 409, "File already exists (pass overwrite:true)", {}
                cp_local = _safe_create_checkpoint(
                    ctx, "files_write", [(resolved, rel)], effective_profile=eff_profile
                )
                _atomic_write_bytes(resolved, out_bytes)
            advisories_local = _collect_write_advisories(ctx, [rel], [resolved], caller)
            return cp_local, None, "", advisories_local

        cp_id, err_status, err_msg, advisories = await asyncio.to_thread(_locked_write)
        if err_status is not None:
            return _error_json(ctx, err_status, err_msg)
        audit_event(ctx, ip, "POST", "/v1/files/write", 200, {"path": rel, "bytes": len(out_bytes)})
        await asyncio.to_thread(
            _record_auto_activity,
            ctx,
            caller,
            "write",
            rel_paths=[rel],
            summary=f"wrote {rel} ({len(out_bytes)}B)",
            ok=True,
            checkpoint_id=str(cp_id or ""),
        )
        resp_payload: dict[str, Any] = {"ok": True, "path": rel, "bytes": len(out_bytes), "checkpoint_id": cp_id}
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
        resolved, rel = resolve_workspace_path(ctx, str(body.get("path", "")), must_exist=True, reject_links=True)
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
        force_ocr = bool(body.get("ocr", False))
        vcfg = ctx.runtime.get_vision_config()
        v_provider = str(vcfg.get("provider") or "off")
        v_auto = bool(vcfg.get("auto", True))
        should_run_vision = force_ocr or (
            v_provider != "off"
            and (
                describe_opt is True
                or (describe_opt is None and (v_auto or bool(question)))
            )
        )
        if should_run_vision:
            v_res = await asyncio.to_thread(
                vision_bridge.analyze_image_fallback,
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
        src_res, src_rel, src_base_root, _ = resolve_workspace_path_with_root(
            ctx, src_raw, for_write=True, must_exist=True, reject_links=True, effective_profile=eff_profile
        )
        dst_res, dst_rel, _, _ = resolve_workspace_path_with_root(
            ctx, dst_raw, for_write=True, must_exist=False, reject_links=True, effective_profile=eff_profile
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
                    _validate_recursive_delete_subtree(ctx, src_res, src_base_root)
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
        await asyncio.to_thread(
            _record_auto_activity,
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
        resolved, rel, base_root, _ = resolve_workspace_path_with_root(
            ctx, raw_path, for_write=True, must_exist=True, reject_links=True, effective_profile=eff_profile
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
                        _validate_recursive_delete_subtree(ctx, resolved, base_root)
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
        await asyncio.to_thread(
            _record_auto_activity,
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
        await asyncio.to_thread(
            _record_auto_activity,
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
