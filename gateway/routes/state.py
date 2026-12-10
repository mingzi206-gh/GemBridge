#!/usr/bin/env python3
"""Health, spec, memory, and collaboration board REST handlers."""

from __future__ import annotations

import asyncio
import sys
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse

from .. import config as cfg
from .. import mcp_server
from .. import office_ops
from ..context import GatewayContext
from ..exec_policy import (
    NPM_BUN_ALLOWED_SCRIPTS,
    _active_git_allowed_subcommands,
)
from ..file_ops import (
    _get_shell_dialect,
    _spec_collect_git,
    _spec_collect_hub,
    _spec_collect_ports,
    _spec_collect_runtime,
    _spec_collect_tree,
)
from ..security import (
    BodyTooLargeError,
    _check_auth_async,
    _client_ip,
    _error_json,
    _read_json_body,
    audit_event,
    get_caller_identity,
    resolve_effective_profile,
)
from ._common import (
    _call_find_rg_exec,
    _call_list_extra_allowed_tools,
    _parse_bool_flag,
    require_write_access,
)


def _check_builtin_memory_enabled(ctx: GatewayContext) -> JSONResponse | None:
    if not ctx.runtime.is_builtin_memory_enabled():
        return _error_json(
            ctx,
            403,
            "Built-in memory is disabled (TASK_GATEWAY_BUILTIN_MEMORY=0)",
            hint="Enable Built-in Memory in /ui -> Memory & Board or set TASK_GATEWAY_BUILTIN_MEMORY=1 in gateway.env.",
        )
    return None


async def handle_health(ctx: GatewayContext, request: Request) -> JSONResponse:
    auth = request.headers.get("authorization", "").strip()
    setup_req = ctx.runtime.is_setup_required()
    if not auth:
        payload: dict[str, Any] = {"ok": True, "service": "task-gateway", "authenticated": False}
        if setup_req:
            payload["setup_required"] = True
        return JSONResponse(payload)
    if setup_req:
        return JSONResponse({"ok": True, "service": "task-gateway", "authenticated": False, "setup_required": True})
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    return JSONResponse({"ok": True, "service": "task-gateway", "authenticated": True})


async def handle_spec(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    snap = ctx.runtime.snapshot()
    eff_profile = resolve_effective_profile(ctx, request)
    eff_ro = eff_profile == "readonly"
    eff_shell = (eff_profile == "power") and bool(snap["allow_shell"])
    eff_desktop = bool(snap.get("allow_desktop_handoff", False)) and not eff_ro
    eff_clip_read = bool(snap.get("allow_clipboard_read", False)) and eff_desktop
    eff_builtin_memory = bool(snap.get("builtin_memory_enabled", True))
    eff_disabled_toolsets = tuple(snap.get("disabled_toolsets") or ())
    active_search_engine = "python" if (ctx.search_engine_pref == "python" or not _call_find_rg_exec(ctx)) else "rg"
    endpoints: dict[str, str] = {
        "GET /health": "Minimal liveness check (unauthenticated when Authorization header is omitted; audited & throttled when present)",
        "GET /v1/spec": "Authenticated API specification & limits (optional ?include=tree,git,runtime,ports,hub,memory&project=...)",
        "GET /v1/files/list": "Query params: path (default '.' or '@mount/...'), depth (1..4)",
        "POST /v1/files/glob": "JSON: {pattern, path='.', max_results=200} -> fast recursive filename/path glob",
        "POST /v1/files/search": "JSON: {pattern, path='.', glob='', max_results=50, output_mode='content', context_lines=0, case_sensitive=true}",
        "POST /v1/files/search_batch": "JSON: {queries:[{type:'search'|'glob'|'outline', ...}], max_total_chars=60000} -> 1..8 concurrent queries in 1 roundtrip",
        "POST /v1/files/outline": "JSON: {path, max_symbols=200} -> zero-dep AST/regex code symbol & heading outline",
        "POST /v1/files/read": f"JSON: {{path, start_line=1, end_line=200, line_numbers=false}} -> returns has_more & next_start_line (up to {ctx.max_read_lines} lines)",
        "POST /v1/files/read_batch": f"JSON: {{items:[{{path, start_line=1, end_line=120, line_numbers?}}], line_numbers=false}} -> read up to 10 slices / {ctx.max_batch_read_total_lines} total lines",
        "POST /v1/files/read_image": "JSON: {path} -> read PNG/JPEG/WebP/GIF inside workspace (<=4 MiB, magic-byte verified)",
        "POST /v1/net/local_http": "JSON: {port, path='/', method='GET', headers={}, body=null, timeout_sec=5} -> loopback-only local dev server probe (SSRF-proof)",
        "POST /v1/exec": "Sync allowlisted tool (<=30s): {tool, args:[], cwd='.', timeout_sec=20}",
        "GET /jobs": "List recent jobs (?limit=20)",
        "GET /jobs/{job_id}": "Poll live streaming async job status & redacted output (?wait_sec=0..25&stdout_offset=N&stderr_offset=N&tail_chars=N)",
        "GET /v1/checkpoints": "List recent pre-mutation rollback snapshots (?limit=30)",
        "GET /v1/checkpoints/{cp_id}/diff": "Unified redacted diff for a snapshot vs current disk state",
        "GET /v1/collab/posts": "Read multi-agent collab board posts, threads, or blocker inbox (?scope=&thread_id=&kind=&since_seq=&limit=&threads_only=&blockers_only=&include_resolved=)",
        "GET /v1/collab/resume": "Resume bundle: latest handoff, directives, recent posts, active leases, checkpoints & pinned rules (?scope=&thread_id=)",
        "GET /v1/collab/leases": "List active advisory file leases",
    }
    if eff_builtin_memory:
        endpoints.update(
            {
                "GET /v1/memory": "Search persistent memories or fetch stats (?q=&scope=&kind=&tag=&author=&pinned=&since_seq=&status=&limit=&include_content=&stats=)",
                "POST /v1/memory/get": "Fetch full content for specific memory IDs: {ids:[...], max_total_chars=16000}",
                "GET /v1/memory/export": "Export memories as Markdown (?scope=&include_archived=)",
            }
        )
    if not eff_ro:
        endpoints.update(
            {
                "POST /v1/files/patch": "JSON: {path, edits:[...]} or {files:[{path, edits:[...]}]} (up to 4 MiB; preserves CRLF/BOM/encoding; auto-checkpoint)",
                "POST /v1/files/patch_multi": "JSON: {files:[{path, edits:[...]}]} -> atomic multi-file patch with rollback (validates all before writing any; auto-checkpoint)",
                "POST /v1/files/write": "JSON: {path, content, overwrite=false} (up to 2 MiB default; auto-checkpoint)",
                "POST /v1/files/move": "JSON: {src, dst, overwrite=false} -> rename/move inside workspace (auto-checkpoint)",
                "POST /v1/files/delete": "JSON: {path, allow_empty_dir=false, recursive=false} -> delete file, empty dir, or safe subtree (auto-checkpoint)",
                "POST /v1/checkpoints/{cp_id}/restore": "Atomically roll back files captured in a checkpoint",
                "POST /jobs": "Async allowlisted job (<=600s, wait_sec 0..25 event-driven): {tool, args:[], cwd='.', timeout_sec=300, wait_sec=0}",
                "POST /jobs/{job_id}/cancel": "Terminate running async job",
                "POST /v1/collab/posts": "Post a handoff/finding/question/claim/done/blocked update to the collab board (optional structured gate for blocked/done: {structured:{...}, require_structured=false})",
                "POST /v1/collab/leases": "Claim advisory file leases: {paths:[...], ttl_sec=600, thread_id='', worktree_path='', note='', takeover=false}",
                "POST /v1/collab/leases/release": "Release your advisory file leases: {lease_id?, paths?, all_mine?}",
            }
        )
        if eff_builtin_memory:
            endpoints["POST /v1/memory"] = "Save or update a persistent memory entry (secrets blocked; server-stamped author & trust_tier='agent')"
            endpoints["DELETE /v1/memory/{mem_id}"] = "Archive or hard-delete an agent memory (?hard=0|1; human/pinned entries protected)"
    allowed_tools = (
        ["git", "rg", "session_sync", "wt"]
        if eff_ro
        else [
            "git", "rg", "pytest", "python_check", "npm_test", "bun_test",
            "go_test", "cargo_check", "session_sync", "wt",
        ]
    )
    for extra_t in _call_list_extra_allowed_tools(ctx, eff_ro, eff_shell):
        if extra_t not in allowed_tools:
            allowed_tools.append(extra_t)
    try:
        mcp_tool_names = mcp_server.list_effective_tool_names(
            allow_shell=eff_shell,
            read_only=eff_ro,
            allow_desktop_handoff=eff_desktop,
            builtin_memory=eff_builtin_memory,
            disabled_toolsets=eff_disabled_toolsets,
        )
    except TypeError:
        mcp_tool_names = mcp_server.list_effective_tool_names(allow_shell=eff_shell, read_only=eff_ro)
    bridged_names = [t["name"] for t in ctx.mcp_hub.list_exposed_tools(read_only=eff_ro)]
    if eff_shell:
        endpoints["POST /v1/shell"] = "Sync workspace-jailed shell command (<=30s; pure sleep rejected): {command, cwd='.', timeout_sec=20, compact=false, max_compact_chars=4000}"
        endpoints["POST /v1/procs/start"] = "Start persistent dev server / interactive process: {command, cwd='.', label='', ready_pattern='', wait_port=0, wait_timeout_sec=0}"
        endpoints["POST /v1/procs/read"] = "Read incremental output by monotonic cursor: {proc_id, cursor=0, max_chars=16000, wait_sec=0..25, wait_pattern=''}"
        endpoints["POST /v1/procs/write"] = "Write stdin or send Ctrl+C to a persistent process: {proc_id, input='', send_ctrl_c=false, wait_sec=0..15, wait_pattern=''}"
        endpoints["GET /v1/procs/list"] = "List running and recent persistent processes"
        endpoints["POST /v1/procs/stop"] = "Stop a persistent process tree: {proc_id}"
        allowed_tools.append("shell")
    if eff_desktop:
        endpoints["POST /v1/desktop/handoff"] = "Opt-in local desktop handoff: {action:'open_url'|'open_file'|'notify'|'clipboard_write'|'clipboard_read', ...}"
    if office_ops.has_office_read_support():
        endpoints["POST /v1/office/read"] = f"Read Office/PDF document (.xlsx, .docx, .pdf; <=20 MiB, redacted): {{path, sheet?, cell_range?, start_page?, end_page?, max_chars={ctx.max_output_chars}}}"
    if not eff_ro and office_ops.has_office_write_support():
        endpoints["POST /v1/office/write"] = "Create or edit Office document (.xlsx, .docx; <=10 MiB, atomic + binary checkpoint): {path, create_if_missing=false, ...}"

    caller_mode = (request.query_params.get("caller") or "").strip().lower()
    spec_payload: dict[str, Any] = {
        "ok": True,
        "version": mcp_server.MCP_SERVER_VERSION,
        "os": sys.platform,
        "shell_dialect": _get_shell_dialect(ctx),
        "security_profile": eff_profile,
        "workspace_root": str(snap["workspace_root"]),
        "extra_roots": {m["alias"]: str(m["path"]) for m in snap["extra_mounts"]},
        "extra_mounts": [{"alias": m["alias"], "path": str(m["path"]), "mode": m["mode"]} for m in snap["extra_mounts"]],
        "search_engine": active_search_engine,
        "read_only": eff_ro,
        "writes_paused": ctx.is_writes_paused(),
        "allow_shell": eff_shell,
        "allow_desktop_handoff": eff_desktop,
        "desktop_handoff_enabled": eff_desktop,
        "allow_clipboard_read": eff_clip_read,
        "builtin_memory_enabled": eff_builtin_memory,
        "mcp_endpoint": "/mcp",
        "mcp_ro_endpoint": "/mcp/ro",
        "mcp_endpoints": ["/mcp", "/mcp/ro"],
        "oauth_metadata": "/.well-known/oauth-protected-resource",
        "oauth_ro_metadata": "/.well-known/oauth-protected-resource/mcp/ro",
        "mcp_tools": mcp_tool_names + bridged_names,
        "allowed_tools": allowed_tools,
        "git_allowed_subcommands": sorted(_active_git_allowed_subcommands(ctx, effective_profile=eff_profile)),
        "npm_bun_allowed_scripts": sorted(NPM_BUN_ALLOWED_SCRIPTS),
        "limits": {
            "max_request_body_bytes": ctx.max_request_body_bytes,
            "max_read_lines": ctx.max_read_lines,
            "max_batch_read_items": ctx.max_batch_read_items,
            "max_batch_read_total_lines": ctx.max_batch_read_total_lines,
            "max_read_file_bytes": ctx.max_read_file_bytes,
            "max_image_read_bytes": ctx.max_image_read_bytes,
            "max_file_write_bytes": ctx.max_file_write_bytes,
            "max_file_patch_bytes": ctx.max_file_patch_bytes,
            "max_multi_patch_files": ctx.max_multi_patch_files,
            "max_output_chars": ctx.max_output_chars,
            "max_sync_timeout": ctx.max_sync_timeout,
            "max_job_timeout": ctx.max_job_timeout,
            "max_wait_sec": 25,
            "max_concurrent_sync": ctx.max_concurrent_sync,
            "max_concurrent_jobs": ctx.max_concurrent_jobs,
            "max_queued_jobs": ctx.max_queued_jobs,
        },
    }
    if caller_mode != "mcp":
        spec_payload["endpoints"] = endpoints

    include_raw = (request.query_params.get("include") or "").strip()
    if include_raw:
        requested = [s.strip().lower() for s in include_raw.split(",") if s.strip()]
        valid_sections = ("tree", "git", "runtime", "ports", "hub", "memory")
        wanted = [s for s in dict.fromkeys(requested) if s in valid_sections]
        ws = snap["workspace_root"]
        project_raw = (request.query_params.get("project") or "").strip()
        if project_raw:
            eff_project = project_raw
        elif not cfg.is_broad_root_dir(ws):
            eff_project = ws.name
        else:
            eff_project = ""
        try:
            tree_max = max(10, min(120, int(request.query_params.get("tree_max_entries", "60"))))
        except ValueError:
            tree_max = 60

        async def _run_section(sec_name: str) -> tuple[str, dict[str, Any]]:
            try:
                if sec_name == "tree":
                    data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_tree, ctx, ws, tree_max, 1.5), timeout=2.5)
                elif sec_name == "git":
                    data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_git, ctx, ws, 1.5), timeout=2.5)
                elif sec_name == "runtime":
                    data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_runtime, ctx, eff_shell), timeout=2.5)
                elif sec_name == "ports":
                    data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_ports, ctx, eff_shell), timeout=2.5)
                elif sec_name == "hub":
                    data = await asyncio.wait_for(asyncio.to_thread(_spec_collect_hub, ctx), timeout=2.5)
                elif sec_name == "memory":
                    def _collect_memory_sec() -> dict[str, Any]:
                        collab_sum = ctx.collab.get_spec_summary(project=eff_project, max_tokens=150)
                        if ctx.runtime.is_builtin_memory_enabled():
                            digest = ctx.memory.get_spec_digest(project=eff_project, max_tokens=400)
                            return {**digest, "collab": collab_sum}
                        return {"ok": True, "enabled": False, "collab": collab_sum}

                    data = await asyncio.wait_for(asyncio.to_thread(_collect_memory_sec), timeout=2.5)
                else:
                    return sec_name, {"ok": False, "error": f"Unknown section: {sec_name}"}
                return sec_name, data
            except asyncio.TimeoutError:
                return sec_name, {"ok": False, "timed_out": True, "error": f"Section '{sec_name}' timed out (>2.5s)"}
            except Exception as exc:
                return sec_name, {"ok": False, "error": ctx.redact(str(exc))}

        if wanted:
            task_map = {s: asyncio.create_task(_run_section(s)) for s in wanted}
            done_tasks, pending_tasks = await asyncio.wait(task_map.values(), timeout=3.0)
            for t in pending_tasks:
                t.cancel()
            if pending_tasks:
                await asyncio.gather(*pending_tasks, return_exceptions=True)
            for sec_name, task in task_map.items():
                if task in done_tasks and not task.cancelled():
                    try:
                        _, sec_data = task.result()
                        spec_payload[sec_name] = sec_data
                    except Exception as exc:
                        spec_payload[sec_name] = {"ok": False, "error": ctx.redact(str(exc))}
                else:
                    spec_payload[sec_name] = {
                        "ok": False,
                        "timed_out": True,
                        "error": f"Section '{sec_name}' timed out (>3.0s budget)",
                    }

    if "memory" not in spec_payload:
        try:
            ws = snap["workspace_root"]
            project_raw_ah = (request.query_params.get("project") or "").strip()
            if project_raw_ah:
                eff_proj_ah = project_raw_ah
            elif not cfg.is_broad_root_dir(ws):
                eff_proj_ah = ws.name
            else:
                eff_proj_ah = ""

            def _collect_auto_handoff() -> dict[str, Any] | None:
                beacon = ctx.collab.get_hot_handoff_beacon(max_age_hours=24.0)
                if not beacon:
                    return None
                collab_s = ctx.collab.get_spec_summary(project=eff_proj_ah, max_tokens=150)
                pinned_s: list[dict[str, Any]] = []
                if ctx.runtime.is_builtin_memory_enabled():
                    mem_d = ctx.memory.get_spec_digest(project=eff_proj_ah, max_tokens=180)
                    pinned_s = list(mem_d.get("pinned_rules") or [])[:4]
                return {
                    "beacon": beacon,
                    "pinned_rules": pinned_s,
                    "recent_handoffs": collab_s.get("items") or [],
                    "recent_activity": collab_s.get("recent_activity") or [],
                    "active_leases_count": collab_s.get("active_leases_count", 0),
                    "trust_note": collab_s.get("trust_note", ""),
                    "hint": "Call collab_board(action='resume') for full handoff details and checkpoints.",
                }

            auto_h = await asyncio.to_thread(_collect_auto_handoff)
            if auto_h is not None:
                spec_payload["auto_handoff"] = auto_h
        except Exception:
            pass

    return JSONResponse(spec_payload)


async def handle_memory_list(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    bm_err = _check_builtin_memory_enabled(ctx)
    if bm_err is not None:
        return bm_err
    qp = request.query_params
    try:
        if _parse_bool_flag(qp.get("stats"), False):
            st = await asyncio.to_thread(ctx.memory.stats)
            return JSONResponse({"ok": True, **st})
        q = (qp.get("q") or "").strip()
        scope = (qp.get("scope") or "").strip()
        kind = (qp.get("kind") or "").strip()
        tag = (qp.get("tag") or "").strip()
        author = (qp.get("author") or "").strip()
        pinned_only = _parse_bool_flag(qp.get("pinned"), False)
        since_seq = int(qp.get("since_seq") or 0)
        status = (qp.get("status") or "active").strip() or "active"
        limit = int(qp.get("limit") or 20)
        include_content = _parse_bool_flag(qp.get("include_content"), False)
        res = await asyncio.to_thread(
            ctx.memory.search_memories,
            query=q,
            scope=scope,
            kind=kind,
            tag=tag,
            author=author,
            pinned_only=pinned_only,
            since_seq=since_seq,
            status=status,
            limit=limit,
            include_content=include_content,
        )
        return JSONResponse({"ok": True, **res})
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


async def handle_memory_get(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    bm_err = _check_builtin_memory_enabled(ctx)
    if bm_err is not None:
        return bm_err
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        raw_ids = body.get("ids")
        if isinstance(raw_ids, str) and raw_ids.strip():
            ids = [raw_ids.strip()]
        elif isinstance(raw_ids, list):
            ids = [str(x).strip() for x in raw_ids if str(x).strip()]
        else:
            return _error_json(ctx, 400, "'ids' must be a non-empty list of memory IDs")
        if not ids:
            return _error_json(ctx, 400, "'ids' must be a non-empty list of memory IDs")
        max_total_chars = int(body.get("max_total_chars", 16000) or 16000)
        res = await asyncio.to_thread(ctx.memory.get_memories, ids, max_total_chars=max_total_chars)
        return JSONResponse({"ok": True, **res})
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e))
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


async def handle_memory_save(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    bm_err = _check_builtin_memory_enabled(ctx)
    if bm_err is not None:
        return bm_err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/memory")
    if w_err is not None:
        return w_err
    caller = get_caller_identity(request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        title = body.get("title")
        content = body.get("content")
        if not isinstance(title, str) or not isinstance(content, str):
            return _error_json(ctx, 400, "'title' and 'content' must be strings")
        summary = body.get("summary")
        if summary is not None and not isinstance(summary, str):
            return _error_json(ctx, 400, "'summary' must be a string")
        scope = str(body.get("scope") or "global")
        kind = str(body.get("kind") or "fact")
        tags = body.get("tags")
        mem_id_raw = body.get("id") if body.get("id") is not None else body.get("mem_id")
        mem_id = str(mem_id_raw).strip() if isinstance(mem_id_raw, str) and mem_id_raw.strip() else None
        sup_raw = body.get("supersede_id")
        supersede_id = str(sup_raw).strip() if isinstance(sup_raw, str) and sup_raw.strip() else None
        ttl_raw = body.get("ttl_hours")
        ttl_hours = float(ttl_raw) if ttl_raw is not None else None
        pinned_arg = bool(body["pinned"]) if "pinned" in body and body["pinned"] is not None else None
        res = await asyncio.to_thread(
            ctx.memory.save_memory,
            title=title,
            content=content,
            summary=summary,
            scope=scope,
            kind=kind,
            tags=tags,
            author=caller.author,
            principal_id=caller.principal_id,
            trust_tier=caller.trust,
            pinned=pinned_arg,
            mem_id=mem_id,
            supersede_id=supersede_id,
            ttl_hours=ttl_hours,
        )
        audit_event(
            ctx,
            ip,
            "POST",
            "/v1/memory",
            200,
            {"action": res.get("action"), "id": res.get("id"), "scope": scope, "author": caller.author},
        )
        return JSONResponse({"ok": True, **res})
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e))
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/memory", 403, {"error": str(e), "author": caller.author})
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except (ValueError, TypeError) as e:
        return _error_json(ctx, 400, str(e))


async def handle_memory_delete(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    bm_err = _check_builtin_memory_enabled(ctx)
    if bm_err is not None:
        return bm_err
    ip = _client_ip(ctx, request)
    mem_id = (request.path_params.get("mem_id") or "").strip()
    w_err = require_write_access(ctx, request, endpoint=f"/v1/memory/{mem_id}")
    if w_err is not None:
        return w_err
    caller = get_caller_identity(request)
    try:
        hard = _parse_bool_flag(request.query_params.get("hard"), False)
        res = await asyncio.to_thread(
            ctx.memory.delete_memory,
            mem_id,
            hard=hard,
            trust_tier=caller.trust,
        )
        if not res.get("ok") and res.get("reason") == "not_found":
            return JSONResponse(
                {"ok": False, "deleted": False, "id": mem_id, "reason": "not_found", "error": f"Memory not found: {mem_id}"},
                status_code=404,
            )
        audit_event(
            ctx,
            ip,
            "DELETE",
            f"/v1/memory/{mem_id}",
            200,
            {"id": mem_id, "hard": hard, "author": caller.author},
        )
        return JSONResponse(res)
    except PermissionError as e:
        audit_event(ctx, ip, "DELETE", f"/v1/memory/{mem_id}", 403, {"error": str(e), "author": caller.author})
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


async def handle_memory_export(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    bm_err = _check_builtin_memory_enabled(ctx)
    if bm_err is not None:
        return bm_err
    qp = request.query_params
    try:
        scope = (qp.get("scope") or "").strip()
        include_archived = _parse_bool_flag(qp.get("include_archived"), False)
        md = await asyncio.to_thread(
            ctx.memory.export_markdown,
            scope=scope,
            include_archived=include_archived,
        )
        return JSONResponse({"ok": True, "scope": scope, "markdown": md})
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


async def handle_collab_posts_list(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    qp = request.query_params
    try:
        scope = (qp.get("scope") or "").strip()
        thread_id = (qp.get("thread_id") or "").strip()
        kind = (qp.get("kind") or "").strip()
        since_seq = int(qp.get("since_seq") or 0)
        limit = int(qp.get("limit") or 30)
        threads_only = _parse_bool_flag(qp.get("threads_only"), False)
        if _parse_bool_flag(qp.get("blockers_only"), False):
            include_resolved = _parse_bool_flag(qp.get("include_resolved"), False)
            res = await asyncio.to_thread(
                ctx.collab.blocker_inbox,
                scope=scope,
                limit=limit,
                include_resolved=include_resolved,
            )
            return JSONResponse({"ok": True, **res})
        if threads_only:
            res = await asyncio.to_thread(ctx.collab.list_threads, scope=scope, limit=limit)
            return JSONResponse({"ok": True, **res})
        res = await asyncio.to_thread(
            ctx.collab.read_posts,
            scope=scope,
            thread_id=thread_id,
            kind=kind,
            since_seq=since_seq,
            limit=limit,
        )
        return JSONResponse({"ok": True, **res})
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


async def handle_collab_posts_create(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/collab/posts")
    if w_err is not None:
        return w_err
    caller = get_caller_identity(request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        post_body = body.get("body")
        if not isinstance(post_body, str) or not post_body.strip():
            return _error_json(ctx, 400, "'body' must be a non-empty string")
        scope = str(body.get("scope") or "global")
        thread_id = str(body.get("thread_id") or "default")
        kind = str(body.get("kind") or "finding")
        to_author = str(body.get("to_author") or "")
        refs = body.get("refs")
        if refs is not None and not isinstance(refs, list):
            return _error_json(ctx, 400, "'refs' must be a list of strings")
        worktree_path = str(body.get("worktree_path") or "")
        branch = str(body.get("branch") or "")
        ttl_raw = body.get("ttl_hours")
        ttl_hours = float(ttl_raw) if ttl_raw is not None else None
        structured = body.get("structured")
        if structured is not None and not isinstance(structured, dict):
            return _error_json(ctx, 400, "'structured' must be an object of string fields")
        require_structured = _parse_bool_flag(body.get("require_structured"), False)
        res = await asyncio.to_thread(
            ctx.collab.post_message,
            body=post_body,
            scope=scope,
            thread_id=thread_id,
            kind=kind,
            author=caller.author,
            principal_id=caller.principal_id,
            trust_tier=caller.trust,
            to_author=to_author,
            refs=refs,
            worktree_path=worktree_path,
            branch=branch,
            ttl_hours=ttl_hours,
            structured=structured,
            require_structured=require_structured,
        )
        audit_event(
            ctx,
            ip,
            "POST",
            "/v1/collab/posts",
            200,
            {"seq": res.get("seq"), "thread_id": thread_id, "kind": kind, "author": caller.author},
        )
        return JSONResponse(res)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e))
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/collab/posts", 403, {"error": str(e), "author": caller.author})
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except (ValueError, TypeError) as e:
        return _error_json(ctx, 400, str(e))


async def handle_collab_resume(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    qp = request.query_params
    scope = (qp.get("scope") or "").strip()
    thread_id = (qp.get("thread_id") or "").strip()
    try:
        def _collect_resume() -> dict[str, Any]:
            bundle = ctx.collab.get_resume_bundle(scope=scope, thread_id=thread_id)
            ws = ctx.runtime.get_workspace_root()
            is_broad_ws = cfg.is_broad_root_dir(ws)
            proj = ""
            if scope.startswith("project:"):
                proj = scope[len("project:"):]
            elif scope and scope != "global":
                proj = scope
            elif not is_broad_ws:
                proj = ws.name
            if proj and is_broad_ws:
                proj_low = proj.strip().lower()
                raw_cps = ctx.checkpoints.list_checkpoints(limit=30)
                recent_cps: list[dict[str, Any]] = []
                for cp in raw_cps:
                    cp_paths = cp.get("files") or cp.get("paths") or []
                    matched_proj = False
                    for cp_p in cp_paths:
                        p_str = str(cp_p.get("path") if isinstance(cp_p, dict) else cp_p or "").replace("\\", "/").lower()
                        segs = [s.lstrip("@") for s in p_str.strip("/").split("/") if s]
                        if proj_low in segs:
                            matched_proj = True
                            break
                    if matched_proj:
                        recent_cps.append(cp)
                        if len(recent_cps) >= 5:
                            break
            else:
                recent_cps = ctx.checkpoints.list_checkpoints(limit=5)
            pinned_rules: list[dict[str, Any]] = []
            if ctx.runtime.is_builtin_memory_enabled():
                mem_dig = ctx.memory.get_spec_digest(project=proj, max_tokens=250)
                pinned_rules = list(mem_dig.get("pinned_rules") or [])
            return {
                "ok": True,
                **bundle,
                "recent_checkpoints": recent_cps,
                "pinned_rules": pinned_rules,
            }

        res = await asyncio.to_thread(_collect_resume)
        return JSONResponse(res)
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


async def handle_collab_leases_list(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    try:
        include_expired = _parse_bool_flag(request.query_params.get("include_expired"), False)
        res = await asyncio.to_thread(ctx.collab.list_leases, include_expired=include_expired)
        return JSONResponse({"ok": True, **res})
    except ValueError as e:
        return _error_json(ctx, 400, str(e))


async def handle_collab_leases_claim(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/collab/leases")
    if w_err is not None:
        return w_err
    caller = get_caller_identity(request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        paths = body.get("paths")
        if isinstance(paths, str):
            paths = [paths]
        if not isinstance(paths, list) or not paths:
            return _error_json(ctx, 400, "'paths' must be a non-empty list of workspace paths")
        ttl_sec = int(body.get("ttl_sec", 600) or 600)
        thread_id = str(body.get("thread_id") or "")
        worktree_path = str(body.get("worktree_path") or "")
        note = str(body.get("note") or "")
        takeover = _parse_bool_flag(body.get("takeover"), False)
        res = await asyncio.to_thread(
            ctx.collab.claim_lease,
            paths=paths,
            owner_principal=caller.principal_id,
            owner_author=caller.author,
            ttl_sec=ttl_sec,
            thread_id=thread_id,
            worktree_path=worktree_path,
            note=note,
            takeover=takeover,
        )
        audit_event(
            ctx,
            ip,
            "POST",
            "/v1/collab/leases",
            200,
            {"count": len(res.get("claimed") or []), "conflicts": len(res.get("conflicts") or []), "author": caller.author},
        )
        return JSONResponse(res)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e))
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except (ValueError, TypeError) as e:
        return _error_json(ctx, 400, str(e))


async def handle_collab_leases_release(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/collab/leases/release")
    if w_err is not None:
        return w_err
    caller = get_caller_identity(request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        lease_id = str(body.get("lease_id") or "").strip()
        paths = body.get("paths")
        all_mine = _parse_bool_flag(body.get("all_mine"), False)
        res = await asyncio.to_thread(
            ctx.collab.release_lease,
            owner_principal=caller.principal_id,
            lease_id=lease_id,
            paths=paths,
            all_mine=all_mine,
            force_human=False,
        )
        audit_event(
            ctx,
            ip,
            "POST",
            "/v1/collab/leases/release",
            200,
            {"released_count": res.get("released_count", 0), "author": caller.author},
        )
        return JSONResponse(res)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e))
    except PermissionError as e:
        return _error_json(ctx, 403, str(e))
    except (KeyError, FileNotFoundError) as e:
        return _error_json(ctx, 404, str(e))
    except (ValueError, TypeError) as e:
        return _error_json(ctx, 400, str(e))
