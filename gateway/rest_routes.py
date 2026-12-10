#!/usr/bin/env python3
"""
REST route factory (`build_rest_routes(ctx)`) for Task-Gateway.

Builds all `/health`, `/v1/*`, and `/jobs*` Starlette Routes bound to a specific
`GatewayContext`, plus the handler dispatch dictionary consumed by `mcp_server`.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Sequence
import errno
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from typing import Any
import urllib.error
import urllib.request

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from . import code_tools
from . import config as cfg
from . import desktop_bridge
from . import mcp_server
from . import memory_store
from . import office_ops
from . import vision_bridge
from .context import PY_SEARCH_SKIP_DIRS, GatewayContext
from .exec_policy import (
    NPM_BUN_ALLOWED_SCRIPTS,
    _active_git_allowed_subcommands,
    _build_allowlisted_argv,
    _build_shell_argv,
    _decode_bytes,
    _find_rg_exec,
    _format_proc_output,
    _is_pure_sleep_command,
    _is_tool_call_readonly,
    _run_sync_proc,
    _safe_subprocess_env,
    _timeout_partial_json,
    filter_rg_sensitive_output,
    extract_wt_merge_repo_from_argv,
    get_repo_merge_lock,
)
from .file_ops import (
    _PatchPlanError,
    _atomic_write_bytes,
    _checkpoint_target_paths,
    _collect_write_advisories,
    _detect_image_mime,
    _parse_image_dimensions,
    _execute_multi_file_patch,
    _execute_single_search,
    _get_shell_dialect,
    _plan_single_file_patch,
    _read_bounded_image,
    _safe_create_checkpoint,
    _spec_collect_git,
    _spec_collect_hub,
    _spec_collect_ports,
    _spec_collect_runtime,
    _spec_collect_tree,
    _stream_read_file_slice,
    _validate_recursive_delete_subtree,
    list_workspace_tree_bfs,
)
from .jobs_store import (
    _cancel_job_by_id,
    _db_exec,
    _get_active_wait_targets,
    _get_or_create_job_event,
    _prune_old_jobs,
    _run_job_worker,
    _wait_for_job_done,
)
from .verify_and_compact import (
    MAX_COMPACT_OUTPUT_CHARS,
    compact_command_output,
    run_inline_verify,
    validate_verify_spec,
)
from .security import (
    BodyTooLargeError,
    GatewayPermissionError,
    _check_auth_async,
    _check_write_allowed,
    _client_ip,
    _error_json,
    _format_display_rel,
    _get_mount_mode,
    _is_link_or_junction,
    _is_os_protected_system_path,
    _is_sensitive_path,
    _read_json_body,
    _sanitize_args_for_audit,
    audit_event,
    authorize_node_response,
    get_auth_principal,
    get_caller_identity,
    resolve_workspace_path,
    resolve_workspace_path_with_root,
)


class _NoRedirectLocal(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _list_extra_allowed_tools(ctx: GatewayContext, eff_ro: bool, eff_shell: bool) -> list[str]:
    """Extension hook for adapters adding custom allowlisted tools to /v1/spec."""
    _ = (ctx, eff_ro, eff_shell)
    return []


def build_rest_routes(ctx: GatewayContext) -> tuple[list[Route], dict[str, Any]]:
    """Return `(routes, mcp_handlers)` bound strictly to `ctx`."""

    async def handle_health(request: Request) -> JSONResponse:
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

    async def handle_spec(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        snap = ctx.runtime.snapshot()
        eff_ro = bool(snap["read_only"])
        eff_shell = bool(snap["allow_shell"]) and not eff_ro
        eff_desktop = bool(snap.get("allow_desktop_handoff", False)) and not eff_ro
        eff_clip_read = bool(snap.get("allow_clipboard_read", False)) and eff_desktop
        eff_builtin_memory = bool(snap.get("builtin_memory_enabled", True))
        active_search_engine = "python" if (ctx.search_engine_pref == "python" or not _find_rg_exec(ctx)) else "rg"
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
        for extra_t in _list_extra_allowed_tools(ctx, eff_ro, eff_shell):
            if extra_t not in allowed_tools:
                allowed_tools.append(extra_t)
        try:
            mcp_tool_names = mcp_server.list_effective_tool_names(
                allow_shell=eff_shell,
                read_only=eff_ro,
                allow_desktop_handoff=eff_desktop,
                builtin_memory=eff_builtin_memory,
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
            "security_profile": snap["security_profile"],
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
            "oauth_metadata": "/.well-known/oauth-protected-resource",
            "mcp_tools": mcp_tool_names + bridged_names,
            "allowed_tools": allowed_tools,
            "git_allowed_subcommands": sorted(_active_git_allowed_subcommands(ctx)),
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
            valid_sections = ("tree", "git", "runtime", "ports", "hub", "memory", "nodes")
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
                        principal = get_auth_principal(request)

                        def _collect_memory_sec() -> dict[str, Any]:
                            collab_sum = ctx.collab.get_spec_summary(
                                project=eff_project, max_tokens=150, principal=principal
                            )
                            if ctx.runtime.is_builtin_memory_enabled():
                                digest = ctx.memory.get_spec_digest(
                                    project=eff_project, max_tokens=400, principal=principal
                                )
                                return {**digest, "collab": collab_sum}
                            return {"ok": True, "enabled": False, "collab": collab_sum}

                        data = await asyncio.wait_for(asyncio.to_thread(_collect_memory_sec), timeout=2.5)
                    elif sec_name == "nodes":
                        principal = get_auth_principal(request)
                        visible_nodes: list[dict[str, Any]] = []
                        if principal is not None and principal.can_access("local"):
                            visible_nodes.append(
                                {
                                    "node_id": "local",
                                    "alias": "local",
                                    "role": "hub",
                                    "os": sys.platform,
                                    "shell_dialect": _get_shell_dialect(ctx),
                                    "path_sep": os.sep,
                                    "profile": snap["security_profile"],
                                    "writes_paused": ctx.is_writes_paused(),
                                    "status": "online",
                                    "active_transport": "local",
                                }
                            )
                        reg = getattr(ctx, "node_registry", None)
                        if principal is not None and reg is not None:
                            for nrec in reg.list_nodes(include_revoked=False):
                                nid = str(nrec.get("node_id") or "")
                                if principal.can_access(nid):
                                    visible_nodes.append(
                                        {
                                            "node_id": nid,
                                            "alias": nrec.get("alias", nid),
                                            "role": "edge",
                                            "os": nrec.get("os", ""),
                                            "shell_dialect": nrec.get("shell_dialect", ""),
                                            "path_sep": nrec.get("path_sep", "/"),
                                            "profile": nrec.get("profile", "power"),
                                            "writes_paused": bool(nrec.get("writes_paused", False)),
                                            "status": nrec.get("status", "offline"),
                                            "active_transport": nrec.get("active_transport", "reverse_sse"),
                                            "probe_rtt_ms": nrec.get("probe_rtt_ms"),
                                            "capabilities": nrec.get("capabilities", {}),
                                        }
                                    )
                        data = {"ok": True, "nodes": visible_nodes, "count": len(visible_nodes)}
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
                principal_ah = get_auth_principal(request)
                ws = snap["workspace_root"]
                project_raw_ah = (request.query_params.get("project") or "").strip()
                if project_raw_ah:
                    eff_proj_ah = project_raw_ah
                elif not cfg.is_broad_root_dir(ws):
                    eff_proj_ah = ws.name
                else:
                    eff_proj_ah = ""

                def _collect_auto_handoff() -> dict[str, Any] | None:
                    beacon = ctx.collab.get_hot_handoff_beacon(max_age_hours=24.0, principal=principal_ah)
                    if not beacon:
                        return None
                    collab_s = ctx.collab.get_spec_summary(
                        project=eff_proj_ah, max_tokens=150, principal=principal_ah
                    )
                    pinned_s: list[dict[str, Any]] = []
                    if ctx.runtime.is_builtin_memory_enabled():
                        mem_d = ctx.memory.get_spec_digest(
                            project=eff_proj_ah, max_tokens=180, principal=principal_ah
                        )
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

    async def handle_files_list(request: Request) -> JSONResponse:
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

    async def handle_files_search(request: Request) -> JSONResponse:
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

    async def handle_files_search_batch(request: Request) -> JSONResponse:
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

    async def handle_files_glob(request: Request) -> JSONResponse:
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

    async def handle_files_outline(request: Request) -> JSONResponse:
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

    async def handle_files_read_batch(request: Request) -> JSONResponse:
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
                        start_line = max(1, int(it.get("start_line", 1)))
                        req_end = int(it.get("end_line", start_line + 119))
                        item_line_numbers = bool(it.get("line_numbers", default_line_numbers))
                        cap_span = min(ctx.max_read_lines, remaining_lines)
                        end_line = max(start_line, min(start_line + cap_span - 1, req_end))
                        resolved, rel = resolve_workspace_path(ctx, raw_p, must_exist=True, reject_links=True)
                        if not resolved.is_file():
                            results.append({"ok": False, "path": rel, "error": "Not a file"})
                            continue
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
                        results.append(
                            {
                                "ok": True,
                                "path": rel,
                                "total_lines": total,
                                "start_line": start_line,
                                "end_line": actual_end,
                                "has_more": has_more,
                                "next_start_line": (actual_end + 1) if has_more else None,
                                "content": ctx.redact("\n".join(formatted_lines)),
                            }
                        )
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

    async def handle_local_http(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            raw_port = body.get("port")
            if isinstance(raw_port, bool) or not isinstance(raw_port, int):
                return _error_json(ctx, 400, "'port' must be an integer between 1024 and 65535")
            if not (1024 <= raw_port <= 65535):
                return _error_json(ctx, 403, f"Port {raw_port} outside allowed loopback range (1024..65535)")
            if raw_port == ctx.bind_port:
                audit_event(ctx, ip, "POST", "/v1/net/local_http", 403, {"port": raw_port, "reason": "self_port_blocked"})
                return _error_json(
                    ctx,
                    403,
                    f"Refusing to probe the gateway's own control port ({ctx.bind_port})",
                    hint="local_http_check is strictly for probing your local dev servers (e.g. 3000, 5173, 8000).",
                )
            _PROTECTED_LOCAL_CONTROL_PORTS = {
                2375, 7890, 7897, 8384, 8765, 8766, 9097, 9222, 9223, 9229,
                19222, 19223, 19224, 19225, 19226, 19227, 19228, 19229,
            }
            allow_override_raw = os.environ.get("TASK_GATEWAY_LOCAL_HTTP_ALLOW_PORTS", "")
            allow_override: set[int] = set()
            for tok in allow_override_raw.split(","):
                tok = tok.strip()
                if tok.isdigit():
                    allow_override.add(int(tok))
            block_extra_raw = os.environ.get("TASK_GATEWAY_LOCAL_HTTP_BLOCK_PORTS", "")
            blocked_ports = set(_PROTECTED_LOCAL_CONTROL_PORTS)
            for tok in block_extra_raw.split(","):
                tok = tok.strip()
                if tok.isdigit():
                    blocked_ports.add(int(tok))
            if raw_port in blocked_ports and raw_port not in allow_override:
                audit_event(
                    ctx,
                    ip,
                    "POST",
                    "/v1/net/local_http",
                    403,
                    {"port": raw_port, "reason": "protected_control_port_blocked"},
                )
                return _error_json(
                    ctx,
                    403,
                    f"Refusing to probe protected local browser/proxy control port ({raw_port})",
                    hint="local_http_check is for local dev servers; set TASK_GATEWAY_LOCAL_HTTP_ALLOW_PORTS to opt in.",
                )
            method = str(body.get("method", "GET")).strip().upper()
            allowed_methods = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
            if method not in allowed_methods:
                return _error_json(ctx, 400, f"Unsupported method '{method}' (allowed: {', '.join(allowed_methods)})")
            if method not in ("GET", "HEAD"):
                w_err = _check_write_allowed(ctx, ip, "POST", "/v1/net/local_http")
                if w_err is not None:
                    return w_err

            raw_path = str(body.get("path", "/")).strip() or "/"
            if (
                not raw_path.startswith("/")
                or any(c in raw_path for c in ("\r", "\n", "\x00", " ", "\t"))
                or "://" in raw_path
                or raw_path.startswith("//")
            ):
                return _error_json(ctx, 400, "Invalid path (must start with single '/' and contain no whitespace or scheme)")

            timeout_sec = max(1, min(15, int(body.get("timeout_sec", 5))))
            req_headers: dict[str, str] = {}
            raw_hdrs = body.get("headers")
            if isinstance(raw_hdrs, dict):
                for k, v in list(raw_hdrs.items())[:16]:
                    ks = str(k).strip()
                    vs = str(v).strip()
                    if not ks or ks.lower() in ("host", "proxy-authorization", "x-forwarded-for", "x-forwarded-host", "x-gembridge-ui-csrf"):
                        continue
                    if any(c in ks or c in vs for c in ("\r", "\n", "\x00")):
                        continue
                    req_headers[ks] = vs[:512]

            payload_bytes: bytes | None = None
            if method in ("POST", "PUT", "PATCH", "DELETE") and body.get("body") is not None:
                raw_b = body.get("body")
                if isinstance(raw_b, (dict, list)):
                    payload_bytes = json.dumps(raw_b, ensure_ascii=False).encode("utf-8")
                    req_headers.setdefault("Content-Type", "application/json")
                else:
                    payload_bytes = str(raw_b).encode("utf-8")
                if len(payload_bytes) > 64 * 1024:
                    return _error_json(ctx, 413, "Probe request body exceeds 64 KiB limit")

            target_url = f"http://127.0.0.1:{raw_port}{raw_path}"
            max_body_bytes = ctx.max_local_http_body_bytes

            _SENSITIVE_RESP_HEADERS = frozenset(
                {
                    "set-cookie",
                    "set-cookie2",
                    "authorization",
                    "proxy-authenticate",
                    "www-authenticate",
                    "x-csrf-token",
                    "x-xsrf-token",
                    "x-api-key",
                    "x-auth-token",
                }
            )

            def _redact_resp_headers(raw_headers: Any) -> dict[str, str]:
                out_h: dict[str, str] = {}
                for hk, hv in list(raw_headers.items())[:24]:
                    hkl = str(hk).lower()
                    out_h[hkl] = "[REDACTED]" if hkl in _SENSITIVE_RESP_HEADERS else ctx.redact(str(hv))
                return out_h

            def _is_connect_refused(reason: Any) -> bool:
                if isinstance(reason, ConnectionRefusedError):
                    return True
                if isinstance(reason, OSError):
                    err_no = getattr(reason, "errno", None)
                    win_err = getattr(reason, "winerror", None)
                    if err_no in (errno.ECONNREFUSED, errno.EADDRNOTAVAIL, errno.ENETUNREACH):
                        return True
                    if win_err in (10061, 10049, 10051):
                        return True
                return False

            def _probe() -> dict[str, Any]:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectLocal())
                candidates = [
                    (f"http://127.0.0.1:{raw_port}{raw_path}", dict(req_headers)),
                    (f"http://[::1]:{raw_port}{raw_path}", {**req_headers, "Host": f"localhost:{raw_port}"}),
                ]
                last_url_err: urllib.error.URLError | None = None
                for idx_c, (cand_url, cand_hdrs) in enumerate(candidates):
                    req = urllib.request.Request(cand_url, data=payload_bytes, headers=cand_hdrs, method=method)
                    t0 = time.monotonic()
                    try:
                        with opener.open(req, timeout=timeout_sec) as resp:
                            raw = resp.read(max_body_bytes + 1)
                            st = resp.status
                            hdrs = _redact_resp_headers(resp.headers)
                    except urllib.error.HTTPError as exc:
                        raw = exc.read(max_body_bytes + 1)
                        st = exc.code
                        hdrs = _redact_resp_headers(exc.headers)
                    except urllib.error.URLError as exc:
                        last_url_err = exc
                        # Only fall back to [::1] on immediate connect-refused/unreachable; never replay on timeout/reset.
                        if idx_c == 0 and _is_connect_refused(exc.reason):
                            continue
                        raise
                    elapsed = round(time.monotonic() - t0, 3)
                    trunc = len(raw) > max_body_bytes
                    text_body = ctx.redact(_decode_bytes(raw[:max_body_bytes]))
                    return {
                        "ok": True,
                        "url": cand_url,
                        "method": method,
                        "status_code": st,
                        "elapsed_sec": elapsed,
                        "truncated": trunc,
                        "headers": hdrs,
                        "body": text_body,
                    }
                assert last_url_err is not None
                raise last_url_err

            res = await asyncio.to_thread(_probe)
            audit_event(ctx, ip, "POST", "/v1/net/local_http", 200, {"port": raw_port, "method": method, "path": raw_path[:80], "status": res["status_code"]})
            return JSONResponse(res)
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except (TimeoutError, socket.timeout) as e:
            return _error_json(ctx, 502, f"Local loopback probe timed out: {e}", hint="Increase timeout_sec or check if the local dev server is hanging.")
        except urllib.error.URLError as e:
            return _error_json(ctx, 502, f"Local loopback probe failed: {e.reason}", hint="Check that your local dev server is listening on 127.0.0.1 or [::1]:<port>.")
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_files_read(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            start_line = max(1, int(body.get("start_line", 1)))
            end_line = max(start_line, min(start_line + ctx.max_read_lines - 1, int(body.get("end_line", start_line + 199))))
            line_numbers = bool(body.get("line_numbers", False))
            resolved, rel = resolve_workspace_path(ctx, str(body.get("path", "")), must_exist=True, reject_links=True)
            if not resolved.is_file():
                return _error_json(ctx, 400, "Not a file")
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
            audit_event(ctx, ip, "POST", "/v1/files/read", 200, {"path": rel, "lines": f"{start_line}-{actual_end}"})
            return JSONResponse(
                {
                    "ok": True,
                    "path": rel,
                    "total_lines": total,
                    "start_line": start_line,
                    "end_line": actual_end,
                    "has_more": has_more,
                    "next_start_line": next_start,
                    "content": content,
                }
            )
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/files/read", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Target a non-sensitive file inside WORKSPACE_ROOT."))
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    def _parse_bool_flag(raw: Any, default: bool = False) -> bool:
        if raw is None:
            return default
        if isinstance(raw, bool):
            return raw
        return str(raw).strip().lower() in ("1", "true", "yes", "on")

    def _prevalidate_patch_verify(body: dict[str, Any]) -> tuple[dict[str, Any] | None, bool, bool, int]:
        raw_verify = body.get("verify")
        if raw_verify is None or (isinstance(raw_verify, str) and not raw_verify.strip()):
            return None, False, True, MAX_COMPACT_OUTPUT_CHARS
        v_cwd = str(body.get("verify_cwd", ".") or ".")
        v_timeout = int(body.get("verify_timeout_sec", 20) or 20)
        rollback_on_fail = _parse_bool_flag(body.get("rollback_on_fail"), False)
        compact_flag = _parse_bool_flag(body.get("compact"), True)
        max_v_chars = max(300, min(16000, int(body.get("max_verify_chars", MAX_COMPACT_OUTPUT_CHARS) or MAX_COMPACT_OUTPUT_CHARS)))
        spec = validate_verify_spec(ctx, raw_verify, verify_cwd=v_cwd, verify_timeout_sec=v_timeout)
        return spec, rollback_on_fail, compact_flag, max_v_chars

    def _derive_activity_scope(rel_paths: Sequence[str] | None = None) -> str:
        ws = ctx.get_workspace_root()
        if not cfg.is_broad_root_dir(ws):
            return f"project:{ws.name}"
        ws_res = ws.resolve(strict=False)
        for rp in rel_paths or ():
            s = str(rp or "").strip().replace("\\", "/")
            if not s or s == ".":
                continue
            try:
                if s.startswith("@"):
                    parts_m = s.split("/", 1)
                    alias_key = parts_m[0][1:]
                    eroot = ctx.runtime.get_extra_roots().get(alias_key)
                    cand_p = (eroot / parts_m[1]) if (eroot is not None and len(parts_m) > 1) else eroot
                    stop_root = eroot.resolve(strict=False) if eroot is not None else ws_res
                else:
                    cand_p = ws_res / s
                    stop_root = ws_res
                if cand_p is not None:
                    cur = cand_p.resolve(strict=False)
                    if cur.is_file() or not cur.exists():
                        cur = cur.parent
                    while cur != stop_root and cur != cur.parent:
                        if (cur / ".git").exists():
                            return memory_store.normalize_scope(f"project:{cur.name}", allow_empty=False)
                        cur = cur.parent
            except Exception:
                pass
            segs = [seg for seg in s.strip("/").split("/") if seg and seg not in (".", "..")]
            if segs:
                first_seg = segs[1] if (segs[0].startswith("@") and len(segs) > 1) else segs[0].lstrip("@")
                if first_seg:
                    try:
                        return memory_store.normalize_scope(f"project:{first_seg}", allow_empty=False)
                    except Exception:
                        continue
        return "global"

    def _record_auto_activity(
        caller: CallerIdentity | None,
        action: str,
        *,
        rel_paths: Sequence[str] | None = None,
        summary: str = "",
        ok: bool = True,
        checkpoint_id: str = "",
    ) -> None:
        if caller is None:
            return
        try:
            ctx.collab.record_activity(
                action=action,
                author=caller.author,
                principal_id=caller.principal_id,
                scope=_derive_activity_scope(rel_paths),
                paths=rel_paths or (),
                summary=summary,
                ok=ok,
                checkpoint_id=checkpoint_id or "",
            )
        except Exception:
            pass

    async def _finalize_patch_with_verify(
        ip: str,
        endpoint: str,
        resp: JSONResponse,
        verify_spec: dict[str, Any] | None,
        rollback_on_fail: bool,
        compact_flag: bool,
        max_v_chars: int,
        *,
        post_hashes: dict[Path, str] | None = None,
        caller: CallerIdentity | None = None,
    ) -> JSONResponse:
        if resp.status_code >= 400:
            return resp
        payload = json.loads(resp.body.decode("utf-8"))
        if not payload.get("ok"):
            return resp
        act_paths = (
            [str(f.get("path", "")) for f in (payload.get("files") or []) if isinstance(f, dict) and f.get("path")]
            if isinstance(payload.get("files"), list)
            else ([str(payload.get("path", ""))] if payload.get("path") else [])
        )
        act_name = "patch_multi" if isinstance(payload.get("files"), list) else "patch"
        if verify_spec is None:
            await asyncio.to_thread(
                _record_auto_activity,
                caller,
                act_name,
                rel_paths=act_paths,
                summary=f"patched {', '.join(act_paths[:3])}",
                ok=True,
                checkpoint_id=str(payload.get("checkpoint_id") or ""),
            )
            return resp
        verify_res = await run_inline_verify(
            ctx,
            verify_spec,
            compact=compact_flag,
            max_verify_chars=max_v_chars,
        )
        cp_id = payload.get("checkpoint_id")
        payload["verify"] = verify_res
        if verify_res["ok"]:
            payload["rolled_back"] = False
            audit_event(
                ctx,
                ip,
                "POST",
                endpoint,
                200,
                {"verify_tool": verify_res["tool"], "verify_rc": 0, "elapsed_s": verify_res["elapsed_sec"]},
            )
            await asyncio.to_thread(
                _record_auto_activity,
                caller,
                act_name,
                rel_paths=act_paths,
                summary=f"patched {', '.join(act_paths[:3])} | verify({verify_res['tool']}) PASS",
                ok=True,
                checkpoint_id=str(cp_id or ""),
            )
            return JSONResponse(payload, status_code=200)

        rolled_back = False
        rollback_skipped = ""
        rollback_error = ""
        if rollback_on_fail and cp_id:
            def _guarded_restore() -> tuple[bool, str]:
                if post_hashes:
                    lock_targets = list(post_hashes.keys())
                    with ctx.acquire_path_locks(lock_targets):
                        for abs_p, expected_hex in post_hashes.items():
                            try:
                                if not abs_p.is_file():
                                    return False, "concurrent_modification"
                                cur_hex = hashlib.sha256(abs_p.read_bytes()).hexdigest()
                            except OSError:
                                return False, "concurrent_modification"
                            if cur_hex != expected_hex:
                                return False, "concurrent_modification"
                        ctx.checkpoints.restore_checkpoint(str(cp_id))
                        return True, ""
                targets = _checkpoint_target_paths(ctx, str(cp_id))
                if targets:
                    with ctx.acquire_path_locks(targets):
                        ctx.checkpoints.restore_checkpoint(str(cp_id))
                else:
                    ctx.checkpoints.restore_checkpoint(str(cp_id))
                return True, ""

            try:
                rolled_back, rollback_skipped = await asyncio.to_thread(_guarded_restore)
            except Exception as rb_exc:
                rollback_error = ctx.redact(str(rb_exc))
        payload["ok"] = False
        payload["patch_applied"] = not rolled_back
        payload["rolled_back"] = rolled_back
        if rollback_skipped:
            payload["rollback_skipped"] = rollback_skipped
        if rollback_error:
            payload["rollback_error"] = rollback_error
        if rolled_back:
            payload["hint"] = f"Inline verify failed (exit_code={verify_res['exit_code']}); patch was atomically rolled back via checkpoint {cp_id}."
        elif rollback_skipped == "concurrent_modification" and cp_id:
            payload["hint"] = (
                f"Inline verify failed (exit_code={verify_res['exit_code']}); automatic rollback skipped due to concurrent_modification. "
                f"Inspect current file contents before calling checkpoints_manage(action='restore', cp_id='{cp_id}')."
            )
        elif cp_id:
            payload["hint"] = (
                f"Patch applied (checkpoint_id={cp_id}) but inline verify failed (exit_code={verify_res['exit_code']}); "
                f"fix or call checkpoints_manage(action='restore', cp_id='{cp_id}') to revert."
            )
        audit_event(
            ctx,
            ip,
            "POST",
            endpoint,
            200,
            {
                "verify_tool": verify_res["tool"],
                "verify_rc": verify_res["exit_code"],
                "rolled_back": rolled_back,
                "rollback_skipped": rollback_skipped,
                "elapsed_s": verify_res["elapsed_sec"],
            },
        )
        rb_note = "rolled_back" if rolled_back else (rollback_skipped or "kept_on_disk")
        v_head = str(verify_res.get("output") or verify_res.get("stderr") or "").splitlines()[:1]
        v_snip = f" ({v_head[0][:90]})" if v_head else ""
        await asyncio.to_thread(
            _record_auto_activity,
            caller,
            act_name,
            rel_paths=act_paths,
            summary=f"patched {', '.join(act_paths[:3])} | verify({verify_res['tool']}) FAIL rc={verify_res['exit_code']} {rb_note}{v_snip}",
            ok=False,
            checkpoint_id=str(cp_id or ""),
        )
        return JSONResponse(payload, status_code=200)

    async def handle_files_patch_multi(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/files/patch_multi")
        if w_err is not None:
            return w_err
        caller = get_caller_identity(request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            verify_spec, rollback_on_fail, compact_flag, max_v_chars = _prevalidate_patch_verify(body)
            post_hashes: dict[Path, str] = {}
            resp = await _execute_multi_file_patch(
                ctx,
                ip,
                "/v1/files/patch_multi",
                body.get("files"),
                caller=caller,
                post_hashes_out=post_hashes,
            )
            return await _finalize_patch_with_verify(
                ip,
                "/v1/files/patch_multi",
                resp,
                verify_spec,
                rollback_on_fail,
                compact_flag,
                max_v_chars,
                post_hashes=post_hashes,
                caller=caller,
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

    async def handle_files_patch(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/files/patch")
        if w_err is not None:
            return w_err
        caller = get_caller_identity(request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            verify_spec, rollback_on_fail, compact_flag, max_v_chars = _prevalidate_patch_verify(body)
            if "files" in body and body.get("files") is not None:
                post_hashes_m: dict[Path, str] = {}
                resp = await _execute_multi_file_patch(
                    ctx,
                    ip,
                    "/v1/files/patch",
                    body.get("files"),
                    caller=caller,
                    post_hashes_out=post_hashes_m,
                )
                return await _finalize_patch_with_verify(
                    ip,
                    "/v1/files/patch",
                    resp,
                    verify_spec,
                    rollback_on_fail,
                    compact_flag,
                    max_v_chars,
                    post_hashes=post_hashes_m,
                    caller=caller,
                )
            raw_path = str(body.get("path", ""))
            edits = body.get("edits")

            def _locked_single_patch() -> tuple[dict[str, Any], str | None, dict[Path, str], dict[str, Any]]:
                if not isinstance(edits, list) or not edits:
                    raise _PatchPlanError(400, f"edits must be a non-empty list ({raw_path})")
                pre_res, _ = resolve_workspace_path(ctx, raw_path, for_write=True, must_exist=True)
                with ctx.acquire_path_locks([pre_res]):
                    plan_local = _plan_single_file_patch(ctx, raw_path, edits)
                    cp_local = _safe_create_checkpoint(
                        ctx,
                        "files_patch",
                        [(plan_local["resolved"], plan_local["rel"])],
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
                ip,
                "/v1/files/patch",
                base_resp,
                verify_spec,
                rollback_on_fail,
                compact_flag,
                max_v_chars,
                post_hashes=post_hashes,
                caller=caller,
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

    async def handle_files_write(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/files/write")
        if w_err is not None:
            return w_err
        caller = get_caller_identity(request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            content = body.get("content")
            if not isinstance(content, str):
                return _error_json(ctx, 400, "content must be a string")
            resolved, rel = resolve_workspace_path(ctx, str(body.get("path", "")), for_write=True)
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
                    cp_local = _safe_create_checkpoint(ctx, "files_write", [(resolved, rel)])
                    _atomic_write_bytes(resolved, out_bytes)
                advisories_local = _collect_write_advisories(ctx, [rel], [resolved], caller)
                return cp_local, None, "", advisories_local

            cp_id, err_status, err_msg, advisories = await asyncio.to_thread(_locked_write)
            if err_status is not None:
                return _error_json(ctx, err_status, err_msg)
            audit_event(ctx, ip, "POST", "/v1/files/write", 200, {"path": rel, "bytes": len(out_bytes)})
            await asyncio.to_thread(
                _record_auto_activity,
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

    async def handle_files_read_image(request: Request) -> JSONResponse:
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

    async def handle_office_read(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            raw_path_val = body.get("path", "")
            if not isinstance(raw_path_val, str):
                return _error_json(ctx, 400, "'path' must be a string")
            raw_path = raw_path_val.strip()
            if not raw_path or raw_path == ".":
                if not raw_path and not office_ops.has_office_read_support():
                    audit_event(ctx, ip, "POST", "/v1/office/read", 501, {"reason": "office_dependency_missing"})
                    return _error_json(
                        ctx,
                        501,
                        "Optional Office/PDF dependencies are not installed",
                        hint=office_ops.office_install_hint(),
                    )
                return _error_json(ctx, 400, "'path' must target an Office/PDF file (.xlsx, .docx, or .pdf)")
            resolved, rel = resolve_workspace_path(ctx, raw_path, for_write=False, must_exist=False, reject_links=True)
            res = await asyncio.to_thread(
                office_ops.read_office_document,
                resolved,
                rel,
                body,
                redact_fn=ctx.redact,
                max_output_chars=ctx.max_output_chars,
            )
            audit_event(
                ctx,
                ip,
                "POST",
                "/v1/office/read",
                200,
                {
                    "path": ctx.redact(rel),
                    "format": res.get("format"),
                    "bytes": res.get("bytes"),
                    "truncated": bool(res.get("truncated")),
                },
            )
            return JSONResponse(res)
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except office_ops.OfficeError as e:
            audit_event(ctx, ip, "POST", "/v1/office/read", e.status_code, {"error": str(e), "code": e.code})
            return _error_json(ctx, e.status_code, str(e), hint=e.hint)
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/office/read", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Target a non-sensitive file inside WORKSPACE_ROOT."))
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_office_write(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/office/write")
        if w_err is not None:
            return w_err
        caller = get_caller_identity(request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            raw_path_val = body.get("path", "")
            if not isinstance(raw_path_val, str):
                return _error_json(ctx, 400, "'path' must be a string")
            raw_path = raw_path_val.strip()
            if not raw_path or raw_path == ".":
                if not raw_path and not office_ops.has_office_write_support():
                    audit_event(ctx, ip, "POST", "/v1/office/write", 501, {"reason": "office_dependency_missing"})
                    return _error_json(
                        ctx,
                        501,
                        "Optional Office write dependencies (openpyxl / python-docx) are not installed",
                        hint=office_ops.office_install_hint(),
                    )
                return _error_json(ctx, 400, "'path' must target an Office document (.xlsx or .docx)")
            resolved, rel = resolve_workspace_path(ctx, raw_path, for_write=True, must_exist=False, reject_links=True)
            ext = office_ops.validate_office_extension(resolved.suffix, for_write=True)
            office_ops.ensure_format_dependency(ext)

            def _locked_office_write() -> tuple[dict[str, Any], dict[str, Any]]:
                with ctx.acquire_path_locks([resolved]):
                    res_local = office_ops.write_office_document(
                        resolved,
                        rel,
                        body,
                        redact_fn=ctx.redact,
                        checkpoint_fn=lambda: _safe_create_checkpoint(ctx, "office_write", [(resolved, rel)]),
                    )
                advisories_local = _collect_write_advisories(ctx, [rel], [resolved], caller)
                return res_local, advisories_local

            res, advisories = await asyncio.to_thread(_locked_office_write)
            cp_id = res.get("checkpoint_id")
            safe_rel = ctx.redact(rel)
            audit_event(
                ctx,
                ip,
                "POST",
                "/v1/office/write",
                200,
                {
                    "path": safe_rel,
                    "format": res.get("format"),
                    "bytes": res.get("bytes"),
                    "created": bool(res.get("created")),
                },
            )
            await asyncio.to_thread(
                _record_auto_activity,
                caller,
                "office_write",
                rel_paths=[safe_rel],
                summary=f"office_write {safe_rel} ({res.get('bytes', 0)}B)",
                ok=True,
                checkpoint_id=str(cp_id or ""),
            )
            resp_payload = dict(res)
            resp_payload.update(advisories)
            return JSONResponse(resp_payload)
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except office_ops.OfficeError as e:
            audit_event(ctx, ip, "POST", "/v1/office/write", e.status_code, {"error": str(e), "code": e.code})
            return _error_json(ctx, e.status_code, str(e), hint=e.hint)
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/office/write", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check target path is writable inside WORKSPACE_ROOT."))
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_files_move(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/files/move")
        if w_err is not None:
            return w_err
        caller = get_caller_identity(request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            src_raw = str(body.get("src", "")).strip()
            dst_raw = str(body.get("dst", "")).strip()
            if not src_raw or not dst_raw:
                return _error_json(ctx, 400, "Both 'src' and 'dst' paths are required")
            overwrite = bool(body.get("overwrite", False))
            src_res, src_rel, src_base_root, _ = resolve_workspace_path_with_root(
                ctx, src_raw, for_write=True, must_exist=True, reject_links=True
            )
            dst_res, dst_rel, _, _ = resolve_workspace_path_with_root(
                ctx, dst_raw, for_write=True, must_exist=False, reject_links=True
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
                    cp_local = _safe_create_checkpoint(ctx, "files_move", [(src_res, src_rel), (dst_res, dst_rel)])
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

    async def handle_files_delete(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/files/delete")
        if w_err is not None:
            return w_err
        caller = get_caller_identity(request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            raw_path = str(body.get("path", "")).strip()
            if not raw_path:
                return _error_json(ctx, 400, "'path' is required")
            allow_empty_dir = bool(body.get("allow_empty_dir", False))
            recursive = bool(body.get("recursive", False))
            resolved, rel, base_root, _ = resolve_workspace_path_with_root(
                ctx, raw_path, for_write=True, must_exist=True, reject_links=True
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
                            cp_local = _safe_create_checkpoint(ctx, "files_delete", [(resolved, rel)])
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
                            cp_local = _safe_create_checkpoint(ctx, "files_delete", [(resolved, rel)])
                            resolved.rmdir()
                            del_type = "dir"
                    elif resolved.is_file():
                        cp_local = _safe_create_checkpoint(ctx, "files_delete", [(resolved, rel)])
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

    async def handle_shell(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/shell")
        if w_err is not None:
            return w_err
        if not ctx.runtime.is_allow_shell():
            audit_event(ctx, ip, "POST", "/v1/shell", 403, {"reason": "shell_disabled"})
            return _error_json(
                ctx,
                403,
                "Shell execution is disabled (requires Power mode / TASK_GATEWAY_ALLOW_SHELL=1)",
                hint="Switch to Power mode in /ui or set TASK_GATEWAY_SECURITY_PROFILE=power in gateway.env.",
            )
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            command = body.get("command")
            if not isinstance(command, str) or not command.strip():
                return _error_json(ctx, 400, "'command' must be a non-empty string")
            if _is_pure_sleep_command(command):
                active_jobs, active_procs = await asyncio.to_thread(_get_active_wait_targets, ctx)
                sanitized_sleep = _sanitize_args_for_audit(ctx, [command])
                audit_event(
                    ctx,
                    ip,
                    "POST",
                    "/v1/shell",
                    400,
                    {"reason": "sleep_rejected", "cmd": sanitized_sleep, "command": sanitized_sleep[0]},
                )
                return JSONResponse(
                    {
                        "ok": False,
                        "code": "sleep_rejected",
                        "error": "Pure sleep commands in shell_exec are rejected to avoid wasting roundtrips.",
                        "active_jobs": active_jobs,
                        "active_procs": active_procs,
                        "hint": "Use job_status(job_id=..., wait_sec=25), job_submit(..., wait_sec=25), or proc_manage(action='read', proc_id=..., wait_sec=25, wait_pattern='...') instead of sleeping.",
                    },
                    status_code=400,
                )
            timeout_sec = max(1, min(ctx.max_sync_timeout, int(body.get("timeout_sec", 20))))
            cwd_resolved, rel_cwd, base_root, root_prefix = resolve_workspace_path_with_root(
                ctx, str(body.get("cwd", ".")), must_exist=True, reject_links=True
            )
            if not cwd_resolved.is_dir():
                return _error_json(ctx, 400, "cwd is not a directory")
            if root_prefix and _get_mount_mode(ctx, root_prefix) == "ro":
                raise GatewayPermissionError(
                    f"Mount {root_prefix} is read-only (:ro); shell execution is blocked there",
                    hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run shell commands inside it.",
                )
            argv = _build_shell_argv(ctx, command)

            caller = get_caller_identity(request)
            t0 = time.monotonic()
            async with ctx.get_sync_semaphore():
                rc, out_b, err_b = await asyncio.to_thread(
                    _run_sync_proc,
                    argv,
                    cwd_resolved,
                    _safe_subprocess_env(ctx, for_internal_tool=False, base_root=base_root, caller_author=caller.author),
                    timeout_sec,
                    max_buf_bytes=ctx.max_sync_proc_buf_bytes,
                )
            elapsed = round(time.monotonic() - t0, 2)
            out_s, tr1 = _format_proc_output(ctx, out_b)
            err_s, tr2 = _format_proc_output(ctx, err_b)
            compact_flag = _parse_bool_flag(body.get("compact"), False)
            shell_resp: dict[str, Any] = {
                "ok": rc == 0,
                "cwd": rel_cwd,
                "exit_code": rc,
                "elapsed_sec": elapsed,
                "truncated": bool(tr1 or tr2),
                "stdout": out_s,
                "stderr": err_s,
            }
            if compact_flag:
                max_c = max(300, min(16000, int(body.get("max_compact_chars", MAX_COMPACT_OUTPUT_CHARS) or MAX_COMPACT_OUTPUT_CHARS)))
                comp = compact_command_output(out_s, err_s, tool="shell", exit_code=rc, max_chars=max_c)
                shell_resp["stdout"] = comp["summary"]
                shell_resp["stderr"] = ""
                shell_resp["compacted"] = comp["compacted"]
                shell_resp["framework"] = comp["framework"]
                shell_resp["saved_pct"] = comp["saved_pct"]
                shell_resp["original_chars"] = comp["original_chars"]
            sanitized_cmd = _sanitize_args_for_audit(ctx, [command])
            audit_event(
                ctx,
                ip,
                "POST",
                "/v1/shell",
                200,
                {
                    "cwd": rel_cwd,
                    "cmd": sanitized_cmd,
                    "command": sanitized_cmd[0] if sanitized_cmd else "",
                    "rc": rc,
                    "elapsed_s": elapsed,
                },
            )
            await asyncio.to_thread(
                _record_auto_activity,
                get_caller_identity(request),
                "shell",
                rel_paths=[rel_cwd] if rel_cwd and rel_cwd != "." else [],
                summary=f"shell({rel_cwd}) rc={rc}: {command[:120]}",
                ok=(rc == 0),
            )
            return JSONResponse(shell_resp)
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except subprocess.TimeoutExpired as exc:
            return _timeout_partial_json(
                ctx,
                "Sync shell command timed out; use POST /jobs with tool='shell' for long tasks",
                "Submit long-running shell commands (<=600s) to POST /jobs with tool='shell' and args=['<command>'], or use proc_manage for persistent processes.",
                exc,
            )
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/shell", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check cwd stays inside WORKSPACE_ROOT."))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    def _desktop_open_file_validator(raw_path: str) -> Path:
        resolved, _, _, _ = resolve_workspace_path_with_root(
            ctx, raw_path, for_write=False, must_exist=True, reject_links=True
        )
        return resolved

    async def handle_desktop_handoff(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/desktop/handoff")
        if w_err is not None:
            return w_err
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            action = str(body.get("action", "") or "").strip().lower()
            payload = body.get("payload") if isinstance(body.get("payload"), dict) else body
            res = await asyncio.to_thread(
                desktop_bridge.execute_desktop_handoff,
                action,
                payload,
                allow_desktop_handoff=ctx.runtime.is_allow_desktop_handoff(),
                allow_clipboard_read=ctx.runtime.is_allow_clipboard_read(),
                path_validator=_desktop_open_file_validator,
                redact_fn=ctx.redact,
            )
            audit_detail: dict[str, Any] = {"action": action}
            if action == "open_url":
                audit_detail["url"] = ctx.redact(str(res.get("url", "")))[:160]
            elif action == "open_file":
                audit_detail["path"] = str(res.get("path", ""))[:160]
            elif action == "clipboard_write":
                audit_detail["bytes"] = int(res.get("bytes", 0))
            elif action == "clipboard_read":
                audit_detail["chars"] = int(res.get("chars", 0))
            audit_event(ctx, ip, "POST", "/v1/desktop/handoff", 200, audit_detail)
            return JSONResponse(res)
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except desktop_bridge.DesktopRateLimitError as e:
            audit_event(ctx, ip, "POST", "/v1/desktop/handoff", 429, {"error": str(e)})
            return _error_json(ctx, 429, str(e), headers={"Retry-After": "12"})
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/desktop/handoff", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Enable Desktop Handoff in /ui or TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=1."))
        except FileNotFoundError as e:
            return _error_json(ctx, 404, str(e))
        except ValueError as e:
            return _error_json(ctx, 400, str(e))
        except RuntimeError as e:
            return _error_json(ctx, 503, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_exec(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            tool = str(body.get("tool", "")).strip()
            args = body.get("args") or []
            if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
                return _error_json(ctx, 400, "args must be a list of strings")
            is_ro_call = _is_tool_call_readonly(tool, args)
            if not is_ro_call:
                w_err = _check_write_allowed(ctx, ip, "POST", "/v1/exec")
                if w_err is not None:
                    return w_err
            timeout_sec = max(1, min(ctx.max_sync_timeout, int(body.get("timeout_sec", 20))))
            cwd_resolved, _rel_cwd, base_root, root_prefix = resolve_workspace_path_with_root(
                ctx, str(body.get("cwd", ".")), must_exist=True
            )
            if not cwd_resolved.is_dir():
                return _error_json(ctx, 400, "cwd is not a directory")
            if not is_ro_call and root_prefix and _get_mount_mode(ctx, root_prefix) == "ro":
                raise GatewayPermissionError(
                    f"Mount {root_prefix} is read-only (:ro); mutating tool '{tool}' is blocked there",
                    hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run '{tool}' inside it.",
                )
            argv, effective_cwd, effective_root = _build_allowlisted_argv(
                ctx, tool, args, cwd_resolved, base_root=base_root, root_prefix=root_prefix
            )
            rel_eff = _format_display_rel(ctx, effective_cwd)

            caller = get_caller_identity(request)
            env_exec = _safe_subprocess_env(
                ctx,
                for_internal_tool=tool in ("session_sync", "wt"),
                base_root=effective_root,
                caller_author=caller.author,
            )
            repo_merge = extract_wt_merge_repo_from_argv(argv) if tool == "wt" else None

            def _run_exec_sync() -> tuple[int, bytes, bytes]:
                if repo_merge is not None:
                    with get_repo_merge_lock(ctx, repo_merge):
                        return _run_sync_proc(
                            argv,
                            effective_cwd,
                            env_exec,
                            timeout_sec,
                            max_buf_bytes=ctx.max_sync_proc_buf_bytes,
                        )
                return _run_sync_proc(
                    argv,
                    effective_cwd,
                    env_exec,
                    timeout_sec,
                    max_buf_bytes=ctx.max_sync_proc_buf_bytes,
                )

            t0 = time.monotonic()
            async with ctx.get_sync_semaphore():
                rc, out_b, err_b = await asyncio.to_thread(_run_exec_sync)
            elapsed = round(time.monotonic() - t0, 2)
            out_s, tr1 = _format_proc_output(ctx, out_b)
            if tool == "rg" and out_s:
                out_s = filter_rg_sensitive_output(ctx, effective_cwd, out_s)
            err_s, tr2 = _format_proc_output(ctx, err_b)
            compact_flag = _parse_bool_flag(body.get("compact"), False)
            exec_resp: dict[str, Any] = {
                "ok": rc == 0,
                "tool": tool,
                "cwd": rel_eff,
                "exit_code": rc,
                "elapsed_sec": elapsed,
                "truncated": bool(tr1 or tr2),
                "stdout": out_s,
                "stderr": err_s,
            }
            if compact_flag:
                max_c = max(300, min(16000, int(body.get("max_compact_chars", MAX_COMPACT_OUTPUT_CHARS) or MAX_COMPACT_OUTPUT_CHARS)))
                comp = compact_command_output(out_s, err_s, tool=tool, exit_code=rc, max_chars=max_c)
                exec_resp["stdout"] = comp["summary"]
                exec_resp["stderr"] = ""
                exec_resp["compacted"] = comp["compacted"]
                exec_resp["framework"] = comp["framework"]
                exec_resp["saved_pct"] = comp["saved_pct"]
                exec_resp["original_chars"] = comp["original_chars"]
            audit_event(
                ctx,
                ip,
                "POST",
                "/v1/exec",
                200,
                {"tool": tool, "cwd": rel_eff, "args": _sanitize_args_for_audit(ctx, args), "rc": rc, "elapsed_s": elapsed},
            )
            if tool in ("pytest", "python_check", "go_test", "cargo_check", "npm_test", "bun_test", "wt") or (
                tool == "git" and not _is_tool_call_readonly(tool, args)
            ):
                await asyncio.to_thread(
                    _record_auto_activity,
                    caller,
                    "wt" if tool == "wt" else "exec",
                    rel_paths=[rel_eff] if rel_eff and rel_eff != "." else [],
                    summary=f"{tool} {' '.join(args[:4])} rc={rc}".strip(),
                    ok=(rc == 0),
                )
            return JSONResponse(exec_resp)
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except subprocess.TimeoutExpired as exc:
            return _timeout_partial_json(
                ctx,
                "Sync command timed out; use POST /jobs for long tasks",
                "Submit long-running tests/builds to POST /jobs and poll GET /jobs/{job_id}.",
                exc,
            )
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/exec", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check GET /v1/spec for allowed tools and flags."))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_jobs_create(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            tool = str(body.get("tool", "")).strip()
            args = body.get("args") or []
            if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
                return _error_json(ctx, 400, "args must be a list of strings")
            is_ro_call = _is_tool_call_readonly(tool, args)
            if not is_ro_call:
                w_err = _check_write_allowed(ctx, ip, "POST", "/jobs")
                if w_err is not None:
                    return w_err
            timeout_sec = max(5, min(ctx.max_job_timeout, int(body.get("timeout_sec", 300))))
            raw_wait = body.get("wait_sec", 0)
            try:
                wait_sec = float(raw_wait) if raw_wait is not None else 0.0
            except (TypeError, ValueError):
                return _error_json(ctx, 400, "Invalid 'wait_sec' (must be a number 0..25)")
            if wait_sec != wait_sec or wait_sec < 0.0:
                return _error_json(ctx, 400, "Invalid 'wait_sec' (must be a number 0..25)")
            wait_sec = min(25.0, wait_sec)
            cwd_resolved, _, base_root, root_prefix = resolve_workspace_path_with_root(
                ctx, str(body.get("cwd", ".")), must_exist=True
            )
            if not cwd_resolved.is_dir():
                return _error_json(ctx, 400, "cwd is not a directory")
            if not is_ro_call and root_prefix and _get_mount_mode(ctx, root_prefix) == "ro":
                raise GatewayPermissionError(
                    f"Mount {root_prefix} is read-only (:ro); mutating job '{tool}' is blocked there",
                    hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run '{tool}' inside it.",
                )
            argv, effective_cwd, effective_root = _build_allowlisted_argv(
                ctx, tool, args, cwd_resolved, base_root=base_root, root_prefix=root_prefix
            )
            rel_eff = _format_display_rel(ctx, effective_cwd)

            q_row = await asyncio.to_thread(
                _db_exec,
                ctx,
                "SELECT COUNT(*) AS cnt FROM jobs WHERE status = 'queued'",
                (),
                fetchone=True,
            )
            if q_row and int(q_row["cnt"]) >= ctx.max_queued_jobs:
                return _error_json(
                    ctx,
                    429,
                    f"Too many queued jobs (max {ctx.max_queued_jobs})",
                    hint="Wait for running jobs to finish or cancel unneeded jobs via POST /jobs/{job_id}/cancel.",
                    headers={"Retry-After": "5"},
                )

            job_id = f"job_{time.strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(4)}"
            redacted_args = [ctx.redact(a) for a in args]
            await asyncio.to_thread(
                _db_exec,
                ctx,
                "INSERT INTO jobs (job_id, tool, args_json, cwd, status, created_at, timeout_sec) VALUES (?,?,?,?,?,?,?)",
                (job_id, tool, json.dumps(redacted_args, ensure_ascii=False), rel_eff, "queued", time.time(), timeout_sec),
            )
            _get_or_create_job_event(ctx, job_id)
            await asyncio.to_thread(_prune_old_jobs, ctx)
            caller = get_caller_identity(request)
            repo_merge_job = extract_wt_merge_repo_from_argv(argv) if tool == "wt" else None

            def _job_worker_entry() -> None:
                if repo_merge_job is not None:
                    with get_repo_merge_lock(ctx, repo_merge_job):
                        _run_job_worker(
                            ctx,
                            job_id,
                            tool,
                            argv,
                            effective_cwd,
                            timeout_sec,
                            effective_root,
                            caller_author=caller.author,
                        )
                else:
                    _run_job_worker(
                        ctx,
                        job_id,
                        tool,
                        argv,
                        effective_cwd,
                        timeout_sec,
                        effective_root,
                        caller_author=caller.author,
                    )

            threading.Thread(target=_job_worker_entry, daemon=True).start()
            audit_event(
                ctx,
                ip,
                "POST",
                "/jobs",
                202,
                {"job_id": job_id, "tool": tool, "cwd": rel_eff, "args": _sanitize_args_for_audit(ctx, args)},
            )
            next_hint = f"Use job_status(job_id='{job_id}', wait_sec=25) to wait for completion (returns early when done); do not sleep in shell_exec."
            if wait_sec > 0.0:
                disc_req = request.scope.get("_orig_request") or request
                await _wait_for_job_done(ctx, job_id, wait_sec, disc_req)
                row = await asyncio.to_thread(_db_exec, ctx, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
                if row:
                    raw_jargs = json.loads(row.pop("args_json", "[]"))
                    row["args"] = [ctx.redact(str(a)) for a in raw_jargs] if isinstance(raw_jargs, list) else []
                    if row.get("error"):
                        row["error"] = ctx.redact(str(row["error"]))
                    row["truncated"] = bool(row["truncated"])
                    row["running_live"] = row["status"] == "running"
                    out_s_val = row.get("stdout") if isinstance(row.get("stdout"), str) else ""
                    err_s_val = row.get("stderr") if isinstance(row.get("stderr"), str) else ""
                    row["stdout_total_len"] = len(out_s_val)
                    row["stderr_total_len"] = len(err_s_val)
                    row["stdout_next_offset"] = len(out_s_val)
                    row["stderr_next_offset"] = len(err_s_val)
                    if row.get("started_at"):
                        row["elapsed_sec"] = round((row["finished_at"] or time.time()) - row["started_at"], 2)
                    done = row["status"] not in ("queued", "running")
                    if done and _parse_bool_flag(body.get("compact"), False):
                        max_c = max(300, min(16000, int(body.get("max_compact_chars", MAX_COMPACT_OUTPUT_CHARS) or MAX_COMPACT_OUTPUT_CHARS)))
                        comp = compact_command_output(
                            out_s_val,
                            err_s_val,
                            tool=str(row.get("tool") or tool),
                            exit_code=int(row.get("exit_code") if row.get("exit_code") is not None else 0),
                            max_chars=max_c,
                        )
                        row["stdout"] = comp["summary"]
                        row["stderr"] = ""
                        row["compacted"] = comp["compacted"]
                        row["framework"] = comp["framework"]
                        row["saved_pct"] = comp["saved_pct"]
                        row["original_chars"] = comp["original_chars"]
                    resp_payload: dict[str, Any] = {
                        "ok": True,
                        "job_id": job_id,
                        "status": row["status"],
                        "poll_url": f"/jobs/{job_id}",
                        "job": row,
                    }
                    if not done:
                        resp_payload["hint"] = next_hint
                    return JSONResponse(resp_payload, status_code=200 if done else 202)
            return JSONResponse(
                {"ok": True, "job_id": job_id, "status": "queued", "poll_url": f"/jobs/{job_id}", "hint": next_hint},
                status_code=202,
            )
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e), hint=f"Keep request JSON body under {ctx.max_request_body_bytes // (1024 * 1024)} MiB.")
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/jobs", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", "Check GET /v1/spec for allowed tools and flags."))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_jobs_list(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        try:
            limit = max(1, min(100, int(request.query_params.get("limit", "20"))))
        except ValueError:
            return _error_json(ctx, 400, "Invalid 'limit' query parameter (must be an integer 1..100)")
        rows = await asyncio.to_thread(
            _db_exec,
            ctx,
            "SELECT job_id, tool, cwd, status, exit_code, created_at, started_at, finished_at, error FROM jobs ORDER BY created_at DESC LIMIT ?",
            (limit,),
            fetchall=True,
        )
        for r in rows:
            if r.get("error"):
                r["error"] = ctx.redact(str(r["error"]))
        hub_rows = ctx.mcp_hub.list_hub_jobs(limit) if ctx.mcp_hub is not None else []
        merged = sorted([*rows, *hub_rows], key=lambda item: float(item.get("created_at") or 0.0), reverse=True)[:limit]
        return JSONResponse({"ok": True, "count": len(merged), "jobs": merged})

    async def handle_jobs_get(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        job_id = request.path_params["job_id"]
        wait_raw = request.query_params.get("wait_sec", "").strip()
        wait_sec = 0.0
        if wait_raw:
            try:
                wait_sec = float(wait_raw)
            except ValueError:
                return _error_json(ctx, 400, "Invalid 'wait_sec' query parameter (must be a number 0..25)")
            if wait_sec != wait_sec or wait_sec < 0.0:
                return _error_json(ctx, 400, "Invalid 'wait_sec' query parameter (must be a number 0..25)")
            wait_sec = min(25.0, wait_sec)

        stdout_offset: int | None = None
        stderr_offset: int | None = None
        out_off_raw = request.query_params.get("stdout_offset", "").strip()
        if out_off_raw:
            try:
                stdout_offset = int(out_off_raw)
                if stdout_offset < 0:
                    raise ValueError()
            except ValueError:
                return _error_json(ctx, 400, "Invalid 'stdout_offset' query parameter (must be a non-negative integer)")
        err_off_raw = request.query_params.get("stderr_offset", "").strip()
        if err_off_raw:
            try:
                stderr_offset = int(err_off_raw)
                if stderr_offset < 0:
                    raise ValueError()
            except ValueError:
                return _error_json(ctx, 400, "Invalid 'stderr_offset' query parameter (must be a non-negative integer)")

        if job_id.startswith("hub_") and ctx.mcp_hub is not None:
            disc_req = request.scope.get("_orig_request") or request
            hub_row = await ctx.mcp_hub.get_hub_job(
                job_id,
                wait_sec=wait_sec,
                disconnect_check=disc_req.is_disconnected,
            )
            if hub_row is None:
                return _error_json(ctx, 404, f"Unknown job_id: {job_id}")
            full_stdout = hub_row.get("stdout") if isinstance(hub_row.get("stdout"), str) else ""
            out_total = len(full_stdout)
            if stdout_offset is not None:
                hub_row["stdout"] = full_stdout[min(stdout_offset, out_total) :]
            tail_raw = request.query_params.get("tail_chars", "").strip()
            if tail_raw:
                try:
                    tail_n = max(100, min(ctx.max_output_chars, int(tail_raw)))
                    if len(hub_row["stdout"]) > tail_n:
                        hub_row["stdout"] = hub_row["stdout"][-tail_n:]
                        hub_row["truncated"] = True
                except ValueError:
                    pass
            hub_row["stdout_total_len"] = out_total
            hub_row["stderr_total_len"] = 0
            hub_row["stdout_next_offset"] = out_total
            hub_row["stderr_next_offset"] = 0
            return JSONResponse({"ok": True, "job": hub_row})

        row = await asyncio.to_thread(_db_exec, ctx, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
        if not row:
            return _error_json(ctx, 404, f"Unknown job_id: {job_id}")
        if wait_sec > 0.0 and row["status"] in ("queued", "running"):
            disc_req = request.scope.get("_orig_request") or request
            await _wait_for_job_done(ctx, job_id, wait_sec, disc_req)
            row = await asyncio.to_thread(_db_exec, ctx, "SELECT * FROM jobs WHERE job_id=?", (job_id,), fetchone=True)
            if not row:
                return _error_json(ctx, 404, f"Unknown job_id: {job_id}")
        raw_args = json.loads(row.pop("args_json", "[]"))
        row["args"] = [ctx.redact(str(a)) for a in raw_args] if isinstance(raw_args, list) else []
        if row.get("error"):
            row["error"] = ctx.redact(str(row["error"]))
        row["truncated"] = bool(row["truncated"])
        row["running_live"] = row["status"] == "running"

        full_stdout = row.get("stdout") if isinstance(row.get("stdout"), str) else ""
        full_stderr = row.get("stderr") if isinstance(row.get("stderr"), str) else ""
        out_total = len(full_stdout)
        err_total = len(full_stderr)
        if stdout_offset is not None:
            row["stdout"] = full_stdout[min(stdout_offset, out_total) :]
        if stderr_offset is not None:
            row["stderr"] = full_stderr[min(stderr_offset, err_total) :]

        tail_raw = request.query_params.get("tail_chars", "").strip()
        if tail_raw:
            try:
                tail_n = max(100, min(ctx.max_output_chars, int(tail_raw)))
                if isinstance(row.get("stdout"), str) and len(row["stdout"]) > tail_n:
                    row["stdout"] = row["stdout"][-tail_n:]
                    row["truncated"] = True
                if isinstance(row.get("stderr"), str) and len(row["stderr"]) > tail_n:
                    row["stderr"] = row["stderr"][-tail_n:]
                    row["truncated"] = True
            except ValueError:
                pass
        row["stdout_total_len"] = out_total
        row["stderr_total_len"] = err_total
        row["stdout_next_offset"] = out_total
        row["stderr_next_offset"] = err_total
        if row["started_at"]:
            row["elapsed_sec"] = round((row["finished_at"] or time.time()) - row["started_at"], 2)
        compact_q = _parse_bool_flag(request.query_params.get("compact"), False)
        if compact_q and row["status"] not in ("queued", "running") and stdout_offset is None and stderr_offset is None:
            max_c_raw = request.query_params.get("max_compact_chars", "").strip()
            try:
                max_c = max(300, min(16000, int(max_c_raw))) if max_c_raw else MAX_COMPACT_OUTPUT_CHARS
            except ValueError:
                max_c = MAX_COMPACT_OUTPUT_CHARS
            comp = compact_command_output(
                str(row.get("stdout") or ""),
                str(row.get("stderr") or ""),
                tool=str(row.get("tool") or ""),
                exit_code=int(row.get("exit_code") if row.get("exit_code") is not None else 0),
                max_chars=max_c,
            )
            row["compact_output"] = comp["summary"]
            row["compact_source"] = (
                "stderr"
                if (out_total == 0 and err_total > 0)
                else ("stdout+stderr" if (out_total > 0 and err_total > 0) else "stdout")
            )
            row["stdout"] = comp["summary"]
            row["stderr"] = ""
            row["compacted"] = comp["compacted"]
            row["framework"] = comp["framework"]
            row["saved_pct"] = comp["saved_pct"]
            row["original_chars"] = comp["original_chars"]
        return JSONResponse({"ok": True, "job": row})

    async def handle_jobs_cancel(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", f"/jobs/{request.path_params['job_id']}/cancel")
        if w_err is not None:
            return w_err
        job_id = request.path_params["job_id"]
        if job_id.startswith("hub_") and ctx.mcp_hub is not None:
            hres = await ctx.mcp_hub.cancel_hub_job(job_id)
            if hres is None:
                return _error_json(ctx, 404, f"Unknown job_id: {job_id}")
            audit_event(ctx, ip, "POST", f"/jobs/{job_id}/cancel", 200, {"job_id": job_id, "status": hres.get("status")})
            return JSONResponse(hres)
        res = await _cancel_job_by_id(ctx, job_id, ip)
        if not res.get("ok"):
            return _error_json(ctx, 404, str(res.get("error", "Unknown job_id")))
        return JSONResponse(res)

    async def _check_proc_power_gate(ip: str, method: str, endpoint: str, *, mutating: bool) -> JSONResponse | None:
        if mutating:
            w_err = _check_write_allowed(ctx, ip, method, endpoint)
            if w_err is not None:
                return w_err
        if ctx.runtime.is_read_only() or not ctx.runtime.is_allow_shell():
            audit_event(ctx, ip, method, endpoint, 403, {"reason": "procs_disabled"})
            return _error_json(
                ctx,
                403,
                "Persistent process management is disabled (requires Power mode / TASK_GATEWAY_ALLOW_SHELL=1)",
                hint="Switch to Power mode in /ui or set TASK_GATEWAY_SECURITY_PROFILE=power in gateway.env.",
            )
        return None

    async def _do_procs_start(ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
        gate = await _check_proc_power_gate(ip, "POST", endpoint, mutating=True)
        if gate is not None:
            return gate
        command = body.get("command")
        if not isinstance(command, str) or not command.strip():
            return _error_json(ctx, 400, "'command' must be a non-empty string")
        cwd_resolved, rel_cwd, base_root, root_prefix = resolve_workspace_path_with_root(
            ctx, str(body.get("cwd", ".")), must_exist=True, reject_links=True
        )
        if not cwd_resolved.is_dir():
            return _error_json(ctx, 400, "cwd is not a directory")
        if root_prefix and _get_mount_mode(ctx, root_prefix) == "ro":
            raise GatewayPermissionError(
                f"Mount {root_prefix} is read-only (:ro); starting persistent processes is blocked there",
                hint=f"Switch {root_prefix} to Read-Write (:rw) in /ui -> Workspace to run processes inside it.",
            )
        wait_port = int(body.get("wait_port", 0) or 0)
        if wait_port == ctx.bind_port:
            return _error_json(ctx, 403, f"Refusing wait_port on gateway control port ({ctx.bind_port})")
        argv = _build_shell_argv(ctx, command, interactive_stdin=True)
        res = await asyncio.to_thread(
            ctx.procs.start,
            argv,
            cwd_resolved,
            rel_cwd,
            label=str(body.get("label", "") or ""),
            ready_pattern=str(body.get("ready_pattern", "") or ""),
            wait_port=wait_port,
            wait_timeout_sec=float(body.get("wait_timeout_sec", 0.0) or 0.0),
            base_root=base_root,
            display_command=command,
        )
        audit_event(
            ctx,
            ip,
            "POST",
            endpoint,
            200,
            {"proc_id": res.get("proc_id"), "cwd": rel_cwd, "cmd": _sanitize_args_for_audit(ctx, [command])},
        )
        return JSONResponse(res)

    async def _do_procs_read(ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
        gate = await _check_proc_power_gate(ip, "POST", endpoint, mutating=False)
        if gate is not None:
            return gate
        proc_id = str(body.get("proc_id", "")).strip()
        if not proc_id:
            return _error_json(ctx, 400, "'proc_id' is required")
        cursor = max(0, int(body.get("cursor", 0) or 0))
        max_chars = max(100, min(64000, int(body.get("max_chars", 16000) or 16000)))
        wait_sec = max(0.0, min(25.0, float(body.get("wait_sec", 0.0) or 0.0)))
        wait_pattern = str(body.get("wait_pattern", "") or "")
        res = await asyncio.to_thread(
            ctx.procs.read,
            proc_id,
            cursor=cursor,
            max_chars=max_chars,
            wait_sec=wait_sec,
            wait_pattern=wait_pattern,
        )
        return JSONResponse(res)

    async def _do_procs_write(ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
        gate = await _check_proc_power_gate(ip, "POST", endpoint, mutating=True)
        if gate is not None:
            return gate
        proc_id = str(body.get("proc_id", "")).strip()
        if not proc_id:
            return _error_json(ctx, 400, "'proc_id' is required")
        text = str(body.get("input") if "input" in body else body.get("data", ""))
        send_ctrl_c = bool(body.get("send_ctrl_c", False))
        wait_sec = max(0.0, min(15.0, float(body.get("wait_sec", 0.0) or 0.0)))
        wait_pattern = str(body.get("wait_pattern", "") or "")
        max_chars = max(100, min(64000, int(body.get("max_chars", 16000) or 16000)))
        res = await asyncio.to_thread(
            ctx.procs.write,
            proc_id,
            text,
            send_ctrl_c=send_ctrl_c,
            wait_sec=wait_sec,
            wait_pattern=wait_pattern,
            max_chars=max_chars,
        )
        audit_event(ctx, ip, "POST", endpoint, 200, {"proc_id": proc_id, "ctrl_c": send_ctrl_c, "bytes": res.get("bytes_written", 0)})
        return JSONResponse(res)

    async def _do_procs_list(ip: str, endpoint: str) -> JSONResponse:
        gate = await _check_proc_power_gate(ip, "GET", endpoint, mutating=False)
        if gate is not None:
            return gate
        items = await asyncio.to_thread(ctx.procs.list_procs)
        return JSONResponse({"ok": True, "count": len(items), "procs": items})

    async def _do_procs_stop(ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
        gate = await _check_proc_power_gate(ip, "POST", endpoint, mutating=True)
        if gate is not None:
            return gate
        proc_id = str(body.get("proc_id", "")).strip()
        if not proc_id:
            return _error_json(ctx, 400, "'proc_id' is required")
        res = await asyncio.to_thread(ctx.procs.stop, proc_id)
        audit_event(ctx, ip, "POST", endpoint, 200, {"proc_id": proc_id})
        return JSONResponse(res)

    async def handle_procs_start(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            return await _do_procs_start(ip, "/v1/procs/start", body)
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e))
        except PermissionError as e:
            audit_event(ctx, ip, "POST", "/v1/procs/start", 403, {"error": str(e)})
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", ""))
        except RuntimeError as e:
            return _error_json(ctx, 429 if "maximum" in str(e).lower() else 400, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_procs_read(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            pp_id = (request.path_params.get("proc_id") or "").strip()
            if pp_id and not str(body.get("proc_id", "")).strip():
                body = {**body, "proc_id": pp_id}
            return await _do_procs_read(ip, "/v1/procs/read", body)
        except KeyError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_procs_write(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            pp_id = (request.path_params.get("proc_id") or "").strip()
            if pp_id and not str(body.get("proc_id", "")).strip():
                body = {**body, "proc_id": pp_id}
            return await _do_procs_write(ip, "/v1/procs/write", body)
        except KeyError as e:
            return _error_json(ctx, 404, str(e))
        except RuntimeError as e:
            return _error_json(ctx, 409, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_procs_list(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        return await _do_procs_list(_client_ip(ctx, request), "/v1/procs/list")

    async def handle_procs_stop(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            return await _do_procs_stop(ip, "/v1/procs/stop", body)
        except KeyError as e:
            return _error_json(ctx, 404, str(e))
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_procs_manage(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        try:
            body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
            action = str(body.get("action", "")).strip().lower()
            if action == "start":
                return await _do_procs_start(ip, "/v1/procs/start", body)
            if action == "read":
                return await _do_procs_read(ip, "/v1/procs/read", body)
            if action == "write":
                return await _do_procs_write(ip, "/v1/procs/write", body)
            if action == "list":
                return await _do_procs_list(ip, "/v1/procs/list")
            if action == "stop":
                return await _do_procs_stop(ip, "/v1/procs/stop", body)
            return _error_json(ctx, 400, f"Invalid proc_manage action: {action!r} (expected start, read, write, list, or stop)")
        except KeyError as e:
            return _error_json(ctx, 404, str(e))
        except PermissionError as e:
            return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", ""))
        except RuntimeError as e:
            msg = str(e)
            return _error_json(ctx, 429 if "maximum" in msg.lower() else 409, msg)
        except Exception as e:
            return _error_json(ctx, 400, str(e))

    async def handle_checkpoints_list(request: Request) -> JSONResponse:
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

    async def handle_checkpoints_diff(request: Request) -> JSONResponse:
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

    async def handle_checkpoints_restore(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        cp_id = (request.path_params.get("cp_id") or "").strip()
        w_err = _check_write_allowed(ctx, ip, "POST", f"/v1/checkpoints/{cp_id}/restore")
        if w_err is not None:
            return w_err
        caller = get_caller_identity(request)
        try:
            def _locked_restore() -> dict[str, Any]:
                targets = _checkpoint_target_paths(ctx, cp_id)
                if targets:
                    with ctx.acquire_path_locks(targets):
                        return ctx.checkpoints.restore_checkpoint(cp_id)
                return ctx.checkpoints.restore_checkpoint(cp_id)

            res = await asyncio.to_thread(_locked_restore)
            audit_event(ctx, ip, "POST", f"/v1/checkpoints/{cp_id}/restore", 200, {"cp_id": cp_id})
            restored_paths = [
                str(p) for p in (res.get("restored") or res.get("paths") or []) if str(p or "").strip()
            ][:10]
            await asyncio.to_thread(
                _record_auto_activity,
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

    def _check_builtin_memory_enabled() -> JSONResponse | None:
        if not ctx.runtime.is_builtin_memory_enabled():
            return _error_json(
                ctx,
                403,
                "Built-in memory is disabled (TASK_GATEWAY_BUILTIN_MEMORY=0)",
                hint="Enable Built-in Memory in /ui -> Memory & Board or set TASK_GATEWAY_BUILTIN_MEMORY=1 in gateway.env.",
            )
        return None

    async def handle_memory_list(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        bm_err = _check_builtin_memory_enabled()
        if bm_err is not None:
            return bm_err
        qp = request.query_params
        principal = get_auth_principal(request)
        try:
            if _parse_bool_flag(qp.get("stats"), False):
                st = await asyncio.to_thread(ctx.memory.stats, principal=principal)
                return JSONResponse({"ok": True, **st})
            q = (qp.get("q") or "").strip()
            scope = (qp.get("scope") or "").strip()
            kind = (qp.get("kind") or "").strip()
            tag = (qp.get("tag") or "").strip()
            author = (qp.get("author") or "").strip()
            node_filter = (qp.get("node_id") or qp.get("node") or "").strip()
            if node_filter:
                deny = authorize_node_response(principal, node_filter)
                if deny is not None:
                    return deny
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
                node_id=node_filter,
                principal=principal,
            )
            return JSONResponse({"ok": True, **res})
        except PermissionError as e:
            return _error_json(ctx, 403, str(e))
        except (KeyError, FileNotFoundError) as e:
            return _error_json(ctx, 404, str(e))
        except ValueError as e:
            return _error_json(ctx, 400, str(e))

    async def handle_memory_get(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        bm_err = _check_builtin_memory_enabled()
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
            principal = get_auth_principal(request)
            res = await asyncio.to_thread(
                ctx.memory.get_memories, ids, max_total_chars=max_total_chars, principal=principal
            )
            return JSONResponse({"ok": True, **res})
        except BodyTooLargeError as e:
            return _error_json(ctx, 413, str(e))
        except PermissionError as e:
            return _error_json(ctx, 403, str(e))
        except (KeyError, FileNotFoundError) as e:
            return _error_json(ctx, 404, str(e))
        except ValueError as e:
            return _error_json(ctx, 400, str(e))

    async def handle_memory_save(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        bm_err = _check_builtin_memory_enabled()
        if bm_err is not None:
            return bm_err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/memory")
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
            principal = get_auth_principal(request)
            target_node_id = str(body.get("node_id") or body.get("node") or "local").strip() or "local"
            visibility = str(body.get("visibility") or "node").strip().lower()
            deny = authorize_node_response(principal, target_node_id)
            if deny is not None:
                return deny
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
                node_id=target_node_id,
                visibility=visibility,
                author_subject=principal.subject if principal else caller.principal_id,
                author_scope=scope,
                global_write=bool(principal.global_write) if principal else False,
                principal=principal,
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

    async def handle_memory_delete(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        bm_err = _check_builtin_memory_enabled()
        if bm_err is not None:
            return bm_err
        ip = _client_ip(ctx, request)
        mem_id = (request.path_params.get("mem_id") or "").strip()
        w_err = _check_write_allowed(ctx, ip, "DELETE", f"/v1/memory/{mem_id}")
        if w_err is not None:
            return w_err
        caller = get_caller_identity(request)
        principal = get_auth_principal(request)
        try:
            hard = _parse_bool_flag(request.query_params.get("hard"), False)
            res = await asyncio.to_thread(
                ctx.memory.delete_memory,
                mem_id,
                hard=hard,
                trust_tier=caller.trust,
                principal=principal,
                global_write=bool(principal.global_write) if principal else False,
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

    async def handle_memory_export(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        bm_err = _check_builtin_memory_enabled()
        if bm_err is not None:
            return bm_err
        qp = request.query_params
        principal = get_auth_principal(request)
        try:
            scope = (qp.get("scope") or "").strip()
            include_archived = _parse_bool_flag(qp.get("include_archived"), False)
            md = await asyncio.to_thread(
                ctx.memory.export_markdown,
                scope=scope,
                include_archived=include_archived,
                principal=principal,
            )
            return JSONResponse({"ok": True, "scope": scope, "markdown": md})
        except PermissionError as e:
            return _error_json(ctx, 403, str(e))
        except ValueError as e:
            return _error_json(ctx, 400, str(e))

    async def handle_collab_posts_list(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        qp = request.query_params
        principal = get_auth_principal(request)
        try:
            scope = (qp.get("scope") or "").strip()
            thread_id = (qp.get("thread_id") or "").strip()
            kind = (qp.get("kind") or "").strip()
            node_filter = (qp.get("node_id") or qp.get("node") or "").strip()
            if node_filter:
                deny = authorize_node_response(principal, node_filter)
                if deny is not None:
                    return deny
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
                    principal=principal,
                )
                return JSONResponse({"ok": True, **res})
            if threads_only:
                res = await asyncio.to_thread(
                    ctx.collab.list_threads, scope=scope, limit=limit, principal=principal
                )
                return JSONResponse({"ok": True, **res})
            res = await asyncio.to_thread(
                ctx.collab.read_posts,
                scope=scope,
                thread_id=thread_id,
                kind=kind,
                since_seq=since_seq,
                limit=limit,
                node_id=node_filter,
                principal=principal,
            )
            return JSONResponse({"ok": True, **res})
        except PermissionError as e:
            return _error_json(ctx, 403, str(e))
        except (KeyError, FileNotFoundError) as e:
            return _error_json(ctx, 404, str(e))
        except ValueError as e:
            return _error_json(ctx, 400, str(e))

    async def handle_collab_posts_create(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/collab/posts")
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
            principal = get_auth_principal(request)
            target_node_id = str(body.get("node_id") or body.get("node") or "local").strip() or "local"
            visibility = str(body.get("visibility") or "node").strip().lower()
            deny = authorize_node_response(principal, target_node_id)
            if deny is not None:
                return deny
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
                node_id=target_node_id,
                visibility=visibility,
                author_subject=principal.subject if principal else caller.principal_id,
                author_scope=scope,
                global_write=bool(principal.global_write) if principal else False,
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

    async def handle_collab_resume(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        qp = request.query_params
        scope = (qp.get("scope") or "").strip()
        thread_id = (qp.get("thread_id") or "").strip()
        principal = get_auth_principal(request)
        try:
            def _collect_resume() -> dict[str, Any]:
                bundle = ctx.collab.get_resume_bundle(scope=scope, thread_id=thread_id, principal=principal)
                ws = ctx.runtime.get_workspace_root()
                is_broad_ws = cfg.is_broad_root_dir(ws)
                proj = ""
                if scope.startswith("project:"):
                    proj = scope[len("project:"):]
                elif scope and scope != "global":
                    proj = scope
                elif not is_broad_ws:
                    proj = ws.name
                if principal is not None and not principal.can_access("local"):
                    recent_cps = []
                elif proj and is_broad_ws:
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
                    mem_dig = ctx.memory.get_spec_digest(project=proj, max_tokens=250, principal=principal)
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

    async def handle_collab_leases_list(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        try:
            principal = get_auth_principal(request)
            include_expired = _parse_bool_flag(request.query_params.get("include_expired"), False)
            node_filter = (request.query_params.get("node_id") or request.query_params.get("node") or "").strip()
            if node_filter:
                deny = authorize_node_response(principal, node_filter)
                if deny is not None:
                    return deny
            res = await asyncio.to_thread(
                ctx.collab.list_leases, include_expired=include_expired, node_id=node_filter, principal=principal
            )
            return JSONResponse({"ok": True, **res})
        except ValueError as e:
            return _error_json(ctx, 400, str(e))

    async def handle_collab_leases_claim(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/collab/leases")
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
            principal = get_auth_principal(request)
            target_node_id = str(body.get("node_id") or body.get("node") or "local").strip() or "local"
            deny = authorize_node_response(principal, target_node_id)
            if deny is not None:
                return deny
            lease_epoch = 0
            if target_node_id != "local" and ctx.node_registry is not None:
                ninfo = ctx.node_registry.get_node(target_node_id)
                if ninfo is not None:
                    lease_epoch = int(ninfo.get("lease_epoch") or 1)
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
                node_id=target_node_id,
                lease_epoch=lease_epoch,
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

    async def handle_collab_leases_release(request: Request) -> JSONResponse:
        ok, err = await _check_auth_async(ctx, request)
        if not ok:
            assert err is not None
            return err
        ip = _client_ip(ctx, request)
        w_err = _check_write_allowed(ctx, ip, "POST", "/v1/collab/leases/release")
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

    def _local_node_route(handler):
        async def _wrapped(request: Request) -> Response:
            ok, err = await _check_auth_async(ctx, request)
            if not ok:
                assert err is not None
                return err
            deny = authorize_node_response(get_auth_principal(request), "local")
            if deny is not None:
                return deny
            return await handler(request)

        _wrapped.__name__ = getattr(handler, "__name__", "_wrapped")
        return _wrapped

    routes = [
        Route("/health", handle_health, methods=["GET"]),
        Route("/v1/spec", handle_spec, methods=["GET"]),
        Route("/v1/files/list", _local_node_route(handle_files_list), methods=["GET"]),
        Route("/v1/files/glob", _local_node_route(handle_files_glob), methods=["POST"]),
        Route("/v1/files/search", _local_node_route(handle_files_search), methods=["POST"]),
        Route("/v1/files/search_batch", _local_node_route(handle_files_search_batch), methods=["POST"]),
        Route("/v1/files/outline", _local_node_route(handle_files_outline), methods=["POST"]),
        Route("/v1/files/read", _local_node_route(handle_files_read), methods=["POST"]),
        Route("/v1/files/read_batch", _local_node_route(handle_files_read_batch), methods=["POST"]),
        Route("/v1/files/read_image", _local_node_route(handle_files_read_image), methods=["POST"]),
        Route("/v1/office/read", _local_node_route(handle_office_read), methods=["POST"]),
        Route("/v1/office/write", _local_node_route(handle_office_write), methods=["POST"]),
        Route("/v1/files/patch", _local_node_route(handle_files_patch), methods=["POST"]),
        Route("/v1/files/patch_multi", _local_node_route(handle_files_patch_multi), methods=["POST"]),
        Route("/v1/files/write", _local_node_route(handle_files_write), methods=["POST"]),
        Route("/v1/files/move", _local_node_route(handle_files_move), methods=["POST"]),
        Route("/v1/files/delete", _local_node_route(handle_files_delete), methods=["POST"]),
        Route("/v1/net/local_http", _local_node_route(handle_local_http), methods=["POST"]),
        Route("/v1/desktop/handoff", _local_node_route(handle_desktop_handoff), methods=["POST"]),
        Route("/v1/shell", _local_node_route(handle_shell), methods=["POST"]),
        Route("/v1/exec", _local_node_route(handle_exec), methods=["POST"]),
        Route("/v1/procs/start", _local_node_route(handle_procs_start), methods=["POST"]),
        Route("/v1/procs/read", _local_node_route(handle_procs_read), methods=["POST"]),
        Route("/v1/procs/{proc_id}/read", _local_node_route(handle_procs_read), methods=["POST"]),
        Route("/v1/procs/write", _local_node_route(handle_procs_write), methods=["POST"]),
        Route("/v1/procs/{proc_id}/write", _local_node_route(handle_procs_write), methods=["POST"]),
        Route("/v1/procs/list", _local_node_route(handle_procs_list), methods=["GET"]),
        Route("/v1/procs/stop", _local_node_route(handle_procs_stop), methods=["POST"]),
        Route("/v1/checkpoints", _local_node_route(handle_checkpoints_list), methods=["GET"]),
        Route("/v1/checkpoints/{cp_id}/diff", _local_node_route(handle_checkpoints_diff), methods=["GET", "POST"]),
        Route("/v1/checkpoints/{cp_id}/restore", _local_node_route(handle_checkpoints_restore), methods=["POST"]),
        Route("/v1/memory", handle_memory_list, methods=["GET"]),
        Route("/v1/memory", handle_memory_save, methods=["POST"]),
        Route("/v1/memory/get", handle_memory_get, methods=["POST"]),
        Route("/v1/memory/export", handle_memory_export, methods=["GET"]),
        Route("/v1/memory/{mem_id}", handle_memory_delete, methods=["DELETE"]),
        Route("/v1/collab/posts", handle_collab_posts_list, methods=["GET"]),
        Route("/v1/collab/posts", handle_collab_posts_create, methods=["POST"]),
        Route("/v1/collab/resume", handle_collab_resume, methods=["GET"]),
        Route("/v1/collab/leases", handle_collab_leases_list, methods=["GET"]),
        Route("/v1/collab/leases", handle_collab_leases_claim, methods=["POST"]),
        Route("/v1/collab/leases/release", handle_collab_leases_release, methods=["POST"]),
        Route("/jobs", _local_node_route(handle_jobs_create), methods=["POST"]),
        Route("/jobs", _local_node_route(handle_jobs_list), methods=["GET"]),
        Route("/jobs/{job_id}", _local_node_route(handle_jobs_get), methods=["GET"]),
        Route("/jobs/{job_id}/cancel", _local_node_route(handle_jobs_cancel), methods=["POST"]),
    ]

    mcp_handlers: dict[str, Any] = {
        "spec": handle_spec,
        "files_list": handle_files_list,
        "files_glob": handle_files_glob,
        "files_search": handle_files_search,
        "files_search_batch": handle_files_search_batch,
        "files_outline": handle_files_outline,
        "files_read": handle_files_read,
        "files_read_batch": handle_files_read_batch,
        "files_read_image": handle_files_read_image,
        "office_read": handle_office_read,
        "office_write": handle_office_write,
        "files_patch": handle_files_patch,
        "files_patch_multi": handle_files_patch_multi,
        "files_write": handle_files_write,
        "files_move": handle_files_move,
        "files_delete": handle_files_delete,
        "local_http": handle_local_http,
        "desktop_handoff": handle_desktop_handoff,
        "shell": handle_shell,
        "exec": handle_exec,
        "procs_manage": handle_procs_manage,
        "procs_start": handle_procs_start,
        "procs_read": handle_procs_read,
        "procs_write": handle_procs_write,
        "procs_list": handle_procs_list,
        "procs_stop": handle_procs_stop,
        "checkpoints_list": handle_checkpoints_list,
        "checkpoints_diff": handle_checkpoints_diff,
        "checkpoints_restore": handle_checkpoints_restore,
        "memory_list": handle_memory_list,
        "memory_get": handle_memory_get,
        "memory_save": handle_memory_save,
        "memory_delete": handle_memory_delete,
        "memory_export": handle_memory_export,
        "collab_posts_list": handle_collab_posts_list,
        "collab_posts_create": handle_collab_posts_create,
        "collab_resume": handle_collab_resume,
        "collab_leases_list": handle_collab_leases_list,
        "collab_leases_claim": handle_collab_leases_claim,
        "collab_leases_release": handle_collab_leases_release,
        "jobs_create": handle_jobs_create,
        "jobs_list": handle_jobs_list,
        "jobs_get": handle_jobs_get,
        "jobs_cancel": handle_jobs_cancel,
    }

    return routes, mcp_handlers
