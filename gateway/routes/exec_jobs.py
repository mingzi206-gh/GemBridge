#!/usr/bin/env python3
"""Sync exec, shell, persistent process, and async job REST handlers."""

from __future__ import annotations

import asyncio
import json
import re
import secrets
import subprocess
import threading
import time
from typing import Any

from starlette.requests import Request
from starlette.responses import JSONResponse

from ..context import GatewayContext
from ..exec_policy import (
    _build_allowlisted_argv,
    _build_shell_argv,
    _format_proc_output,
    _is_pure_sleep_command,
    _is_tool_call_readonly,
    _run_sync_proc,
    _safe_subprocess_env,
    _timeout_partial_json,
    extract_wt_merge_repo_from_argv,
    filter_rg_sensitive_output,
    get_repo_merge_lock,
)
from ..jobs_store import (
    _cancel_job_by_id,
    _db_exec,
    _get_active_wait_targets,
    _get_or_create_job_event,
    _prune_old_jobs,
    _run_job_worker,
    _wait_for_job_done,
)
from ..security import (
    BodyTooLargeError,
    GatewayPermissionError,
    _check_auth_async,
    _check_write_allowed,
    _client_ip,
    _error_json,
    _format_display_rel,
    _get_mount_mode,
    _read_json_body,
    _sanitize_args_for_audit,
    audit_event,
    get_caller_identity,
    resolve_workspace_path_with_root,
)
from ..verify_and_compact import MAX_COMPACT_OUTPUT_CHARS
from ._common import (
    _compact_command_output,
    _parse_bool_flag,
    _record_auto_activity,
)

_AUTO_COMPACT_EXEMPT_SHELL_RE = re.compile(
    r"^\s*(?:git\s+(?:(?:-C|-c)\s+\S+\s+)*(?:diff|show|log|blame|grep|status|ls-files)\b|rg\b)",
    re.IGNORECASE,
)


async def handle_shell(ctx: GatewayContext, request: Request) -> JSONResponse:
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
        explicit_compact = "compact" in body and body.get("compact") is not None
        raw_total_chars = len(out_s) + len(err_s)
        auto_compacted = False
        if explicit_compact:
            compact_flag = _parse_bool_flag(body.get("compact"), False)
        elif (
            ctx.runtime.is_auto_compact_enabled()
            and raw_total_chars > 8000
            and not _AUTO_COMPACT_EXEMPT_SHELL_RE.match(command)
        ):
            compact_flag = True
            auto_compacted = True
        else:
            compact_flag = False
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
            default_mc = 6000 if auto_compacted else MAX_COMPACT_OUTPUT_CHARS
            max_c = max(300, min(16000, int(body.get("max_compact_chars", default_mc) or default_mc)))
            comp = _compact_command_output(out_s, err_s, tool="shell", exit_code=rc, max_chars=max_c)
            summary_text = comp["summary"]
            if auto_compacted and comp["compacted"]:
                summary_text = (
                    f"{summary_text}\n[auto-compacted: {comp['original_chars']} -> {comp['compacted_chars']} chars; "
                    "rerun with compact=false for full output]"
                )
            shell_resp["stdout"] = summary_text
            shell_resp["stderr"] = ""
            shell_resp["compacted"] = comp["compacted"]
            shell_resp["framework"] = comp["framework"]
            shell_resp["saved_pct"] = comp["saved_pct"]
            shell_resp["original_chars"] = comp["original_chars"]
            if auto_compacted:
                shell_resp["auto_compacted"] = True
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
            ctx,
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


async def handle_exec(ctx: GatewayContext, request: Request) -> JSONResponse:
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
        _EXEMPT_GIT_SUBS = frozenset({"diff", "show", "log", "blame", "grep", "status", "ls-files"})
        _git_sub = ""
        if tool == "git":
            i_g = 0
            while i_g < len(args):
                tok_g = str(args[i_g]).strip()
                if tok_g in ("-C", "-c") and i_g + 1 < len(args):
                    i_g += 2
                    continue
                if tok_g.startswith("-"):
                    i_g += 1
                    continue
                _git_sub = tok_g.lower()
                break
        exempt_exec = (tool == "rg") or (tool == "git" and _git_sub in _EXEMPT_GIT_SUBS)
        explicit_compact = "compact" in body and body.get("compact") is not None
        raw_total_chars = len(out_s) + len(err_s)
        auto_compacted = False
        if explicit_compact:
            compact_flag = _parse_bool_flag(body.get("compact"), False)
        elif (not exempt_exec) and ctx.runtime.is_auto_compact_enabled() and raw_total_chars > 8000:
            compact_flag = True
            auto_compacted = True
        else:
            compact_flag = False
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
            default_mc = 6000 if auto_compacted else MAX_COMPACT_OUTPUT_CHARS
            max_c = max(300, min(16000, int(body.get("max_compact_chars", default_mc) or default_mc)))
            comp = _compact_command_output(out_s, err_s, tool=tool, exit_code=rc, max_chars=max_c)
            summary_text = comp["summary"]
            if auto_compacted and comp["compacted"]:
                summary_text = (
                    f"{summary_text}\n[auto-compacted: {comp['original_chars']} -> {comp['compacted_chars']} chars; "
                    "rerun with compact=false for full output]"
                )
            exec_resp["stdout"] = summary_text
            exec_resp["stderr"] = ""
            exec_resp["compacted"] = comp["compacted"]
            exec_resp["framework"] = comp["framework"]
            exec_resp["saved_pct"] = comp["saved_pct"]
            exec_resp["original_chars"] = comp["original_chars"]
            if auto_compacted:
                exec_resp["auto_compacted"] = True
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
                ctx,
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


async def handle_jobs_create(ctx: GatewayContext, request: Request) -> JSONResponse:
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
                    comp = _compact_command_output(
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


async def handle_jobs_list(ctx: GatewayContext, request: Request) -> JSONResponse:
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


async def handle_jobs_get(ctx: GatewayContext, request: Request) -> JSONResponse:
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
        comp = _compact_command_output(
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


async def handle_jobs_cancel(ctx: GatewayContext, request: Request) -> JSONResponse:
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


async def _check_proc_power_gate(
    ctx: GatewayContext,
    ip: str,
    method: str,
    endpoint: str,
    *,
    mutating: bool,
) -> JSONResponse | None:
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


async def _do_procs_start(ctx: GatewayContext, ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
    gate = await _check_proc_power_gate(ctx, ip, "POST", endpoint, mutating=True)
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


async def _do_procs_read(ctx: GatewayContext, ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
    gate = await _check_proc_power_gate(ctx, ip, "POST", endpoint, mutating=False)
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


async def _do_procs_write(ctx: GatewayContext, ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
    gate = await _check_proc_power_gate(ctx, ip, "POST", endpoint, mutating=True)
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


async def _do_procs_list(ctx: GatewayContext, ip: str, endpoint: str) -> JSONResponse:
    gate = await _check_proc_power_gate(ctx, ip, "GET", endpoint, mutating=False)
    if gate is not None:
        return gate
    items = await asyncio.to_thread(ctx.procs.list_procs)
    return JSONResponse({"ok": True, "count": len(items), "procs": items})


async def _do_procs_stop(ctx: GatewayContext, ip: str, endpoint: str, body: dict[str, Any]) -> JSONResponse:
    gate = await _check_proc_power_gate(ctx, ip, "POST", endpoint, mutating=True)
    if gate is not None:
        return gate
    proc_id = str(body.get("proc_id", "")).strip()
    if not proc_id:
        return _error_json(ctx, 400, "'proc_id' is required")
    res = await asyncio.to_thread(ctx.procs.stop, proc_id)
    audit_event(ctx, ip, "POST", endpoint, 200, {"proc_id": proc_id})
    return JSONResponse(res)


async def handle_procs_start(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        return await _do_procs_start(ctx, ip, "/v1/procs/start", body)
    except BodyTooLargeError as e:
        return _error_json(ctx, 413, str(e))
    except PermissionError as e:
        audit_event(ctx, ip, "POST", "/v1/procs/start", 403, {"error": str(e)})
        return _error_json(ctx, 403, str(e), hint=getattr(e, "hint", ""))
    except RuntimeError as e:
        return _error_json(ctx, 429 if "maximum" in str(e).lower() else 400, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_procs_read(ctx: GatewayContext, request: Request) -> JSONResponse:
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
        return await _do_procs_read(ctx, ip, "/v1/procs/read", body)
    except KeyError as e:
        return _error_json(ctx, 404, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_procs_write(ctx: GatewayContext, request: Request) -> JSONResponse:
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
        return await _do_procs_write(ctx, ip, "/v1/procs/write", body)
    except KeyError as e:
        return _error_json(ctx, 404, str(e))
    except RuntimeError as e:
        return _error_json(ctx, 409, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_procs_list(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    return await _do_procs_list(ctx, _client_ip(ctx, request), "/v1/procs/list")


async def handle_procs_stop(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        return await _do_procs_stop(ctx, ip, "/v1/procs/stop", body)
    except KeyError as e:
        return _error_json(ctx, 404, str(e))
    except Exception as e:
        return _error_json(ctx, 400, str(e))


async def handle_procs_manage(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    try:
        body = await _read_json_body(request, max_bytes=ctx.max_request_body_bytes)
        action = str(body.get("action", "")).strip().lower()
        if action == "start":
            return await _do_procs_start(ctx, ip, "/v1/procs/start", body)
        if action == "read":
            return await _do_procs_read(ctx, ip, "/v1/procs/read", body)
        if action == "write":
            return await _do_procs_write(ctx, ip, "/v1/procs/write", body)
        if action == "list":
            return await _do_procs_list(ctx, ip, "/v1/procs/list")
        if action == "stop":
            return await _do_procs_stop(ctx, ip, "/v1/procs/stop", body)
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
