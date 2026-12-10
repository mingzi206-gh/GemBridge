#!/usr/bin/env python3
"""Shared helpers for `gateway.routes` submodules."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
import hashlib
import json
from pathlib import Path
from typing import TYPE_CHECKING, Any
import urllib.request

from starlette.requests import Request
from starlette.responses import JSONResponse

from .. import config as cfg
from .. import memory_store
from ..context import GatewayContext
from ..file_ops import (
    _checkpoint_path_validator,
    _checkpoint_sensitive_filter,
    _checkpoint_target_paths,
)
from ..security import _check_write_allowed, _client_ip, audit_event
from ..verify_and_compact import (
    MAX_COMPACT_OUTPUT_CHARS,
    run_inline_verify,
    validate_verify_spec,
)

if TYPE_CHECKING:
    from ..security import CallerIdentity


class _NoRedirectLocal(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _list_extra_allowed_tools(ctx: GatewayContext, eff_ro: bool, eff_shell: bool) -> list[str]:
    """Extension hook for adapters adding custom allowlisted tools to /v1/spec."""
    _ = (ctx, eff_ro, eff_shell)
    return []


def _call_list_extra_allowed_tools(ctx: GatewayContext, eff_ro: bool, eff_shell: bool) -> list[str]:
    """Resolve `_list_extra_allowed_tools` via `gateway.rest_routes` so monkeypatches remain live."""
    from .. import rest_routes as _rr

    return _rr._list_extra_allowed_tools(ctx, eff_ro, eff_shell)


def _compact_command_output(*args: Any, **kwargs: Any) -> dict[str, Any]:
    """Resolve `compact_command_output` via `gateway.rest_routes` so test spies remain live."""
    from .. import rest_routes as _rr

    return _rr.compact_command_output(*args, **kwargs)


def _call_find_rg_exec(ctx: GatewayContext) -> str | None:
    """Resolve `_find_rg_exec` via `gateway.rest_routes` so CI/test monkeypatches remain live."""
    from .. import rest_routes as _rr

    return _rr._find_rg_exec(ctx)


def _parse_bool_flag(raw: Any, default: bool = False) -> bool:
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().lower() in ("1", "true", "yes", "on")


def require_write_access(
    ctx: GatewayContext,
    request: Request,
    *,
    require_shell: bool = False,
    endpoint: str = "",
) -> JSONResponse | None:
    """Enforce caller-effective profile (readonly / standard vs power) and writes_paused on REST routes."""
    return _check_write_allowed(
        ctx,
        _client_ip(ctx, request),
        request.method,
        endpoint or request.url.path,
        request=request,
        require_shell=require_shell,
    )


def _prevalidate_patch_verify(
    ctx: GatewayContext,
    body: dict[str, Any],
    *,
    effective_profile: str | None = None,
) -> tuple[dict[str, Any] | None, bool, bool, int]:
    raw_verify = body.get("verify")
    if raw_verify is None or (isinstance(raw_verify, str) and not raw_verify.strip()):
        return None, False, True, MAX_COMPACT_OUTPUT_CHARS
    v_cwd = str(body.get("verify_cwd", ".") or ".")
    v_timeout = int(body.get("verify_timeout_sec", 20) or 20)
    rollback_on_fail = _parse_bool_flag(body.get("rollback_on_fail"), False)
    compact_flag = _parse_bool_flag(body.get("compact"), True)
    max_v_chars = max(300, min(16000, int(body.get("max_verify_chars", MAX_COMPACT_OUTPUT_CHARS) or MAX_COMPACT_OUTPUT_CHARS)))
    spec = validate_verify_spec(
        ctx,
        raw_verify,
        verify_cwd=v_cwd,
        verify_timeout_sec=v_timeout,
        effective_profile=effective_profile,
    )
    return spec, rollback_on_fail, compact_flag, max_v_chars


def _derive_activity_scope(ctx: GatewayContext, rel_paths: Sequence[str] | None = None) -> str:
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
    ctx: GatewayContext,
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
            scope=_derive_activity_scope(ctx, rel_paths),
            paths=rel_paths or (),
            summary=summary,
            ok=ok,
            checkpoint_id=checkpoint_id or "",
        )
    except Exception:
        pass


async def _finalize_patch_with_verify(
    ctx: GatewayContext,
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
    effective_profile: str | None = None,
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
            ctx,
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
            ctx,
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
            restore_validator = (
                (
                    lambda target: _checkpoint_path_validator(ctx, target, effective_profile=effective_profile)
                    and not _checkpoint_sensitive_filter(ctx, target, effective_profile=effective_profile)
                )
                if effective_profile is not None
                else None
            )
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
                    ctx.checkpoints.restore_checkpoint(str(cp_id), path_validator=restore_validator)
                    return True, ""
            targets = _checkpoint_target_paths(ctx, str(cp_id))
            if targets:
                with ctx.acquire_path_locks(targets):
                    ctx.checkpoints.restore_checkpoint(str(cp_id), path_validator=restore_validator)
            else:
                ctx.checkpoints.restore_checkpoint(str(cp_id), path_validator=restore_validator)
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
        ctx,
        caller,
        act_name,
        rel_paths=act_paths,
        summary=f"patched {', '.join(act_paths[:3])} | verify({verify_res['tool']}) FAIL rc={verify_res['exit_code']} {rb_note}{v_snip}",
        ok=False,
        checkpoint_id=str(cp_id or ""),
    )
    return JSONResponse(payload, status_code=200)
