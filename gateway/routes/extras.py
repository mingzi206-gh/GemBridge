#!/usr/bin/env python3
"""Office document, local loopback HTTP probe, and desktop handoff REST handlers."""

from __future__ import annotations

import asyncio
import errno
import json
import os
from pathlib import Path
import socket
import time
from typing import Any
import urllib.error
import urllib.request

from starlette.requests import Request
from starlette.responses import JSONResponse

from .. import desktop_bridge
from .. import office_ops
from ..context import GatewayContext
from ..exec_policy import _decode_bytes
from ..file_ops import _collect_write_advisories, _safe_create_checkpoint
from ..security import (
    BodyTooLargeError,
    _check_auth_async,
    _client_ip,
    _error_json,
    _read_json_body,
    audit_event,
    get_caller_identity,
    resolve_effective_profile,
    resolve_workspace_path,
    resolve_workspace_path_with_root,
)
from ._common import _NoRedirectLocal, _record_auto_activity, require_write_access


async def handle_local_http(ctx: GatewayContext, request: Request) -> JSONResponse:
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
            w_err = require_write_access(ctx, request, endpoint="/v1/net/local_http")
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


async def handle_office_read(ctx: GatewayContext, request: Request) -> JSONResponse:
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


async def handle_office_write(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/office/write")
    if w_err is not None:
        return w_err
    eff_profile = resolve_effective_profile(ctx, request)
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
        resolved, rel = resolve_workspace_path(
            ctx, raw_path, for_write=True, must_exist=False, reject_links=True, effective_profile=eff_profile
        )
        ext = office_ops.validate_office_extension(resolved.suffix, for_write=True)
        office_ops.ensure_format_dependency(ext)

        def _locked_office_write() -> tuple[dict[str, Any], dict[str, Any]]:
            with ctx.acquire_path_locks([resolved]):
                res_local = office_ops.write_office_document(
                    resolved,
                    rel,
                    body,
                    redact_fn=ctx.redact,
                    checkpoint_fn=lambda: _safe_create_checkpoint(
                        ctx, "office_write", [(resolved, rel)], effective_profile=eff_profile
                    ),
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
            ctx,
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


async def handle_desktop_handoff(ctx: GatewayContext, request: Request) -> JSONResponse:
    ok, err = await _check_auth_async(ctx, request)
    if not ok:
        assert err is not None
        return err
    ip = _client_ip(ctx, request)
    w_err = require_write_access(ctx, request, endpoint="/v1/desktop/handoff")
    if w_err is not None:
        return w_err

    def _desktop_open_file_validator(raw_path: str) -> Path:
        resolved, _, _, _ = resolve_workspace_path_with_root(
            ctx, raw_path, for_write=False, must_exist=True, reject_links=True
        )
        return resolved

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
