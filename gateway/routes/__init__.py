#!/usr/bin/env python3
"""
REST route package (`build_rest_routes(ctx)`) for Task-Gateway.

Assembles all `/health`, `/v1/*`, and `/jobs*` Starlette Routes bound to a
specific `GatewayContext`, plus the handler dispatch dictionary consumed by
`mcp_server`.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, Literal

from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from ..context import GatewayContext
from ._common import _NoRedirectLocal, _list_extra_allowed_tools
from .exec_jobs import (
    _AUTO_COMPACT_EXEMPT_SHELL_RE,
    handle_exec,
    handle_jobs_cancel,
    handle_jobs_create,
    handle_jobs_get,
    handle_jobs_list,
    handle_procs_list,
    handle_procs_manage,
    handle_procs_read,
    handle_procs_start,
    handle_procs_stop,
    handle_procs_write,
    handle_shell,
)
from .extras import (
    handle_desktop_handoff,
    handle_local_http,
    handle_office_read,
    handle_office_write,
)
from .files import (
    handle_checkpoints_diff,
    handle_checkpoints_list,
    handle_checkpoints_restore,
    handle_files_delete,
    handle_files_glob,
    handle_files_list,
    handle_files_move,
    handle_files_outline,
    handle_files_patch,
    handle_files_patch_multi,
    handle_files_read,
    handle_files_read_batch,
    handle_files_read_image,
    handle_files_search,
    handle_files_search_batch,
    handle_files_write,
)
from .state import (
    handle_collab_leases_claim,
    handle_collab_leases_list,
    handle_collab_leases_release,
    handle_collab_posts_create,
    handle_collab_posts_list,
    handle_collab_resume,
    handle_health,
    handle_memory_delete,
    handle_memory_export,
    handle_memory_get,
    handle_memory_list,
    handle_memory_save,
    handle_spec,
)

ROUTE_ACCESS_MAP: dict[tuple[str, str], Literal["read", "write", "mixed"]] = {
    ("GET", "/health"): "read",
    ("GET", "/v1/spec"): "read",
    ("GET", "/v1/files/list"): "read",
    ("POST", "/v1/files/glob"): "read",
    ("POST", "/v1/files/search"): "read",
    ("POST", "/v1/files/search_batch"): "read",
    ("POST", "/v1/files/outline"): "read",
    ("POST", "/v1/files/read"): "read",
    ("POST", "/v1/files/read_batch"): "read",
    ("POST", "/v1/files/read_image"): "read",
    ("POST", "/v1/office/read"): "read",
    ("POST", "/v1/office/write"): "write",
    ("POST", "/v1/files/patch"): "write",
    ("POST", "/v1/files/patch_multi"): "write",
    ("POST", "/v1/files/write"): "write",
    ("POST", "/v1/files/move"): "write",
    ("POST", "/v1/files/delete"): "write",
    ("POST", "/v1/net/local_http"): "mixed",
    ("POST", "/v1/desktop/handoff"): "write",
    ("POST", "/v1/shell"): "write",
    ("POST", "/v1/exec"): "mixed",
    ("POST", "/v1/procs/start"): "write",
    ("POST", "/v1/procs/read"): "write",
    ("POST", "/v1/procs/{proc_id}/read"): "write",
    ("POST", "/v1/procs/write"): "write",
    ("POST", "/v1/procs/{proc_id}/write"): "write",
    ("GET", "/v1/procs/list"): "write",
    ("POST", "/v1/procs/stop"): "write",
    ("GET", "/v1/checkpoints"): "read",
    ("GET", "/v1/checkpoints/{cp_id}/diff"): "read",
    ("POST", "/v1/checkpoints/{cp_id}/diff"): "read",
    ("POST", "/v1/checkpoints/{cp_id}/restore"): "write",
    ("GET", "/v1/memory"): "read",
    ("POST", "/v1/memory"): "write",
    ("POST", "/v1/memory/get"): "read",
    ("GET", "/v1/memory/export"): "read",
    ("DELETE", "/v1/memory/{mem_id}"): "write",
    ("GET", "/v1/collab/posts"): "read",
    ("POST", "/v1/collab/posts"): "write",
    ("GET", "/v1/collab/resume"): "read",
    ("GET", "/v1/collab/leases"): "read",
    ("POST", "/v1/collab/leases"): "write",
    ("POST", "/v1/collab/leases/release"): "write",
    ("POST", "/jobs"): "mixed",
    ("GET", "/jobs"): "read",
    ("GET", "/jobs/{job_id}"): "read",
    ("POST", "/jobs/{job_id}/cancel"): "write",
}

__all__ = [
    "ROUTE_ACCESS_MAP",
    "_AUTO_COMPACT_EXEMPT_SHELL_RE",
    "_NoRedirectLocal",
    "_list_extra_allowed_tools",
    "build_rest_routes",
]


def _bind(
    ctx: GatewayContext,
    fn: Callable[[GatewayContext, Request], Awaitable[JSONResponse]],
) -> Callable[[Request], Awaitable[JSONResponse]]:
    async def _handler(request: Request) -> JSONResponse:
        return await fn(ctx, request)

    _handler.__name__ = fn.__name__
    _handler.__qualname__ = fn.__qualname__
    return _handler


def build_rest_routes(ctx: GatewayContext) -> tuple[list[Route], dict[str, Any]]:
    """Return `(routes, mcp_handlers)` bound strictly to `ctx`."""
    bound_health = _bind(ctx, handle_health)
    bound_spec = _bind(ctx, handle_spec)
    bound_files_list = _bind(ctx, handle_files_list)
    bound_files_glob = _bind(ctx, handle_files_glob)
    bound_files_search = _bind(ctx, handle_files_search)
    bound_files_search_batch = _bind(ctx, handle_files_search_batch)
    bound_files_outline = _bind(ctx, handle_files_outline)
    bound_files_read = _bind(ctx, handle_files_read)
    bound_files_read_batch = _bind(ctx, handle_files_read_batch)
    bound_files_read_image = _bind(ctx, handle_files_read_image)
    bound_office_read = _bind(ctx, handle_office_read)
    bound_office_write = _bind(ctx, handle_office_write)
    bound_files_patch = _bind(ctx, handle_files_patch)
    bound_files_patch_multi = _bind(ctx, handle_files_patch_multi)
    bound_files_write = _bind(ctx, handle_files_write)
    bound_files_move = _bind(ctx, handle_files_move)
    bound_files_delete = _bind(ctx, handle_files_delete)
    bound_local_http = _bind(ctx, handle_local_http)
    bound_desktop_handoff = _bind(ctx, handle_desktop_handoff)
    bound_shell = _bind(ctx, handle_shell)
    bound_exec = _bind(ctx, handle_exec)
    bound_procs_manage = _bind(ctx, handle_procs_manage)
    bound_procs_start = _bind(ctx, handle_procs_start)
    bound_procs_read = _bind(ctx, handle_procs_read)
    bound_procs_write = _bind(ctx, handle_procs_write)
    bound_procs_list = _bind(ctx, handle_procs_list)
    bound_procs_stop = _bind(ctx, handle_procs_stop)
    bound_checkpoints_list = _bind(ctx, handle_checkpoints_list)
    bound_checkpoints_diff = _bind(ctx, handle_checkpoints_diff)
    bound_checkpoints_restore = _bind(ctx, handle_checkpoints_restore)
    bound_memory_list = _bind(ctx, handle_memory_list)
    bound_memory_get = _bind(ctx, handle_memory_get)
    bound_memory_save = _bind(ctx, handle_memory_save)
    bound_memory_delete = _bind(ctx, handle_memory_delete)
    bound_memory_export = _bind(ctx, handle_memory_export)
    bound_collab_posts_list = _bind(ctx, handle_collab_posts_list)
    bound_collab_posts_create = _bind(ctx, handle_collab_posts_create)
    bound_collab_resume = _bind(ctx, handle_collab_resume)
    bound_collab_leases_list = _bind(ctx, handle_collab_leases_list)
    bound_collab_leases_claim = _bind(ctx, handle_collab_leases_claim)
    bound_collab_leases_release = _bind(ctx, handle_collab_leases_release)
    bound_jobs_create = _bind(ctx, handle_jobs_create)
    bound_jobs_list = _bind(ctx, handle_jobs_list)
    bound_jobs_get = _bind(ctx, handle_jobs_get)
    bound_jobs_cancel = _bind(ctx, handle_jobs_cancel)

    routes = [
        Route("/health", bound_health, methods=["GET"]),
        Route("/v1/spec", bound_spec, methods=["GET"]),
        Route("/v1/files/list", bound_files_list, methods=["GET"]),
        Route("/v1/files/glob", bound_files_glob, methods=["POST"]),
        Route("/v1/files/search", bound_files_search, methods=["POST"]),
        Route("/v1/files/search_batch", bound_files_search_batch, methods=["POST"]),
        Route("/v1/files/outline", bound_files_outline, methods=["POST"]),
        Route("/v1/files/read", bound_files_read, methods=["POST"]),
        Route("/v1/files/read_batch", bound_files_read_batch, methods=["POST"]),
        Route("/v1/files/read_image", bound_files_read_image, methods=["POST"]),
        Route("/v1/office/read", bound_office_read, methods=["POST"]),
        Route("/v1/office/write", bound_office_write, methods=["POST"]),
        Route("/v1/files/patch", bound_files_patch, methods=["POST"]),
        Route("/v1/files/patch_multi", bound_files_patch_multi, methods=["POST"]),
        Route("/v1/files/write", bound_files_write, methods=["POST"]),
        Route("/v1/files/move", bound_files_move, methods=["POST"]),
        Route("/v1/files/delete", bound_files_delete, methods=["POST"]),
        Route("/v1/net/local_http", bound_local_http, methods=["POST"]),
        Route("/v1/desktop/handoff", bound_desktop_handoff, methods=["POST"]),
        Route("/v1/shell", bound_shell, methods=["POST"]),
        Route("/v1/exec", bound_exec, methods=["POST"]),
        Route("/v1/procs/start", bound_procs_start, methods=["POST"]),
        Route("/v1/procs/read", bound_procs_read, methods=["POST"]),
        Route("/v1/procs/{proc_id}/read", bound_procs_read, methods=["POST"]),
        Route("/v1/procs/write", bound_procs_write, methods=["POST"]),
        Route("/v1/procs/{proc_id}/write", bound_procs_write, methods=["POST"]),
        Route("/v1/procs/list", bound_procs_list, methods=["GET"]),
        Route("/v1/procs/stop", bound_procs_stop, methods=["POST"]),
        Route("/v1/checkpoints", bound_checkpoints_list, methods=["GET"]),
        Route("/v1/checkpoints/{cp_id}/diff", bound_checkpoints_diff, methods=["GET", "POST"]),
        Route("/v1/checkpoints/{cp_id}/restore", bound_checkpoints_restore, methods=["POST"]),
        Route("/v1/memory", bound_memory_list, methods=["GET"]),
        Route("/v1/memory", bound_memory_save, methods=["POST"]),
        Route("/v1/memory/get", bound_memory_get, methods=["POST"]),
        Route("/v1/memory/export", bound_memory_export, methods=["GET"]),
        Route("/v1/memory/{mem_id}", bound_memory_delete, methods=["DELETE"]),
        Route("/v1/collab/posts", bound_collab_posts_list, methods=["GET"]),
        Route("/v1/collab/posts", bound_collab_posts_create, methods=["POST"]),
        Route("/v1/collab/resume", bound_collab_resume, methods=["GET"]),
        Route("/v1/collab/leases", bound_collab_leases_list, methods=["GET"]),
        Route("/v1/collab/leases", bound_collab_leases_claim, methods=["POST"]),
        Route("/v1/collab/leases/release", bound_collab_leases_release, methods=["POST"]),
        Route("/jobs", bound_jobs_create, methods=["POST"]),
        Route("/jobs", bound_jobs_list, methods=["GET"]),
        Route("/jobs/{job_id}", bound_jobs_get, methods=["GET"]),
        Route("/jobs/{job_id}/cancel", bound_jobs_cancel, methods=["POST"]),
    ]

    mcp_handlers: dict[str, Any] = {
        "spec": bound_spec,
        "files_list": bound_files_list,
        "files_glob": bound_files_glob,
        "files_search": bound_files_search,
        "files_search_batch": bound_files_search_batch,
        "files_outline": bound_files_outline,
        "files_read": bound_files_read,
        "files_read_batch": bound_files_read_batch,
        "files_read_image": bound_files_read_image,
        "office_read": bound_office_read,
        "office_write": bound_office_write,
        "files_patch": bound_files_patch,
        "files_patch_multi": bound_files_patch_multi,
        "files_write": bound_files_write,
        "files_move": bound_files_move,
        "files_delete": bound_files_delete,
        "local_http": bound_local_http,
        "desktop_handoff": bound_desktop_handoff,
        "shell": bound_shell,
        "exec": bound_exec,
        "procs_manage": bound_procs_manage,
        "procs_start": bound_procs_start,
        "procs_read": bound_procs_read,
        "procs_write": bound_procs_write,
        "procs_list": bound_procs_list,
        "procs_stop": bound_procs_stop,
        "checkpoints_list": bound_checkpoints_list,
        "checkpoints_diff": bound_checkpoints_diff,
        "checkpoints_restore": bound_checkpoints_restore,
        "memory_list": bound_memory_list,
        "memory_get": bound_memory_get,
        "memory_save": bound_memory_save,
        "memory_delete": bound_memory_delete,
        "memory_export": bound_memory_export,
        "collab_posts_list": bound_collab_posts_list,
        "collab_posts_create": bound_collab_posts_create,
        "collab_resume": bound_collab_resume,
        "collab_leases_list": bound_collab_leases_list,
        "collab_leases_claim": bound_collab_leases_claim,
        "collab_leases_release": bound_collab_leases_release,
        "jobs_create": bound_jobs_create,
        "jobs_list": bound_jobs_list,
        "jobs_get": bound_jobs_get,
        "jobs_cancel": bound_jobs_cancel,
    }

    return routes, mcp_handlers
