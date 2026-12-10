#!/usr/bin/env python3
"""
Backward-compatible facade for `gateway.routes`.

Re-exports `build_rest_routes`, helper hooks, and monkeypatch targets
(`compact_command_output`, `urllib.request`) without defining any handler
implementations directly.
"""

from __future__ import annotations

import urllib.error  # noqa: F401
import urllib.request  # noqa: F401

from .exec_policy import _find_rg_exec
from .routes import (
    _AUTO_COMPACT_EXEMPT_SHELL_RE,
    _NoRedirectLocal,
    _list_extra_allowed_tools,
    build_rest_routes,
)
from .verify_and_compact import compact_command_output

__all__ = [
    "_AUTO_COMPACT_EXEMPT_SHELL_RE",
    "_NoRedirectLocal",
    "_find_rg_exec",
    "_list_extra_allowed_tools",
    "build_rest_routes",
    "compact_command_output",
    "urllib",
]
