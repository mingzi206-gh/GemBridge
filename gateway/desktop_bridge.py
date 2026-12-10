#!/usr/bin/env python3
"""
Opt-in local desktop handoff bridge for GemBridge (pure stdlib).

All actions require TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=1 (default OFF).
`clipboard_read` additionally requires TASK_GATEWAY_ALLOW_CLIPBOARD_READ=1 (default OFF)
and redacts secrets before returning.
"""

from __future__ import annotations

from collections import deque
import os
from pathlib import Path
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, Callable
import urllib.parse
import webbrowser

try:
    from . import config as cfg
except ImportError:
    import config as cfg  # type: ignore[no-redef]


_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

MAX_URL_CHARS = 2048
MAX_NOTIFY_TITLE_CHARS = 100
MAX_NOTIFY_BODY_CHARS = 200
NOTIFY_RATE_LIMIT_MAX = 5
NOTIFY_RATE_LIMIT_WINDOW_SEC = 60.0
MAX_CLIPBOARD_WRITE_BYTES = 64 * 1024
MAX_CLIPBOARD_READ_CHARS = 16 * 1024

BLOCKED_OPEN_FILE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".bat",
        ".cmd",
        ".ps1",
        ".psm1",
        ".psd1",
        ".vbs",
        ".vbe",
        ".js",
        ".mjs",
        ".cjs",
        ".jse",
        ".wsf",
        ".wsh",
        ".msi",
        ".msp",
        ".scr",
        ".com",
        ".pif",
        ".sh",
        ".bash",
        ".zsh",
        ".csh",
        ".ksh",
        ".command",
        ".app",
        ".lnk",
        ".url",
        ".desktop",
        ".reg",
        ".hta",
        ".jar",
        ".jnlp",
        ".py",
        ".pyw",
        ".rb",
        ".pl",
        ".php",
        ".dll",
        ".so",
        ".dylib",
        ".sys",
        ".drv",
        ".cpl",
        ".inf",
        ".scf",
        ".xlsm",
        ".docm",
        ".pptm",
        ".xlam",
        ".xlsb",
        ".xltm",
        ".dotm",
        ".iqy",
        ".slk",
    }
)


class DesktopRateLimitError(RuntimeError):
    """Raised when a desktop handoff action exceeds its rate limit."""


_NOTIFY_LOCK = threading.Lock()
_NOTIFY_TIMESTAMPS: deque[float] = deque()


def _reset_notify_rate_limit_for_tests() -> None:
    with _NOTIFY_LOCK:
        _NOTIFY_TIMESTAMPS.clear()


def _check_notify_rate_limit() -> None:
    now = time.monotonic()
    with _NOTIFY_LOCK:
        while _NOTIFY_TIMESTAMPS and (now - _NOTIFY_TIMESTAMPS[0]) >= NOTIFY_RATE_LIMIT_WINDOW_SEC:
            _NOTIFY_TIMESTAMPS.popleft()
        if len(_NOTIFY_TIMESTAMPS) >= NOTIFY_RATE_LIMIT_MAX:
            raise DesktopRateLimitError(
                f"Desktop notifications rate-limited (max {NOTIFY_RATE_LIMIT_MAX} per {int(NOTIFY_RATE_LIMIT_WINDOW_SEC)}s)"
            )
        _NOTIFY_TIMESTAMPS.append(now)


def _sanitize_single_line(text: str, max_len: int) -> str:
    cleaned = "".join(" " if ch in ("\r", "\n", "\t") else ch for ch in text if ord(ch) >= 32 and ord(ch) != 127)
    cleaned = " ".join(cleaned.split())
    return cleaned[:max_len]


def _find_powershell() -> str | None:
    return shutil.which("pwsh") or shutil.which("powershell")


def _validate_http_url(raw_url: str) -> str:
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("'url' must be a non-empty string")
    url = raw_url.strip()
    if len(url) > MAX_URL_CHARS:
        raise ValueError(f"'url' exceeds maximum length ({MAX_URL_CHARS} chars)")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in url):
        raise ValueError("'url' must not contain whitespace or control characters")
    parsed = urllib.parse.urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme {scheme!r}; only http:// and https:// are allowed")
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        raise ValueError("URLs containing userinfo (@) are not allowed")
    if not parsed.hostname:
        raise ValueError("URL must contain a valid hostname")
    return url


def _open_url_action(payload: dict[str, Any]) -> dict[str, Any]:
    url = _validate_http_url(str(payload.get("url", "")))
    opened = bool(webbrowser.open(url, new=2))
    return {"ok": True, "action": "open_url", "url": url, "opened": opened}


def _open_file_action(payload: dict[str, Any], path_validator: Callable[[str], Any] | None) -> dict[str, Any]:
    raw_path = payload.get("path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("'path' must be a non-empty string")
    if any(ch in raw_path for ch in ("\x00", "\r", "\n")):
        raise ValueError("'path' must not contain control characters")
    if path_validator is None:
        raise PermissionError("path_validator is required for open_file")

    validated = path_validator(raw_path.strip())
    if isinstance(validated, bool):
        if not validated:
            raise PermissionError(f"Path rejected by workspace validator: {raw_path}")
        resolved = Path(raw_path.strip()).expanduser().resolve(strict=True)
    elif isinstance(validated, (Path, str)):
        resolved = Path(validated).resolve(strict=True)
    else:
        raise PermissionError(f"Invalid path_validator return type for: {raw_path}")

    if cfg.is_link_or_junction(resolved):
        raise PermissionError(f"Refusing to open symlink or junction: {raw_path}")
    if not resolved.exists():
        raise FileNotFoundError(f"File not found: {raw_path}")

    suffix = resolved.suffix.lower()
    if suffix in BLOCKED_OPEN_FILE_EXTENSIONS:
        raise PermissionError(f"Refusing to open executable or script file type ({suffix}): {resolved.name}")
    if resolved.is_file() and os.name != "nt" and not suffix and os.access(resolved, os.X_OK):
        raise PermissionError(f"Refusing to open executable binary file: {resolved.name}")

    if os.name == "nt":
        os.startfile(str(resolved))  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(
            ["open", str(resolved)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    else:
        xdg = shutil.which("xdg-open")
        if not xdg:
            raise RuntimeError("xdg-open is not installed on this system")
        subprocess.Popen(
            [xdg, str(resolved)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    return {"ok": True, "action": "open_file", "path": raw_path.strip(), "resolved": str(resolved)}


def _notify_action(payload: dict[str, Any]) -> dict[str, Any]:
    raw_title = payload.get("title", "GemBridge")
    raw_body = payload.get("body") if "body" in payload else payload.get("message", "")
    if not isinstance(raw_title, str) or not isinstance(raw_body, str):
        raise ValueError("'title' and 'body' must be strings")
    title = _sanitize_single_line(raw_title, MAX_NOTIFY_TITLE_CHARS) or "GemBridge"
    body = _sanitize_single_line(raw_body, MAX_NOTIFY_BODY_CHARS)
    if not body:
        raise ValueError("'body' must be a non-empty string")

    _check_notify_rate_limit()

    env = os.environ.copy()
    env["GB_NOTIFY_TITLE"] = title
    env["GB_NOTIFY_BODY"] = body
    delivered = False

    if os.name == "nt":
        ps_bin = _find_powershell()
        if not ps_bin:
            raise RuntimeError("PowerShell is not available for desktop notifications")
        ps_script = (
            "Add-Type -AssemblyName System.Windows.Forms; "
            "Add-Type -AssemblyName System.Drawing; "
            "$n = New-Object System.Windows.Forms.NotifyIcon; "
            "$n.Icon = [System.Drawing.SystemIcons]::Information; "
            "$n.BalloonTipTitle = $env:GB_NOTIFY_TITLE; "
            "$n.BalloonTipText = $env:GB_NOTIFY_BODY; "
            "$n.Visible = $true; "
            "$n.ShowBalloonTip(4000); "
            "Start-Sleep -Milliseconds 300; "
            "$n.Dispose()"
        )
        proc = subprocess.run(
            [ps_bin, "-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", ps_script],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=6,
            creationflags=_CREATE_NO_WINDOW,
        )
        delivered = proc.returncode == 0
    elif sys.platform == "darwin":
        osa = shutil.which("osascript")
        if not osa:
            raise RuntimeError("osascript is not available on this system")
        proc = subprocess.run(
            [
                osa,
                "-e",
                'display notification (system attribute "GB_NOTIFY_BODY") with title (system attribute "GB_NOTIFY_TITLE")',
            ],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        delivered = proc.returncode == 0
    else:
        ns = shutil.which("notify-send")
        if not ns:
            raise RuntimeError("notify-send is not installed on this system")
        proc = subprocess.run(
            [ns, "--", title, body],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        delivered = proc.returncode == 0

    return {"ok": True, "action": "notify", "title": title, "body": body, "delivered": delivered}


def _clipboard_write_action(payload: dict[str, Any]) -> dict[str, Any]:
    text = payload.get("text")
    if not isinstance(text, str):
        raise ValueError("'text' must be a string")
    if "\x00" in text:
        raise ValueError("'text' must not contain NUL bytes")
    raw_utf8 = text.encode("utf-8")
    if len(raw_utf8) > MAX_CLIPBOARD_WRITE_BYTES:
        raise ValueError(f"Clipboard text exceeds maximum size ({MAX_CLIPBOARD_WRITE_BYTES} bytes)")

    if os.name == "nt":
        ps_bin = _find_powershell()
        wrote = False
        if ps_bin:
            ps_script = (
                "$OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
                "[Console]::InputEncoding = $OutputEncoding; "
                "$txt = [Console]::In.ReadToEnd(); "
                "Set-Clipboard -Value $txt"
            )
            try:
                proc = subprocess.run(
                    [ps_bin, "-NoLogo", "-NoProfile", "-Command", ps_script],
                    input=raw_utf8,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                    creationflags=_CREATE_NO_WINDOW,
                )
                wrote = proc.returncode == 0
            except Exception:
                wrote = False
        if not wrote:
            clip_bin = shutil.which("clip")
            if not clip_bin:
                raise RuntimeError("Clipboard utility (Set-Clipboard / clip) not available")
            proc = subprocess.run(
                [clip_bin],
                input=text.encode("utf-16"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                creationflags=_CREATE_NO_WINDOW,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"clip failed with exit code {proc.returncode}")
    elif sys.platform == "darwin":
        pbcopy = shutil.which("pbcopy")
        if not pbcopy:
            raise RuntimeError("pbcopy is not available on this system")
        subprocess.run(
            [pbcopy],
            input=raw_utf8,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=5,
        )
    else:
        cmd: list[str] | None = None
        for cand in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
            if shutil.which(cand[0]):
                cmd = cand
                break
        if cmd is None:
            raise RuntimeError("No clipboard write utility found (wl-copy / xclip / xsel)")
        subprocess.run(
            cmd,
            input=raw_utf8,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=5,
        )

    return {"ok": True, "action": "clipboard_write", "bytes": len(raw_utf8), "chars": len(text)}


def _clipboard_read_action(
    *,
    allow_clipboard_read: bool,
    redact_fn: Callable[[str], str] | None,
) -> dict[str, Any]:
    if not allow_clipboard_read:
        raise PermissionError(
            "Clipboard read is disabled (enable TASK_GATEWAY_ALLOW_CLIPBOARD_READ=1 or toggle it in /ui)"
        )

    raw_text = ""
    if os.name == "nt":
        ps_bin = _find_powershell()
        if not ps_bin:
            raise RuntimeError("PowerShell is not available to read clipboard")
        ps_script = (
            "$OutputEncoding = [System.Text.UTF8Encoding]::new($false); "
            "[Console]::OutputEncoding = $OutputEncoding; "
            "$v = Get-Clipboard -Raw; "
            "if ($null -ne $v) { [Console]::Out.Write($v) }"
        )
        proc = subprocess.run(
            [ps_bin, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            timeout=5,
            creationflags=_CREATE_NO_WINDOW,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Get-Clipboard failed with exit code {proc.returncode}")
        raw_text = proc.stdout.decode("utf-8", errors="replace")
    elif sys.platform == "darwin":
        pbpaste = shutil.which("pbpaste")
        if not pbpaste:
            raise RuntimeError("pbpaste is not available on this system")
        proc = subprocess.run([pbpaste], capture_output=True, check=True, timeout=5)
        raw_text = proc.stdout.decode("utf-8", errors="replace")
    else:
        cmd: list[str] | None = None
        for cand in (
            ["wl-paste", "--no-newline"],
            ["xclip", "-selection", "clipboard", "-o"],
            ["xsel", "--clipboard", "--output"],
        ):
            if shutil.which(cand[0]):
                cmd = cand
                break
        if cmd is None:
            raise RuntimeError("No clipboard read utility found (wl-paste / xclip / xsel)")
        proc = subprocess.run(cmd, capture_output=True, check=True, timeout=5)
        raw_text = proc.stdout.decode("utf-8", errors="replace")

    truncated = len(raw_text) > MAX_CLIPBOARD_READ_CHARS
    if truncated:
        raw_text = raw_text[:MAX_CLIPBOARD_READ_CHARS]
    eff_redact = redact_fn or cfg.redact_secrets
    redacted = eff_redact(raw_text)
    return {
        "ok": True,
        "action": "clipboard_read",
        "text": redacted,
        "chars": len(redacted),
        "truncated": truncated,
    }


def execute_desktop_handoff(
    action: str,
    payload: dict[str, Any] | None = None,
    *,
    allow_desktop_handoff: bool,
    allow_clipboard_read: bool,
    path_validator: Callable[[str], Any] | None = None,
    redact_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """
    Execute an opt-in local desktop handoff action with strict safety checks.

    Supported actions:
      - open_url
      - open_file
      - notify
      - clipboard_write
      - clipboard_read (requires both allow_desktop_handoff and allow_clipboard_read)
    """
    if not allow_desktop_handoff:
        raise PermissionError(
            "Local desktop handoff is disabled (enable TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF=1 or toggle it in /ui)"
        )
    if not isinstance(action, str) or not action.strip():
        raise ValueError("'action' must be a non-empty string")
    body = payload if isinstance(payload, dict) else {}
    act = action.strip().lower()

    if act == "open_url":
        return _open_url_action(body)
    if act == "open_file":
        return _open_file_action(body, path_validator)
    if act == "notify":
        return _notify_action(body)
    if act == "clipboard_write":
        return _clipboard_write_action(body)
    if act == "clipboard_read":
        return _clipboard_read_action(allow_clipboard_read=allow_clipboard_read, redact_fn=redact_fn)
    raise ValueError(
        f"Unsupported desktop_handoff action {action!r}; expected one of: open_url, open_file, notify, clipboard_write, clipboard_read"
    )
