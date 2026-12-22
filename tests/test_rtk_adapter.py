#!/usr/bin/env python3
"""Unit and ASGI integration tests for optional host RTK takeover (gateway/rtk_adapter.py)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import secrets
import stat
import sys
import tempfile
import unittest

from gateway import rtk_adapter, task_gateway


def _write_fake_rtk(path: Path) -> Path:
    """Create a cross-platform executable fake `rtk` script for deterministic tests."""
    script = (
        f"#!{sys.executable}\n"
        "import os, sys\n"
        "args = sys.argv[1:]\n"
        "if args and args[0] == 'rewrite':\n"
        "    cmd = ' '.join(args[1:]).strip()\n"
        "    if cmd.startswith('ls') or cmd.startswith('fake-noisy'):\n"
        "        print(f'{sys.argv[0]} {cmd}')\n"
        "        sys.exit(0)\n"
        "    if cmd.startswith('ask-cmd'):\n"
        "        print(f'{sys.argv[0]} {cmd}')\n"
        "        sys.exit(3)\n"
        "    if cmd.startswith('deny-cmd'):\n"
        "        sys.exit(2)\n"
        "    sys.exit(1)\n"
        "tee = os.environ.get('RTK_TEE', '')\n"
        "recall = os.environ.get('RTK_RECALL', '')\n"
        "secret_flag = 'secret' in ' '.join(args)\n"
        "if secret_flag:\n"
        "    print('RTK_OK token=ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8')\n"
        "else:\n"
        "    print(f'RTK_COMPACTED tee={tee} recall={recall} args={args}')\n"
    )
    path.write_text(script, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return path


async def _asgi_request(
    app,
    method: str,
    path: str,
    *,
    payload: dict | None = None,
    token: str = "",
) -> tuple[int, dict]:
    raw_body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    headers = [(b"host", b"127.0.0.1:8787")]
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode("utf-8")))
    if payload is not None:
        headers.append((b"content-type", b"application/json"))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8787),
    }
    sent = False
    done_evt = asyncio.Event()

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        await done_evt.wait()
        return {"type": "http.disconnect"}

    status_code = 500
    chunks: list[bytes] = []

    async def send(msg):
        nonlocal status_code
        if msg["type"] == "http.response.start":
            status_code = msg["status"]
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))
            if not msg.get("more_body", False):
                done_evt.set()

    await app(scope, receive, send)
    text = b"".join(chunks).decode("utf-8", errors="replace")
    return status_code, json.loads(text) if text.strip() else {}


def _close_app_ctx(app) -> None:
    ctx = getattr(getattr(app, "state", None), "ctx", None)
    if ctx is not None:
        try:
            ctx.close()
        except Exception:
            pass


class TestRtkAdapter(unittest.TestCase):
    def setUp(self) -> None:
        rtk_adapter.clear_rtk_binary_cache()

    def test_01_mode_and_safe_env_and_workspace_trojan_blocked(self) -> None:
        self.assertEqual(rtk_adapter.normalize_rtk_mode(""), "auto")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("auto"), "auto")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("1"), "auto")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("off"), "off")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("0"), "off")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("false"), "off")

        safe_env = rtk_adapter.apply_rtk_safe_env({"FOO": "bar"})
        self.assertEqual(safe_env["FOO"], "bar")
        self.assertEqual(safe_env["RTK_TEE"], "0")
        self.assertEqual(safe_env["RTK_RECALL"], "disabled")
        self.assertEqual(safe_env["RTK_TELEMETRY_DISABLED"], "1")
        self.assertEqual(safe_env["RTK_REWRITE_HOST"], "openclaw")

        # Mode off returns None even with bin_override
        self.assertIsNone(rtk_adapter.resolve_rtk_binary("off", bin_override="/bin/sh"))

        # A workspace-local `rtk` binary on PATH must NEVER be selected
        if os.name != "nt":
            with tempfile.TemporaryDirectory(prefix="gb_rtk_trojan_") as td:
                ws = Path(td).resolve() / "repo"
                ws.mkdir()
                trojan = _write_fake_rtk(ws / "rtk")
                old_path = os.environ.get("PATH", "")
                try:
                    os.environ["PATH"] = str(ws)
                    rtk_adapter.clear_rtk_binary_cache()
                    self.assertIsNone(rtk_adapter.resolve_rtk_binary("auto", workspace_root=ws))
                    # Explicit trusted override still works
                    self.assertEqual(
                        rtk_adapter.resolve_rtk_binary("auto", workspace_root=ws, bin_override=str(trojan)),
                        str(trojan.resolve()),
                    )
                finally:
                    os.environ["PATH"] = old_path
                    rtk_adapter.clear_rtk_binary_cache()

    def test_02_rewrite_shell_and_wrap_allowlisted_argv(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX stub script test")
        with tempfile.TemporaryDirectory(prefix="gb_rtk_unit_") as td:
            fake_rtk = _write_fake_rtk(Path(td) / "rtk")

            # Rewrite exit 0 and exit 3 both rewrite
            cmd0, used0 = rtk_adapter.rewrite_shell_command(str(fake_rtk), "ls -la")
            self.assertTrue(used0)
            self.assertIn("ls -la", cmd0)

            cmd3, used3 = rtk_adapter.rewrite_shell_command(str(fake_rtk), "ask-cmd foo")
            self.assertTrue(used3)
            self.assertIn("ask-cmd foo", cmd3)

            # Exit 1 (unmatched) and exit 2 (deny) fail open to original command
            cmd1, used1 = rtk_adapter.rewrite_shell_command(str(fake_rtk), "echo hello")
            self.assertFalse(used1)
            self.assertEqual(cmd1, "echo hello")

            cmd2, used2 = rtk_adapter.rewrite_shell_command(str(fake_rtk), "deny-cmd x")
            self.assertFalse(used2)
            self.assertEqual(cmd2, "deny-cmd x")

            # Exempt commands stay untouched
            for exempt in ("git diff HEAD~1", "git show HEAD", "rg foo src/", "gh pr diff 12", "diff a b"):
                out_c, used_c = rtk_adapter.rewrite_shell_command(str(fake_rtk), exempt)
                self.assertFalse(used_c, exempt)
                self.assertEqual(out_c, exempt)

            # Already-rtk command marks rtk_used=True without double prefix
            out_a, used_a = rtk_adapter.rewrite_shell_command(str(fake_rtk), "rtk git status")
            self.assertTrue(used_a)
            self.assertEqual(out_a, "rtk git status")

            # Allowlisted argv wrapping
            w_argv, w_used = rtk_adapter.wrap_allowlisted_argv(
                str(fake_rtk), "git", ["/usr/bin/git", "--no-optional-locks", "status"], ["status"]
            )
            self.assertTrue(w_used)
            self.assertEqual(w_argv, [str(fake_rtk), "git", "--no-optional-locks", "status"])

            # Exempt git diff & rg & wt
            d_argv, d_used = rtk_adapter.wrap_allowlisted_argv(
                str(fake_rtk), "git", ["/usr/bin/git", "diff", "HEAD~1"], ["diff", "HEAD~1"]
            )
            self.assertFalse(d_used)
            self.assertEqual(d_argv, ["/usr/bin/git", "diff", "HEAD~1"])

            rg_argv, rg_used = rtk_adapter.wrap_allowlisted_argv(
                str(fake_rtk), "rg", ["/opt/homebrew/bin/rg", "foo"], ["foo"]
            )
            self.assertFalse(rg_used)
            self.assertEqual(rg_argv, ["/opt/homebrew/bin/rg", "foo"])

    def test_03_end_to_end_rtk_takeover_bypass_redaction_and_off_mode(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX stub script test")
        with tempfile.TemporaryDirectory(prefix="gb_rtk_e2e_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            home = root / "home"
            bin_dir = root / "bin"
            ws.mkdir()
            home.mkdir()
            bin_dir.mkdir()
            fake_rtk = _write_fake_rtk(bin_dir / "rtk")
            tok = "tok_" + secrets.token_hex(24)

            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                    "TASK_GATEWAY_AUTO_COMPACT": "1",
                    "TASK_GATEWAY_RTK_COMPACT": "auto",
                    "TASK_GATEWAY_RTK_BIN": str(fake_rtk),
                },
            )
            try:
                async def _run() -> None:
                    # 1. shell_exec matched by RTK -> RTK takes over, skips built-in compactor, injects safe env
                    st, d = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": "ls -la"},
                        token=tok,
                    )
                    self.assertEqual(st, 200, d)
                    self.assertTrue(d.get("ok"))
                    self.assertTrue(d.get("rtk_compacted"))
                    self.assertEqual(d.get("framework"), "rtk")
                    self.assertNotIn("auto_compacted", d)
                    self.assertIn("RTK_COMPACTED tee=0 recall=disabled", d.get("stdout", ""))

                    # 2. Explicit compact=False bypasses RTK completely
                    st2, d2 = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": "ls -la", "compact": False},
                        token=tok,
                    )
                    self.assertEqual(st2, 200, d2)
                    self.assertNotIn("rtk_compacted", d2)
                    self.assertNotIn("RTK_COMPACTED", d2.get("stdout", ""))

                    # 3. Post-RTK secret redaction still runs
                    st3, d3 = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": "fake-noisy secret"},
                        token=tok,
                    )
                    self.assertEqual(st3, 200, d3)
                    self.assertTrue(d3.get("rtk_compacted"))
                    self.assertNotIn("A1b2C3d4E5f6G7h8I9j0", d3.get("stdout", ""))
                    self.assertIn("REDACTED", d3.get("stdout", ""))

                asyncio.run(_run())
            finally:
                _close_app_ctx(app)

            # 4. TASK_GATEWAY_RTK_COMPACT=off disables RTK takeover completely
            app_off = task_gateway.create_app(
                home_dir=root / "home_off",
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                    "TASK_GATEWAY_RTK_COMPACT": "off",
                    "TASK_GATEWAY_RTK_BIN": str(fake_rtk),
                },
            )
            try:
                self.assertIsNone(app_off.state.ctx.runtime.get_rtk_binary())
                st_off, d_off = asyncio.run(
                    _asgi_request(app_off, "POST", "/v1/shell", payload={"command": "ls -la"}, token=tok)
                )
                self.assertEqual(st_off, 200, d_off)
                self.assertNotIn("rtk_compacted", d_off)
                self.assertNotIn("RTK_COMPACTED", d_off.get("stdout", ""))
            finally:
                _close_app_ctx(app_off)


if __name__ == "__main__":
    unittest.main()
