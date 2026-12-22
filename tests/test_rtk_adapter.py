#!/usr/bin/env python3
"""Unit and ASGI 3.0 end-to-end tests for optional host RTK takeover (`gateway/rtk_adapter.py`)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import secrets
import stat
import subprocess
import sys
import tempfile
import time
from typing import Any
from unittest.mock import patch
import unittest

from gateway import rtk_adapter, task_gateway


def _write_fake_rtk(dir_path: Path, name: str = "rtk") -> Path:
    """
    Create a deterministic, cross-platform executable stub `rtk` in `dir_path`.

    Matches real `rtk 1.2.1` behavior on `rtk rewrite`: prints bare `rtk <cmd>` (not `sys.argv[0]`)
    so tests also verify executable pinning when `rtk` is outside `PATH`.
    """
    dir_path.mkdir(parents=True, exist_ok=True)
    impl_py = dir_path / f"_{name}_impl.py"
    impl_code = (
        "import os, sys, time\n"
        "args = sys.argv[1:]\n"
        "if args and args[0] == 'rewrite':\n"
        "    cmd = ' '.join(args[1:]).strip()\n"
        "    if cmd.startswith('slow-rewrite'):\n"
        "        time.sleep(2.0)\n"
        "        print('rtk ' + cmd)\n"
        "        sys.exit(0)\n"
        "    if any(cmd.startswith(p) for p in ('ls', 'fake-noisy', 'fake-big', 'fake-huge', 'git commit')):\n"
        "        # Real `rtk rewrite` outputs bare `rtk <subcmd>`\n"
        "        print('rtk ' + cmd)\n"
        "        sys.exit(0)\n"
        "    if cmd.startswith('ask-cmd'):\n"
        "        print('rtk ' + cmd)\n"
        "        sys.exit(3)\n"
        "    if cmd.startswith('deny-cmd'):\n"
        "        sys.exit(2)\n"
        "    sys.exit(1)\n"
        "tee = os.environ.get('RTK_TEE', '')\n"
        "recall = os.environ.get('RTK_RECALL', '')\n"
        "tel = os.environ.get('RTK_TELEMETRY_DISABLED', '')\n"
        "host = os.environ.get('RTK_REWRITE_HOST', '')\n"
        "joined = ' '.join(args)\n"
        "if 'secret' in joined:\n"
        "    tok = 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'\n"
        "    print(f'RTK_OK tee={tee} recall={recall} token={tok}')\n"
        "elif 'fake-big' in joined:\n"
        "    # >13 KB output to prove built-in auto-compactor (>12 KB) does NOT double-compact RTK output\n"
        "    print(f'RTK_BIG_HEAD tee={tee} recall={recall} tel={tel} host={host}')\n"
        "    for i in range(220):\n"
        "        print(f'RTK_SEMANTIC_LINE_{i:03d}_' + ('k' * 42))\n"
        "    print('RTK_BIG_TAIL')\n"
        "elif 'fake-huge' in joined:\n"
        "    # >40 KB output to prove 32 KB gateway hard truncation still applies post-RTK\n"
        "    for i in range(600):\n"
        "        print(f'RTK_HUGE_{i:03d}_' + ('m' * 64))\n"
        "else:\n"
        "    print(f'RTK_COMPACTED tee={tee} recall={recall} tel={tel} host={host} args={args}')\n"
    )
    impl_py.write_text(impl_code, encoding="utf-8")

    if os.name == "nt":
        wrapper = dir_path / f"{name}.cmd"
        wrapper.write_text(
            f'@echo off\r\n"{sys.executable}" "{impl_py}" %*\r\n',
            encoding="utf-8",
        )
        return wrapper

    wrapper = dir_path / name
    wrapper.write_text(
        f"#!{sys.executable}\nimport runpy, sys\nsys.argv[0] = {str(wrapper)!r}\nrunpy.run_path({str(impl_py)!r}, run_name='__main__')\n",
        encoding="utf-8",
    )
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return wrapper


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    query: str = "",
    payload: dict[str, Any] | None = None,
    token: str = "",
) -> tuple[int, dict[str, Any]]:
    raw_body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else b""
    headers: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8787")]
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode("ascii")))
    if payload is not None:
        headers.append((b"content-type", b"application/json"))
        headers.append((b"content-length", str(len(raw_body)).encode("ascii")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query.encode("ascii"),
        "headers": headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8787),
    }
    sent = False
    done_evt = asyncio.Event()

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        await done_evt.wait()
        return {"type": "http.disconnect"}

    status_code = 500
    chunks: list[bytes] = []

    async def send(msg: dict[str, Any]) -> None:
        nonlocal status_code
        if msg["type"] == "http.response.start":
            status_code = int(msg["status"])
        elif msg["type"] == "http.response.body":
            chunks.append(bytes(msg.get("body") or b""))
            if not msg.get("more_body", False):
                done_evt.set()

    await app(scope, receive, send)
    text = b"".join(chunks).decode("utf-8", errors="replace")
    return status_code, json.loads(text) if text.strip() else {}


def _close_app_ctx(app: Any) -> None:
    ctx = getattr(getattr(app, "state", None), "ctx", None)
    if ctx is not None:
        for fn_name in ("close", "flush_and_close_log_handles"):
            fn = getattr(ctx, fn_name, None)
            if callable(fn):
                try:
                    fn()
                except Exception:
                    pass


class TestRtkAdapter(unittest.TestCase):
    def setUp(self) -> None:
        rtk_adapter.clear_rtk_binary_cache()

    def test_01_mode_safe_env_and_workspace_trojan_blocked(self) -> None:
        self.assertEqual(rtk_adapter.normalize_rtk_mode(""), "auto")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("auto"), "auto")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("1"), "auto")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("off"), "off")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("0"), "off")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("false"), "off")
        self.assertEqual(rtk_adapter.normalize_rtk_mode("disabled"), "off")

        safe_env = rtk_adapter.apply_rtk_safe_env({"FOO": "bar"})
        self.assertEqual(safe_env["FOO"], "bar")
        self.assertEqual(safe_env["RTK_TEE"], "0")
        self.assertEqual(safe_env["RTK_RECALL"], "disabled")
        self.assertEqual(safe_env["RTK_TELEMETRY_DISABLED"], "1")
        self.assertEqual(safe_env["RTK_SUPPRESS_HOOK_WARNING"], "1")
        self.assertEqual(safe_env["RTK_REWRITE_HOST"], "openclaw")

        with tempfile.TemporaryDirectory(prefix="gb_rtk_trojan_") as td:
            root = Path(td).resolve()
            ws = root / "repo"
            trusted_dir = root / "trusted_bin"
            ws.mkdir()
            trojan = _write_fake_rtk(ws)
            trusted = _write_fake_rtk(trusted_dir)

            # mode=off returns None even when bin_override points to a valid executable
            self.assertIsNone(rtk_adapter.resolve_rtk_binary("off", workspace_root=ws, bin_override=str(trusted)))

            old_path = os.environ.get("PATH", "")
            try:
                # 1. Workspace-local `rtk` alone on PATH is rejected
                os.environ["PATH"] = str(ws)
                rtk_adapter.clear_rtk_binary_cache()
                self.assertIsNone(rtk_adapter.resolve_rtk_binary("auto", workspace_root=ws))

                # 2. Workspace-local `rtk` earlier on PATH cannot shadow a trusted host `rtk` later on PATH
                os.environ["PATH"] = f"{ws}{os.pathsep}{trusted_dir}"
                rtk_adapter.clear_rtk_binary_cache()
                self.assertEqual(
                    rtk_adapter.resolve_rtk_binary("auto", workspace_root=ws),
                    str(trusted.resolve()),
                )

                # 3. Symlink inside workspace pointing to external binary is still rejected
                if os.name != "nt":
                    sym_ws = root / "sym_repo"
                    sym_ws.mkdir()
                    (sym_ws / "rtk").symlink_to(trusted)
                    os.environ["PATH"] = str(sym_ws)
                    rtk_adapter.clear_rtk_binary_cache()
                    self.assertIsNone(rtk_adapter.resolve_rtk_binary("auto", workspace_root=sym_ws))

                # 4. When workspace_root IS the user's broad home directory, ~/.local/bin/rtk is allowed
                #    while ~/evil_repo/rtk remains blocked.
                fake_home = root / "fake_home"
                local_bin = fake_home / ".local" / "bin"
                evil_sub = fake_home / "evil_repo"
                home_rtk = _write_fake_rtk(local_bin)
                _write_fake_rtk(evil_sub)
                with patch("gateway.rtk_adapter.Path.home", return_value=fake_home):
                    os.environ["PATH"] = str(evil_sub)
                    rtk_adapter.clear_rtk_binary_cache()
                    self.assertIsNone(rtk_adapter.resolve_rtk_binary("auto", workspace_root=fake_home))

                    os.environ["PATH"] = f"{evil_sub}{os.pathsep}{local_bin}"
                    rtk_adapter.clear_rtk_binary_cache()
                    self.assertEqual(
                        rtk_adapter.resolve_rtk_binary("auto", workspace_root=fake_home),
                        str(home_rtk.resolve()),
                    )

                # 5. Explicit bin_override works deterministically
                self.assertEqual(
                    rtk_adapter.resolve_rtk_binary("auto", workspace_root=ws, bin_override=str(trojan)),
                    str(trojan.resolve()),
                )
            finally:
                os.environ["PATH"] = old_path
                rtk_adapter.clear_rtk_binary_cache()

    def test_02_rewrite_shell_and_wrap_allowlisted_argv(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_rtk_unit_") as td:
            fake_rtk = _write_fake_rtk(Path(td).resolve() / "custom bin")

            # Exit 0 and exit 3 both rewrite AND pin bare `rtk` to the resolved `fake_rtk` path
            cmd0, used0 = rtk_adapter.rewrite_shell_command(str(fake_rtk), "ls -la")
            self.assertTrue(used0)
            self.assertIn("ls -la", cmd0)
            self.assertIn(str(fake_rtk), cmd0)

            cmd3, used3 = rtk_adapter.rewrite_shell_command(str(fake_rtk), "ask-cmd foo")
            self.assertTrue(used3)
            self.assertIn("ask-cmd foo", cmd3)
            self.assertIn(str(fake_rtk), cmd3)

            # Exit 1 (unmatched), exit 2 (deny), timeout, and missing binary all fail open
            cmd1, used1 = rtk_adapter.rewrite_shell_command(str(fake_rtk), "echo hello")
            self.assertFalse(used1)
            self.assertEqual(cmd1, "echo hello")

            cmd2, used2 = rtk_adapter.rewrite_shell_command(str(fake_rtk), "deny-cmd x")
            self.assertFalse(used2)
            self.assertEqual(cmd2, "deny-cmd x")

            cmd_to, used_to = rtk_adapter.rewrite_shell_command(
                str(fake_rtk), "slow-rewrite now", timeout_sec=0.15
            )
            self.assertFalse(used_to)
            self.assertEqual(cmd_to, "slow-rewrite now")

            cmd_err, used_err = rtk_adapter.rewrite_shell_command(
                str(Path(td) / "nonexistent_rtk"), "ls -la"
            )
            self.assertFalse(used_err)
            self.assertEqual(cmd_err, "ls -la")

            # Lossless-exempt commands (standalone AND compound chains) stay untouched
            exempt_cmds = (
                "git diff HEAD~1",
                "git --no-pager -C sub show HEAD",
                "git blame README.md",
                "git grep foo",
                "git ls-files",
                "rg foo src/",
                "gh pr diff 12",
                "diff -u a b",
                "ls -la && git diff HEAD~1",
                "cd sub && rg secret .",
            )
            for exempt in exempt_cmds:
                out_c, used_c = rtk_adapter.rewrite_shell_command(str(fake_rtk), exempt)
                self.assertFalse(used_c, exempt)
                self.assertEqual(out_c, exempt)

            # Quoted mention of `git diff` inside commit message is NOT falsely exempted
            out_q, used_q = rtk_adapter.rewrite_shell_command(
                str(fake_rtk), 'git commit -m "fix git diff parser"'
            )
            self.assertTrue(used_q)
            self.assertIn("git commit", out_q)

            # Already-rtk command marks rtk_used=True without double wrapping
            out_a, used_a = rtk_adapter.rewrite_shell_command(str(fake_rtk), "rtk git status")
            self.assertTrue(used_a)
            self.assertEqual(out_a, "rtk git status")

            # Allowlisted argv wrapping: supported tools & basenames
            w_git, u_git = rtk_adapter.wrap_allowlisted_argv(
                str(fake_rtk), "git", ["/usr/bin/git", "--no-optional-locks", "status"], ["status"]
            )
            self.assertTrue(u_git)
            self.assertEqual(w_git, [str(fake_rtk), "git", "--no-optional-locks", "status"])

            w_npm, u_npm = rtk_adapter.wrap_allowlisted_argv(
                str(fake_rtk), "npm_test", ["C:\\Program Files\\nodejs\\npm.cmd", "test"], ["test"]
            )
            self.assertTrue(u_npm)
            self.assertEqual(w_npm, [str(fake_rtk), "npm", "test"])

            w_pt, u_pt = rtk_adapter.wrap_allowlisted_argv(
                str(fake_rtk), "pytest", ["/usr/local/bin/pytest", "-q"], ["-q"]
            )
            self.assertTrue(u_pt)
            self.assertEqual(w_pt, [str(fake_rtk), "pytest", "-q"])

            # `.venv/bin/python -m pytest` keeps project interpreter intact (basename `python3` not replaced)
            py_pt, u_py_pt = rtk_adapter.wrap_allowlisted_argv(
                str(fake_rtk), "pytest", ["/repo/.venv/bin/python3", "-m", "pytest", "-q"], ["-q"]
            )
            self.assertFalse(u_py_pt)
            self.assertEqual(py_pt, ["/repo/.venv/bin/python3", "-m", "pytest", "-q"])

            # Exempt tools and git subcommands stay unwrapped
            for tool_name, argv_in, args_in in (
                ("git", ["/usr/bin/git", "diff", "HEAD~1"], ["diff", "HEAD~1"]),
                ("git", ["/usr/bin/git", "-C", "sub", "show", "HEAD"], ["-C", "sub", "show", "HEAD"]),
                ("git", ["/usr/bin/git", "blame", "a.py"], ["blame", "a.py"]),
                ("git", ["/usr/bin/git", "grep", "needle"], ["grep", "needle"]),
                ("git", ["/usr/bin/git", "ls-files"], ["ls-files"]),
                ("rg", ["/opt/homebrew/bin/rg", "foo"], ["foo"]),
                ("wt", [sys.executable, "wt.py", "list"], ["list"]),
                ("session_sync", [sys.executable, "session_sync.py", "list"], ["list"]),
                ("python_check", [sys.executable, "-m", "ruff", "check", "."], ["ruff", "check", "."]),
            ):
                res_argv, res_used = rtk_adapter.wrap_allowlisted_argv(
                    str(fake_rtk), tool_name, argv_in, args_in
                )
                self.assertFalse(res_used, (tool_name, args_in))
                self.assertEqual(res_argv, argv_in)

    def test_03_asgi_e2e_takeover_bypass_redaction_exec_jobs_and_off_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_rtk_e2e_") as td:
            root = Path(td).resolve()
            ws = root / "ws"
            ro_dir = root / "ro_mount"
            home = root / "home"
            # Intentionally NOT added to PATH to verify pinned `rtk_bin` execution
            rtk_dir = root / "isolated_rtk_bin"
            ws.mkdir()
            ro_dir.mkdir()
            home.mkdir()
            fake_rtk = _write_fake_rtk(rtk_dir)

            # Initialize a tiny git repo in `ws` for `exec_tool` & `job_submit` tests
            git_exe = "git"
            subprocess.run([git_exe, "init", "-q"], cwd=str(ws), check=True)
            subprocess.run([git_exe, "config", "user.email", "t@example.com"], cwd=str(ws), check=True)
            subprocess.run([git_exe, "config", "user.name", "Tester"], cwd=str(ws), check=True)
            (ws / "hello.txt").write_text("line1\n", encoding="utf-8")
            subprocess.run([git_exe, "add", "hello.txt"], cwd=str(ws), check=True)
            subprocess.run([git_exe, "commit", "-q", "-m", "init"], cwd=str(ws), check=True)
            (ws / "hello.txt").write_text("line1\nline2_modified\n", encoding="utf-8")

            tok = "tok_" + secrets.token_hex(24)
            secret_suffix = "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_EXTRA_ROOTS": f"romnt={ro_dir}:ro",
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                    "TASK_GATEWAY_AUTO_COMPACT": "1",
                    "TASK_GATEWAY_RTK_COMPACT": "auto",
                    "TASK_GATEWAY_RTK_BIN": str(fake_rtk),
                },
            )
            try:
                async def _run() -> None:
                    # 1. shell_exec (>13 KB RTK output): RTK takes over, injects safe env, and SKIPS built-in auto-compactor
                    st1, d1 = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": "fake-big"},
                        token=tok,
                    )
                    self.assertEqual(st1, 200, d1)
                    self.assertTrue(d1.get("ok"))
                    self.assertTrue(d1.get("compacted"))
                    self.assertEqual(d1.get("framework"), "rtk")
                    self.assertTrue(d1.get("rtk_compacted"))
                    self.assertNotIn("auto_compacted", d1)
                    self.assertIn("RTK_BIG_HEAD tee=0 recall=disabled tel=1 host=openclaw", d1["stdout"])
                    self.assertIn("RTK_SEMANTIC_LINE_110_", d1["stdout"])
                    self.assertIn("RTK_BIG_TAIL", d1["stdout"])
                    self.assertNotIn("middle lines omitted", d1["stdout"])

                    # 2. Explicit `compact=False` bypasses RTK takeover completely
                    echo_raw_cmd = "ls" if os.name != "nt" else "Write-Output RAW_LS_OK"
                    st2, d2 = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": echo_raw_cmd, "compact": False},
                        token=tok,
                    )
                    self.assertEqual(st2, 200, d2)
                    self.assertNotIn("rtk_compacted", d2)
                    self.assertNotIn("RTK_COMPACTED", d2.get("stdout", ""))

                    # 3. Post-RTK secret redaction (`ctx.redact()`) and 32 KB hard truncation cap still enforce
                    st3, d3 = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": "fake-noisy secret"},
                        token=tok,
                    )
                    self.assertEqual(st3, 200, d3)
                    self.assertTrue(d3.get("rtk_compacted"))
                    self.assertNotIn(secret_suffix, d3.get("stdout", ""))
                    self.assertIn("REDACTED", d3.get("stdout", ""))

                    st_huge, d_huge = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": "fake-huge"},
                        token=tok,
                    )
                    self.assertEqual(st_huge, 200, d_huge)
                    self.assertTrue(d_huge.get("rtk_compacted"))
                    self.assertTrue(d_huge.get("truncated"))
                    self.assertLessEqual(len(d_huge.get("stdout", "")), 33000)

                    # 4. Security order: `:ro` mount & `exec_policy` block BEFORE RTK rewrite/wrapping
                    st_ro, d_ro = await _asgi_request(
                        app,
                        "POST",
                        "/v1/shell",
                        payload={"command": "ls -la", "cwd": "@romnt"},
                        token=tok,
                    )
                    self.assertEqual(st_ro, 403, d_ro)

                    st_bad_git, d_bad_git = await _asgi_request(
                        app,
                        "POST",
                        "/v1/exec",
                        payload={"tool": "git", "args": ["push", "--force"]},
                        token=tok,
                    )
                    self.assertEqual(st_bad_git, 403, d_bad_git)

                    # 5. exec_tool: `git status` delegates to RTK, `git diff` stays lossless-exempt, `compact=False` bypasses RTK
                    st_gs, d_gs = await _asgi_request(
                        app,
                        "POST",
                        "/v1/exec",
                        payload={"tool": "git", "args": ["status"]},
                        token=tok,
                    )
                    self.assertEqual(st_gs, 200, d_gs)
                    self.assertTrue(d_gs.get("compacted"))
                    self.assertEqual(d_gs.get("framework"), "rtk")
                    self.assertTrue(d_gs.get("rtk_compacted"))
                    self.assertIn("RTK_COMPACTED tee=0 recall=disabled", d_gs["stdout"])

                    st_gs_raw, d_gs_raw = await _asgi_request(
                        app,
                        "POST",
                        "/v1/exec",
                        payload={"tool": "git", "args": ["status"], "compact": False},
                        token=tok,
                    )
                    self.assertEqual(st_gs_raw, 200, d_gs_raw)
                    self.assertNotIn("rtk_compacted", d_gs_raw)
                    self.assertNotIn("RTK_COMPACTED", d_gs_raw["stdout"])

                    st_gd, d_gd = await _asgi_request(
                        app,
                        "POST",
                        "/v1/exec",
                        payload={"tool": "git", "args": ["diff"]},
                        token=tok,
                    )
                    self.assertEqual(st_gd, 200, d_gd)
                    self.assertNotIn("rtk_compacted", d_gd)
                    self.assertIn("+line2_modified", d_gd["stdout"])

                    # 6. job_submit (wait_sec=0) + job_status(compact=true): preserves RTK metadata and skips double compaction
                    st_jc, d_jc = await _asgi_request(
                        app,
                        "POST",
                        "/jobs",
                        payload={"tool": "shell", "args": ["fake-big"], "wait_sec": 0},
                        token=tok,
                    )
                    self.assertEqual(st_jc, 202, d_jc)
                    job_id = d_jc["job_id"]

                    st_jg, d_jg = await _asgi_request(
                        app,
                        "GET",
                        f"/jobs/{job_id}",
                        query="wait_sec=10&compact=true",
                        token=tok,
                    )
                    self.assertEqual(st_jg, 200, d_jg)
                    job_row = d_jg["job"]
                    self.assertEqual(job_row["status"], "succeeded", job_row)
                    self.assertTrue(job_row.get("compacted"))
                    self.assertEqual(job_row.get("framework"), "rtk")
                    self.assertTrue(job_row.get("rtk_compacted"))
                    self.assertNotIn("rtk_used", job_row)
                    self.assertIn("RTK_SEMANTIC_LINE_110_", job_row["stdout"])
                    self.assertNotIn("middle lines omitted", job_row["stdout"])

                asyncio.run(_run())
            finally:
                _close_app_ctx(app)

            # 7. TASK_GATEWAY_RTK_COMPACT=off disables RTK and seamlessly falls back to built-in auto-compactor
            (ws / "emit_verbose.py").write_text(
                "print('FALLBACK_HEAD')\n"
                "for i in range(260):\n"
                "    print(f'ROW_{i:03d}_' + ('z' * 48))\n"
                "print('FALLBACK_TAIL')\n",
                encoding="utf-8",
            )
            py_cmd = (
                f'& "{sys.executable}" emit_verbose.py'
                if os.name == "nt"
                else f'"{sys.executable}" emit_verbose.py'
            )
            app_off = task_gateway.create_app(
                home_dir=root / "home_off",
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                    "TASK_GATEWAY_AUTO_COMPACT": "1",
                    "TASK_GATEWAY_RTK_COMPACT": "off",
                    "TASK_GATEWAY_RTK_BIN": str(fake_rtk),
                },
            )
            try:
                self.assertIsNone(app_off.state.ctx.runtime.get_rtk_binary())
                st_off, d_off = asyncio.run(
                    _asgi_request(
                        app_off,
                        "POST",
                        "/v1/shell",
                        payload={"command": py_cmd},
                        token=tok,
                    )
                )
                self.assertEqual(st_off, 200, d_off)
                self.assertNotIn("rtk_compacted", d_off)
                self.assertTrue(d_off.get("auto_compacted"))
                self.assertTrue(d_off.get("compacted"))
                self.assertIn("FALLBACK_HEAD", d_off.get("stdout", ""))
                self.assertIn("FALLBACK_TAIL", d_off.get("stdout", ""))
            finally:
                _close_app_ctx(app_off)


if __name__ == "__main__":
    unittest.main()
