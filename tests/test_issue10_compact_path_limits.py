"""Unit and in-process ASGI/MCP tests for Issue #10:
1. Optional `compact` on `shell_exec` (post-redaction built-in compactor, lossless by default).
2. Local-only, append-only, strictly validated `TASK_GATEWAY_EXTRA_PATH`.
3. Hard-clamped `TASK_GATEWAY_MAX_READ_LINES` and `TASK_GATEWAY_MAX_OUTPUT_CHARS`.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import unittest
from unittest.mock import patch

from starlette.applications import Starlette

from gateway import context, exec_policy, office_ops, rest_routes, task_gateway


async def _asgi_request(
    app: Starlette,
    method: str,
    path: str,
    *,
    payload: dict | None = None,
    token: str = "",
    query: str = "",
) -> tuple[int, dict]:
    body = json.dumps(payload).encode("utf-8") if payload is not None else b""
    headers = [(b"host", b"127.0.0.1:8787")]
    if token:
        headers.append((b"authorization", f"Bearer {token}".encode("ascii")))
    if payload is not None:
        headers.append((b"content-type", b"application/json"))
        headers.append((b"content-length", str(len(body)).encode("ascii")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query.encode("ascii"),
        "headers": headers,
        "client": ("127.0.0.1", 52123),
        "server": ("127.0.0.1", 8787),
    }
    sent = False

    resp_done = asyncio.Event()

    async def receive() -> dict:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        await resp_done.wait()
        return {"type": "http.disconnect"}

    status = 0
    chunks: list[bytes] = []

    async def send(msg):
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
        elif msg["type"] == "http.response.body":
            if not msg.get("more_body", False):
                resp_done.set()
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    return status, json.loads(raw) if raw.strip() else {}


def _py_shell_cmd(script_name: str) -> str:
    if os.name == "nt":
        return f'& "{sys.executable}" {script_name}'
    return f'"{sys.executable}" {script_name}'


def _close_app_ctx(app: Starlette) -> None:
    ctx = app.state.ctx
    if ctx.memory is not None:
        ctx.memory.close()
    if ctx.collab is not None:
        ctx.collab.close()
    ctx.flush_and_close_log_handles()


class TestIssue10CompactPathLimits(unittest.TestCase):
    def test_shell_exec_compact_lossless_and_redaction_before_compaction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_i10_shell_") as td:
            root = Path(td)
            ws = root / "ws"
            ws.mkdir()
            tok = "tok_" + secrets.token_hex(24)
            # Runtime-assembled synthetic token (GH013-safe)
            fake_ghp = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
            emit_script = ws / "emit_verbose.py"
            emit_script.write_text(
                "import sys\n"
                "print('=== test session starts ===')\n"
                "for i in range(120):\n"
                "    print(f'collecting item_{i} noise line ' + ('x' * 40))\n"
                f"print('token_leak={fake_ghp}')\n"
                "print('=== 120 passed in 1.23s ===')\n"
                "sys.stderr.write('stderr diagnostic line\\n')\n",
                encoding="utf-8",
            )
            app = task_gateway.create_app(
                home_dir=root / "home",
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                },
            )
            try:
                cmd = _py_shell_cmd("emit_verbose.py")

                async def _run():
                    # 1. MCP tools/list exposes compact + max_compact_chars on shell_exec; instructions <= 1400
                    st_i, init_d = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                        token=tok,
                    )
                    self.assertEqual(st_i, 200)
                    self.assertLessEqual(len(init_d["result"]["instructions"]), 1400)

                    st_l, list_d = await _asgi_request(
                        app,
                        "POST",
                        "/mcp",
                        payload={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                        token=tok,
                    )
                    self.assertEqual(st_l, 200)
                    shell_def = next(t for t in list_d["result"]["tools"] if t["name"] == "shell_exec")
                    props = shell_def["inputSchema"]["properties"]
                    self.assertEqual(props["compact"]["type"], "boolean")
                    self.assertIs(props["compact"]["default"], False)
                    self.assertEqual(props["max_compact_chars"]["type"], "integer")

                    # /v1/spec documents compact=false on POST /v1/shell
                    st_sp, sp_d = await _asgi_request(app, "GET", "/v1/spec", token=tok)
                    self.assertEqual(st_sp, 200)
                    self.assertIn("compact=false", sp_d["endpoints"]["POST /v1/shell"])

                    # 2. Default compact=False and string "false" are lossless and redacted
                    for c_arg in (None, False, "false", "0"):
                        body = {"command": cmd}
                        if c_arg is not None:
                            body["compact"] = c_arg
                        st_r, d_r = await _asgi_request(app, "POST", "/v1/shell", payload=body, token=tok)
                        self.assertEqual(st_r, 200, d_r)
                        self.assertNotIn("compacted", d_r)
                        self.assertIn("collecting item_0", d_r["stdout"])
                        self.assertIn("collecting item_119", d_r["stdout"])
                        self.assertIn("stderr diagnostic line", d_r["stderr"])
                        self.assertNotIn(fake_ghp, d_r["stdout"])
                        self.assertIn("[REDACTED", d_r["stdout"])

                    # 3. compact=True via MCP tools/call runs compactor strictly AFTER ctx.redact()
                    seen_compactor_inputs: list[tuple[str, str]] = []
                    orig_compact = rest_routes.compact_command_output

                    def _spy_compact(stdout, stderr, **kw):
                        seen_compactor_inputs.append((stdout, stderr))
                        return orig_compact(stdout, stderr, **kw)

                    with patch.object(rest_routes, "compact_command_output", side_effect=_spy_compact):
                        st_mc, mc_d = await _asgi_request(
                            app,
                            "POST",
                            "/mcp",
                            payload={
                                "jsonrpc": "2.0",
                                "id": 3,
                                "method": "tools/call",
                                "params": {
                                    "name": "shell_exec",
                                    "arguments": {"command": cmd, "compact": True, "max_compact_chars": 800},
                                },
                            },
                            token=tok,
                        )
                    self.assertEqual(st_mc, 200, mc_d)
                    sc = mc_d["result"]["structuredContent"]
                    self.assertTrue(sc["ok"])
                    self.assertTrue(sc["compacted"])
                    self.assertGreater(sc["saved_pct"], 50.0)
                    self.assertGreater(sc["original_chars"], len(sc["stdout"]))
                    self.assertEqual(sc["stderr"], "")
                    self.assertIn("120 passed", sc["stdout"])
                    self.assertNotIn(fake_ghp, sc["stdout"])
                    # Compactor MUST have received already-redacted stdout
                    self.assertEqual(len(seen_compactor_inputs), 1)
                    self.assertNotIn(fake_ghp, seen_compactor_inputs[0][0])
                    self.assertIn("[REDACTED", seen_compactor_inputs[0][0])

                asyncio.run(_run())
            finally:
                _close_app_ctx(app)

    def test_extra_path_validation_rules_and_append_only_order(self) -> None:
        # On POSIX, /tmp and /var/tmp are intentionally blocked by extra_path validation,
        # so place this test fixture outside /tmp and /var/tmp.
        temp_parent: str | None = None
        if os.name != "nt":
            posix_tmps = tuple(Path(p).resolve() for p in ("/tmp", "/var/tmp") if Path(p).exists())
            for cand in (Path.home(), Path(__file__).resolve().parent):
                try:
                    cand_res = cand.resolve()
                    if cand_res.is_dir() and not any(
                        cand_res == tp or cand_res.is_relative_to(tp) for tp in posix_tmps
                    ):
                        temp_parent = str(cand_res)
                        break
                except OSError:
                    continue
        with tempfile.TemporaryDirectory(prefix="gb_i10_ep_", dir=temp_parent) as td:
            root = Path(td).resolve()
            fake_tmp = root / "fake_tmp"
            fake_tmp.mkdir()
            ws = root / "ws"
            ws.mkdir()
            ws_sub = ws / "sub_bin"
            ws_sub.mkdir()
            mount_dir = root / "mount_a"
            mount_dir.mkdir()
            mount_sub = mount_dir / "bin"
            mount_sub.mkdir()
            home_dir = root / "gw_home"
            home_dir.mkdir()
            home_sub = home_dir / "nested"
            home_sub.mkdir()
            tmp_sub = fake_tmp / "tmp_bin"
            tmp_sub.mkdir()
            regular_file = root / "not_a_dir.txt"
            regular_file.write_text("hi", encoding="utf-8")

            # Create 18 valid external directories + a fake user home for ~/ expansion
            valid_dirs = []
            for i in range(18):
                d = root / f"ext_tool_{i:02d}"
                d.mkdir()
                valid_dirs.append(d)
            fake_user_home = root / "user_home"
            tilde_bin = fake_user_home / "my_tools"
            tilde_bin.mkdir(parents=True)

            # Create symlinks if OS permits (Windows dev mode / POSIX)
            link_to_ws = root / "link_to_ws"
            link_in_ws = ws / "link_outside"
            symlinks_created = False
            try:
                os.symlink(ws_sub, link_to_ws, target_is_directory=True)
                os.symlink(valid_dirs[0], link_in_ws, target_is_directory=True)
                symlinks_created = True
            except OSError:
                pass

            with patch.object(context.tempfile, "gettempdir", return_value=str(fake_tmp)):
                # 1. Exhaustive rejection tests
                bad_entries = [
                    "",
                    "   ",
                    f"{valid_dirs[0]}\x00bad",
                    f"{valid_dirs[0]}\nbad",
                    ".",
                    "..",
                    "./bin",
                    "relative/bin",
                    f"{valid_dirs[0]}{os.sep}..{os.sep}ext_tool_01",
                    "~",
                    "~otheruser/bin",
                    "~/../escape",
                    str(root / "does_not_exist_xyz"),
                    str(regular_file),
                    str(ws),
                    str(ws_sub),
                    str(mount_dir),
                    str(mount_sub),
                    str(home_dir),
                    str(home_sub),
                    str(fake_tmp),
                    str(tmp_sub),
                ]
                if os.name != "nt" and Path("/tmp").is_dir():
                    bad_entries.append("/tmp")
                if symlinks_created:
                    bad_entries.extend([str(link_to_ws), str(link_in_ws)])

                accepted, rejected = context.validate_extra_path_entries(
                    bad_entries,
                    workspace_root=ws,
                    extra_mounts=[{"alias": "m1", "path": mount_dir, "mode": "rw"}],
                    home_dir=home_dir,
                )
                self.assertEqual(accepted, ())
                self.assertEqual(len(rejected), len(bad_entries))

                # 2. POSIX world-writable directory rejected (real chmod on POSIX, patched helper on Windows)
                if os.name != "nt":
                    ww_dir = root / "world_writable_dir"
                    ww_dir.mkdir()
                    os.chmod(ww_dir, 0o777)
                    acc_ww, rej_ww = context.validate_extra_path_entries(
                        [str(ww_dir)],
                        workspace_root=ws,
                        extra_mounts=[],
                        home_dir=home_dir,
                    )
                else:
                    with patch.object(context, "_is_world_writable_dir", return_value=True):
                        acc_ww, rej_ww = context.validate_extra_path_entries(
                            [str(valid_dirs[0])],
                            workspace_root=ws,
                            extra_mounts=[],
                            home_dir=home_dir,
                        )
                self.assertEqual(acc_ww, ())
                self.assertEqual(len(rej_ww), 1)
                self.assertIn("world-writable", rej_ww[0])

                # 3. 16-entry cap + order preservation + deduplication + ~/ expansion
                home_env_key = "USERPROFILE" if os.name == "nt" else "HOME"
                tilde_entry = "~\\my_tools" if os.name == "nt" else "~/my_tools"
                with patch.dict(os.environ, {home_env_key: str(fake_user_home)}, clear=False):
                    acc_cap, rej_cap = context.validate_extra_path_entries(
                        [tilde_entry, str(valid_dirs[0]), str(valid_dirs[0]), *[str(d) for d in valid_dirs[1:18]]],
                        workspace_root=ws,
                        extra_mounts=[{"alias": "m1", "path": mount_dir, "mode": "rw"}],
                        home_dir=home_dir,
                    )
                self.assertEqual(len(acc_cap), 16)
                self.assertEqual(acc_cap[0], str(tilde_bin.resolve()))
                self.assertEqual(acc_cap[1], str(valid_dirs[0].resolve()))
                # 17th & 18th unique entries rejected due to 16-entry cap
                self.assertEqual(len(rej_cap), 3)
                self.assertTrue(all("exceeds max 16" in r for r in rej_cap))

                # 4. End-to-end: gateway.env precedence, append-only AFTER ctx.bin_dir & system PATH,
                #    working in BOTH shell_exec AND job_submit(tool="shell"), + hot-reload live guard
                env_file = home_dir / "gateway.env"
                tok = "tok_" + secrets.token_hex(24)
                env_file.write_text(
                    f"TASK_GATEWAY_TOKEN={tok}\n"
                    f"TASK_GATEWAY_WORKSPACE_ROOT={ws}\n"
                    f"TASK_GATEWAY_SECURITY_PROFILE=power\n"
                    f"TASK_GATEWAY_EXTRA_PATH={valid_dirs[0]}{os.pathsep}{ws_sub}{os.pathsep}{valid_dirs[1]}\n",
                    encoding="utf-8",
                )
                # Place a fake rg shim in home_dir/bin so ctx.bin_dir is prepended to PATH
                bin_dir = home_dir / "bin"
                bin_dir.mkdir(exist_ok=True)
                shim_name = "rg.exe" if os.name == "nt" else "rg"
                (bin_dir / shim_name).write_bytes(b"shim")

                app = task_gateway.create_app(home_dir=home_dir)
                ctx = app.state.ctx
                try:
                    self.assertEqual(ctx.extra_path_dirs, (str(valid_dirs[0].resolve()), str(valid_dirs[1].resolve())))
                    self.assertEqual(len(ctx.extra_path_rejected), 1)

                    # Direct _safe_subprocess_env ordering check: bin_dir FIRST, system PATH middle, extra_path LAST
                    sub_env = exec_policy._safe_subprocess_env(ctx)
                    p_parts = [os.path.normcase(p) for p in sub_env["PATH"].split(os.pathsep) if p]
                    self.assertEqual(p_parts[0], os.path.normcase(str(bin_dir)))
                    self.assertEqual(p_parts[-2], os.path.normcase(str(valid_dirs[0].resolve())))
                    self.assertEqual(p_parts[-1], os.path.normcase(str(valid_dirs[1].resolve())))

                    # Both shell_exec and job_submit(tool="shell") receive appended extra_path_dirs at the end of PATH
                    print_path_script = ws / "show_path.py"
                    print_path_script.write_text("import os; print(os.environ.get('PATH', ''))\n", encoding="utf-8")
                    show_cmd = _py_shell_cmd("show_path.py")

                    bin_norm = os.path.normcase(str(bin_dir))
                    d0_norm = os.path.normcase(str(valid_dirs[0].resolve()))
                    d1_norm = os.path.normcase(str(valid_dirs[1].resolve()))

                    async def _run_shell_and_job():
                        st_s, d_s = await _asgi_request(
                            app, "POST", "/v1/shell", payload={"command": show_cmd}, token=tok
                        )
                        self.assertEqual(st_s, 200, d_s)
                        sh_parts = [os.path.normcase(p.strip()) for p in d_s["stdout"].strip().split(os.pathsep) if p.strip()]
                        self.assertIn(bin_norm, sh_parts)
                        self.assertEqual(sh_parts[-2:], [d0_norm, d1_norm])
                        self.assertLess(sh_parts.index(bin_norm), sh_parts.index(d0_norm))

                        st_j, d_j = await _asgi_request(
                            app,
                            "POST",
                            "/jobs",
                            payload={"tool": "shell", "args": [show_cmd], "wait_sec": 10},
                            token=tok,
                        )
                        self.assertIn(st_j, (200, 202), d_j)
                        job_obj = d_j.get("job") if isinstance(d_j.get("job"), dict) else d_j
                        jid = d_j.get("job_id") or job_obj.get("job_id")
                        while job_obj.get("status") not in ("succeeded", "failed"):
                            st_g, d_g = await _asgi_request(app, "GET", f"/jobs/{jid}", query="wait_sec=10", token=tok)
                            self.assertEqual(st_g, 200, d_g)
                            job_obj = d_g.get("job") if isinstance(d_g.get("job"), dict) else d_g
                        self.assertEqual(job_obj.get("status"), "succeeded", job_obj)
                        job_out = str(job_obj.get("stdout", ""))
                        jb_parts = [os.path.normcase(p.strip()) for p in job_out.strip().split(os.pathsep) if p.strip()]
                        self.assertIn(bin_norm, jb_parts)
                        self.assertEqual(jb_parts[-2:], [d0_norm, d1_norm])
                        self.assertLess(jb_parts.index(bin_norm), jb_parts.index(d0_norm))

                    asyncio.run(_run_shell_and_job())

                    # Hot-reload guard: moving workspace_root to valid_dirs[0] immediately excludes it from live PATH
                    ctx.runtime.apply_update(workspace_root=valid_dirs[0])
                    sub_env_after = exec_policy._safe_subprocess_env(ctx)
                    after_parts = [os.path.normcase(p) for p in sub_env_after["PATH"].split(os.pathsep) if p]
                    self.assertNotIn(os.path.normcase(str(valid_dirs[0].resolve())), after_parts)
                    self.assertEqual(after_parts[-1], os.path.normcase(str(valid_dirs[1].resolve())))
                finally:
                    _close_app_ctx(app)

    def test_tunable_read_and_output_limits_clamping_spec_lossless_and_schema(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_i10_lim_") as td:
            root = Path(td)
            ws = root / "ws"
            ws.mkdir()
            tok = "tok_" + secrets.token_hex(24)

            # 1. Defaults, floor clamping, ceiling clamping, and invalid fallback
            cases = [
                ({}, 800, 2000, 32000),
                ({"TASK_GATEWAY_MAX_READ_LINES": "50", "TASK_GATEWAY_MAX_OUTPUT_CHARS": "500"}, 100, 2000, 4000),
                ({"TASK_GATEWAY_MAX_READ_LINES": "9999", "TASK_GATEWAY_MAX_OUTPUT_CHARS": "999999"}, 2000, 2000, 80000),
                ({"TASK_GATEWAY_MAX_READ_LINES": "not_int", "TASK_GATEWAY_MAX_OUTPUT_CHARS": "abc"}, 800, 2000, 32000),
                ({"TASK_GATEWAY_MAX_READ_LINES": "1200", "TASK_GATEWAY_MAX_OUTPUT_CHARS": "60000"}, 1200, 2000, 60000),
            ]
            for idx, (extra_env, exp_read, exp_batch, exp_out) in enumerate(cases):
                with self.subTest(case=idx, extra_env=extra_env):
                    ctx = context.init_context(
                        home_dir=root / f"h_{idx}",
                        env_overrides={
                            "TASK_GATEWAY_TOKEN": tok,
                            "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                            **extra_env,
                        },
                    )
                    try:
                        self.assertEqual(ctx.max_read_lines, exp_read)
                        self.assertEqual(ctx.max_batch_read_total_lines, exp_batch)
                        self.assertEqual(ctx.max_output_chars, exp_out)
                    finally:
                        ctx.flush_and_close_log_handles()

            # 2. Raised limits (1200 lines, 60000 chars): /v1/spec, lossless files_read, shell output >32k, tools/list schema + cache key
            big_text = "\n".join(f"L{i:04d} payload" for i in range(1, 1301))
            (ws / "big.txt").write_text(big_text + "\n", encoding="utf-8")
            big_out_script = ws / "big_out.py"
            big_out_script.write_text("print('A' * 45000)\n", encoding="utf-8")

            app_hi = task_gateway.create_app(
                home_dir=root / "h_hi",
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                    "TASK_GATEWAY_MAX_READ_LINES": "1200",
                    "TASK_GATEWAY_MAX_OUTPUT_CHARS": "60000",
                },
            )
            app_lo = task_gateway.create_app(
                home_dir=root / "h_lo",
                env_overrides={
                    "TASK_GATEWAY_TOKEN": tok,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "power",
                    "TASK_GATEWAY_MAX_READ_LINES": "150",
                    "TASK_GATEWAY_MAX_OUTPUT_CHARS": "5000",
                },
            )
            try:
                async def _run_limits():
                    # /v1/spec reflects custom limits
                    st_sp, sp_hi = await _asgi_request(app_hi, "GET", "/v1/spec", token=tok)
                    self.assertEqual(st_sp, 200)
                    self.assertEqual(sp_hi["limits"]["max_read_lines"], 1200)
                    self.assertEqual(sp_hi["limits"]["max_batch_read_total_lines"], 2000)
                    self.assertEqual(sp_hi["limits"]["max_output_chars"], 60000)

                    # Lossless files_read honors 1200 vs 150
                    st_r1, d_r1 = await _asgi_request(
                        app_hi, "POST", "/v1/files/read", payload={"path": "big.txt", "start_line": 1, "end_line": 1100}, token=tok
                    )
                    self.assertEqual(st_r1, 200)
                    self.assertEqual(d_r1["end_line"], 1100)
                    self.assertEqual(len(d_r1["content"].splitlines()), 1100)
                    self.assertTrue(d_r1["has_more"])
                    self.assertEqual(d_r1["next_start_line"], 1101)

                    st_r2, d_r2 = await _asgi_request(
                        app_lo, "POST", "/v1/files/read", payload={"path": "big.txt", "start_line": 1, "end_line": 500}, token=tok
                    )
                    self.assertEqual(st_r2, 200)
                    self.assertEqual(d_r2["end_line"], 150)
                    self.assertEqual(len(d_r2["content"].splitlines()), 150)
                    self.assertTrue(d_r2["has_more"])
                    self.assertEqual(d_r2["next_start_line"], 151)

                    # shell_exec honors max_output_chars (45000 untruncated on 60000, truncated on 5000)
                    cmd_big = _py_shell_cmd("big_out.py")
                    st_s1, d_s1 = await _asgi_request(app_hi, "POST", "/v1/shell", payload={"command": cmd_big}, token=tok)
                    self.assertEqual(st_s1, 200)
                    self.assertFalse(d_s1["truncated"])
                    self.assertGreaterEqual(len(d_s1["stdout"].strip()), 45000)

                    st_s2, d_s2 = await _asgi_request(app_lo, "POST", "/v1/shell", payload={"command": cmd_big}, token=tok)
                    self.assertEqual(st_s2, 200)
                    self.assertTrue(d_s2["truncated"])
                    self.assertLess(len(d_s2["stdout"]), 5200)

                    # MCP tools/list schema reflects max_output_chars (office_read max_chars, job_status tail_chars, files_read desc)
                    with patch.object(office_ops, "has_office_read_support", return_value=True):
                        st_l1, l1 = await _asgi_request(
                            app_hi, "POST", "/mcp", payload={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}, token=tok
                        )
                        self.assertEqual(st_l1, 200)
                        by_name_hi = {t["name"]: t for t in l1["result"]["tools"]}
                        self.assertEqual(by_name_hi["office_read"]["inputSchema"]["properties"]["max_chars"]["maximum"], 60000)
                        self.assertEqual(by_name_hi["office_read"]["inputSchema"]["properties"]["max_chars"]["default"], 60000)
                        self.assertEqual(by_name_hi["job_status"]["inputSchema"]["properties"]["tail_chars"]["maximum"], 60000)
                        self.assertIn("1200 lines/call", by_name_hi["files_read"]["description"])

                        # Mutating ctx.max_output_chars / ctx.max_read_lines invalidates tools/list cache cleanly
                        app_hi.state.ctx.max_output_chars = 50000
                        app_hi.state.ctx.max_read_lines = 950
                        st_l2, l2 = await _asgi_request(
                            app_hi, "POST", "/mcp", payload={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, token=tok
                        )
                        self.assertEqual(st_l2, 200)
                        by_name_hi2 = {t["name"]: t for t in l2["result"]["tools"]}
                        self.assertEqual(by_name_hi2["office_read"]["inputSchema"]["properties"]["max_chars"]["maximum"], 50000)
                        self.assertIn("950 lines/call", by_name_hi2["files_read"]["description"])

                        # Restore app_hi.state.ctx.max_output_chars for office_read runtime cap test
                        app_hi.state.ctx.max_output_chars = 60000

                    # office_read runtime clamping honors ctx.max_output_chars when python-docx is available
                    if office_ops.has_docx():
                        doc_bytes, _ = office_ops._apply_docx_edits(
                            None, {"paragraphs": ["B" * 45000]}, create_if_missing=True
                        )
                        (ws / "big.docx").write_bytes(doc_bytes)
                        st_oh, d_oh = await _asgi_request(
                            app_hi, "POST", "/v1/office/read", payload={"path": "big.docx", "max_chars": 60000}, token=tok
                        )
                        self.assertEqual(st_oh, 200, d_oh)
                        self.assertFalse(d_oh["truncated"])
                        self.assertGreaterEqual(len(d_oh["paragraphs"][0]["text"]), 45000)

                        st_ol, d_ol = await _asgi_request(
                            app_lo, "POST", "/v1/office/read", payload={"path": "big.docx", "max_chars": 60000}, token=tok
                        )
                        self.assertEqual(st_ol, 200, d_ol)
                        self.assertTrue(d_ol["truncated"])
                        self.assertLessEqual(len(d_ol["paragraphs"][0]["text"]), 5050)

                asyncio.run(_run_limits())
            finally:
                _close_app_ctx(app_hi)
                _close_app_ctx(app_lo)


if __name__ == "__main__":
    unittest.main()
