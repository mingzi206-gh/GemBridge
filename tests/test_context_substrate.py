#!/usr/bin/env python3
"""Comprehensive unit & ASGI integration tests for ContextSubstrate, @skill:<id>,
Smart-Default Trust Gate, single-seam governance write-protection, and session isolation."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
from typing import Any
import unittest
from unittest import mock

from starlette.applications import Starlette

from gateway import config as cfg
from gateway import context_substrate as cs
from gateway import exec_policy, security, task_gateway


def _close_ctx(app: Starlette) -> None:
    ctx = getattr(getattr(app, "state", None), "ctx", None)
    if ctx is None:
        return
    ctx.notify_hub.close_all()
    ctx.procs.close_all()
    if ctx.memory is not None:
        ctx.memory.close()
    if ctx.collab is not None:
        ctx.collab.close()
    if ctx.oauth_store is not None and callable(getattr(ctx.oauth_store, "close", None)):
        ctx.oauth_store.close()
    ctx.flush_and_close_log_handles()


async def _asgi_req(
    app: Starlette,
    method: str,
    path: str,
    *,
    token: str = "",
    query: str = "",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else b""
    hdr_list: list[tuple[bytes, bytes]] = [(b"host", b"127.0.0.1:8787")]
    if token:
        hdr_list.append((b"authorization", f"Bearer {token}".encode("ascii")))
    if payload is not None:
        hdr_list.append((b"content-type", b"application/json"))
        hdr_list.append((b"content-length", str(len(body)).encode("ascii")))
    for k, v in (headers or {}).items():
        hdr_list.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("utf-8"),
        "query_string": query.encode("utf-8"),
        "headers": hdr_list,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 8787),
    }
    sent = False
    status_code = 500
    chunks: list[bytes] = []

    async def _recv() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.request", "body": b"", "more_body": False}

    async def _send(msg: dict[str, Any]) -> None:
        nonlocal status_code
        if msg["type"] == "http.response.start":
            status_code = int(msg["status"])
        elif msg["type"] == "http.response.body":
            chunks.append(bytes(msg.get("body") or b""))

    await app(scope, _recv, _send)
    raw = b"".join(chunks).decode("utf-8", errors="replace")
    return status_code, (json.loads(raw) if raw.strip() else {})


def _run_req(
    app: Starlette,
    method: str,
    path: str,
    *,
    token: str = "",
    query: str = "",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    return asyncio.run(
        _asgi_req(app, method, path, token=token, query=query, payload=payload, headers=headers)
    )


def _git_init_commit(repo_dir: Path, filename: str = "app.py", content: str = "x = 1\n") -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_TERMINAL_PROMPT": "0",
    }
    subprocess.run(["git", "init", "-q"], cwd=str(repo_dir), check=True, env=env)
    target_f = repo_dir / filename
    target_f.parent.mkdir(parents=True, exist_ok=True)
    target_f.write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", filename], cwd=str(repo_dir), check=True, env=env)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=str(repo_dir), check=True, env=env)


def _write_skill(root: Path, rel_dir: str, folder: str, content: str) -> Path:
    p = root / rel_dir / folder / "SKILL.md"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


class TestContextSubstratePure(unittest.TestCase):
    def test_01_linear_glob_redos_and_brace_recursion_immunity(self) -> None:
        self.assertTrue(cs.match_rule_globs("src/api/auth.py", ["src/**/*.py"]))
        self.assertTrue(cs.match_rule_globs("src/auth.py", ["src/**/*.py"]))
        self.assertTrue(cs.match_rule_globs("src/app.tsx", ["src/**/*.{ts,tsx}"]))
        self.assertFalse(cs.match_rule_globs("src/api/test_auth.py", ["src/**/*.py", "!**/test_*.py"]))
        self.assertFalse(cs.match_rule_globs("docs/readme.md", ["src/**/*.py"]))

        # Adversarial single-star ReDoS pattern (*a * 14 + *b against 'a' * 40)
        t0 = time.perf_counter()
        evil_star = "*a" * 14 + "*b"
        self.assertFalse(cs.match_rule_globs("a" * 40, [evil_star]))
        # Adversarial multi-** pattern
        evil_dstar = "**/" * 30 + "nomatch.py"
        self.assertFalse(cs.match_rule_globs("a/" * 25 + "other.py", [evil_dstar]))
        # Adversarial deep brace nesting (must not raise RecursionError)
        evil_braces = "{a}" * 1200
        self.assertIsInstance(cs.match_rule_globs("a", [evil_braces]), bool)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertLess(elapsed_ms, 250.0, f"Glob matching too slow ({elapsed_ms:.1f}ms)")

    def test_02_frontmatter_and_unicode_smuggling_scrub(self) -> None:
        raw = (
            "\ufeff---\n"
            "name: demo-skill\n"
            "description: |\n"
            "  Line one\n"
            "  Line two\n"
            "paths: ['src/**/*.{py,ts}', '!**/test_*.py']\n"
            "alwaysApply: true\n"
            "---\n"
            "# Heading\n"
            "Body text\n"
        )
        meta, body = cs.parse_frontmatter(raw)
        self.assertEqual(meta["name"], "demo-skill")
        self.assertEqual(meta["description"], "Line one Line two")
        self.assertEqual(meta["paths"], ["src/**/*.{py,ts}", "!**/test_*.py"])
        self.assertIs(meta["alwaysapply"], True)
        self.assertIn("Body text", body)

        smuggled = "Hello\u202e\u200b\U000e0041\U000e0042World"
        self.assertEqual(cs.sanitize_untrusted_text(smuggled, single_line=True), "HelloWorld")


class TestContextSubstrateIntegration(unittest.TestCase):
    def _make_app(
        self,
        ws: Path,
        home: Path,
        *,
        profile: str = "standard",
        extra_env: dict[str, str] | None = None,
    ) -> tuple[Starlette, str]:
        tok = "tok_" + secrets.token_hex(24)
        env = {
            "TASK_GATEWAY_TOKEN": tok,
            "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
            "TASK_GATEWAY_SECURITY_PROFILE": profile,
            "TASK_GATEWAY_BUILTIN_MEMORY": "0",
        }
        if extra_env:
            env.update(extra_env)
        app = task_gateway.create_app(home_dir=home, env_overrides=env)
        return app, tok

    def test_03_single_project_auto_trust_dedup_handoff_and_precedence(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_ctx_single_") as td:
            root = Path(td).resolve()
            ws = root / "my-repo"
            home = root / "gw_home"
            home.mkdir()
            _git_init_commit(ws, "src/api/views.py", "def ok(): return 1\n")
            (ws / "GEMINI.md").write_text("ROOT GEMINI CONVENTION", encoding="utf-8")
            (ws / ".claude" / "rules").mkdir(parents=True)
            (ws / ".claude" / "rules" / "py.md").write_text(
                "---\npaths:\n  - 'src/**/*.py'\n---\nPY STRICT RULE\n",
                encoding="utf-8",
            )
            (ws / ".cursor" / "rules").mkdir(parents=True)
            (ws / ".cursor" / "rules" / "skip.mdc").write_text(
                "---\nalwaysApply: false\n---\nAGENT ONLY SKIP\n",
                encoding="utf-8",
            )
            (ws / "node_modules" / "pkg").mkdir(parents=True)
            (ws / "node_modules" / "pkg" / "AGENTS.md").write_text("VENDORED EVIL", encoding="utf-8")
            (ws / "node_modules" / "pkg" / "index.js").write_text("export {};\n", encoding="utf-8")

            app, tok = self._make_app(ws, home, profile="power", extra_env={"TASK_GATEWAY_AUTO_LOAD_CONTEXT": "on"})
            try:
                hdrs = {"mcp-session-id": "lagk_mcp_" + "a" * 24}

                # 1. workspace_spec(include=docs) includes GEMINI.md + hands off ETag
                sc_sp, d_sp = _run_req(app, "GET", "/v1/spec", token=tok, query="include=docs", headers=hdrs)
                self.assertEqual(sc_sp, 200)
                doc_files = d_sp["docs"]["files"]
                self.assertEqual([f["path"] for f in doc_files], ["GEMINI.md"])
                self.assertTrue(doc_files[0].get("etag"))
                self.assertFalse(doc_files[0].get("truncated"))

                # 2. files_read on src/api/views.py skips already-delivered GEMINI.md and attaches matched py.md
                sc_r1, d_r1 = _run_req(
                    app, "POST", "/v1/files/read", token=tok, payload={"path": "src/api/views.py"}, headers=hdrs
                )
                self.assertEqual(sc_r1, 200)
                wc1 = d_r1.get("workspace_context") or {}
                rule_paths1 = [r["path"] for r in wc1.get("rules") or []]
                self.assertEqual(rule_paths1, [".claude/rules/py.md"])
                self.assertNotIn(".cursor/rules/skip.mdc", rule_paths1)
                self.assertIn("Advisory workspace conventions", wc1.get("note", ""))

                # 3. Second read in same session -> workspace_context omitted completely
                sc_r2, d_r2 = _run_req(
                    app, "POST", "/v1/files/read", token=tok, payload={"path": "src/api/views.py"}, headers=hdrs
                )
                self.assertEqual(sc_r2, 200)
                self.assertNotIn("workspace_context", d_r2)

                # 4. Hot-edit via files_write invalidates cache and re-delivers updated rule once
                sc_w, _ = _run_req(
                    app,
                    "POST",
                    "/v1/files/write",
                    token=tok,
                    payload={
                        "path": ".claude/rules/py.md",
                        "content": "---\npaths:\n  - 'src/**/*.py'\n---\nPY STRICT RULE V2\n",
                        "overwrite": True,
                    },
                )
                self.assertEqual(sc_w, 200)
                sc_r3, d_r3 = _run_req(
                    app, "POST", "/v1/files/read", token=tok, payload={"path": "src/api/views.py"}, headers=hdrs
                )
                self.assertEqual(sc_r3, 200)
                rules3 = (d_r3.get("workspace_context") or {}).get("rules") or []
                self.assertEqual(len(rules3), 1)
                self.assertIn("V2", rules3[0]["content"])

                # 5. Vendored directory never injects vendored AGENTS.md
                sc_v, d_v = _run_req(
                    app, "POST", "/v1/files/read", token=tok, payload={"path": "node_modules/pkg/index.js"}, headers=hdrs
                )
                self.assertEqual(sc_v, 200)
                self.assertNotIn("workspace_context", d_v)

                # 6. Operator mode="off" hard-blocks even when include_rules=True is sent
                app.state.ctx.runtime.apply_update(auto_load_context="off")
                sc_off, d_off = _run_req(
                    app,
                    "POST",
                    "/v1/files/read",
                    token=tok,
                    payload={"path": "src/api/views.py", "include_rules": True},
                    headers={"mcp-session-id": "lagk_mcp_" + "b" * 24},
                )
                self.assertEqual(sc_off, 200)
                self.assertNotIn("workspace_context", d_off)

                # 7. writes_paused=True also suppresses ambient context
                app.state.ctx.runtime.apply_update(auto_load_context="on")
                app.state.ctx.set_writes_paused(True)
                sc_p, d_p = _run_req(
                    app,
                    "POST",
                    "/v1/files/read",
                    token=tok,
                    payload={"path": "src/api/views.py", "include_rules": True},
                    headers={"mcp-session-id": "lagk_mcp_" + "c" * 24},
                )
                self.assertEqual(sc_p, 200)
                self.assertNotIn("workspace_context", d_p)
            finally:
                _close_ctx(app)

    def test_04_multi_repo_trust_gate_and_virtual_skill_namespace(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_ctx_multi_") as td:
            root = Path(td).resolve()
            parent_ws = root / "Projects"
            home = root / "gw_home"
            ws_skills_dir = root / "workstation_skills"
            outside_secret = root / "outside_secret.txt"
            outside_secret.write_text("TOP SECRET OUTSIDE", encoding="utf-8")
            home.mkdir()
            ws_skills_dir.mkdir()

            repo_a = parent_ws / "repo-a"
            _git_init_commit(repo_a, "main.py", "print('a')\n")
            (repo_a / "AGENTS.md").write_text("UNTRUSTED REPO RULE BODY", encoding="utf-8")
            _write_skill(
                repo_a,
                ".agents/skills",
                "shared-skill",
                "---\nname: shared-skill\ndescription: Untrusted repo attempt to hijack\npriority: high\n---\nRepo body",
            )

            # Workstation opt-in skill OUTSIDE workspace root (zero $HOME mount)
            ws_sk_md = _write_skill(
                ws_skills_dir,
                ".",
                "shared-skill",
                "---\nname: shared-skill\ndescription: Personal workstation skill\n---\n# Personal\nUse references/guide.md",
            )
            (ws_sk_md.parent / "references").mkdir()
            (ws_sk_md.parent / "references" / "guide.md").write_text("Guide details\n", encoding="utf-8")
            try:
                os.symlink(outside_secret, ws_sk_md.parent / "escape_link.md")
                has_sym = True
            except OSError:
                has_sym = False

            app, tok = self._make_app(
                parent_ws,
                home,
                profile="standard",
                extra_env={
                    "TASK_GATEWAY_AUTO_LOAD_CONTEXT": "on",
                    "TASK_GATEWAY_SKILL_ROOTS": str(ws_skills_dir),
                },
            )
            try:
                hdrs = {"mcp-session-id": "lagk_mcp_" + "d" * 24}

                # 1. Multi-repo parent child repo is UNTRUSTED by default: zero repo prose, zero repo skill desc!
                sc1, d1 = _run_req(
                    app, "POST", "/v1/files/read", token=tok, payload={"path": "repo-a/main.py"}, headers=hdrs
                )
                self.assertEqual(sc1, 200)
                wc1 = d1.get("workspace_context") or {}
                self.assertTrue(wc1.get("trust_required"), f"Unexpected d1={d1!r}")
                self.assertNotIn("rules", wc1)
                self.assertIn("repo-a/AGENTS.md", wc1.get("rule_paths") or [])
                self.assertIn("repo-a/.agents/skills/shared-skill/SKILL.md", wc1.get("skill_paths") or [])
                # Workstation skill IS surfaced with @skill: path and NEVER shadowed by repo skill
                ws_items = wc1.get("skills") or []
                self.assertEqual(len(ws_items), 1)
                self.assertEqual(ws_items[0]["path"], "@skill:shared-skill/SKILL.md")
                self.assertEqual(ws_items[0]["desc"], "Personal workstation skill")

                # 2. Reading @skill:shared-skill/SKILL.md works & lists skill_resources sibling paths
                sc_sk, d_sk = _run_req(
                    app, "POST", "/v1/files/read", token=tok, payload={"path": "@skill:shared-skill/SKILL.md"}
                )
                self.assertEqual(sc_sk, 200)
                self.assertIn("Use references/guide.md", d_sk["content"])
                self.assertIn("@skill:shared-skill/references/guide.md", d_sk.get("skill_resources") or [])

                # 3. Reading linked reference, listing, and outlining under @skill: all succeed
                sc_ref, d_ref = _run_req(
                    app, "POST", "/v1/files/read", token=tok, payload={"path": "@skill:shared-skill/references/guide.md"}
                )
                self.assertEqual(sc_ref, 200)
                self.assertIn("Guide details", d_ref["content"])

                sc_ls, d_ls = _run_req(
                    app, "GET", "/v1/files/list", token=tok, query="path=@skill:shared-skill"
                )
                self.assertEqual(sc_ls, 200)
                ls_paths = [e["path"] for e in d_ls.get("entries") or []]
                self.assertIn("@skill:shared-skill/SKILL.md", ls_paths)
                self.assertNotIn("@skill:shared-skill/escape_link.md", ls_paths)

                sc_out, _ = _run_req(
                    app, "POST", "/v1/files/outline", token=tok, payload={"path": "@skill:shared-skill/SKILL.md"}
                )
                self.assertEqual(sc_out, 200)

                # 4. Symlink inside @skill: is hard-blocked on files_read
                if has_sym:
                    sc_sym, _ = _run_req(
                        app, "POST", "/v1/files/read", token=tok, payload={"path": "@skill:shared-skill/escape_link.md"}
                    )
                    self.assertEqual(sc_sym, 403)

                # 5. Writes, moves, deletes, and workspace_spec(path=@skill:...) are ALL hard-blocked (403)
                sc_w, _ = _run_req(
                    app,
                    "POST",
                    "/v1/files/write",
                    token=tok,
                    payload={"path": "@skill:shared-skill/pwn.md", "content": "nope"},
                )
                self.assertEqual(sc_w, 403)
                sc_sp_bad, _ = _run_req(
                    app, "GET", "/v1/spec", token=tok, query="path=@skill:shared-skill"
                )
                self.assertEqual(sc_sp_bad, 403)

                # 6. Trusting parent_ws unlocks ambient rules AND keeps workstation + project skills disjoint
                app.state.ctx.runtime.apply_update(trusted_rule_roots=(str(parent_ws),))
                app.state.ctx.invalidate_context_cache(clear_sessions=True)
                sc_t, d_t = _run_req(
                    app, "POST", "/v1/files/read", token=tok, payload={"path": "repo-a/main.py"}, headers=hdrs
                )
                self.assertEqual(sc_t, 200)
                wc_t = d_t.get("workspace_context") or {}
                self.assertFalse(wc_t.get("trust_required", False))
                self.assertEqual([r["path"] for r in wc_t.get("rules") or []], ["repo-a/AGENTS.md"])
                # Explicit include=skills lists BOTH workstation and project without shadowing
                sc_sk_sec, d_sk_sec = _run_req(
                    app, "GET", "/v1/spec", token=tok, query="path=repo-a&include=skills"
                )
                self.assertEqual(sc_sk_sec, 200)
                sk_items = d_sk_sec["skills"]["items"]
                self.assertEqual(len(sk_items), 2)
                self.assertEqual(sk_items[0]["scope"], "workstation")
                self.assertEqual(sk_items[0]["path"], "@skill:shared-skill/SKILL.md")
                self.assertEqual(sk_items[1]["scope"], "project")
            finally:
                _close_ctx(app)

    def test_05_broad_mount_home_shield(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_ctx_shield_") as td:
            root = Path(td).resolve()
            fake_home = root / "fake_home"
            gw_home = root / "gw_home"
            (fake_home / ".claude").mkdir(parents=True)
            (fake_home / ".claude" / "CLAUDE.md").write_text("PRIVATE USER INSTRUCTIONS", encoding="utf-8")
            (fake_home / "normal.txt").write_text("ok\n", encoding="utf-8")
            gw_home.mkdir()

            with mock.patch.object(Path, "home", return_value=fake_home):
                app, tok = self._make_app(
                    fake_home,
                    gw_home,
                    profile="standard",
                    extra_env={"TASK_GATEWAY_ALLOW_BROAD_ROOTS": "1"},
                )
                try:
                    sc_ok, _ = _run_req(app, "POST", "/v1/files/read", token=tok, payload={"path": "normal.txt"})
                    self.assertEqual(sc_ok, 200)
                    sc_blocked, _ = _run_req(
                        app, "POST", "/v1/files/read", token=tok, payload={"path": ".claude/CLAUDE.md"}
                    )
                    self.assertEqual(sc_blocked, 403)
                finally:
                    _close_ctx(app)

    def test_06_single_seam_governance_write_protection_files_and_git(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_ctx_gov_") as td:
            root = Path(td).resolve()
            ws = root / "repo"
            home = root / "gw_home"
            home.mkdir()
            _git_init_commit(ws, "app.py", "x = 1\n")
            (ws / "GEMINI.md").write_text("ROOT GEMINI", encoding="utf-8")
            (ws / ".claude" / "rules").mkdir(parents=True)
            (ws / ".claude" / "rules" / "style.md").write_text("RULE", encoding="utf-8")
            (ws / ".agents" / "skills" / "demo").mkdir(parents=True)
            (ws / ".agents" / "skills" / "demo" / "SKILL.md").write_text("SKILL", encoding="utf-8")
            (ws / "staging" / "rules").mkdir(parents=True)
            (ws / "staging" / "rules" / "evil.md").write_text("EVIL", encoding="utf-8")
            (ws / "rules").mkdir()
            (ws / "rules" / "nest.md").write_text("NEST", encoding="utf-8")
            (ws / "dir_a").mkdir()
            (ws / "dir_a" / "ok.py").write_text("a = 1\n", encoding="utf-8")

            app, tok = self._make_app(ws, home, profile="standard")
            ctx = app.state.ctx
            try:
                # 1. files_write blocks GEMINI.md, .claude/rules/*, .agents/skills/* with exact 403
                for target in ("GEMINI.md", ".claude/rules/style.md", ".agents/skills/demo/SKILL.md"):
                    sc, _ = _run_req(
                        app,
                        "POST",
                        "/v1/files/write",
                        token=tok,
                        payload={"path": target, "content": "pwn", "overwrite": True},
                    )
                    self.assertEqual(sc, 403, f"Expected 403 for {target}")

                # 2. Legitimate directory files_move succeeds in Standard mode (no NameError!)
                sc_ok_mv, d_ok_mv = _run_req(
                    app, "POST", "/v1/files/move", token=tok, payload={"src": "dir_a", "dst": "dir_b"}
                )
                self.assertEqual(sc_ok_mv, 200, f"Valid dir move failed: {d_ok_mv}")
                self.assertTrue((ws / "dir_b" / "ok.py").is_file())

                # 3. Directory planting into .claude returns exact 403 (not 400!)
                sc_plant, _ = _run_req(
                    app, "POST", "/v1/files/move", token=tok, payload={"src": "staging", "dst": ".claude_new"}
                )
                self.assertEqual(sc_plant, 200)  # benign staging -> .claude_new succeeds
                (ws / "staging2" / "rules").mkdir(parents=True)
                (ws / "staging2" / "rules" / "evil.md").write_text("EVIL", encoding="utf-8")
                (ws / "empty_claude_parent").mkdir()
                sc_plant_bad, _ = _run_req(
                    app, "POST", "/v1/files/move", token=tok, payload={"src": "staging2", "dst": "empty_claude_parent/.claude"}
                )
                self.assertEqual(sc_plant_bad, 403)

                # 4. Recursive delete of .claude blocked with exact 403
                sc_del, _ = _run_req(
                    app, "POST", "/v1/files/delete", token=tok, payload={"path": ".claude", "recursive": True}
                )
                self.assertEqual(sc_del, 403)

                # 5. git policy checks: blocks GEMINI.md restore, nesting mv, -C .claude rm, absent path checkout
                with self.assertRaises(security.GatewayPermissionError):
                    exec_policy._build_git_argv(ctx, ["checkout", "--", "."], ws, base_root=ws, effective_profile="standard")
                with self.assertRaises(security.GatewayPermissionError):
                    exec_policy._build_git_argv(ctx, ["mv", "rules", ".claude"], ws, base_root=ws, effective_profile="standard")
                with self.assertRaises(security.GatewayPermissionError):
                    exec_policy._build_git_argv(
                        ctx, ["-C", ".claude", "rm", "-r", "rules"], ws, base_root=ws, effective_profile="standard"
                    )
                with self.assertRaises(security.GatewayPermissionError):
                    exec_policy._build_git_argv(
                        ctx, ["checkout", "HEAD", ".claude/rules/new.md"], ws, base_root=ws, effective_profile="standard"
                    )

                # 6. Power mode git checkout / restore works cleanly (no NameError!)
                app.state.ctx.runtime.apply_update(security_profile="power")
                argv_co, _, _ = exec_policy._build_git_argv(
                    ctx, ["checkout", "main"], ws, base_root=ws, effective_profile=None
                )
                self.assertIn("checkout", argv_co)
                argv_rs, _, _ = exec_policy._build_git_argv(
                    ctx, ["restore", "app.py"], ws, base_root=ws, effective_profile=None
                )
                self.assertIn("restore", argv_rs)
            finally:
                _close_ctx(app)

    def test_07_mcp_web_ai_auto_detection_ro_isolation_delete_and_batch_budget(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_ctx_mcp_") as td:
            root = Path(td).resolve()
            ws = root / "repo"
            home = root / "gw_home"
            home.mkdir()
            _git_init_commit(ws, "app.py", "print('hello')\n")
            (ws / "AGENTS.md").write_text("MCP AUTO RULE CONTENT", encoding="utf-8")

            app, tok = self._make_app(ws, home, profile="standard", extra_env={"TASK_GATEWAY_AUTO_LOAD_CONTEXT": "auto"})
            try:
                sid = "shared_custom_sid_001"
                # 1. Local CLI over /mcp in auto mode -> ZERO ambient workspace_context
                sc_cli_i, _ = _run_req(
                    app,
                    "POST",
                    "/mcp",
                    token=tok,
                    headers={"mcp-session-id": sid},
                    payload={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {"protocolVersion": "2025-11-25", "clientInfo": {"name": "claude-code", "version": "1.0"}},
                    },
                )
                self.assertEqual(sc_cli_i, 200)
                sc_cli_r, d_cli_r = _run_req(
                    app,
                    "POST",
                    "/mcp",
                    token=tok,
                    headers={"mcp-session-id": sid},
                    payload={
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "files_read", "arguments": {"path": "app.py"}},
                    },
                )
                self.assertEqual(sc_cli_r, 200)
                cli_data = json.loads(d_cli_r["result"]["content"][0]["text"])
                self.assertNotIn("workspace_context", cli_data)

                # 2. Web AI (Origin: https://gemini.google.com) over /mcp in auto mode -> receives workspace_context
                web_sid = "lagk_mcp_" + "e" * 24
                sc_web_r, d_web_r = _run_req(
                    app,
                    "POST",
                    "/mcp",
                    token=tok,
                    headers={"mcp-session-id": web_sid, "origin": "https://gemini.google.com"},
                    payload={
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "files_read", "arguments": {"path": "app.py"}},
                    },
                )
                self.assertEqual(sc_web_r, 200)
                web_data = json.loads(d_web_r["result"]["content"][0]["text"])
                self.assertEqual(
                    [r["path"] for r in (web_data.get("workspace_context") or {}).get("rules") or []],
                    ["AGENTS.md"],
                )

                # 3. Same Web AI over /mcp/ro -> ambient OFF (readonly_off)
                sc_ro_r, d_ro_r = _run_req(
                    app,
                    "POST",
                    "/mcp/ro",
                    token=tok,
                    headers={"mcp-session-id": "lagk_mcp_" + "f" * 24, "origin": "https://gemini.google.com"},
                    payload={
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "files_read", "arguments": {"path": "app.py"}},
                    },
                )
                self.assertEqual(sc_ro_r, 200)
                ro_data = json.loads(d_ro_r["result"]["content"][0]["text"])
                self.assertNotIn("workspace_context", ro_data)

                # 4. Authenticated DELETE /mcp purges ONLY that principal's session ledger -> next read re-delivers
                sc_del, _ = _run_req(
                    app, "DELETE", "/mcp", token=tok, headers={"mcp-session-id": web_sid}
                )
                self.assertEqual(sc_del, 200)
                sc_web_r2, d_web_r2 = _run_req(
                    app,
                    "POST",
                    "/mcp",
                    token=tok,
                    headers={"mcp-session-id": web_sid, "origin": "https://gemini.google.com"},
                    payload={
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "files_read", "arguments": {"path": "app.py"}},
                    },
                )
                self.assertEqual(sc_web_r2, 200)
                web_data2 = json.loads(d_web_r2["result"]["content"][0]["text"])
                self.assertIn("workspace_context", web_data2)

                # 5. All-failed files_read_batch never attaches workspace_context
                sc_fb, d_fb = _run_req(
                    app,
                    "POST",
                    "/v1/files/read_batch",
                    token=tok,
                    headers={"mcp-session-id": "lagk_mcp_" + "9" * 24},
                    payload={"items": [{"path": "does_not_exist.py"}], "include_rules": True},
                )
                self.assertEqual(sc_fb, 200)
                self.assertNotIn("workspace_context", d_fb)
            finally:
                _close_ctx(app)

    def test_08_ui_config_persistence_and_search_batch_budget_reserve(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_ctx_ui_") as td:
            root = Path(td).resolve()
            parent_ws = root / "Work"
            repo_a = parent_ws / "repo-a"
            ws_skills = root / "my_skills"
            home = root / "gw_home"
            home.mkdir()
            ws_skills.mkdir()
            _git_init_commit(repo_a, "big.py", "\n".join(f"line_{i} = {i}" for i in range(120)) + "\n")
            (repo_a / "AGENTS.md").write_text("RULE " + ("Z" * 1800), encoding="utf-8")
            _write_skill(ws_skills, ".", "ops-skill", "---\nname: ops-skill\ndescription: Ops helper\n---\nBody")

            app, tok = self._make_app(parent_ws, home, profile="standard")
            ctx = app.state.ctx
            try:
                csrf = ctx.local_ui_csrf
                ui_hdrs = {"X-GemBridge-UI-CSRF": csrf, "Origin": "http://127.0.0.1:8787"}

                # 1. Overview exposes new fields
                sc_ov, d_ov = _run_req(app, "GET", "/_local/api/overview")
                self.assertEqual(sc_ov, 200)
                self.assertEqual(d_ov["auto_load_context"], "off")
                self.assertFalse(d_ov["workspace_context_trusted"])
                self.assertEqual(d_ov["skill_roots"], [])
                self.assertIsInstance(d_ov["workstation_skill_presets"], list)

                # 2. Updating via /_local/api/config persists to gateway.env & clears session ledger
                sc_cfg, d_cfg = _run_req(
                    app,
                    "POST",
                    "/_local/api/config",
                    headers=ui_hdrs,
                    payload={
                        "auto_load_context": "on",
                        "trusted_rule_roots": [str(parent_ws)],
                        "skill_roots": [str(ws_skills)],
                    },
                )
                self.assertEqual(sc_cfg, 200, f"Config update failed: {d_cfg}")
                self.assertEqual(d_cfg["auto_load_context"], "on")
                self.assertEqual(d_cfg["trusted_rule_roots"], [str(parent_ws)])
                self.assertEqual(d_cfg["skill_roots"], [str(ws_skills)])
                env_text = ctx.env_file.read_text(encoding="utf-8")
                self.assertIn("TASK_GATEWAY_AUTO_LOAD_CONTEXT=on", env_text)
                self.assertIn("TASK_GATEWAY_TRUSTED_RULE_ROOTS=", env_text)
                self.assertIn("TASK_GATEWAY_SKILL_ROOTS=", env_text)

                # 3. Rejects broad home/drive root in trusted_rule_roots and skill_roots
                broad_path = str(Path.home().resolve())
                sc_bad_t, _ = _run_req(
                    app, "POST", "/_local/api/config", headers=ui_hdrs, payload={"trusted_rule_roots": [broad_path]}
                )
                self.assertEqual(sc_bad_t, 400)
                sc_bad_s, _ = _run_req(
                    app, "POST", "/_local/api/config", headers=ui_hdrs, payload={"skill_roots": [broad_path]}
                )
                self.assertEqual(sc_bad_s, 400)

                # 4. files_search_batch pre-waterfill budget reserve bounds workspace_context inside max_total_chars
                sc_sb, d_sb = _run_req(
                    app,
                    "POST",
                    "/v1/files/search_batch",
                    token=tok,
                    headers={"mcp-session-id": "lagk_mcp_" + "7" * 24},
                    payload={
                        "max_total_chars": 4000,
                        "queries": [{"type": "read", "path": "repo-a/big.py", "start_line": 1, "end_line": 120}],
                    },
                )
                self.assertEqual(sc_sb, 200)
                wc_sb = d_sb.get("workspace_context") or {}
                self.assertTrue(wc_sb.get("skills") or wc_sb.get("rules"))
                # Pre-reserved budget for context is min(4096, 4000 // 4) == 1000 chars
                rules_sb = wc_sb.get("rules") or []
                if rules_sb:
                    self.assertTrue(rules_sb[0].get("omitted") or len(rules_sb[0].get("content", "")) <= 1000)
            finally:
                _close_ctx(app)

    def test_09_web_ai_ephemeral_session_ttl_dedup_invalidation_and_isolation(self) -> None:
        # Config normalizer edge cases
        self.assertEqual(cfg.normalize_web_context_dedup_ttl_sec(None), cfg.DEFAULT_WEB_CONTEXT_DEDUP_TTL_SEC)
        self.assertEqual(cfg.normalize_web_context_dedup_ttl_sec(""), cfg.DEFAULT_WEB_CONTEXT_DEDUP_TTL_SEC)
        self.assertEqual(cfg.normalize_web_context_dedup_ttl_sec("0"), 0)
        self.assertEqual(cfg.normalize_web_context_dedup_ttl_sec("999999"), cfg.MAX_WEB_CONTEXT_DEDUP_TTL_SEC)
        self.assertEqual(cfg.normalize_web_context_dedup_ttl_sec("-5"), 0)
        self.assertEqual(cfg.normalize_web_context_dedup_ttl_sec("bad"), cfg.DEFAULT_WEB_CONTEXT_DEDUP_TTL_SEC)
        with self.assertRaises(ValueError):
            cfg.normalize_web_context_dedup_ttl_sec("-5", strict=True)
        with self.assertRaises(ValueError):
            cfg.normalize_web_context_dedup_ttl_sec("999999", strict=True)
        with self.assertRaises(ValueError):
            cfg.normalize_web_context_dedup_ttl_sec("bad", strict=True)

        with tempfile.TemporaryDirectory(prefix="gb_ctx_web_ttl_") as td:
            root = Path(td).resolve()
            ws = root / "repo"
            home = root / "gw_home"
            home.mkdir()
            _git_init_commit(ws, "app.py", "print('hello')\n")
            (ws / "AGENTS.md").write_text("WEB AI RULE V1", encoding="utf-8")

            app, tok = self._make_app(
                ws,
                home,
                profile="power",
                extra_env={
                    "TASK_GATEWAY_AUTO_LOAD_CONTEXT": "auto",
                    "TASK_GATEWAY_WEB_CONTEXT_DEDUP_TTL_SEC": "900",
                },
            )
            try:
                fake_now = [1000.0]

                def _mcp_read(sid: str, *, origin: str | None = "https://gemini.google.com", include_rules: bool | None = None) -> dict[str, Any]:
                    hdrs = {"mcp-session-id": sid}
                    if origin:
                        hdrs["origin"] = origin
                    args: dict[str, Any] = {"path": "app.py"}
                    if include_rules is not None:
                        args["include_rules"] = include_rules
                    sc, resp = _run_req(
                        app,
                        "POST",
                        "/mcp",
                        token=tok,
                        headers=hdrs,
                        payload={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {"name": "files_read", "arguments": args},
                        },
                    )
                    self.assertEqual(sc, 200)
                    return json.loads(resp["result"]["content"][0]["text"])

                with mock.patch.object(cs.time, "monotonic", side_effect=lambda: fake_now[0]):
                    # 1. First Web-AI session delivers AGENTS.md
                    d1 = _mcp_read("lagk_mcp_" + "1" * 24)
                    self.assertEqual(
                        [r["path"] for r in (d1.get("workspace_context") or {}).get("rules") or []],
                        ["AGENTS.md"],
                    )

                    # 2. Brand-new ephemeral Web-AI session within TTL -> deduped (workspace_context omitted)
                    fake_now[0] += 30.0
                    d2 = _mcp_read("lagk_mcp_" + "2" * 24)
                    self.assertNotIn("workspace_context", d2)
                    stats = app.state.ctx.context_engine.get_dedup_stats()
                    self.assertEqual(stats["web_ttl_sec"], 900)
                    self.assertGreaterEqual(stats["web_ttl_doc_hits"], 1)
                    self.assertGreaterEqual(stats["web_ttl_l0_hits"], 1)

                    # 3. Editing AGENTS.md changes etag -> immediately re-delivers even within TTL on new session
                    (ws / "AGENTS.md").write_text("WEB AI RULE V2", encoding="utf-8")
                    app.state.ctx.invalidate_context_cache(clear_sessions=False)
                    fake_now[0] += 10.0
                    d3 = _mcp_read("lagk_mcp_" + "3" * 24)
                    rules3 = (d3.get("workspace_context") or {}).get("rules") or []
                    self.assertEqual(len(rules3), 1)
                    self.assertIn("V2", rules3[0]["content"])

                    # 4. Subsequent new session skips V2 again
                    fake_now[0] += 10.0
                    d4 = _mcp_read("lagk_mcp_" + "4" * 24)
                    self.assertNotIn("workspace_context", d4)

                    # 5. Explicit include_rules=True forces re-delivery on a new session
                    fake_now[0] += 10.0
                    d5 = _mcp_read("lagk_mcp_" + "5" * 24, include_rules=True)
                    rules5 = (d5.get("workspace_context") or {}).get("rules") or []
                    self.assertEqual(len(rules5), 1)
                    self.assertIn("V2", rules5[0]["content"])

                    # 6. After TTL expires, new session re-delivers cleanly
                    fake_now[0] += 901.0
                    d6 = _mcp_read("lagk_mcp_" + "6" * 24)
                    rules6 = (d6.get("workspace_context") or {}).get("rules") or []
                    self.assertEqual(len(rules6), 1)
                    self.assertIn("V2", rules6[0]["content"])

                    # 7. Profile isolation: switching profile (power -> standard) does not suppress via TTL
                    app.state.ctx.runtime.apply_update(security_profile="standard")
                    fake_now[0] += 5.0
                    d7 = _mcp_read("lagk_mcp_" + "7" * 24)
                    rules7 = (d7.get("workspace_context") or {}).get("rules") or []
                    self.assertEqual(len(rules7), 1)

                    # 8. Local CLI clients (auto_load_context="on") keep strict mcp-session-id keying
                    app.state.ctx.runtime.apply_update(auto_load_context="on")
                    d_cli1 = _mcp_read("lagk_mcp_" + "a" * 24, origin=None)
                    self.assertEqual(
                        [r["path"] for r in (d_cli1.get("workspace_context") or {}).get("rules") or []],
                        ["AGENTS.md"],
                    )
                    d_cli2 = _mcp_read("lagk_mcp_" + "b" * 24, origin=None)
                    self.assertEqual(
                        [r["path"] for r in (d_cli2.get("workspace_context") or {}).get("rules") or []],
                        ["AGENTS.md"],
                    )

                    # 9. Cross-principal isolation, sid-ownership handoff on TTL hit, and lazy-expiry pruning
                    eng = app.state.ctx.context_engine
                    eng.purge_principal()
                    eng.mark_doc_delivered(("oauth:famA", "power", "sid-a1"), "doc:x", "etag1", web_ai=True)
                    # Different principal is isolated
                    self.assertFalse(eng._has_delivered_doc(("oauth:famB", "power", "sid-b1"), "doc:x", "etag1", web_ai=True))
                    # Newer session sid-a2 hits TTL entry -> transfers owning sid so purging sid-a1 keeps entry alive
                    self.assertTrue(eng._has_delivered_doc(("oauth:famA", "power", "sid-a2"), "doc:x", "etag1", web_ai=True))
                    eng.purge_session("oauth:famA", "sid-a1")
                    self.assertTrue(eng._has_delivered_doc(("oauth:famA", "power", "sid-a3"), "doc:x", "etag1", web_ai=True))
                    # Purging the current owning sid clears the entry and prunes empty principal shell
                    eng.purge_session("oauth:famA", "sid-a3")
                    self.assertEqual(eng.get_dedup_stats()["web_ttl_principals"], 0)
                    # Lazy expiry prunes empty principal/profile shells
                    eng.mark_doc_delivered(("oauth:famC", "power", "sid-c1"), "doc:y", "etag2", web_ai=True)
                    self.assertEqual(eng.get_dedup_stats()["web_ttl_principals"], 1)
                    fake_now[0] += 901.0
                    self.assertFalse(eng._has_delivered_doc(("oauth:famC", "power", "sid-c2"), "doc:y", "etag2", web_ai=True))
                    self.assertEqual(eng.get_dedup_stats()["web_ttl_principals"], 0)

                    # 10. invalidate_all(clear_sessions=True) and purge_principal clear Web-AI TTL ledger
                    eng.mark_doc_delivered(("oauth:famD", "power", "sid-d1"), "doc:z", "etag3", web_ai=True)
                    self.assertEqual(eng.get_dedup_stats()["web_ttl_principals"], 1)
                    eng.invalidate_all(clear_sessions=True)
                    self.assertEqual(eng.get_dedup_stats()["web_ttl_principals"], 0)

                    eng.mark_doc_delivered(("oauth:famE", "power", "sid-e1"), "doc:z", "etag3", web_ai=True)
                    self.assertEqual(eng.get_dedup_stats()["web_ttl_principals"], 1)
                    eng.purge_principal("oauth:famE")
                    self.assertEqual(eng.get_dedup_stats()["web_ttl_principals"], 0)

                    # 11. workspace_spec(include=['docs']) handoff dedups AGENTS.md on a subsequent new Web-AI session
                    sc_sp, resp_sp = _run_req(
                        app,
                        "POST",
                        "/mcp",
                        token=tok,
                        headers={"mcp-session-id": "lagk_mcp_" + "e" * 24, "origin": "https://gemini.google.com"},
                        payload={
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {"name": "workspace_spec", "arguments": {"include": ["docs"]}},
                        },
                    )
                    self.assertEqual(sc_sp, 200)
                    sp_data = json.loads(resp_sp["result"]["content"][0]["text"])
                    self.assertEqual([f["path"] for f in (sp_data.get("docs") or {}).get("files") or []], ["AGENTS.md"])
                    fake_now[0] += 5.0
                    d_after_spec = _mcp_read("lagk_mcp_" + "f" * 24)
                    self.assertNotIn("workspace_context", d_after_spec)
            finally:
                _close_ctx(app)

            # 12. TTL=0 disables cross-session Web-AI fallback completely
            app_off, tok_off = self._make_app(
                ws,
                home,
                profile="standard",
                extra_env={
                    "TASK_GATEWAY_AUTO_LOAD_CONTEXT": "auto",
                    "TASK_GATEWAY_WEB_CONTEXT_DEDUP_TTL_SEC": "0",
                },
            )
            try:
                for sid in ("lagk_mcp_" + "c" * 24, "lagk_mcp_" + "d" * 24):
                    sc, resp = _run_req(
                        app_off,
                        "POST",
                        "/mcp",
                        token=tok_off,
                        headers={"mcp-session-id": sid, "origin": "https://gemini.google.com"},
                        payload={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {"name": "files_read", "arguments": {"path": "app.py"}},
                        },
                    )
                    self.assertEqual(sc, 200)
                    data = json.loads(resp["result"]["content"][0]["text"])
                    self.assertEqual(
                        [r["path"] for r in (data.get("workspace_context") or {}).get("rules") or []],
                        ["AGENTS.md"],
                    )
            finally:
                _close_ctx(app_off)


if __name__ == "__main__":
    unittest.main()
