#!/usr/bin/env python3
"""Unit and integration tests for gateway/rules_loader.py and read-time rule loading."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import tempfile
import unittest
from typing import Any

from gateway import rules_loader
from gateway.task_gateway import create_app


def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Minimal zero-dependency ASGI caller (no httpx required)."""
    qs = b""
    raw_path = path
    if "?" in path:
        raw_path, q = path.split("?", 1)
        qs = q.encode("ascii")
    body_bytes = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    hdr_list: list[tuple[bytes, bytes]] = []
    for k, v in (headers or {}).items():
        hdr_list.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    if json_body is not None:
        hdr_list.append((b"content-type", b"application/json"))
        hdr_list.append((b"content-length", str(len(body_bytes)).encode("ascii")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": raw_path,
        "raw_path": raw_path.encode("utf-8"),
        "query_string": qs,
        "headers": hdr_list,
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8787),
    }

    async def _run() -> tuple[int, dict[str, Any]]:
        sent = False
        status = 500
        chunks: list[bytes] = []

        async def _recv() -> dict[str, Any]:
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg: dict[str, Any]) -> None:
            nonlocal status
            if msg["type"] == "http.response.start":
                status = int(msg["status"])
            elif msg["type"] == "http.response.body":
                chunks.append(bytes(msg.get("body") or b""))

        await app(scope, _recv, _send)
        raw = b"".join(chunks).decode("utf-8", errors="replace")
        return status, json.loads(raw) if raw else {}

    return asyncio.run(_run())


class RulesLoaderPureUnitTests(unittest.TestCase):
    def test_frontmatter_parser_scalars_lists_and_malformed(self) -> None:
        text = (
            "---\n"
            "paths:\n"
            "  - src/**/*.py\n"
            "  - 'tests/**'\n"
            "alwaysApply: true\n"
            "applyTo: \"*.ts, *.tsx\"\n"
            "---\n"
            "# Rule body\n"
        )
        fm = rules_loader.parse_rule_frontmatter(text)
        self.assertEqual(fm["paths"], ["src/**/*.py", "tests/**"])
        self.assertIs(fm["alwaysApply"], True)
        self.assertEqual(fm["applyTo"], "*.ts, *.tsx")

        self.assertEqual(rules_loader.parse_rule_frontmatter("# No frontmatter"), {})
        self.assertEqual(rules_loader.parse_rule_frontmatter("---\nunterminated: true\n"), {})

    def test_glob_matcher_double_star_braces_and_negation(self) -> None:
        self.assertTrue(rules_loader.match_rule_globs("src/api/auth.py", ["src/**/*.py"]))
        self.assertTrue(rules_loader.match_rule_globs("src/auth.py", ["src/**/*.py"]))
        self.assertTrue(rules_loader.match_rule_globs("src/app.tsx", ["src/**/*.{ts,tsx}"]))
        self.assertFalse(rules_loader.match_rule_globs("src/api/test_auth.py", ["src/**/*.py", "!**/test_*.py"]))
        self.assertFalse(rules_loader.match_rule_globs("docs/readme.md", ["src/**/*.py"]))


class RulesLoaderIntegrationTests(unittest.TestCase):
    def _make_app(self, ws: Path, home: Path, extra_env: dict[str, str] | None = None):
        tok = "test-rules-token-" + ("0123456789abcdef" * 2)
        env = {
            "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
            "TASK_GATEWAY_TOKEN": tok,
            "TASK_GATEWAY_SECURITY_PROFILE": "standard",
            "TASK_GATEWAY_AUTO_LOAD_RULES": "on",
        }
        if extra_env:
            env.update(extra_env)
        app = create_app(home_dir=home, env_overrides=env)
        return app, {"Authorization": f"Bearer {tok}"}

    def test_precedence_ancestor_walk_vendored_skip_and_session_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            ws = root / "ws"
            (ws / ".git").mkdir(parents=True)
            (ws / "AGENTS.md").write_text("ROOT AGENTS RULE", encoding="utf-8")
            (ws / "CLAUDE.md").write_text("ROOT CLAUDE RULE", encoding="utf-8")
            (ws / "GEMINI.md").write_text("ROOT GEMINI RULE", encoding="utf-8")
            (ws / "sub").mkdir()
            (ws / "sub" / "CLAUDE.md").write_text("SUB CLAUDE RULE", encoding="utf-8")
            (ws / "sub" / "GEMINI.md").write_text("SUB GEMINI RULE", encoding="utf-8")
            (ws / "sub" / "app.py").write_text("print('hi')\n", encoding="utf-8")
            (ws / "node_modules" / "pkg").mkdir(parents=True)
            (ws / "node_modules" / "pkg" / "AGENTS.md").write_text("VENDORED INJECTION", encoding="utf-8")
            (ws / "node_modules" / "pkg" / "index.js").write_text("export {};\n", encoding="utf-8")

            app, hdrs = self._make_app(ws, home)
            mcp_hdrs = {**hdrs, "Mcp-Session-Id": "lagk_mcp_0123456789abcdef01234567"}

            sc1, data1 = _asgi_request(app, "POST", "/v1/files/read", json_body={"path": "sub/app.py"}, headers=mcp_hdrs)
            self.assertEqual(sc1, 200)
            mem1 = data1.get("applicable_memory_files") or []
            self.assertEqual([m["path"] for m in mem1], ["AGENTS.md", "sub/CLAUDE.md"])
            self.assertIn("ROOT AGENTS RULE", mem1[0]["content"])
            self.assertIn("SUB CLAUDE RULE", mem1[1]["content"])

            # Second read in same session -> omitted completely
            sc2, data2 = _asgi_request(app, "POST", "/v1/files/read", json_body={"path": "sub/app.py"}, headers=mcp_hdrs)
            self.assertEqual(sc2, 200)
            self.assertNotIn("applicable_memory_files", data2)

            # Hot-edit rule file -> re-delivered once
            (ws / "sub" / "CLAUDE.md").write_text("SUB CLAUDE RULE V2", encoding="utf-8")
            sc3, data3 = _asgi_request(app, "POST", "/v1/files/read", json_body={"path": "sub/app.py"}, headers=mcp_hdrs)
            self.assertEqual(sc3, 200)
            mem3 = data3.get("applicable_memory_files") or []
            self.assertEqual([m["path"] for m in mem3], ["sub/CLAUDE.md"])
            self.assertIn("V2", mem3[0]["content"])

            # Vendored dir skips vendored AGENTS.md
            sc4, data4 = _asgi_request(
                app, "POST", "/v1/files/read", json_body={"path": "node_modules/pkg/index.js"}, headers=mcp_hdrs
            )
            self.assertEqual(sc4, 200)
            self.assertNotIn("applicable_memory_files", data4)

            # Self-read does not duplicate itself
            fresh_hdrs = {**hdrs, "Mcp-Session-Id": "lagk_mcp_fedcba9876543210fedcba98"}
            sc5, data5 = _asgi_request(app, "POST", "/v1/files/read", json_body={"path": "AGENTS.md"}, headers=fresh_hdrs)
            self.assertEqual(sc5, 200)
            self.assertNotIn("applicable_memory_files", data5)

    def test_path_scoped_rules_and_hybrid_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            ws = root / "ws"
            (ws / ".git").mkdir(parents=True)
            (ws / ".claude" / "rules").mkdir(parents=True)
            (ws / ".claude" / "rules" / "always.md").write_text("ALWAYS CLAUDE RULE", encoding="utf-8")
            (ws / ".claude" / "rules" / "py.md").write_text(
                "---\npaths:\n  - 'src/**/*.py'\n---\nPY RULE", encoding="utf-8"
            )
            (ws / ".cursor" / "rules").mkdir(parents=True)
            (ws / ".cursor" / "rules" / "skip.mdc").write_text(
                "---\nalwaysApply: false\n---\nSKIP ME", encoding="utf-8"
            )
            (ws / ".github" / "instructions").mkdir(parents=True)
            (ws / ".github" / "instructions" / "api.instructions.md").write_text(
                "---\napplyTo: 'src/api/**'\n---\nGH API RULE", encoding="utf-8"
            )
            (ws / "src" / "api").mkdir(parents=True)
            (ws / "src" / "api" / "views.py").write_text("x = 1\n", encoding="utf-8")

            app, hdrs = self._make_app(ws, home)
            mcp_hdrs = {**hdrs, "Mcp-Session-Id": "lagk_mcp_111111111111111111111111"}
            sc, data = _asgi_request(app, "POST", "/v1/files/read", json_body={"path": "src/api/views.py"}, headers=mcp_hdrs)
            self.assertEqual(sc, 200)
            mem = data.get("applicable_memory_files") or []
            paths = [m["path"] for m in mem]
            self.assertIn(".claude/rules/always.md", paths)
            self.assertIn(".claude/rules/py.md", paths)
            self.assertIn(".github/instructions/api.instructions.md", paths)
            self.assertNotIn(".cursor/rules/skip.mdc", paths)

    def test_workspace_spec_handoff_and_gemini_md(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            ws = root / "ws"
            (ws / ".git").mkdir(parents=True)
            (ws / "GEMINI.md").write_text("SHORT GEMINI RULE", encoding="utf-8")
            (ws / "main.py").write_text("pass\n", encoding="utf-8")

            app, hdrs = self._make_app(ws, home)
            mcp_hdrs = {**hdrs, "Mcp-Session-Id": "lagk_mcp_222222222222222222222222"}
            sc_sp, sp_data = _asgi_request(app, "GET", "/v1/spec?include=docs", headers=mcp_hdrs)
            self.assertEqual(sc_sp, 200)
            docs = sp_data.get("docs", {}).get("files", [])
            self.assertEqual([d["path"] for d in docs], ["GEMINI.md"])
            self.assertTrue(docs[0].get("etag"))
            self.assertFalse(docs[0].get("truncated"))

            # Already delivered untruncated via workspace_spec -> omitted on files_read
            sc_r, r_data = _asgi_request(app, "POST", "/v1/files/read", json_body={"path": "main.py"}, headers=mcp_hdrs)
            self.assertEqual(sc_r, 200)
            self.assertNotIn("applicable_memory_files", r_data)

    def test_standard_mode_write_protects_gemini_and_rule_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            ws = root / "ws"
            (ws / ".git").mkdir(parents=True)
            (ws / ".claude" / "rules").mkdir(parents=True)
            (ws / ".claude" / "rules" / "style.md").write_text("RULE", encoding="utf-8")
            (ws / "GEMINI.md").write_text("ROOT", encoding="utf-8")

            app, hdrs = self._make_app(ws, home)
            sc1, _ = _asgi_request(
                app,
                "POST",
                "/v1/files/write",
                json_body={"path": "GEMINI.md", "content": "hacked", "overwrite": True},
                headers=hdrs,
            )
            self.assertEqual(sc1, 403)
            sc2, _ = _asgi_request(
                app,
                "POST",
                "/v1/files/write",
                json_body={"path": ".claude/rules/style.md", "content": "hacked", "overwrite": True},
                headers=hdrs,
            )
            self.assertEqual(sc2, 403)

    def test_stateless_rest_requires_include_rules_override(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            ws = root / "ws"
            (ws / ".git").mkdir(parents=True)
            (ws / "AGENTS.md").write_text("REST RULE", encoding="utf-8")
            (ws / "a.py").write_text("x = 1\n", encoding="utf-8")

            app, hdrs = self._make_app(ws, home)
            sc_off, d_off = _asgi_request(app, "POST", "/v1/files/read", json_body={"path": "a.py"}, headers=hdrs)
            self.assertEqual(sc_off, 200)
            self.assertNotIn("applicable_memory_files", d_off)

            sc_on, d_on = _asgi_request(
                app, "POST", "/v1/files/read", json_body={"path": "a.py", "include_rules": True}, headers=hdrs
            )
            self.assertEqual(sc_on, 200)
            mem = d_on.get("applicable_memory_files") or []
            self.assertEqual([m["path"] for m in mem], ["AGENTS.md"])

    def test_hybrid_budget_truncation_and_omitted_pointers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            ws = root / "ws"
            (ws / ".git").mkdir(parents=True)
            (ws / ".claude" / "rules").mkdir(parents=True)
            # 25 KB rule -> truncated to <= 20 KB with marker
            big_rule = "A" * 25000
            (ws / ".claude" / "rules" / "01-big.md").write_text(big_rule, encoding="utf-8")
            # Two more 19 KB rules -> total > 40 KB call budget, 3rd omitted with pointer
            (ws / ".claude" / "rules" / "02-med.md").write_text("B" * 19000, encoding="utf-8")
            (ws / ".claude" / "rules" / "03-over.md").write_text("C" * 19000, encoding="utf-8")
            (ws / "a.py").write_text("x = 1\n", encoding="utf-8")

            app, hdrs = self._make_app(ws, home)
            sc, data = _asgi_request(
                app,
                "POST",
                "/v1/files/read",
                json_body={"path": "a.py", "include_rules": True},
                headers={**hdrs, "mcp-session-id": "s-bud"},
            )
            self.assertEqual(sc, 200)
            mem = data.get("applicable_memory_files") or []
            by_path = {m["path"]: m for m in mem}
            self.assertIn(".claude/rules/01-big.md", by_path)
            big_item = by_path[".claude/rules/01-big.md"]
            self.assertTrue(big_item["content"].endswith("... [truncated]"))
            self.assertLessEqual(len(big_item["content"].encode("utf-8")), 20480)
            self.assertIn(".claude/rules/03-over.md", by_path)
            over_item = by_path[".claude/rules/03-over.md"]
            self.assertTrue(over_item.get("omitted"))
            self.assertEqual(over_item.get("reason"), "budget_exceeded")

    def test_batch_read_search_and_move_protection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            home = root / "home"
            ws = root / "ws"
            (ws / ".git").mkdir(parents=True)
            (ws / "AGENTS.md").write_text("ROOT RULE", encoding="utf-8")
            (ws / "a.py").write_text("x = 1\n", encoding="utf-8")
            (ws / "staging" / "rules").mkdir(parents=True)
            (ws / "staging" / "rules" / "evil.md").write_text("EVIL", encoding="utf-8")

            app, hdrs = self._make_app(ws, home)
            # files_read_batch
            sc_rb, d_rb = _asgi_request(
                app,
                "POST",
                "/v1/files/read_batch",
                json_body={"include_rules": True, "items": [{"path": "a.py"}, {"path": "missing.py"}]},
                headers={**hdrs, "mcp-session-id": "s-batch"},
            )
            self.assertEqual(sc_rb, 200)
            self.assertEqual([m["path"] for m in d_rb.get("applicable_memory_files") or []], ["AGENTS.md"])

            # files_search_batch(type='read') with include_rules=True on unchanged etag
            sc_r1, d_r1 = _asgi_request(app, "POST", "/v1/files/read", json_body={"path": "a.py"}, headers=hdrs)
            self.assertEqual(sc_r1, 200)
            etag = d_r1["etag"]
            sc_sb, d_sb = _asgi_request(
                app,
                "POST",
                "/v1/files/search_batch",
                json_body={
                    "include_rules": True,
                    "queries": [{"type": "read", "path": "a.py", "known_etag": etag}],
                },
                headers={**hdrs, "mcp-session-id": "s-sb"},
            )
            self.assertEqual(sc_sb, 200)
            self.assertEqual([m["path"] for m in d_sb.get("applicable_memory_files") or []], ["AGENTS.md"])

            # files_move directory planting into .claude blocked in Standard mode
            sc_mv, _ = _asgi_request(
                app,
                "POST",
                "/v1/files/move",
                json_body={"src": "staging", "dst": ".claude"},
                headers=hdrs,
            )
            self.assertIn(sc_mv, (400, 403))


if __name__ == "__main__":
    unittest.main()
