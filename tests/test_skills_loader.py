"""Unit and ASGI integration tests for Issue #48 (global and project-scoped SKILL.md discovery)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from gateway import skills_loader
from gateway.task_gateway import create_app

_TEST_TOKEN = "test-skills-loader-token-0123456789abcdef0123456789"


def _close_ctx(app_inst) -> None:
    ctx = getattr(getattr(app_inst, "state", None), "ctx", None)
    if ctx is not None:
        try:
            ctx.close()
        except Exception:
            pass


async def _asgi_call(
    app_inst,
    method: str,
    path: str,
    *,
    query: str = "",
    headers: dict[str, str] | None = None,
    body: dict | None = None,
) -> tuple[int, dict]:
    raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
    hdr_list: list[tuple[bytes, bytes]] = [
        (b"authorization", f"Bearer {_TEST_TOKEN}".encode("utf-8")),
        (b"host", b"127.0.0.1:8787"),
    ]
    if body is not None:
        hdr_list.append((b"content-type", b"application/json"))
    for k, v in (headers or {}).items():
        hdr_list.append((k.lower().encode("utf-8"), v.encode("utf-8")))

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
        "client": ("127.0.0.1", 55555),
        "server": ("127.0.0.1", 8787),
    }

    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        return {"type": "http.disconnect"}

    status_code = 500
    chunks: list[bytes] = []

    async def send(msg):
        nonlocal status_code
        if msg["type"] == "http.response.start":
            status_code = int(msg["status"])
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))

    await app_inst(scope, receive, send)
    payload = json.loads(b"".join(chunks).decode("utf-8")) if chunks else {}
    return status_code, payload


def _write_skill(base: Path, rel_dir: str, name: str, content: str) -> Path:
    p = base / rel_dir / name / "SKILL.md"
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    return p


class TestSkillsLoader(unittest.TestCase):
    def _make_app(self, home_dir: Path, ws_dir: Path, extra_env: dict[str, str] | None = None):
        env = {
            "TASK_GATEWAY_TOKEN": _TEST_TOKEN,
            "TASK_GATEWAY_WORKSPACE_ROOT": str(ws_dir),
            "TASK_GATEWAY_SECURITY_PROFILE": "standard",
            "TASK_GATEWAY_AUTO_LOAD_RULES": "on",
            "TASK_GATEWAY_BUILTIN_MEMORY": "0",
        }
        if extra_env:
            env.update(extra_env)
        return create_app(home_dir=home_dir, env_overrides=env)

    def test_01_discovery_dedup_and_4tier_ranking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            proj = fake_home / "proj"
            (proj / ".git").mkdir(parents=True)
            (proj / "app.py").write_text("x = 1\n", encoding="utf-8")

            # Project skills: .agents overrides .claude for same name "shared-skill"
            _write_skill(
                proj,
                ".agents/skills",
                "shared-skill",
                "---\nname: shared-skill\ndescription: Project agents version\n---\nBody",
            )
            _write_skill(
                proj,
                ".claude/skills",
                "shared-skill",
                "---\nname: shared-skill\ndescription: Project claude version\n---\nBody",
            )
            _write_skill(
                proj,
                ".cursor/skills",
                "noisy-proj",
                "---\nname: noisy-proj\ndescription: Deprioritized project skill\npriority: low\n---\nBody",
            )

            # Global skills (inside fake_home, exposed via allow_broad_roots=1)
            _write_skill(
                fake_home,
                ".agents/skills",
                "shared-skill",
                "---\nname: shared-skill\ndescription: Global agents version\n---\nBody",
            )
            _write_skill(
                fake_home,
                ".agents/skills",
                "user-custom",
                "---\nname: user-custom\ndescription: User authored global skill\n---\nBody",
            )
            _write_skill(
                fake_home,
                ".codex/skills",
                "pinned-global",
                "---\nname: pinned-global\ndescription: Promoted via env\n---\nBody",
            )
            _write_skill(
                fake_home,
                ".agents/skills",
                "locked-pack",
                "---\nname: locked-pack\ndescription: Installed via lockfile\n---\nBody",
            )
            _write_skill(
                fake_home,
                ".gemini/skills",
                "wizard-pack",
                "---\nname: wizard-pack\ndescription: Installed via wizard manifest\n---\nBody",
            )
            _write_skill(
                fake_home,
                ".claude/skills",
                "ext-source",
                "---\nname: ext-source\ndescription: External repo\nsource: https://example.com/repo\n---\nBody",
            )
            _write_skill(
                fake_home,
                ".claude/skills",
                "deprio-env",
                "---\nname: deprio-env\ndescription: Deprioritized via env glob\n---\nBody",
            )

            # Lockfile & installer manifest
            (fake_home / ".agents" / ".skill-lock.json").write_text(
                json.dumps({"version": 3, "skills": {"locked-pack": {"source": "demo"}}}),
                encoding="utf-8",
            )
            (fake_home / ".gemini" / "skills" / ".craftwork-wizard-installations.json").write_text(
                json.dumps({"installations": ["wizard-pack"]}),
                encoding="utf-8",
            )

            app = self._make_app(
                root / "gw_home",
                fake_home,
                {
                    "TASK_GATEWAY_ALLOW_BROAD_ROOTS": "1",
                    "TASK_GATEWAY_PRIORITY_SKILLS": "pinned-*",
                    "TASK_GATEWAY_DEPRIORITIZED_SKILLS": "deprio-*",
                },
            )
            try:
                with mock.patch.object(Path, "home", return_value=fake_home):
                    sc, data = asyncio.run(
                        _asgi_call(app, "GET", "/v1/spec", query="path=proj&include=skills")
                    )
                self.assertEqual(sc, 200)
                skills_sec = data.get("skills", {})
                self.assertTrue(skills_sec.get("ok"))
                items = skills_sec.get("skills", [])
                names = [it["name"] for it in items]

                # Verify dedup: shared-skill took project .agents version
                shared = next(it for it in items if it["name"] == "shared-skill")
                self.assertEqual(shared["scope"], "project")
                self.assertEqual(shared["description"], "Project agents version")

                # Verify 4-tier order:
                # Tier 1: pinned-global, shared-skill
                # Tier 2: user-custom
                # Tier 3: ext-source, locked-pack, wizard-pack
                # Tier 4: deprio-env, noisy-proj
                self.assertEqual(
                    names,
                    [
                        "pinned-global",
                        "shared-skill",
                        "user-custom",
                        "ext-source",
                        "locked-pack",
                        "wizard-pack",
                        "deprio-env",
                        "noisy-proj",
                    ],
                )
            finally:
                _close_ctx(app)

    def test_02_session_delivery_once_per_scope_and_fallbacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home_dir = root / "home"
            ws = root / "ws"
            proj_a = ws / "proj-a"
            proj_b = ws / "proj-b"
            (proj_a / ".git").mkdir(parents=True)
            (proj_b / ".git").mkdir(parents=True)
            (proj_a / "a.py").write_text("a = 1\n", encoding="utf-8")
            (proj_b / "b.py").write_text("b = 2\n", encoding="utf-8")
            _write_skill(proj_a, ".agents/skills", "skill-a", "---\nname: skill-a\ndescription: Skill A\n---\n")
            _write_skill(proj_b, ".agents/skills", "skill-b", "---\nname: skill-b\ndescription: Skill B\n---\n")

            app = self._make_app(home_dir, ws, {"TASK_GATEWAY_AUTO_LOAD_RULES": "on"})
            try:
                hdrs = {"mcp-session-id": "sess-1"}
                # 1. workspace_spec delivers once for proj-a
                sc1, d1 = asyncio.run(_asgi_call(app, "GET", "/v1/spec", query="path=proj-a", headers=hdrs))
                self.assertEqual(sc1, 200)
                self.assertEqual([s["name"] for s in d1.get("available_skills", [])], ["skill-a"])

                # 2. Second workspace_spec for proj-a omits available_skills
                sc2, d2 = asyncio.run(_asgi_call(app, "GET", "/v1/spec", query="path=proj-a", headers=hdrs))
                self.assertEqual(sc2, 200)
                self.assertNotIn("available_skills", d2)

                # 3. Switching to proj-b in same session delivers proj-b skills on files_read fallback
                sc3, d3 = asyncio.run(
                    _asgi_call(app, "POST", "/v1/files/read", headers=hdrs, body={"path": "proj-b/b.py"})
                )
                self.assertEqual(sc3, 200)
                self.assertEqual([s["name"] for s in d3.get("available_skills", [])], ["skill-b"])

                # 4. Subsequent files_read on proj-b omits available_skills
                sc4, d4 = asyncio.run(
                    _asgi_call(app, "POST", "/v1/files/read", headers=hdrs, body={"path": "proj-b/b.py"})
                )
                self.assertEqual(sc4, 200)
                self.assertNotIn("available_skills", d4)

                # 5. Fresh session using files_list fallback first
                hdrs2 = {"mcp-session-id": "sess-2"}
                sc5, d5 = asyncio.run(_asgi_call(app, "GET", "/v1/files/list", query="path=proj-a", headers=hdrs2))
                self.assertEqual(sc5, 200)
                self.assertEqual([s["name"] for s in d5.get("available_skills", [])], ["skill-a"])

                # 6. Fresh session using files_read_batch fallback first
                hdrs3 = {"mcp-session-id": "sess-3"}
                sc6, d6 = asyncio.run(
                    _asgi_call(
                        app,
                        "POST",
                        "/v1/files/read_batch",
                        headers=hdrs3,
                        body={"items": [{"path": "proj-a/a.py"}]},
                    )
                )
                self.assertEqual(sc6, 200)
                self.assertEqual([s["name"] for s in d6.get("available_skills", [])], ["skill-a"])
            finally:
                _close_ctx(app)

    def test_03_description_sanitization_redaction_and_caps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home_dir = root / "home"
            ws = root / "ws"
            (ws / ".git").mkdir(parents=True)

            # Secret + multiline + >160 chars
            long_desc = "Line one\n  with secret " + _TEST_TOKEN + " and " + ("x" * 200)
            _write_skill(
                ws,
                ".agents/skills",
                "s00-secret",
                f"---\nname: s00-secret\ndescription: |\n  {long_desc}\n---\n",
            )
            # Add 55 more skills to trigger 50-skill cap
            for idx in range(1, 56):
                _write_skill(
                    ws,
                    ".agents/skills",
                    f"s{idx:02d}-skill",
                    f"---\nname: s{idx:02d}-skill\ndescription: Skill number {idx}\n---\n",
                )

            app = self._make_app(home_dir, ws, {"TASK_GATEWAY_AUTO_LOAD_RULES": "off"})
            try:
                # Explicit include=skills works even when auto_load_rules=off and stateless REST
                sc, data = asyncio.run(_asgi_call(app, "GET", "/v1/spec", query="include=skills"))
                self.assertEqual(sc, 200)
                sec = data["skills"]
                self.assertTrue(sec["truncated"])
                self.assertEqual(sec["total_count"], 56)
                self.assertLessEqual(len(sec["skills"]), skills_loader.MAX_SKILLS_RETURNED)
                encoded = json.dumps(sec["skills"], ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                self.assertLessEqual(len(encoded), skills_loader.MAX_SKILLS_PAYLOAD_BYTES)

                first = sec["skills"][0]
                self.assertEqual(first["name"], "s00-secret")
                self.assertNotIn(_TEST_TOKEN, first["description"])
                self.assertNotIn("\n", first["description"])
                self.assertLessEqual(len(first["description"]), skills_loader.MAX_DESCRIPTION_CHARS)
            finally:
                _close_ctx(app)

    def test_04_security_jail_symlinks_cache_invalidation_and_write_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home_dir = root / "home"
            ws = root / "ws"
            outside = root / "outside"
            (ws / ".git").mkdir(parents=True)
            outside.mkdir(parents=True)

            # Global skill outside jail must not appear
            _write_skill(home_dir, ".agents/skills", "outside-global", "---\nname: outside-global\ndescription: Secret\n---\n")

            # Valid project skill + symlinked skill dir
            valid_md = _write_skill(ws, ".agents/skills", "valid-skill", "---\nname: valid-skill\ndescription: v1\n---\n")
            ext_skill = _write_skill(outside, "ext", "sym-skill", "---\nname: sym-skill\ndescription: escaped\n---\n")
            try:
                os.symlink(ext_skill.parent, ws / ".agents" / "skills" / "sym-skill")
            except OSError:
                pass

            app = self._make_app(home_dir, ws, {"TASK_GATEWAY_SECURITY_PROFILE": "standard"})
            try:
                with mock.patch.object(Path, "home", return_value=home_dir):
                    sc1, d1 = asyncio.run(_asgi_call(app, "GET", "/v1/spec", query="include=skills"))
                    self.assertEqual(sc1, 200)
                    items1 = d1["skills"]["skills"]
                    self.assertEqual([i["name"] for i in items1], ["valid-skill"])
                    self.assertEqual(items1[0]["description"], "v1")

                    # In-place edit invalidates index cache
                    valid_md.write_text("---\nname: valid-skill\ndescription: v2 updated\n---\n", encoding="utf-8")
                    sc2, d2 = asyncio.run(_asgi_call(app, "GET", "/v1/spec", query="include=skills"))
                    self.assertEqual(sc2, 200)
                    self.assertEqual(d2["skills"]["skills"][0]["description"], "v2 updated")

                # Standard profile blocks writes to all 5 protected skill dirs
                for rel_dir in (".agents/skills", ".codex/skills", ".claude/skills", ".gemini/skills", ".cursor/skills"):
                    sc_w, _ = asyncio.run(
                        _asgi_call(
                            app,
                            "POST",
                            "/v1/files/write",
                            body={"path": f"{rel_dir}/evil/SKILL.md", "content": "pwn"},
                        )
                    )
                    self.assertEqual(sc_w, 403, f"Expected 403 for {rel_dir}")
            finally:
                _close_ctx(app)


if __name__ == "__main__":
    unittest.main()
