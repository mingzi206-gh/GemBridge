"""In-process ASGI factory & multi-instance isolation tests (stdlib + Starlette only, no httpx)."""

from __future__ import annotations

import asyncio
import base64
from contextlib import asynccontextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from starlette.applications import Starlette

from gateway import office_ops, task_gateway

_REPO_ROOT = Path(__file__).resolve().parent.parent
_UI_CSRF_RE = re.compile(r'const\s+UI_CSRF\s*=\s*("[^"]+")')
_HIDDEN_CSRF_RE = re.compile(r'name="csrf"\s+value="([^"]+)"')


async def _asgi_request(
    app: Starlette,
    method: str,
    path: str,
    *,
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    query: str = "",
    client: tuple[str, int] = ("127.0.0.1", 54321),
    port: int = 18787,
) -> tuple[int, dict[str, str], bytes]:
    """Minimal direct ASGI 3.0 HTTP caller (zero httpx/network overhead)."""
    hdrs: list[tuple[bytes, bytes]] = [(b"host", f"127.0.0.1:{port}".encode("ascii"))]
    if body:
        hdrs.append((b"content-length", str(len(body)).encode("ascii")))
    for k, v in (headers or {}).items():
        hdrs.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": query.encode("ascii"),
        "headers": hdrs,
        "client": client,
        "server": ("127.0.0.1", port),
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

    status = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(msg: dict[str, Any]) -> None:
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            for hk, hv in msg.get("headers", []):
                resp_headers[hk.decode("latin-1").lower()] = hv.decode("latin-1")
        elif msg["type"] == "http.response.body":
            if not msg.get("more_body", False):
                resp_done.set()
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


async def _asgi_json(
    app: Starlette,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    *,
    headers: dict[str, str] | None = None,
    query: str = "",
    port: int = 18787,
) -> tuple[int, dict[str, str], Any]:
    req_headers = dict(headers or {})
    raw_body = b""
    if payload is not None:
        raw_body = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    status, resp_headers, raw = await _asgi_request(
        app, method, path, body=raw_body, headers=req_headers, query=query, port=port
    )
    parsed = json.loads(raw.decode("utf-8")) if raw else None
    return status, resp_headers, parsed


@asynccontextmanager
async def _asgi_lifespan(app: Starlette):
    """Drive Starlette ASGI lifespan.startup / lifespan.shutdown cleanly."""
    in_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    out_q: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
    scope = {"type": "lifespan", "asgi": {"version": "3.0", "spec_version": "2.0"}}
    task = asyncio.create_task(app(scope, in_q.get, out_q.put))
    try:
        await in_q.put({"type": "lifespan.startup"})
        started = await asyncio.wait_for(out_q.get(), timeout=10.0)
        if started.get("type") != "lifespan.startup.complete":
            raise RuntimeError(f"Unexpected lifespan startup event: {started!r}")
        yield
    finally:
        await in_q.put({"type": "lifespan.shutdown"})
        stopped = await asyncio.wait_for(out_q.get(), timeout=10.0)
        await asyncio.wait_for(task, timeout=10.0)
        if stopped.get("type") != "lifespan.shutdown.complete":
            raise RuntimeError(f"Unexpected lifespan shutdown event: {stopped!r}")


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(40)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .rstrip(b"=")
        .decode("ascii")
    )
    return verifier, challenge


def _make_app(
    home: Path,
    workspace: Path,
    token: str,
    *,
    profile: str = "power",
    port: int = 18787,
) -> Starlette:
    return task_gateway.create_app(
        home_dir=home,
        env_overrides={
            "TASK_GATEWAY_TOKEN": token,
            "TASK_GATEWAY_WORKSPACE_ROOT": str(workspace),
            "TASK_GATEWAY_SECURITY_PROFILE": profile,
            "TASK_GATEWAY_PORT": str(port),
            "TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF": "0",
            "TASK_GATEWAY_ALLOW_SETUP_UI": "0",
            "TASK_GATEWAY_TRUSTED_PROXY_HOPS": "1",
        },
    )


def _extract_ui_csrf_from_html(html_text: str) -> str:
    m = _UI_CSRF_RE.search(html_text)
    if not m:
        raise AssertionError("Could not find UI_CSRF assignment in /ui HTML")
    return str(json.loads(m.group(1)))


class TestAsgiFactory(unittest.TestCase):
    def test_zero_import_time_side_effects(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_zero_side_fx_") as td:
            root = Path(td)
            ghost_home = root / "nonexistent_gateway_home"
            lazy_home = root / "lazy_default_app_home"
            ws = root / "ws"
            ws.mkdir()
            tok = secrets.token_hex(32)

            base_env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith(("TASK_GATEWAY_", "LAGK_", "LOCAL_AGENT_GATEWAY_", "LSM_"))
            }
            base_env["LAGK_HOME"] = str(ghost_home)
            base_env["LOCAL_AGENT_GATEWAY_HOME"] = str(ghost_home)
            base_env["PYTHONPATH"] = str(_REPO_ROOT)

            # Subprocess 1: bare import must create zero dirs/files even with missing token;
            # create_app(home_dir=...) materializes state only when explicitly called.
            script1 = (
                "import asyncio, pathlib, sys\n"
                "from gateway import task_gateway\n"
                "ghost = pathlib.Path(sys.argv[1])\n"
                "ws = pathlib.Path(sys.argv[2])\n"
                "tok = sys.argv[3]\n"
                "assert not ghost.exists(), f'Import created home dir: {ghost}'\n"
                "assert task_gateway._DEFAULT_APP is None\n"
                "assert task_gateway._DEFAULT_CTX is None\n"
                "app = task_gateway.create_app(\n"
                "    home_dir=ghost,\n"
                "    env_overrides={\n"
                "        'TASK_GATEWAY_TOKEN': tok,\n"
                "        'TASK_GATEWAY_WORKSPACE_ROOT': str(ws),\n"
                "        'TASK_GATEWAY_SECURITY_PROFILE': 'power',\n"
                "    },\n"
                ")\n"
                "assert ghost.is_dir()\n"
                "assert (ghost / 'state' / 'task_jobs.db').is_file()\n"
                "assert (ghost / 'state' / 'oauth.db').is_file()\n"
                "app.state.ctx.close_loggers()\n"
                "print('SUB1_OK')\n"
            )
            p1 = subprocess.run(
                [sys.executable, "-c", script1, str(ghost_home), str(ws), tok],
                cwd=str(_REPO_ROOT),
                env=base_env,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(p1.returncode, 0, msg=f"Subprocess 1 failed:\nSTDOUT: {p1.stdout}\nSTDERR: {p1.stderr}")
            self.assertIn("SUB1_OK", p1.stdout)

            # Subprocess 2: bare import with valid token still performs zero side effects
            # until `.app` attribute is lazily accessed.
            env2 = dict(base_env)
            env2["LAGK_HOME"] = str(lazy_home)
            env2["LOCAL_AGENT_GATEWAY_HOME"] = str(lazy_home)
            env2["TASK_GATEWAY_TOKEN"] = tok
            env2["TASK_GATEWAY_WORKSPACE_ROOT"] = str(ws)
            script2 = (
                "import pathlib, sys\n"
                "from gateway import task_gateway\n"
                "home = pathlib.Path(sys.argv[1])\n"
                "assert not home.exists(), f'Import created home dir: {home}'\n"
                "default_app = task_gateway.app\n"
                "assert default_app is task_gateway._DEFAULT_APP\n"
                "assert (home / 'state' / 'task_jobs.db').is_file()\n"
                "assert (home / 'state' / 'oauth.db').is_file()\n"
                "default_app.state.ctx.close_loggers()\n"
                "print('SUB2_OK')\n"
            )
            p2 = subprocess.run(
                [sys.executable, "-c", script2, str(lazy_home)],
                cwd=str(_REPO_ROOT),
                env=env2,
                capture_output=True,
                text=True,
                timeout=20,
            )
            self.assertEqual(p2.returncode, 0, msg=f"Subprocess 2 failed:\nSTDOUT: {p2.stdout}\nSTDERR: {p2.stderr}")
            self.assertIn("SUB2_OK", p2.stdout)

    def test_multi_instance_isolation_auth_ui_oauth_and_mcp(self) -> None:
        port = 18787
        origin_hdr = f"http://127.0.0.1:{port}"

        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_multi_iso_") as td:
                root = Path(td)
                h1, h2 = root / "home1", root / "home2"
                ws1, ws2 = root / "ws1", root / "ws2"
                ws1.mkdir()
                ws2.mkdir()
                (ws1 / "note.txt").write_text("line1\noriginal\n", encoding="utf-8")
                (ws2 / "note.txt").write_text("ws2-untouched\n", encoding="utf-8")

                tok1 = secrets.token_hex(32)
                tok2 = secrets.token_hex(32)
                app1 = _make_app(h1, ws1, tok1, profile="power", port=port)
                app2 = _make_app(h2, ws2, tok2, profile="readonly", port=port)

                async with _asgi_lifespan(app1), _asgi_lifespan(app2):
                    auth1 = {"Authorization": f"Bearer {tok1}"}
                    auth2 = {"Authorization": f"Bearer {tok2}"}

                    # 1. Cross-token Bearer auth rejected (401) while own tokens succeed (200)
                    st, _, d1 = await _asgi_json(app1, "GET", "/health", headers=auth1, port=port)
                    self.assertEqual(st, 200)
                    self.assertTrue(d1["ok"])
                    st, _, d2 = await _asgi_json(app2, "GET", "/health", headers=auth2, port=port)
                    self.assertEqual(st, 200)
                    self.assertTrue(d2["ok"])

                    st, _, _ = await _asgi_json(app1, "GET", "/health", headers=auth2, port=port)
                    self.assertEqual(st, 401)
                    st, _, _ = await _asgi_json(app2, "GET", "/health", headers=auth1, port=port)
                    self.assertEqual(st, 401)
                    st, _, _ = await _asgi_json(app1, "GET", "/v1/spec", headers=auth2, port=port)
                    self.assertEqual(st, 401)
                    st, _, _ = await _asgi_json(app2, "GET", "/v1/spec", headers=auth1, port=port)
                    self.assertEqual(st, 401)

                    # 2. Isolated per-app /ui CSRF tokens & proxy-header 404 defense
                    st, _, html1 = await _asgi_request(app1, "GET", "/ui", port=port)
                    self.assertEqual(st, 200)
                    st, _, html2 = await _asgi_request(app2, "GET", "/ui", port=port)
                    self.assertEqual(st, 200)
                    csrf1 = _extract_ui_csrf_from_html(html1.decode("utf-8"))
                    csrf2 = _extract_ui_csrf_from_html(html2.decode("utf-8"))
                    self.assertNotEqual(csrf1, csrf2)
                    self.assertEqual(csrf1, app1.state.ctx.local_ui_csrf)
                    self.assertEqual(csrf2, app2.state.ctx.local_ui_csrf)

                    # Cross-app CSRF rejected (403); matching CSRF accepted (200)
                    st, _, _ = await _asgi_json(
                        app2,
                        "POST",
                        "/_local/api/token",
                        {},
                        headers={"Origin": origin_hdr, "X-GemBridge-UI-CSRF": csrf1},
                        port=port,
                    )
                    self.assertEqual(st, 403)
                    st, _, _ = await _asgi_json(
                        app1,
                        "POST",
                        "/_local/api/token",
                        {},
                        headers={"Origin": origin_hdr, "X-GemBridge-UI-CSRF": csrf2},
                        port=port,
                    )
                    self.assertEqual(st, 403)
                    st, _, res_t1 = await _asgi_json(
                        app1,
                        "POST",
                        "/_local/api/token",
                        {},
                        headers={"Origin": origin_hdr, "X-GemBridge-UI-CSRF": csrf1},
                        port=port,
                    )
                    self.assertEqual(st, 200)
                    self.assertEqual(res_t1["token"], tok1)
                    st, _, res_t2 = await _asgi_json(
                        app2,
                        "POST",
                        "/_local/api/token",
                        {},
                        headers={"Origin": origin_hdr, "X-GemBridge-UI-CSRF": csrf2},
                        port=port,
                    )
                    self.assertEqual(st, 200)
                    self.assertEqual(res_t2["token"], tok2)

                    # Proxy headers force 404 on /ui for both instances
                    for proxy_hdr in (
                        {"X-Forwarded-For": "203.0.113.9"},
                        {"CF-Connecting-IP": "198.51.100.7"},
                    ):
                        st1, _, _ = await _asgi_request(app1, "GET", "/ui", headers=proxy_hdr, port=port)
                        st2, _, _ = await _asgi_request(app2, "GET", "/ui", headers=proxy_hdr, port=port)
                        self.assertEqual(st1, 404, f"app1 /ui leaked with {proxy_hdr}")
                        self.assertEqual(st2, 404, f"app2 /ui leaked with {proxy_hdr}")

                    # 3. Isolated OAuth pairing code generation + single-use atomic consumption
                    st, _, p1_res = await _asgi_json(
                        app1,
                        "POST",
                        "/_local/api/oauth/pairing-code",
                        {},
                        headers={"Origin": origin_hdr, "X-GemBridge-UI-CSRF": csrf1},
                        port=port,
                    )
                    self.assertEqual(st, 200)
                    st, _, p2_res = await _asgi_json(
                        app2,
                        "POST",
                        "/_local/api/oauth/pairing-code",
                        {},
                        headers={"Origin": origin_hdr, "X-GemBridge-UI-CSRF": csrf2},
                        port=port,
                    )
                    self.assertEqual(st, 200)
                    pair1 = p1_res["code"]
                    pair2 = p2_res["code"]
                    self.assertNotEqual(pair1, pair2)

                    cb_uri = "https://client.example/oauth/callback"
                    st, _, reg = await _asgi_json(
                        app1,
                        "POST",
                        "/oauth/register",
                        {"client_name": "AsgiTestClient", "redirect_uris": [cb_uri]},
                        port=port,
                    )
                    self.assertEqual(st, 201)
                    cid = reg["client_id"]
                    verifier, challenge = _pkce_pair()
                    auth_params = {
                        "response_type": "code",
                        "client_id": cid,
                        "redirect_uri": cb_uri,
                        "code_challenge": challenge,
                        "code_challenge_method": "S256",
                        "state": "st_iso_1",
                        "scope": "mcp:tools",
                    }

                    async def _fetch_consent_csrf() -> str:
                        gst, _, graw = await _asgi_request(
                            app1, "GET", "/oauth/authorize", query=urlencode(auth_params), port=port
                        )
                        self.assertEqual(gst, 200)
                        m = _HIDDEN_CSRF_RE.search(graw.decode("utf-8"))
                        self.assertIsNotNone(m)
                        assert m is not None
                        return m.group(1)

                    # Cross-instance pairing code (app2's pair2 submitted to app1) rejected -> 401
                    oauth_csrf = await _fetch_consent_csrf()
                    form_cross = urlencode({**auth_params, "csrf": oauth_csrf, "gateway_token": pair2}).encode("utf-8")
                    st, _, _ = await _asgi_request(
                        app1,
                        "POST",
                        "/oauth/authorize",
                        body=form_cross,
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        port=port,
                    )
                    self.assertEqual(st, 401)

                    # First use of app1's pair1 succeeds -> 302 with auth code
                    oauth_csrf = await _fetch_consent_csrf()
                    form_ok = urlencode({**auth_params, "csrf": oauth_csrf, "gateway_token": pair1}).encode("utf-8")
                    st, hdrs, _ = await _asgi_request(
                        app1,
                        "POST",
                        "/oauth/authorize",
                        body=form_ok,
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        port=port,
                    )
                    self.assertEqual(st, 302)
                    loc = hdrs.get("location", "")
                    auth_code = parse_qs(urlparse(loc).query).get("code", [""])[0]
                    self.assertTrue(auth_code, f"Missing auth code in redirect: {loc}")

                    # Exchange code -> OAuth access_token works on app1, rejected on app2
                    tok_form = urlencode(
                        {
                            "grant_type": "authorization_code",
                            "code": auth_code,
                            "client_id": cid,
                            "redirect_uri": cb_uri,
                            "code_verifier": verifier,
                        }
                    ).encode("utf-8")
                    st, _, raw_tok = await _asgi_request(
                        app1,
                        "POST",
                        "/oauth/token",
                        body=tok_form,
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        port=port,
                    )
                    self.assertEqual(st, 200)
                    oauth_access = json.loads(raw_tok.decode("utf-8"))["access_token"]
                    st, _, _ = await _asgi_json(
                        app1,
                        "POST",
                        "/mcp",
                        {"jsonrpc": "2.0", "id": 100, "method": "ping"},
                        headers={"Authorization": f"Bearer {oauth_access}"},
                        port=port,
                    )
                    self.assertEqual(st, 200)
                    st, _, _ = await _asgi_json(
                        app2,
                        "POST",
                        "/mcp",
                        {"jsonrpc": "2.0", "id": 101, "method": "ping"},
                        headers={"Authorization": f"Bearer {oauth_access}"},
                        port=port,
                    )
                    self.assertEqual(st, 401)

                    # Second use of app1's pair1 fails -> 401 (single-use atomic consumption)
                    oauth_csrf = await _fetch_consent_csrf()
                    form_replay = urlencode({**auth_params, "csrf": oauth_csrf, "gateway_token": pair1}).encode("utf-8")
                    st, _, _ = await _asgi_request(
                        app1,
                        "POST",
                        "/oauth/authorize",
                        body=form_replay,
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        port=port,
                    )
                    self.assertEqual(st, 401)

                    # app2's pair2 remained unconsumed by app1 failure and is single-use on app2
                    self.assertTrue(app2.state.ctx.oauth_store.consume_pairing_code(pair2))
                    self.assertFalse(app2.state.ctx.oauth_store.consume_pairing_code(pair2))

                    # 4. Isolated /mcp initialize + tools/list (power 24 vs readonly 15)
                    init_req = {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {},
                            "clientInfo": {"name": "asgi-qa", "version": "1.0"},
                        },
                    }
                    st1, h_mcp1, init1 = await _asgi_json(app1, "POST", "/mcp", init_req, headers=auth1, port=port)
                    st2, h_mcp2, init2 = await _asgi_json(app2, "POST", "/mcp", init_req, headers=auth2, port=port)
                    self.assertEqual(st1, 200)
                    self.assertEqual(st2, 200)
                    sid1 = h_mcp1.get("mcp-session-id", "")
                    sid2 = h_mcp2.get("mcp-session-id", "")
                    self.assertTrue(sid1 and sid2 and sid1 != sid2)
                    self.assertIn("ws1", init1["result"]["instructions"])
                    self.assertIn("ws2", init2["result"]["instructions"])

                    mcp_h1 = {**auth1, "Mcp-Session-Id": sid1}
                    mcp_h2 = {**auth2, "Mcp-Session-Id": sid2}

                    list_req = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
                    st1, _, tl1 = await _asgi_json(app1, "POST", "/mcp", list_req, headers=mcp_h1, port=port)
                    st2, _, tl2 = await _asgi_json(app2, "POST", "/mcp", list_req, headers=mcp_h2, port=port)
                    self.assertEqual(st1, 200)
                    self.assertEqual(st2, 200)
                    names1 = [t["name"] for t in tl1["result"]["tools"]]
                    names2 = [t["name"] for t in tl2["result"]["tools"]]
                    ro_off = int(office_ops.has_office_read_support())
                    rw_off = ro_off + int(office_ops.has_office_write_support())
                    self.assertEqual(len(names1), 24 + rw_off, f"Expected {24 + rw_off} power tools, got {len(names1)}: {names1}")
                    self.assertEqual(len(names2), 15 + ro_off, f"Expected {15 + ro_off} readonly tools, got {len(names2)}: {names2}")
                    self.assertIn("files_write", names1)
                    self.assertIn("checkpoints_manage", names1)
                    self.assertIn("memory_manage", names1)
                    self.assertIn("collab_board", names1)
                    self.assertNotIn("files_write", names2)
                    self.assertNotIn("checkpoints_manage", names2)
                    self.assertIn("memory_manage", names2)
                    self.assertIn("collab_board", names2)

                    # Readonly app2 refuses files_write; ws2 remains untouched
                    st, _, ro_wr = await _asgi_json(
                        app2,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {
                                "name": "files_write",
                                "arguments": {"path": "note.txt", "content": "hacked\n", "overwrite": True},
                            },
                        },
                        headers=mcp_h2,
                        port=port,
                    )
                    self.assertEqual(st, 200)
                    self.assertTrue(ro_wr["result"]["isError"])
                    self.assertEqual((ws2 / "note.txt").read_text(encoding="utf-8"), "ws2-untouched\n")

                    # 5. Power app1 files_write + checkpoints_manage (list -> diff -> restore) atomic rollback
                    st, _, wr_resp = await _asgi_json(
                        app1,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {
                                "name": "files_write",
                                "arguments": {"path": "note.txt", "content": "line1\nmutated\n", "overwrite": True},
                            },
                        },
                        headers=mcp_h1,
                        port=port,
                    )
                    self.assertEqual(st, 200)
                    self.assertFalse(wr_resp["result"]["isError"])
                    wr_sc = wr_resp["result"]["structuredContent"]
                    cp_id = wr_sc["checkpoint_id"]
                    self.assertTrue(cp_id)
                    self.assertEqual((ws1 / "note.txt").read_text(encoding="utf-8"), "line1\nmutated\n")
                    self.assertEqual((ws2 / "note.txt").read_text(encoding="utf-8"), "ws2-untouched\n")

                    # list
                    st, _, cp_list = await _asgi_json(
                        app1,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 5,
                            "method": "tools/call",
                            "params": {"name": "checkpoints_manage", "arguments": {"action": "list"}},
                        },
                        headers=mcp_h1,
                        port=port,
                    )
                    self.assertEqual(st, 200)
                    self.assertFalse(cp_list["result"]["isError"])
                    cp_ids = [c["id"] for c in cp_list["result"]["structuredContent"]["checkpoints"]]
                    self.assertIn(cp_id, cp_ids)
                    self.assertEqual(app2.state.ctx.checkpoints.list_checkpoints(10), [])

                    # diff
                    st, _, cp_diff = await _asgi_json(
                        app1,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 6,
                            "method": "tools/call",
                            "params": {
                                "name": "checkpoints_manage",
                                "arguments": {"action": "diff", "cp_id": cp_id},
                            },
                        },
                        headers=mcp_h1,
                        port=port,
                    )
                    self.assertEqual(st, 200)
                    self.assertFalse(cp_diff["result"]["isError"])
                    diffs = cp_diff["result"]["structuredContent"]["diffs"]
                    self.assertEqual(len(diffs), 1)
                    self.assertIn("-original", diffs[0]["diff"])
                    self.assertIn("+mutated", diffs[0]["diff"])

                    # restore -> atomic rollback to original content
                    st, _, cp_rest = await _asgi_json(
                        app1,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 7,
                            "method": "tools/call",
                            "params": {
                                "name": "checkpoints_manage",
                                "arguments": {"action": "restore", "cp_id": cp_id},
                            },
                        },
                        headers=mcp_h1,
                        port=port,
                    )
                    self.assertEqual(st, 200)
                    self.assertFalse(cp_rest["result"]["isError"])
                    self.assertEqual((ws1 / "note.txt").read_text(encoding="utf-8"), "line1\noriginal\n")

        asyncio.run(_run())

    def test_isolated_writes_paused_423_vs_200(self) -> None:
        port = 18788
        origin_hdr = f"http://127.0.0.1:{port}"

        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="gb_pause_iso_") as td:
                root = Path(td)
                h1, h2 = root / "home1", root / "home2"
                ws1, ws2 = root / "ws1", root / "ws2"
                ws1.mkdir()
                ws2.mkdir()
                tok1, tok2 = secrets.token_hex(32), secrets.token_hex(32)
                app1 = _make_app(h1, ws1, tok1, profile="power", port=port)
                app2 = _make_app(h2, ws2, tok2, profile="power", port=port)

                async with _asgi_lifespan(app1), _asgi_lifespan(app2):
                    st, _, html1 = await _asgi_request(app1, "GET", "/ui", port=port)
                    self.assertEqual(st, 200)
                    csrf1 = _extract_ui_csrf_from_html(html1.decode("utf-8"))

                    # Pause writes on app1 ONLY
                    st, _, p_res = await _asgi_json(
                        app1,
                        "POST",
                        "/_local/api/pause",
                        {"paused": True},
                        headers={"Origin": origin_hdr, "X-GemBridge-UI-CSRF": csrf1},
                        port=port,
                    )
                    self.assertEqual(st, 200)
                    self.assertTrue(p_res["writes_paused"])
                    self.assertTrue(app1.state.ctx.is_writes_paused())
                    self.assertFalse(app2.state.ctx.is_writes_paused())

                    # app1 write -> 423 Locked; app2 write -> 200 OK
                    st1, _, d1 = await _asgi_json(
                        app1,
                        "POST",
                        "/v1/files/write",
                        {"path": "blocked.txt", "content": "nope\n"},
                        headers={"Authorization": f"Bearer {tok1}"},
                        port=port,
                    )
                    self.assertEqual(st1, 423, f"Expected 423 on paused app1, got {st1}: {d1}")
                    self.assertFalse((ws1 / "blocked.txt").exists())

                    st2, _, d2 = await _asgi_json(
                        app2,
                        "POST",
                        "/v1/files/write",
                        {"path": "allowed.txt", "content": "still-writable\n"},
                        headers={"Authorization": f"Bearer {tok2}"},
                        port=port,
                    )
                    self.assertEqual(st2, 200, f"Expected 200 on unpaused app2, got {st2}: {d2}")
                    self.assertEqual((ws2 / "allowed.txt").read_text(encoding="utf-8"), "still-writable\n")

                    # Unpause app1 -> writes succeed again (200)
                    st, _, r_res = await _asgi_json(
                        app1,
                        "POST",
                        "/_local/api/pause",
                        {"paused": False},
                        headers={"Origin": origin_hdr, "X-GemBridge-UI-CSRF": csrf1},
                        port=port,
                    )
                    self.assertEqual(st, 200)
                    self.assertFalse(r_res["writes_paused"])

                    st1_ok, _, _ = await _asgi_json(
                        app1,
                        "POST",
                        "/v1/files/write",
                        {"path": "resumed.txt", "content": "ok-now\n"},
                        headers={"Authorization": f"Bearer {tok1}"},
                        port=port,
                    )
                    self.assertEqual(st1_ok, 200)
                    self.assertEqual((ws1 / "resumed.txt").read_text(encoding="utf-8"), "ok-now\n")

        asyncio.run(_run())

    def test_lifespan_clean_teardown_and_request_latency(self) -> None:
        port = 18789

        async def _run() -> float:
            td = tempfile.TemporaryDirectory(prefix="gb_lifespan_win_")
            root = Path(td.name)
            try:
                home = root / "home"
                ws = root / "ws"
                ws.mkdir()
                (ws / "hello.txt").write_text("hello world\n", encoding="utf-8")
                tok = secrets.token_hex(32)
                auth = {"Authorization": f"Bearer {tok}"}

                app = _make_app(home, ws, tok, profile="power", port=port)
                ctx = app.state.ctx

                async with _asgi_lifespan(app):
                    self.assertFalse(ctx.shutdown_event.is_set())
                    # Touch audit log + main log + SQLite + UI + MCP before timing
                    st, _, _ = await _asgi_request(app, "GET", "/ui", port=port)
                    self.assertEqual(st, 200)
                    st, _, _ = await _asgi_json(
                        app,
                        "POST",
                        "/mcp",
                        {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                        headers=auth,
                        port=port,
                    )
                    self.assertEqual(st, 200)
                    ctx.log.info("lifespan lock check")

                    n_reqs = 30
                    t0 = time.perf_counter()
                    for idx in range(n_reqs):
                        mod = idx % 3
                        if mod == 0:
                            st, _, _ = await _asgi_json(app, "GET", "/health", headers=auth, port=port)
                        elif mod == 1:
                            st, _, _ = await _asgi_json(
                                app, "POST", "/v1/files/read", {"path": "hello.txt"}, headers=auth, port=port
                            )
                        else:
                            st, _, _ = await _asgi_request(app, "GET", "/ui", port=port)
                        self.assertEqual(st, 200)
                    avg_ms = ((time.perf_counter() - t0) * 1000.0) / n_reqs

                self.assertTrue(ctx.shutdown_event.is_set())
                self.assertTrue(ctx.audit_log.is_file())
            finally:
                # Must succeed with zero lingering file locks on Windows solely via lifespan shutdown
                td.cleanup()

            self.assertFalse(root.exists(), f"TemporaryDirectory failed to remove {root}")
            return avg_ms

        avg_ms = asyncio.run(_run())
        self.assertLess(avg_ms, 100.0, f"In-process ASGI latency unexpectedly slow: {avg_ms:.2f}ms/req")


if __name__ == "__main__":
    unittest.main()
