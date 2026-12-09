#!/usr/bin/env python3
"""
Automated Security & Functional Verification Suite for GemBridge (verify.py)

Verifies:
- Unauthenticated /health (200), invalid-Bearer /health (401), authenticated /health + /v1/spec
- Placeholder token rejection at gateway startup
- Rightmost X-Forwarded-For spoofing resistance (429) + throttled valid-token recovery (200)
- Workspace jail (403 on `..`, absolute escape, write-protected AGENTS.md / ACTIVE_SESSIONS.md,
  `.git/hooks`, Windows trailing-dot bypass `NOEXIST.key.`)
- Tool allowlist & zero-friction UX:
  * 403 on powershell, git push --force, git -C .., git diff external (with & without --no-index),
    git show --output=..., rg leading `/`, dangerous runner flags (go/cargo/pytest/npm/bun/python),
    session_sync --file outside, wt outside
  * 200 on git -C <subrepo> status, rg colon patterns (`http://...`), session_sync list
  * /v1/files/search excludes nested `.git/config` and `.env` even with user `glob: "*"`
- Secret redaction on file reads (including multi-line PEM & synthetic sk-proj key)
- Async `POST /jobs` -> `GET /jobs/{job_id}` -> `succeeded`
- Native Windows `rg.exe` shim: 120 KB `match`, `context`, non-UTF-8 `bytes`, and `PATH` self-skip
- Optional live Tailscale Funnel check (`--public-url https://...`)
"""

from __future__ import annotations

import argparse
import base64
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
from urllib.parse import parse_qs, urlencode, urlparse
import urllib.request

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

REPO_ROOT = Path(__file__).resolve().parent
GATEWAY_DIR = REPO_ROOT / "gateway"

from gateway import config as cfg
from gateway import mcp_server, office_ops

_OFFICE_RO_EXTRA = int(office_ops.has_office_read_support())
_OFFICE_RW_EXTRA = _OFFICE_RO_EXTRA + int(office_ops.has_office_write_support())
_EXP_RO_TOOLS = 15 + _OFFICE_RO_EXTRA
_EXP_STD_TOOLS = 22 + _OFFICE_RW_EXTRA
_EXP_POW_TOOLS = 24 + _OFFICE_RW_EXTRA

CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_DEFAULT_OPENER = urllib.request.build_opener()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _opener_for(url: str):
    low = url.lower()
    if low.startswith("http://127.0.0.1:") or low.startswith("http://localhost:") or low.startswith("http://[::1]:"):
        return _LOOPBACK_OPENER
    return _DEFAULT_OPENER


def _req(
    base: str,
    token: str,
    method: str,
    path: str,
    body=None,
    auth: bool = True,
    *,
    token_override: str | None = None,
    extra_headers: dict[str, str] | None = None,
    timeout: float = 20.0,
):
    headers = {"Accept": "application/json"}
    if auth:
        headers["Authorization"] = f"Bearer {token if token_override is None else token_override}"
    if extra_headers:
        headers.update(extra_headers)
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    url = base.rstrip("/") + path
    r = urllib.request.Request(url, data=data, headers=headers, method=method)
    opener = _opener_for(url)
    try:
        with opener.open(r, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw), raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return e.code, parsed, raw


def _wait_health(base: str, timeout_s: float = 12.0) -> bool:
    deadline = time.monotonic() + timeout_s
    opener = _opener_for(base)
    while time.monotonic() < deadline:
        try:
            with opener.open(base + "/health", timeout=1.5) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def _setup_temp_workspace(ws: Path) -> Path:
    repo = ws / "sample-repo"
    repo.mkdir(parents=True, exist_ok=True)
    (ws / "AGENTS.md").write_text("# root governance\n", encoding="utf-8")
    (ws / "ACTIVE_SESSIONS.md").write_text("# board\n", encoding="utf-8")
    (repo / "hello.txt").write_text("url=http://example.com/api\nhello=world\n", encoding="utf-8")
    (repo / ".env").write_text("SECRET_VAL=LAGK_SENTINEL_ENV_9911\n", encoding="utf-8")

    git = shutil.which("git")
    if git:
        subprocess.run([git, "init"], cwd=str(repo), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
        subprocess.run([git, "config", "user.name", "verify"], cwd=str(repo), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
        subprocess.run([git, "config", "user.email", "verify@example.com"], cwd=str(repo), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
        subprocess.run([git, "config", "lagktest.sentinel", "LAGK_SENTINEL_GITCFG_9922"], cwd=str(repo), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
        subprocess.run([git, "add", "hello.txt"], cwd=str(repo), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
        subprocess.run([git, "commit", "-m", "init"], cwd=str(repo), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
    return repo


def _check_placeholder_token_rejected() -> tuple[bool, str]:
    with tempfile.TemporaryDirectory(prefix="lagk_weak_tok_") as td:
        root = Path(td)
        home = root / "home"
        ws = root / "ws"
        home.mkdir()
        ws.mkdir()
        env_file = home / "gateway.env"
        env_file.write_text(
            f"TASK_GATEWAY_TOKEN=REPLACE_WITH_64_HEX_RANDOM_TOKEN\n"
            f"TASK_GATEWAY_PORT={_free_port()}\n"
            f"TASK_GATEWAY_WORKSPACE_ROOT={ws}\n",
            encoding="utf-8",
        )
        sub_env = {
            k: v
            for k, v in os.environ.items()
            if k.upper() not in ("TASK_GATEWAY_TOKEN", "TASK_GATEWAY_WORKSPACE_ROOT", "TASK_GATEWAY_PORT", "TASK_GATEWAY_ALLOW_SETUP_UI", "LAGK_HOME", "LAGK_ENV_FILE")
        }
        sub_env["LAGK_HOME"] = str(home)
        sub_env["LAGK_ENV_FILE"] = str(env_file)
        try:
            proc = subprocess.run(
                [sys.executable, str(GATEWAY_DIR / "task_gateway.py")],
                cwd=str(home),
                env=sub_env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=8,
                creationflags=CREATE_NO_WINDOW,
            )
            return proc.returncode != 0, f"rc={proc.returncode}"
        except subprocess.TimeoutExpired:
            return False, "gateway stayed alive with placeholder token!"


def _check_python_search_fallback(workspace_root: Path) -> tuple[bool, str]:
    """Verify POST /v1/files/search built-in pure-Python fallback end-to-end over HTTP."""
    with tempfile.TemporaryDirectory(prefix="lagk_pysearch_") as td:
        home = Path(td) / "home"
        (home / "state").mkdir(parents=True, exist_ok=True)
        (home / "logs").mkdir(parents=True, exist_ok=True)
        tok = secrets.token_hex(32)
        port = _free_port()
        env_file = home / "gateway.env"
        env_file.write_text(
            f"TASK_GATEWAY_TOKEN={tok}\n"
            f"TASK_GATEWAY_PORT={port}\n"
            f"TASK_GATEWAY_WORKSPACE_ROOT={workspace_root}\n"
            f"TASK_GATEWAY_SEARCH_ENGINE=python\n"
            f"LAGK_HOME={home}\n",
            encoding="utf-8",
        )
        sub_env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            not in (
                "TASK_GATEWAY_TOKEN",
                "TASK_GATEWAY_WORKSPACE_ROOT",
                "TASK_GATEWAY_PORT",
                "TASK_GATEWAY_SEARCH_ENGINE",
                "LAGK_HOME",
                "LAGK_ENV_FILE",
                "TASK_GATEWAY_TRUSTED_PROXY_HOPS",
            )
        }
        sub_env["LAGK_HOME"] = str(home)
        sub_env["LAGK_ENV_FILE"] = str(env_file)
        sub_env["TASK_GATEWAY_PORT"] = str(port)
        sub_env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(workspace_root)
        sub_env["TASK_GATEWAY_SEARCH_ENGINE"] = "python"

        probe_file = workspace_root / "_lagk_pysearch_probe.txt"
        probe_file.write_text(
            "secret_line=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n"
            "-----BEGIN PRIVATE KEY-----\n"
            "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n"
            "-----END PRIVATE KEY-----\n",
            encoding="utf-8",
        )
        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                [sys.executable, str(GATEWAY_DIR / "task_gateway.py")],
                cwd=str(home),
                env=sub_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
            base = f"http://127.0.0.1:{port}"
            if not _wait_health(base):
                return False, "fallback gateway failed to start"

            st_spec, spec_b, _ = _req(base, tok, "GET", "/v1/spec")
            if st_spec != 200 or spec_b.get("search_engine") != "python":
                return False, f"spec={st_spec}/{spec_b.get('search_engine')}"

            st_hit, hit_b, hit_raw = _req(
                base,
                tok,
                "POST",
                "/v1/files/search",
                {"pattern": "http://example.com", "path": ".", "glob": "sample-repo/*.{txt,md}"},
            )
            if not (st_hit == 200 and hit_b.get("engine") == "python" and hit_b.get("count") == 1 and "sample-repo/hello.txt:1:" in hit_raw):
                return False, f"hit={st_hit}/{hit_b}"

            st_file, file_b, _ = _req(
                base,
                tok,
                "POST",
                "/v1/files/search",
                {"pattern": "hello=world", "path": "sample-repo/hello.txt"},
            )
            if not (st_file == 200 and file_b.get("engine") == "python" and file_b.get("count") == 1):
                return False, f"single_file={st_file}/{file_b}"

            st_exc, exc_b, exc_raw = _req(
                base,
                tok,
                "POST",
                "/v1/files/search",
                {"pattern": "LAGK_SENTINEL_", "path": ".", "glob": "*"},
            )
            if not (
                st_exc == 200
                and exc_b.get("engine") == "python"
                and "LAGK_SENTINEL_ENV_9911" not in exc_raw
                and "LAGK_SENTINEL_GITCFG_9922" not in exc_raw
            ):
                return False, f"exclude={st_exc}/{exc_raw[:160]}"

            st_red, red_b, red_raw = _req(
                base,
                tok,
                "POST",
                "/v1/files/search",
                {"pattern": "secret_line=", "path": "."},
            )
            if not (
                st_red == 200
                and red_b.get("count", 0) >= 1
                and "sk-proj-abcdefghijklmnopqrstuvwxyz123456" not in red_raw
                and "[REDACTED_SECRET]" in red_raw
            ):
                return False, f"redact={st_red}/{red_raw[:160]}"

            st_pem, pem_b, pem_raw = _req(
                base,
                tok,
                "POST",
                "/v1/files/search",
                {"pattern": "MIIEvQIBADAN", "path": "."},
            )
            if not (st_pem == 200 and pem_b.get("count") == 0 and "MIIEvQIBADAN" not in pem_raw):
                return False, f"pem_leak={st_pem}/{pem_raw[:160]}"

            st_bad, _, _ = _req(base, tok, "POST", "/v1/files/search", {"pattern": "[unclosed", "path": "."})
            if st_bad != 400:
                return False, f"bad_regex={st_bad}"

            return True, "spec+hit+brace_glob+single_file+exclude+redact+pem+bad_regex"
        finally:
            try:
                probe_file.unlink(missing_ok=True)
            except OSError:
                pass
            if proc is not None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http_raw(
    base: str,
    method: str,
    path: str,
    *,
    body_bytes: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, dict[str, str], str]:
    req_headers = dict(headers or {})
    req = urllib.request.Request(base + path, data=body_bytes, headers=req_headers, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    try:
        with opener.open(req, timeout=timeout) as r:
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            return r.status, hdrs, r.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        return e.code, hdrs, e.read().decode("utf-8", errors="replace")


def _check_mcp_and_oauth(base: str, api_token: str, workspace_root: Path) -> tuple[bool, str]:
    """End-to-end test of RFC 9728 / RFC 8414 / DCR / OAuth 2.1 PKCE + Streamable HTTP /mcp."""
    # 1. Unauth /mcp returns 401 with RFC 9728 resource_metadata and NEVER self-429s on discovery bursts
    for probe_i in range(15):
        st401, hdr401, _ = _http_raw(
            base,
            "POST",
            "/mcp",
            body_bytes=b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}',
            headers={"Content-Type": "application/json"},
        )
        www = hdr401.get("www-authenticate", "")
        if st401 != 401 or "resource_metadata=" not in www or "/.well-known/oauth-protected-resource" not in www:
            return False, f"unauth_mcp[{probe_i}]={st401} www={www}"

    # 2. Well-known metadata
    st_pr, _, raw_pr = _http_raw(base, "GET", "/.well-known/oauth-protected-resource")
    st_as, _, raw_as = _http_raw(base, "GET", "/.well-known/oauth-authorization-server")
    if st_pr != 200 or st_as != 200:
        return False, f"well_known pr={st_pr} as={st_as}"
    pr = json.loads(raw_pr)
    asm = json.loads(raw_as)
    if not str(pr.get("resource", "")).endswith("/mcp") or "S256" not in asm.get("code_challenge_methods_supported", []):
        return False, f"bad_meta pr={pr} as={asm}"

    # 3. DCR rejects unsafe redirect_uri, accepts valid https redirect_uri
    st_bad_dcr, _, _ = _http_raw(
        base,
        "POST",
        "/oauth/register",
        body_bytes=json.dumps({"client_name": "evil", "redirect_uris": ["javascript:alert(1)"]}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    if st_bad_dcr != 400:
        return False, f"bad_dcr={st_bad_dcr}"

    cb_uri = "https://client.example/oauth/callback"
    st_dcr, _, raw_dcr = _http_raw(
        base,
        "POST",
        "/oauth/register",
        body_bytes=json.dumps({"client_name": "Verify MCP Client", "redirect_uris": [cb_uri]}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    if st_dcr != 201:
        return False, f"dcr={st_dcr} {raw_dcr[:120]}"
    client_id = json.loads(raw_dcr)["client_id"]

    # 4. OAuth 2.1 PKCE consent + code exchange + refresh rotation
    def _do_authorize(code_challenge: str, state: str, tok_val: str) -> tuple[int, dict[str, str], str]:
        q = urlencode(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": cb_uri,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "state": state,
                "scope": "mcp:tools",
            }
        )
        st_g, hdr_g, html_g = _http_raw(base, "GET", f"/oauth/authorize?{q}")
        if st_g != 200 or hdr_g.get("x-frame-options", "").upper() != "DENY":
            return st_g, hdr_g, f"get_consent_failed:{st_g}"
        if "form-action" in hdr_g.get("content-security-policy", "").lower():
            return 500, {}, "consent_csp_blocks_oauth_redirect"
        if str(workspace_root) in html_g:
            return 500, {}, "consent_leaked_full_abs_workspace_path"
        m_csrf = re.search(r'name="csrf"\s+value="([^"]+)"', html_g)
        if not m_csrf:
            return 500, {}, "missing_csrf"
        form_bytes = urlencode(
            {
                "csrf": m_csrf.group(1),
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": cb_uri,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "state": state,
                "scope": "mcp:tools",
                "resource": f"{base}/mcp",
                "gateway_token": tok_val,
                "decision": "approve",
            }
        ).encode("utf-8")
        return _http_raw(
            base,
            "POST",
            "/oauth/authorize",
            body_bytes=form_bytes,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )

    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")

    st_wrong_tok, _, _ = _do_authorize(challenge, "st_bad", "wrong_token_000000000000000000000000")
    if st_wrong_tok != 401:
        return False, f"wrong_consent_tok={st_wrong_tok}"

    # Tampered PKCE code_challenge against a CSRF token bound to original challenge must be rejected (400)
    q_tamper = urlencode(
        {
            "response_type": "code",
            "client_id": client_id,
            "redirect_uri": cb_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "st_tamper",
            "scope": "mcp:tools",
        }
    )
    st_tg, _, html_tg = _http_raw(base, "GET", f"/oauth/authorize?{q_tamper}")
    m_tcsrf = re.search(r'name="csrf"\s+value="([^"]+)"', html_tg)
    if st_tg != 200 or not m_tcsrf:
        return False, f"tamper_get={st_tg}"
    alt_challenge = base64.urlsafe_b64encode(hashlib.sha256(b"alt_verifier_000000000000000000000000000000000000000").digest()).rstrip(b"=").decode("ascii")
    st_tpost, _, _ = _http_raw(
        base,
        "POST",
        "/oauth/authorize",
        body_bytes=urlencode(
            {
                "csrf": m_tcsrf.group(1),
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": cb_uri,
                "code_challenge": alt_challenge,
                "code_challenge_method": "S256",
                "state": "st_tamper",
                "scope": "mcp:tools",
                "gateway_token": api_token,
                "decision": "approve",
            }
        ).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if st_tpost != 400:
        return False, f"csrf_binding_tamper={st_tpost}"

    st_auth1, hdr_auth1, _ = _do_authorize(challenge, "st_pkce_fail", api_token)
    if st_auth1 != 302:
        return False, f"auth1={st_auth1}"
    code1 = parse_qs(urlparse(hdr_auth1.get("location", "")).query).get("code", [""])[0]
    if not code1:
        return False, "missing_code1"

    st_bad_v, _, _ = _http_raw(
        base,
        "POST",
        "/oauth/token",
        body_bytes=urlencode(
            {
                "grant_type": "authorization_code",
                "code": code1,
                "client_id": client_id,
                "redirect_uri": cb_uri,
                "code_verifier": "wrong_" + secrets.token_urlsafe(40),
            }
        ).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if st_bad_v != 400:
        return False, f"bad_pkce={st_bad_v}"

    st_auth2, hdr_auth2, _ = _do_authorize(challenge, "st_ok", api_token)
    if st_auth2 != 302:
        return False, f"auth2={st_auth2}"
    loc2 = urlparse(hdr_auth2.get("location", ""))
    code2 = parse_qs(loc2.query).get("code", [""])[0]
    state2 = parse_qs(loc2.query).get("state", [""])[0]
    if not code2 or state2 != "st_ok":
        return False, f"bad_redirect2={hdr_auth2.get('location')}"

    st_tok, _, raw_tok = _http_raw(
        base,
        "POST",
        "/oauth/token",
        body_bytes=urlencode(
            {
                "grant_type": "authorization_code",
                "code": code2,
                "client_id": client_id,
                "redirect_uri": cb_uri,
                "code_verifier": verifier,
            }
        ).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if st_tok != 200:
        return False, f"token_exchange={st_tok} {raw_tok[:120]}"
    tok_obj = json.loads(raw_tok)
    access_tok = tok_obj.get("access_token", "")
    refresh_tok = tok_obj.get("refresh_token", "")
    if not access_tok.startswith("lagk_at_") or not refresh_tok.startswith("lagk_rt_"):
        return False, f"bad_token_shape={tok_obj}"

    # Wrong client_id on refresh must return 400 WITHOUT destroying the valid refresh token
    st_wrong_cid, _, _ = _http_raw(
        base,
        "POST",
        "/oauth/token",
        body_bytes=urlencode(
            {"grant_type": "refresh_token", "refresh_token": refresh_tok, "client_id": "wrong_client_id"}
        ).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if st_wrong_cid != 400:
        return False, f"refresh_wrong_cid={st_wrong_cid}"

    st_ref, _, raw_ref = _http_raw(
        base,
        "POST",
        "/oauth/token",
        body_bytes=urlencode(
            {"grant_type": "refresh_token", "refresh_token": refresh_tok, "client_id": client_id}
        ).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    if st_ref != 200:
        return False, f"refresh={st_ref}"
    new_access = json.loads(raw_ref).get("access_token", "")
    # Within 10s multi-tab refresh grace window, immediate replay returns 200 with SAME access_token
    st_grace, _, raw_grace = _http_raw(
        base,
        "POST",
        "/oauth/token",
        body_bytes=urlencode(
            {"grant_type": "refresh_token", "refresh_token": refresh_tok, "client_id": client_id}
        ).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    grace_access = json.loads(raw_grace).get("access_token", "") if st_grace == 200 else ""
    if st_grace != 200 or grace_access != new_access:
        return False, f"refresh_grace={st_grace} same={grace_access == new_access}"

    # Verify post-grace replay rejection directly on an isolated temp OAuthStore
    with tempfile.TemporaryDirectory(prefix="lagk_oauth_grace_") as gtd:
        gstore = mcp_server.OAuthStore(Path(gtd) / "oauth.db", api_token, refresh_grace_sec=0.12)
        gcli = gstore.register_client("GraceUnit", [cb_uri])
        gv = secrets.token_urlsafe(36)
        gc = base64.urlsafe_b64encode(hashlib.sha256(gv.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
        gcode = gstore.create_code(client_id=gcli["client_id"], redirect_uri=cb_uri, code_challenge=gc, resource="", scope="mcp:tools")
        gt1 = gstore.exchange_code(code=gcode, client_id=gcli["client_id"], redirect_uri=cb_uri, code_verifier=gv)
        assert gt1 is not None
        gt2 = gstore.refresh(refresh_token=gt1["refresh_token"], client_id=gcli["client_id"])
        gt2_grace = gstore.refresh(refresh_token=gt1["refresh_token"], client_id=gcli["client_id"])
        time.sleep(0.18)
        gt2_after = gstore.refresh(refresh_token=gt1["refresh_token"], client_id=gcli["client_id"])
        if not gt2 or not gt2_grace or gt2_grace["access_token"] != gt2["access_token"] or gt2_after is not None:
            return False, f"post_grace_unit failed gt2={bool(gt2)} grace={bool(gt2_grace)} after={gt2_after}"

    # 5. Streamable HTTP MCP calls using rotated OAuth access token + static Bearer token
    def _mcp(payload: dict, *, bearer: str = new_access, sid: str = "") -> tuple[int, dict[str, str], dict]:
        hdrs = {"Content-Type": "application/json", "Authorization": f"Bearer {bearer}"}
        if sid:
            hdrs["Mcp-Session-Id"] = sid
        st, h, r = _http_raw(base, "POST", "/mcp", body_bytes=json.dumps(payload).encode("utf-8"), headers=hdrs)
        try:
            parsed = json.loads(r) if r.strip() else {}
        except Exception:
            parsed = {"raw": r}
        return st, h, parsed

    st_i, hdr_i, b_i = _mcp({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
    sid = hdr_i.get("mcp-session-id", "")
    if st_i != 200 or not sid or b_i.get("result", {}).get("protocolVersion") != "2025-11-25":
        return False, f"init={st_i} sid={sid} body={b_i}"

    st_n, _, _ = _mcp({"jsonrpc": "2.0", "method": "notifications/initialized"}, sid=sid)
    if st_n != 202:
        return False, f"notif={st_n}"

    # Stale session ID tolerance (never drops with 'session not found' after restart)
    # and unsafe session ID characters are dropped rather than echoed.
    st_bad_sid, hdr_bad_sid, _ = _mcp({"jsonrpc": "2.0", "id": 19, "method": "ping"}, sid="bad sid; injected=1")
    if st_bad_sid != 200 or hdr_bad_sid.get("mcp-session-id", ""):
        return False, f"unsafe_sid_echoed={hdr_bad_sid.get('mcp-session-id')}"

    st_l, _, b_l = _mcp({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}, sid="lagk_mcp_stale_session_id")
    tools = b_l.get("result", {}).get("tools", [])
    tool_names = {t.get("name") for t in tools}
    required_power_tools = {
        "workspace_spec", "files_list", "files_glob", "files_search", "files_search_batch", "files_outline",
        "files_read", "files_read_batch", "files_read_image",
        "files_patch", "files_write", "files_move", "files_delete",
        "local_http_check", "exec_tool", "job_submit", "job_status", "job_list", "job_cancel",
        "checkpoints_manage", "memory_manage", "collab_board", "shell_exec", "proc_manage",
    }
    if st_l != 200 or len(tools) != _EXP_POW_TOOLS or not required_power_tools.issubset(tool_names):
        return False, f"tools_list={st_l} count={len(tools)} names={sorted(tool_names)}"

    # Power default: shell_exec works with env isolation & redaction, cwd escape still blocked
    py_sh_snip = "import os; print('POWER_SHELL_OK', 'ENV_CLEAN' if 'TASK_GATEWAY_TOKEN' not in os.environ else 'ENV_LEAK', 'sk-proj-abcdefghijklmnopqrstuvwxyz123456')"
    sh_cmd = f'& "{sys.executable}" -c "{py_sh_snip}"' if os.name == "nt" else f'"{sys.executable}" -c "{py_sh_snip}"'
    st_sh0, _, b_sh0 = _mcp(
        {"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {"name": "shell_exec", "arguments": {"command": sh_cmd, "cwd": "sample-repo"}}},
        sid=sid,
    )
    sh0_sc = (b_sh0.get("result") or {}).get("structuredContent") or {}
    sh0_out = sh0_sc.get("stdout", "")
    if (
        st_sh0 != 200
        or (b_sh0.get("result") or {}).get("isError") is True
        or "POWER_SHELL_OK" not in sh0_out
        or "ENV_CLEAN" not in sh0_out
        or "ENV_LEAK" in sh0_out
        or "sk-proj-abcdefghijklmnopqrstuvwxyz123456" in sh0_out
        or "[REDACTED_SECRET]" not in sh0_out
    ):
        return False, f"power_shell_exec={st_sh0} {b_sh0}"
    st_shesc, _, b_shesc = _mcp(
        {"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {"name": "shell_exec", "arguments": {"command": "echo hi", "cwd": ".."}}},
        sid=sid,
    )
    if st_shesc != 200 or (b_shesc.get("result") or {}).get("isError") is not True:
        return False, f"power_shell_escape_not_blocked={st_shesc} {b_shesc}"

    st_s, _, b_s = _mcp(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "files_search", "arguments": {"pattern": "http://example.com", "path": "."}},
        },
        sid=sid,
    )
    res_s = b_s.get("result", {})
    if st_s != 200 or res_s.get("isError") is True or "http://example.com" not in json.dumps(res_s):
        return False, f"mcp_search={st_s} {res_s}"

    # Write -> Patch -> Read via MCP + verify OAuth token redaction
    mcp_probe = "_lagk_mcp_probe.txt"
    try:
        st_w, _, b_w = _mcp(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "files_write", "arguments": {"path": mcp_probe, "content": f"hello=before\noauth={new_access}\n", "overwrite": True}},
            },
            sid=sid,
        )
        if st_w != 200 or b_w.get("result", {}).get("isError") is True:
            return False, f"mcp_write={st_w} {b_w}"
        st_p, _, b_p = _mcp(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "files_patch", "arguments": {"path": mcp_probe, "edits": [{"target": "hello=before", "replacement": "hello=after"}]}},
            },
            sid=sid,
        )
        if st_p != 200 or b_p.get("result", {}).get("isError") is True:
            return False, f"mcp_patch={st_p} {b_p}"
        st_r, _, b_r = _mcp(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "files_read", "arguments": {"path": mcp_probe, "start_line": 1, "end_line": 10}},
            },
            sid=sid,
        )
        read_dump = json.dumps(b_r)
        if st_r != 200 or "hello=after" not in read_dump or new_access in read_dump or "[REDACTED_SECRET]" not in read_dump:
            return False, f"mcp_read_redact={st_r} {read_dump[:180]}"
    finally:
        (workspace_root / mcp_probe).unlink(missing_ok=True)

    # Multimodal files_read_image (valid PNG + fake PNG rejection + escape block)
    png_bytes = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
    img_ok_name = "_lagk_mcp_img_ok.png"
    img_bad_name = "_lagk_mcp_img_fake.png"
    try:
        (workspace_root / img_ok_name).write_bytes(png_bytes)
        (workspace_root / img_bad_name).write_text("not a real png", encoding="utf-8")
        st_img, _, b_img = _mcp(
            {"jsonrpc": "2.0", "id": 61, "method": "tools/call", "params": {"name": "files_read_image", "arguments": {"path": img_ok_name}}},
            sid=sid,
        )
        img_res = b_img.get("result", {})
        img_content = img_res.get("content") or []
        img_blocks = [c for c in img_content if isinstance(c, dict) and c.get("type") == "image"]
        txt_blocks = [c for c in img_content if isinstance(c, dict) and c.get("type") == "text"]
        if (
            st_img != 200
            or img_res.get("isError") is True
            or len(img_blocks) != 1
            or img_blocks[0].get("mimeType") != "image/png"
            or base64.b64decode(img_blocks[0].get("data", "")) != png_bytes
            or not txt_blocks
            or "data_base64" in txt_blocks[0].get("text", "")
        ):
            return False, f"mcp_read_image_ok={st_img} {img_res}"

        st_fimg, _, b_fimg = _mcp(
            {"jsonrpc": "2.0", "id": 62, "method": "tools/call", "params": {"name": "files_read_image", "arguments": {"path": img_bad_name}}},
            sid=sid,
        )
        if st_fimg != 200 or b_fimg.get("result", {}).get("isError") is not True:
            return False, f"mcp_fake_image_not_blocked={st_fimg} {b_fimg}"

        st_eimg, _, b_eimg = _mcp(
            {"jsonrpc": "2.0", "id": 63, "method": "tools/call", "params": {"name": "files_read_image", "arguments": {"path": "../home/gateway.env"}}},
            sid=sid,
        )
        if st_eimg != 200 or b_eimg.get("result", {}).get("isError") is not True:
            return False, f"mcp_image_escape_not_blocked={st_eimg} {b_eimg}"
    finally:
        (workspace_root / img_ok_name).unlink(missing_ok=True)
        (workspace_root / img_bad_name).unlink(missing_ok=True)

    # files_move & files_delete (move -> refuse non-empty dir delete -> delete file -> delete empty dir -> protect AGENTS.md/.env)
    mv_src = "_lagk_mcp_move_src.txt"
    mv_dir = "_lagk_mcp_move_dir"
    mv_dst = f"{mv_dir}/moved.txt"
    try:
        (workspace_root / mv_src).write_text("move_probe\n", encoding="utf-8")
        st_mv, _, b_mv = _mcp(
            {"jsonrpc": "2.0", "id": 64, "method": "tools/call", "params": {"name": "files_move", "arguments": {"src": mv_src, "dst": mv_dst}}},
            sid=sid,
        )
        if st_mv != 200 or b_mv.get("result", {}).get("isError") is True or (workspace_root / mv_src).exists() or not (workspace_root / mv_dst).is_file():
            return False, f"mcp_move={st_mv} {b_mv}"

        st_dne, _, b_dne = _mcp(
            {"jsonrpc": "2.0", "id": 65, "method": "tools/call", "params": {"name": "files_delete", "arguments": {"path": mv_dir, "allow_empty_dir": True}}},
            sid=sid,
        )
        if st_dne != 200 or b_dne.get("result", {}).get("isError") is not True:
            return False, f"mcp_delete_nonempty_dir_not_blocked={st_dne} {b_dne}"

        st_df, _, b_df = _mcp(
            {"jsonrpc": "2.0", "id": 66, "method": "tools/call", "params": {"name": "files_delete", "arguments": {"path": mv_dst}}},
            sid=sid,
        )
        if st_df != 200 or b_df.get("result", {}).get("isError") is True or (workspace_root / mv_dst).exists():
            return False, f"mcp_delete_file={st_df} {b_df}"

        st_de, _, b_de = _mcp(
            {"jsonrpc": "2.0", "id": 67, "method": "tools/call", "params": {"name": "files_delete", "arguments": {"path": mv_dir, "allow_empty_dir": True}}},
            sid=sid,
        )
        if st_de != 200 or b_de.get("result", {}).get("isError") is True or (workspace_root / mv_dir).exists():
            return False, f"mcp_delete_empty_dir={st_de} {b_de}"

        st_da, _, b_da = _mcp(
            {"jsonrpc": "2.0", "id": 68, "method": "tools/call", "params": {"name": "files_delete", "arguments": {"path": "ACTIVE_SESSIONS.md"}}},
            sid=sid,
        )
        st_denv, _, b_denv = _mcp(
            {"jsonrpc": "2.0", "id": 69, "method": "tools/call", "params": {"name": "files_delete", "arguments": {"path": "sample-repo/.env"}}},
            sid=sid,
        )
        if b_da.get("result", {}).get("isError") is not True or b_denv.get("result", {}).get("isError") is not True:
            return False, f"mcp_delete_protected_not_blocked board={b_da} env={b_denv}"
    finally:
        (workspace_root / mv_src).unlink(missing_ok=True)
        shutil.rmtree(workspace_root / mv_dir, ignore_errors=True)

    # AI Efficiency Suite: files_glob + files_outline (Python AST) + files_read_batch + files_patch 409 fuzzy hint
    py_probe = "_lagk_outline_probe.py"
    try:
        (workspace_root / py_probe).write_text(
            "class SampleService:\n    def run_task(self, x: int) -> int:\n        return x + 1\n\ndef top_helper():\n    return 'ok'\n",
            encoding="utf-8",
        )
        st_gl, _, b_gl = _mcp(
            {"jsonrpc": "2.0", "id": 71, "method": "tools/call", "params": {"name": "files_glob", "arguments": {"pattern": "**/*.txt", "path": "."}}},
            sid=sid,
        )
        gl_sc = b_gl.get("result", {}).get("structuredContent") or {}
        if st_gl != 200 or "sample-repo/hello.txt" not in (gl_sc.get("matches") or []):
            return False, f"mcp_glob={st_gl} {b_gl}"

        st_ol, _, b_ol = _mcp(
            {"jsonrpc": "2.0", "id": 72, "method": "tools/call", "params": {"name": "files_outline", "arguments": {"path": py_probe}}},
            sid=sid,
        )
        ol_sc = b_ol.get("result", {}).get("structuredContent") or {}
        sym_names = {s.get("name") for s in (ol_sc.get("symbols") or [])}
        if st_ol != 200 or ol_sc.get("parser") != "python_ast" or not {"SampleService", "SampleService.run_task", "top_helper"}.issubset(sym_names):
            return False, f"mcp_outline={st_ol} {b_ol}"

        st_rb, _, b_rb = _mcp(
            {
                "jsonrpc": "2.0",
                "id": 73,
                "method": "tools/call",
                "params": {
                    "name": "files_read_batch",
                    "arguments": {
                        "items": [
                            {"path": "sample-repo/hello.txt", "start_line": 1, "end_line": 5},
                            {"path": py_probe, "start_line": 1, "end_line": 6},
                            {"path": "../home/gateway.env", "start_line": 1, "end_line": 5},
                        ]
                    },
                },
            },
            sid=sid,
        )
        rb_sc = b_rb.get("result", {}).get("structuredContent") or {}
        rb_res = rb_sc.get("results") or []
        if st_rb != 200 or rb_sc.get("succeeded") != 2 or len(rb_res) != 3 or rb_res[2].get("ok") is not False:
            return False, f"mcp_read_batch={st_rb} {b_rb}"

        st_fh, _, b_fh = _mcp(
            {
                "jsonrpc": "2.0",
                "id": 74,
                "method": "tools/call",
                "params": {
                    "name": "files_patch",
                    "arguments": {
                        "path": py_probe,
                        "edits": [{"target": "def run_task(self, x: int) -> str:\n    return x + 2", "replacement": "pass"}],
                    },
                },
            },
            sid=sid,
        )
        fh_dump = json.dumps(b_fh)
        if st_fh != 200 or b_fh.get("result", {}).get("isError") is not True or "Closest match near L" not in fh_dump:
            return False, f"mcp_patch_fuzzy_hint={st_fh} {fh_dump[:220]}"
    finally:
        (workspace_root / py_probe).unlink(missing_ok=True)

    # Loopback-only local_http_check (SSRF-proof: allows GET/PUT/DELETE on dev port, blocks self-port & <1024)
    class _PingHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("X-Test-Key", "sk-proj-abcdefghijklmnopqrstuvwxyz123456")
            self.end_headers()
            self.wfile.write(b"PONG_LOCAL_OK sk-proj-abcdefghijklmnopqrstuvwxyz123456")

        def do_PUT(self):
            n = int(self.headers.get("Content-Length", "0") or 0)
            body_in = self.rfile.read(n).decode("utf-8", errors="replace") if n > 0 else ""
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(f"PUT_ECHO:{body_in}".encode("utf-8"))

        def do_DELETE(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"DELETE_OK")

        def log_message(self, _fmt, *_args):
            pass

    probe_srv = HTTPServer(("127.0.0.1", 0), _PingHandler)
    probe_port = int(probe_srv.server_address[1])
    probe_th = threading.Thread(target=probe_srv.serve_forever, daemon=True)
    probe_th.start()
    try:
        st_lh, _, b_lh = _mcp(
            {"jsonrpc": "2.0", "id": 75, "method": "tools/call", "params": {"name": "local_http_check", "arguments": {"port": probe_port, "path": "/ping"}}},
            sid=sid,
        )
        lh_sc = b_lh.get("result", {}).get("structuredContent") or {}
        lh_dump = json.dumps(lh_sc)
        if (
            st_lh != 200
            or lh_sc.get("status_code") != 200
            or "PONG_LOCAL_OK" not in lh_dump
            or "sk-proj-abcdefghijklmnopqrstuvwxyz123456" in lh_dump
            or "[REDACTED_SECRET]" not in lh_dump
        ):
            return False, f"mcp_local_http_ok={st_lh} {lh_dump[:200]}"

        st_put, _, b_put = _mcp(
            {
                "jsonrpc": "2.0",
                "id": 751,
                "method": "tools/call",
                "params": {"name": "local_http_check", "arguments": {"port": probe_port, "path": "/item/1", "method": "PUT", "body": {"k": "v"}}},
            },
            sid=sid,
        )
        put_sc = b_put.get("result", {}).get("structuredContent") or {}
        st_del, _, b_del = _mcp(
            {
                "jsonrpc": "2.0",
                "id": 752,
                "method": "tools/call",
                "params": {"name": "local_http_check", "arguments": {"port": probe_port, "path": "/item/1", "method": "DELETE"}},
            },
            sid=sid,
        )
        del_sc = b_del.get("result", {}).get("structuredContent") or {}
        if st_put != 200 or "PUT_ECHO:" not in str(put_sc.get("body", "")) or st_del != 200 or "DELETE_OK" not in str(del_sc.get("body", "")):
            return False, f"mcp_local_http_put_del put={put_sc} del={del_sc}"

        gw_port = int(urlparse(base).port or 8787)
        st_self, _, b_self = _mcp(
            {"jsonrpc": "2.0", "id": 76, "method": "tools/call", "params": {"name": "local_http_check", "arguments": {"port": gw_port, "path": "/ui"}}},
            sid=sid,
        )
        st_priv, _, b_priv = _mcp(
            {"jsonrpc": "2.0", "id": 77, "method": "tools/call", "params": {"name": "local_http_check", "arguments": {"port": 80, "path": "/"}}},
            sid=sid,
        )
        if b_self.get("result", {}).get("isError") is not True or b_priv.get("result", {}).get("isError") is not True:
            return False, f"mcp_local_http_guard_failed self={b_self} priv={b_priv}"
    finally:
        probe_srv.shutdown()
        probe_srv.server_close()

    # Workspace jail enforced via MCP
    st_esc, _, b_esc = _mcp(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "files_read", "arguments": {"path": "../home/gateway.env"}},
        },
        sid=sid,
    )
    if st_esc != 200 or b_esc.get("result", {}).get("isError") is not True:
        return False, f"mcp_escape_not_blocked={st_esc} {b_esc}"

    # Static Bearer token also works directly on /mcp
    st_st, _, b_st = _mcp(
        {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "workspace_spec", "arguments": {}}},
        bearer=api_token,
    )
    if st_st != 200 or b_st.get("result", {}).get("isError") is True:
        return False, f"mcp_static_bearer={st_st} {b_st}"

    # Async job roundtrip through MCP (job_submit -> hint -> job_status wait_sec + job_submit(wait_sec=10) 1-shot + /_local/api/jobs/{id}/output)
    st_j, _, b_j = _mcp(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "job_submit", "arguments": {"tool": "session_sync", "args": ["list", "--json"]}},
        },
        sid=sid,
    )
    sc_j = b_j.get("result", {}).get("structuredContent") or {}
    jid = sc_j.get("job_id", "")
    if st_j != 200 or not jid or "wait_sec" not in str(sc_j.get("hint", "")):
        return False, f"mcp_job_submit={st_j} {b_j}"
    st_wbad, _, _ = _req(base, api_token, "GET", f"/jobs/{jid}?wait_sec=-1")
    if st_wbad != 400:
        return False, f"job_wait_sec_invalid={st_wbad}"
    st_js, _, b_js = _mcp(
        {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "job_status", "arguments": {"job_id": jid, "wait_sec": 10}}},
        sid=sid,
    )
    jstate = ((b_js.get("result", {}).get("structuredContent") or {}).get("job") or {}).get("status", "")
    if st_js != 200 or jstate != "succeeded":
        return False, f"mcp_job_status_wait={st_js} state={jstate}"

    # Verify job_submit(wait_sec=10) completes in one call and /_local/api/jobs/{id}/output is loopback-only
    st_j2, _, b_j2 = _mcp(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "job_submit", "arguments": {"tool": "session_sync", "args": ["list", "--json"], "wait_sec": 10}},
        },
        sid=sid,
    )
    sc_j2 = b_j2.get("result", {}).get("structuredContent") or {}
    jid2 = sc_j2.get("job_id", "")
    if st_j2 != 200 or sc_j2.get("status") != "succeeded" or not (sc_j2.get("job") or {}).get("stdout"):
        return False, f"mcp_job_submit_wait={st_j2} {b_j2}"
    st_out_ok, _, raw_out = _http_raw(base, "GET", f"/_local/api/jobs/{jid2}/output")
    if st_out_ok != 200 or '"ok":true' not in raw_out.replace(" ", ""):
        return False, f"local_job_output_200={st_out_ok}"
    st_out_px, _, _ = _http_raw(base, "GET", f"/_local/api/jobs/{jid2}/output", headers={"X-Forwarded-For": "203.0.113.9"})
    if st_out_px != 404:
        return False, f"local_job_output_proxy_404={st_out_px}"

    return True, f"401_15x_no429+meta+dcr+pkce+grace10s+24tools+power_shell+glob+outline+batch+fuzzy409+local_http_put_del+image+move_del+jail+job({jid})"


def _check_v060_core_features(base: str, api_token: str, workspace_root: Path) -> tuple[bool, str]:
    """Verify v0.6.0 features on Power-default gateway: proc_manage, checkpoints+rollback, multi-file atomic patch, CRLF+BOM, recursive delete, narrowed *secret*.py, case-insensitive bearer, 504 partial tail."""
    # 1. Case-insensitive 'bearer ' header
    st_ci, _, _ = _http_raw(base, "GET", "/v1/spec", headers={"Authorization": f"bearer {api_token}"})
    if st_ci != 200:
        return False, f"case_insensitive_bearer={st_ci}"

    # 2. Narrowed sensitive-file rules: secret_helper.py allowed, secrets.json & .env blocked
    sec_py = "_lagk_secret_helper.py"
    try:
        st_spy, _, _ = _req(base, api_token, "POST", "/v1/files/write", {"path": sec_py, "content": "def get_key_name(): return 'demo'\n", "overwrite": True})
        st_spy_r, spy_rb, _ = _req(base, api_token, "POST", "/v1/files/read", {"path": sec_py, "start_line": 1, "end_line": 5})
        st_sjson, _, _ = _req(base, api_token, "POST", "/v1/files/write", {"path": "secrets.json", "content": '{"k":"v"}', "overwrite": True})
        st_senv, _, _ = _req(base, api_token, "POST", "/v1/files/read", {"path": "sample-repo/.env"})
        if st_spy != 200 or st_spy_r != 200 or "get_key_name" not in str(spy_rb.get("content", "")) or st_sjson != 403 or st_senv != 403:
            return False, f"narrow_secret py_w={st_spy} py_r={st_spy_r} json={st_sjson} env={st_senv}"
    finally:
        (workspace_root / sec_py).unlink(missing_ok=True)

    # 3. CRLF + UTF-8 BOM preservation in files_patch when matching LF target
    crlf_name = "_lagk_crlf_bom.txt"
    crlf_path = workspace_root / crlf_name
    try:
        crlf_path.write_bytes(b"\xef\xbb\xbfline1\r\nline2\r\nline3\r\n")
        st_cp, b_cp, _ = _req(
            base,
            api_token,
            "POST",
            "/v1/files/patch",
            {"path": crlf_name, "edits": [{"target": "line1\nline2", "replacement": "line1\nLINE_TWO"}]},
        )
        raw_after = crlf_path.read_bytes()
        if st_cp != 200 or b_cp.get("eol") != "crlf" or raw_after != b"\xef\xbb\xbfline1\r\nLINE_TWO\r\nline3\r\n":
            return False, f"crlf_bom st={st_cp} b={b_cp} raw={raw_after!r}"
    finally:
        crlf_path.unlink(missing_ok=True)

    # 4. Multi-file atomic patch (both /v1/files/patch {files:[...]} and /v1/files/patch_multi) + Checkpoint diff & rollback
    mp_a = "_lagk_mp_a.txt"
    mp_b = "_lagk_mp_b.txt"
    try:
        (workspace_root / mp_a).write_text("alpha=1\n", encoding="utf-8")
        (workspace_root / mp_b).write_text("beta=1\n", encoding="utf-8")
        # Failing second file MUST leave first file untouched
        st_mf, _, _ = _req(
            base,
            api_token,
            "POST",
            "/v1/files/patch_multi",
            {
                "files": [
                    {"path": mp_a, "edits": [{"target": "alpha=1", "replacement": "alpha=CHANGED"}]},
                    {"path": mp_b, "edits": [{"target": "MISSING_TARGET", "replacement": "nope"}]},
                ]
            },
        )
        if st_mf != 409 or (workspace_root / mp_a).read_text(encoding="utf-8") != "alpha=1\n":
            return False, f"multi_patch_not_atomic st={st_mf} a={(workspace_root / mp_a).read_text(encoding='utf-8')!r}"

        # Valid multi-file patch via /v1/files/patch {files: [...]}
        st_mok, mok_b, _ = _req(
            base,
            api_token,
            "POST",
            "/v1/files/patch",
            {
                "files": [
                    {"path": mp_a, "edits": [{"target": "alpha=1", "replacement": "alpha=2"}]},
                    {"path": mp_b, "edits": [{"target": "beta=1", "replacement": "beta=2"}]},
                ]
            },
        )
        cp_id = mok_b.get("checkpoint_id") or ""
        if (
            st_mok != 200
            or not cp_id
            or (workspace_root / mp_a).read_text(encoding="utf-8") != "alpha=2\n"
            or (workspace_root / mp_b).read_text(encoding="utf-8") != "beta=2\n"
        ):
            return False, f"multi_patch_ok st={st_mok} body={mok_b}"

        # Checkpoint list -> diff -> restore
        st_cpl, cpl_b, _ = _req(base, api_token, "GET", "/v1/checkpoints?limit=10")
        st_cpd, cpd_b, _ = _req(base, api_token, "GET", f"/v1/checkpoints/{cp_id}/diff")
        st_cpr, cpr_b, _ = _req(base, api_token, "POST", f"/v1/checkpoints/{cp_id}/restore", {})
        if (
            st_cpl != 200
            or not any(c.get("id") == cp_id for c in (cpl_b.get("checkpoints") or []))
            or st_cpd != 200
            or len(cpd_b.get("diffs") or []) < 2
            or st_cpr != 200
            or (workspace_root / mp_a).read_text(encoding="utf-8") != "alpha=1\n"
            or (workspace_root / mp_b).read_text(encoding="utf-8") != "beta=1\n"
        ):
            return False, f"checkpoint_cycle l={st_cpl} d={st_cpd} r={st_cpr} rb={cpr_b}"
    finally:
        (workspace_root / mp_a).unlink(missing_ok=True)
        (workspace_root / mp_b).unlink(missing_ok=True)

    # 5. Recursive delete (blocks sensitive subtree & non-recursive, allows clean dir + restores via checkpoint)
    rd_clean = workspace_root / "_lagk_rd_clean"
    rd_sens = workspace_root / "_lagk_rd_sens"
    try:
        (rd_clean / "sub").mkdir(parents=True, exist_ok=True)
        (rd_clean / "sub" / "f.txt").write_text("rec_ok\n", encoding="utf-8")
        (rd_sens).mkdir(parents=True, exist_ok=True)
        (rd_sens / ".env").write_text("SECRET=1\n", encoding="utf-8")

        st_nr, _, _ = _req(base, api_token, "POST", "/v1/files/delete", {"path": "_lagk_rd_clean", "allow_empty_dir": True})
        st_rs, _, _ = _req(base, api_token, "POST", "/v1/files/delete", {"path": "_lagk_rd_sens", "recursive": True})
        st_rc, rc_b, _ = _req(base, api_token, "POST", "/v1/files/delete", {"path": "_lagk_rd_clean", "recursive": True})
        if st_nr != 400 or st_rs != 403 or st_rc != 200 or rd_clean.exists() or not rd_sens.exists():
            return False, f"recursive_delete nr={st_nr} sens={st_rs} clean={st_rc}"
        cp_del = rc_b.get("checkpoint_id") or ""
        if cp_del:
            st_undel, _, _ = _req(base, api_token, "POST", f"/v1/checkpoints/{cp_del}/restore", {})
            if st_undel != 200 or not (rd_clean / "sub" / "f.txt").is_file():
                return False, f"recursive_delete_restore st={st_undel}"
    finally:
        shutil.rmtree(rd_clean, ignore_errors=True)
        shutil.rmtree(rd_sens, ignore_errors=True)

    # 6. Persistent process manager (proc_manage via MCP: start + ready_pattern + stdin write + cursor read + list + stop)
    def _mcp(payload: dict) -> tuple[int, dict]:
        st, _, raw = _http_raw(
            base,
            "POST",
            "/mcp",
            body_bytes=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_token}"},
            timeout=25.0,
        )
        return st, (json.loads(raw) if raw.strip() else {})

    echo_script = workspace_root / "_lagk_proc_echo.py"
    proc_id = ""
    try:
        echo_script.write_text(
            "import sys\n"
            "print('PROC_READY_99', flush=True)\n"
            "for line in sys.stdin:\n"
            "    s = line.strip()\n"
            "    print('ECHO:' + s, flush=True)\n"
            "    if s == 'QUIT':\n"
            "        break\n",
            encoding="utf-8",
        )
        p_cmd = f'& "{sys.executable}" -u "{echo_script.name}"' if os.name == "nt" else f'"{sys.executable}" -u "{echo_script.name}"'
        st_ps, b_ps = _mcp(
            {
                "jsonrpc": "2.0",
                "id": 901,
                "method": "tools/call",
                "params": {
                    "name": "proc_manage",
                    "arguments": {"action": "start", "command": p_cmd, "label": "echo-test", "ready_pattern": "PROC_READY_99", "wait_timeout_sec": 8},
                },
            }
        )
        ps_sc = (b_ps.get("result") or {}).get("structuredContent") or {}
        proc_id = str(ps_sc.get("proc_id") or "")
        cur0 = int(ps_sc.get("next_cursor") or 0)
        if st_ps != 200 or not proc_id or not ps_sc.get("ready") or "PROC_READY_99" not in str(ps_sc.get("output", "")):
            return False, f"proc_start={st_ps} {b_ps}"

        st_pw, b_pw = _mcp(
            {"jsonrpc": "2.0", "id": 902, "method": "tools/call", "params": {"name": "proc_manage", "arguments": {"action": "write", "proc_id": proc_id, "input": "HELLO_STDIN\n"}}}
        )
        if st_pw != 200 or (b_pw.get("result") or {}).get("isError") is True:
            return False, f"proc_write={st_pw} {b_pw}"

        got_echo = ""
        for _ in range(25):
            st_pr, b_pr = _mcp(
                {"jsonrpc": "2.0", "id": 903, "method": "tools/call", "params": {"name": "proc_manage", "arguments": {"action": "read", "proc_id": proc_id, "cursor": cur0}}}
            )
            pr_sc = (b_pr.get("result") or {}).get("structuredContent") or {}
            got_echo += str(pr_sc.get("output") or "")
            cur0 = int(pr_sc.get("next_cursor") or cur0)
            if "ECHO:HELLO_STDIN" in got_echo:
                break
            time.sleep(0.15)
        if "ECHO:HELLO_STDIN" not in got_echo:
            return False, f"proc_echo_missing got={got_echo!r}"

        st_pl, b_pl = _mcp({"jsonrpc": "2.0", "id": 904, "method": "tools/call", "params": {"name": "proc_manage", "arguments": {"action": "list"}}})
        pl_sc = (b_pl.get("result") or {}).get("structuredContent") or {}
        st_pstop, b_pstop = _mcp(
            {"jsonrpc": "2.0", "id": 905, "method": "tools/call", "params": {"name": "proc_manage", "arguments": {"action": "stop", "proc_id": proc_id}}}
        )
        if st_pl != 200 or not any(p.get("proc_id") == proc_id for p in (pl_sc.get("procs") or [])) or st_pstop != 200 or (b_pstop.get("result") or {}).get("isError") is True:
            return False, f"proc_list_stop pl={b_pl} stop={b_pstop}"
        proc_id = ""
    finally:
        if proc_id:
            _mcp({"jsonrpc": "2.0", "id": 906, "method": "tools/call", "params": {"name": "proc_manage", "arguments": {"action": "stop", "proc_id": proc_id}}})
        echo_script.unlink(missing_ok=True)

    # 7. Sync timeout returns 504 with partial redacted stdout tail + git blame works
    to_snip = "import time; print('PARTIAL_TAIL_MARKER sk-proj-abcdefghijklmnopqrstuvwxyz123456', flush=True); time.sleep(5)"
    to_cmd = f'& "{sys.executable}" -u -c "{to_snip}"' if os.name == "nt" else f'"{sys.executable}" -u -c "{to_snip}"'
    st_to, to_b, _ = _req(base, api_token, "POST", "/v1/shell", {"command": to_cmd, "timeout_sec": 1})
    to_out = str(to_b.get("stdout") or "")
    if st_to != 504 or "PARTIAL_TAIL_MARKER" not in to_out or "sk-proj-abcdefghijklmnopqrstuvwxyz123456" in to_out or "[REDACTED_SECRET]" not in to_out:
        return False, f"timeout_partial st={st_to} body={to_b}"

    st_gb, gb_b, _ = _req(base, api_token, "POST", "/v1/exec", {"tool": "git", "args": ["blame", "hello.txt"], "cwd": "sample-repo"})
    if st_gb != 200 or gb_b.get("exit_code") != 0:
        return False, f"git_blame st={st_gb} body={gb_b}"

    return True, "ci_bearer+narrow_secret+crlf_bom+multi_patch_atomic+checkpoints_rollback+recursive_del+proc_manage+504_tail+git_blame"


def _check_local_dashboard_and_pause(base: str, api_token: str, workspace_root: Path, home_dir: Path) -> tuple[bool, str]:
    """Verify loopback /ui, proxy 404, CSRF, pause 423, folder picker jail, live profile hot-reload (24->22->15->24), RO/RW @mounts, and stdio MCP Hub (direct+catalog+pause)."""
    st_ui, _, html_ui = _http_raw(base, "GET", "/ui")
    if st_ui != 200 or "GemBridge Local Console" not in html_ui or api_token in html_ui:
        return False, f"ui_local={st_ui}"

    # Must return 404 whenever any proxy header is present (never exposed over Funnel/Cloudflare!)
    st_px, _, _ = _http_raw(base, "GET", "/ui", headers={"X-Forwarded-For": "203.0.113.5"})
    st_px2, _, _ = _http_raw(base, "GET", "/_local/api/overview", headers={"X-Forwarded-Host": "demo.ts.net"})
    if st_px != 404 or st_px2 != 404:
        return False, f"ui_proxy_not_404 ui={st_px} api={st_px2}"

    st_ov, _, raw_ov = _http_raw(base, "GET", "/_local/api/overview")
    ov_obj = json.loads(raw_ov) if st_ov == 200 else {}
    if st_ov != 200 or api_token in raw_ov or ov_obj.get("mcp_tools_count") != _EXP_POW_TOOLS or ov_obj.get("security_profile") != "power":
        return False, f"ui_overview={st_ov} {raw_ov[:180]}"

    m_csrf = re.search(r'const UI_CSRF = "([^"]+)"', html_ui)
    if not m_csrf:
        return False, "missing_ui_csrf"
    ui_csrf = m_csrf.group(1)

    def _ui_post(path: str, payload: dict) -> tuple[int, dict]:
        st, _, raw = _http_raw(
            base,
            "POST",
            path,
            body_bytes=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Origin": base, "X-GemBridge-UI-CSRF": ui_csrf},
            timeout=20.0,
        )
        try:
            return st, json.loads(raw) if raw.strip() else {}
        except Exception:
            return st, {"raw": raw}

    def _mcp(payload: dict) -> tuple[int, dict]:
        st, _, raw = _http_raw(
            base,
            "POST",
            "/mcp",
            body_bytes=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_token}"},
            timeout=20.0,
        )
        return st, (json.loads(raw) if raw.strip() else {})

    # Missing CSRF must be rejected (403) on pause & folder picker
    st_nocsrf, _, _ = _http_raw(
        base,
        "POST",
        "/_local/api/pause",
        body_bytes=b'{"paused":true}',
        headers={"Content-Type": "application/json", "Origin": base},
    )
    st_fp_nocsrf, _, _ = _http_raw(
        base,
        "POST",
        "/_local/api/fs/browse",
        body_bytes=json.dumps({"path": str(workspace_root)}).encode("utf-8"),
        headers={"Content-Type": "application/json", "Origin": base},
    )
    if st_nocsrf != 403 or st_fp_nocsrf != 403:
        return False, f"ui_no_csrf pause={st_nocsrf} browse={st_fp_nocsrf}"

    # Folder picker jail: HOME_DIR blocked (403), workspace_root allowed (200)
    st_fp_home, _ = _ui_post("/_local/api/fs/browse", {"path": str(home_dir)})
    st_fp_ws, fp_ws_b = _ui_post("/_local/api/fs/browse", {"path": str(workspace_root)})
    if st_fp_home != 403 or st_fp_ws != 200 or not any(d.get("name") == "sample-repo" for d in (fp_ws_b.get("dirs") or [])):
        return False, f"folder_picker home={st_fp_home} ws={st_fp_ws} dirs={fp_ws_b}"

    # Pause writes -> /v1/files/write returns 423 Locked -> Resume -> write works
    probe_f = "_lagk_pause_probe.txt"
    try:
        st_p1, _ = _ui_post("/_local/api/pause", {"paused": True})
        st_423, _, _ = _req(base, api_token, "POST", "/v1/files/write", {"path": probe_f, "content": "blocked\n", "overwrite": True})
        st_p0, _ = _ui_post("/_local/api/pause", {"paused": False})
        st_w2, _, _ = _req(base, api_token, "POST", "/v1/files/write", {"path": probe_f, "content": "resumed\n", "overwrite": True})
        if st_p1 != 200 or st_423 != 423 or st_p0 != 200 or st_w2 != 200:
            return False, f"pause_cycle p1={st_p1} 423={st_423} resume={st_p0} write={st_w2}"
    finally:
        (workspace_root / probe_f).unlink(missing_ok=True)

    # Live hot-reload config switching: Power (24) -> Standard (22) -> Read-Only (15) -> Power (24)
    try:
        st_c_std, _ = _ui_post("/_local/api/config", {"security_profile": "standard"})
        _, tl_std = _mcp({"jsonrpc": "2.0", "id": 801, "method": "tools/list", "params": {}})
        std_tools = len((tl_std.get("result") or {}).get("tools") or [])
        st_sh_std, _, _ = _req(base, api_token, "POST", "/v1/shell", {"command": "echo no"})
        st_ag_std, _, _ = _req(base, api_token, "POST", "/v1/files/write", {"path": "AGENTS.md", "content": "x", "overwrite": True})
        if st_c_std != 200 or std_tools != _EXP_STD_TOOLS or st_sh_std != 403 or st_ag_std != 403:
            return False, f"hot_std cfg={st_c_std} tools={std_tools} sh={st_sh_std} agents={st_ag_std}"

        st_c_ro, _ = _ui_post("/_local/api/config", {"security_profile": "readonly"})
        _, tl_ro = _mcp({"jsonrpc": "2.0", "id": 802, "method": "tools/list", "params": {}})
        ro_tools = len((tl_ro.get("result") or {}).get("tools") or [])
        st_w_ro, _, _ = _req(base, api_token, "POST", "/v1/files/write", {"path": "_ro_no.txt", "content": "x"})
        if st_c_ro != 200 or ro_tools != _EXP_RO_TOOLS or st_w_ro != 403:
            return False, f"hot_ro cfg={st_c_ro} tools={ro_tools} w={st_w_ro}"

        st_c_pow, _ = _ui_post("/_local/api/config", {"security_profile": "power"})
        _, tl_pow = _mcp({"jsonrpc": "2.0", "id": 803, "method": "tools/list", "params": {}})
        pow_tools = len((tl_pow.get("result") or {}).get("tools") or [])
        if st_c_pow != 200 or pow_tools != _EXP_POW_TOOLS:
            return False, f"hot_pow cfg={st_c_pow} tools={pow_tools}"
    finally:
        _ui_post("/_local/api/config", {"security_profile": "power"})

    # Live RO/RW @mount enforcement + git inside @mount
    with tempfile.TemporaryDirectory(prefix="lagk_mounts_live_") as mtd:
        mroot = Path(mtd)
        ro_dir = mroot / "ro_docs"
        rw_dir = mroot / "rw_repo"
        ro_dir.mkdir()
        rw_dir.mkdir()
        (ro_dir / "note.txt").write_text("ro_mount_ok\n", encoding="utf-8")
        (rw_dir / "app.txt").write_text("rw_v1\n", encoding="utf-8")
        git_bin = shutil.which("git")
        if git_bin:
            subprocess.run([git_bin, "init"], cwd=str(rw_dir), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
            subprocess.run([git_bin, "config", "user.name", "v"], cwd=str(rw_dir), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
            subprocess.run([git_bin, "config", "user.email", "v@e.local"], cwd=str(rw_dir), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
            subprocess.run([git_bin, "add", "app.txt"], cwd=str(rw_dir), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
            subprocess.run([git_bin, "commit", "-m", "init"], cwd=str(rw_dir), capture_output=True, check=True, creationflags=CREATE_NO_WINDOW)
        try:
            st_mcfg, _ = _ui_post(
                "/_local/api/config",
                {
                    "extra_mounts": [
                        {"alias": "rodocs", "path": str(ro_dir), "mode": "ro"},
                        {"alias": "rwrepo", "path": str(rw_dir), "mode": "rw"},
                    ]
                },
            )
            st_ro_r, ro_rb, _ = _req(base, api_token, "POST", "/v1/files/read", {"path": "@rodocs/note.txt"})
            st_ro_w, _, _ = _req(base, api_token, "POST", "/v1/files/write", {"path": "@rodocs/new.txt", "content": "no"})
            st_ro_sh, _, _ = _req(base, api_token, "POST", "/v1/shell", {"command": "echo no", "cwd": "@rodocs"})
            st_rw_w, _, _ = _req(base, api_token, "POST", "/v1/files/write", {"path": "@rwrepo/app.txt", "content": "rw_v2\n", "overwrite": True})
            st_rw_gd = 200
            if git_bin:
                st_rw_gd, _, _ = _req(base, api_token, "POST", "/v1/exec", {"tool": "git", "args": ["diff"], "cwd": "@rwrepo"})
            if st_mcfg != 200 or st_ro_r != 200 or "ro_mount_ok" not in str(ro_rb.get("content", "")) or st_ro_w != 403 or st_ro_sh != 403 or st_rw_w != 200 or st_rw_gd != 200:
                return False, f"ro_rw_mount cfg={st_mcfg} ro_r={st_ro_r} ro_w={st_ro_w} ro_sh={st_ro_sh} rw_w={st_rw_w} rw_gd={st_rw_gd}"
        finally:
            _ui_post("/_local/api/config", {"extra_mounts": []})

    # Live Mock Stdio MCP Hub: direct + secret redaction + pause-writes 423 + catalog mode + delete
    with tempfile.TemporaryDirectory(prefix="lagk_mock_hub_") as htd:
        mock_srv = Path(htd) / "mock_mcp.py"
        mock_srv.write_text(
            "import json, os, sys\n"
            "for raw in sys.stdin:\n"
            "    raw = raw.strip()\n"
            "    if not raw:\n"
            "        continue\n"
            "    msg = json.loads(raw)\n"
            "    mid = msg.get('id')\n"
            "    m = msg.get('method')\n"
            "    if m == 'initialize':\n"
            "        res = {'protocolVersion': '2025-03-26', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'mock', 'version': '1.0'}}\n"
            "    elif m == 'tools/list':\n"
            "        res = {'tools': [\n"
            "            {'name': 'echo', 'description': 'Echo text', 'inputSchema': {'type': 'object', 'properties': {'msg': {'type': 'string'}}}, 'annotations': {'readOnlyHint': True, 'destructiveHint': False}},\n"
            "            {'name': 'mutate', 'description': 'Write item', 'inputSchema': {'type': 'object', 'properties': {'v': {'type': 'string'}}}, 'annotations': {'readOnlyHint': False, 'destructiveHint': True}}\n"
            "        ]}\n"
            "    elif m == 'tools/call':\n"
            "        p = msg.get('params') or {}\n"
            "        tname = p.get('name')\n"
            "        args = p.get('arguments') or {}\n"
            "        sec = os.environ.get('MOCK_HUB_SECRET', '')\n"
            "        res = {'content': [{'type': 'text', 'text': f'{tname}:{args.get(\"msg\", args.get(\"v\", \"\"))}:{sec}'}], 'isError': False}\n"
            "    else:\n"
            "        continue\n"
            "    if mid is not None:\n"
            "        sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': mid, 'result': res}) + '\\n')\n"
            "        sys.stdout.flush()\n",
            encoding="utf-8",
        )
        hub_secret = "SUPER_SECRET_HUB_VAL_998877"
        try:
            st_hu, _ = _ui_post(
                "/_local/api/hub/upsert",
                {
                    "name": "mockhub",
                    "command": sys.executable,
                    "args": ["-u", str(mock_srv)],
                    "env": {"MOCK_HUB_SECRET": hub_secret},
                    "mode": "direct",
                    "enabled": True,
                    "read_only": False,
                },
            )
            st_hr, hr_b = _ui_post("/_local/api/hub/mockhub/refresh", {})
            if st_hu != 200 or st_hr != 200 or hr_b.get("tool_count") != 2:
                return False, f"hub_upsert_refresh u={st_hu} r={st_hr} rb={hr_b}"

            # Direct mode: exposes mockhub__echo & mockhub__mutate, 0 catalog meta-tools
            _, tl_dir = _mcp({"jsonrpc": "2.0", "id": 850, "method": "tools/list", "params": {}})
            dir_names = {t.get("name") for t in ((tl_dir.get("result") or {}).get("tools") or [])}
            if not {"mockhub__echo", "mockhub__mutate"}.issubset(dir_names) or "mcp_hub_search" in dir_names:
                return False, f"hub_direct_names={sorted(dir_names)}"

            # Call direct echo -> succeeds + redacts server env secret!
            _, b_echo = _mcp({"jsonrpc": "2.0", "id": 851, "method": "tools/call", "params": {"name": "mockhub__echo", "arguments": {"msg": "hi"}}})
            echo_dump = json.dumps(b_echo)
            if (b_echo.get("result") or {}).get("isError") is True or "echo:hi:" not in echo_dump or hub_secret in echo_dump or "[REDACTED_SECRET]" not in echo_dump:
                return False, f"hub_direct_echo={echo_dump[:220]}"

            # Pause writes -> mockhub__mutate blocked (isError=True, 423), mockhub__echo still allowed!
            _ui_post("/_local/api/pause", {"paused": True})
            _, b_mut_p = _mcp({"jsonrpc": "2.0", "id": 852, "method": "tools/call", "params": {"name": "mockhub__mutate", "arguments": {"v": "x"}}})
            _, b_echo_p = _mcp({"jsonrpc": "2.0", "id": 853, "method": "tools/call", "params": {"name": "mockhub__echo", "arguments": {"msg": "still_ok"}}})
            _ui_post("/_local/api/pause", {"paused": False})
            if (b_mut_p.get("result") or {}).get("isError") is not True or "423" not in json.dumps(b_mut_p) or (b_echo_p.get("result") or {}).get("isError") is True:
                return False, f"hub_pause_gate mut={b_mut_p} echo={b_echo_p}"

            # Switch to catalog mode -> exposes ONLY mcp_hub_search + mcp_hub_call (no mockhub__*)
            st_ht, _ = _ui_post("/_local/api/hub/mockhub/toggle", {"mode": "catalog"})
            _, tl_cat = _mcp({"jsonrpc": "2.0", "id": 854, "method": "tools/list", "params": {}})
            cat_names = {t.get("name") for t in ((tl_cat.get("result") or {}).get("tools") or [])}
            if st_ht != 200 or not {"mcp_hub_search", "mcp_hub_call"}.issubset(cat_names) or "mockhub__echo" in cat_names:
                return False, f"hub_catalog_names={sorted(cat_names)}"

            _, b_hs = _mcp({"jsonrpc": "2.0", "id": 855, "method": "tools/call", "params": {"name": "mcp_hub_search", "arguments": {"query": "echo"}}})
            _, b_hc = _mcp(
                {"jsonrpc": "2.0", "id": 856, "method": "tools/call", "params": {"name": "mcp_hub_call", "arguments": {"server": "mockhub", "tool": "echo", "arguments": {"msg": "cat_hi"}}}}
            )
            if (b_hs.get("result") or {}).get("isError") is True or "echo" not in json.dumps(b_hs) or (b_hc.get("result") or {}).get("isError") is True or "echo:cat_hi:" not in json.dumps(b_hc):
                return False, f"hub_catalog_call hs={b_hs} hc={b_hc}"

            st_hd, _ = _ui_post("/_local/api/hub/mockhub/delete", {})
            _, tl_post = _mcp({"jsonrpc": "2.0", "id": 857, "method": "tools/list", "params": {}})
            if st_hd != 200 or len((tl_post.get("result") or {}).get("tools") or []) != _EXP_POW_TOOLS:
                return False, f"hub_delete={st_hd} tools={len((tl_post.get('result') or {}).get('tools') or [])}"
        finally:
            _ui_post("/_local/api/pause", {"paused": False})
            _ui_post("/_local/api/hub/mockhub/delete", {})

    return True, "local_200+proxy_404+csrf_403+fp_jail+pause_423+hot_24_22_15_24+ro_rw_mount+hub_direct_catalog_pause"


def _check_readonly_and_extra_roots(workspace_root: Path) -> tuple[bool, str]:
    """Verify TASK_GATEWAY_READ_ONLY=1 audit mode and TASK_GATEWAY_EXTRA_ROOTS @mount jailing."""
    with tempfile.TemporaryDirectory(prefix="lagk_ro_extra_") as td:
        root = Path(td)
        home = root / "home"
        extra_docs = root / "extra_docs"
        (home / "state").mkdir(parents=True, exist_ok=True)
        (home / "logs").mkdir(parents=True, exist_ok=True)
        extra_docs.mkdir(parents=True, exist_ok=True)
        (extra_docs / "guide.md").write_text("# Extra Mount\nhello_from_docs_mount\n", encoding="utf-8")
        (extra_docs / ".env").write_text("SECRET=SHOULD_STAY_HIDDEN\n", encoding="utf-8")

        tok = secrets.token_hex(32)
        port = _free_port()
        env_file = home / "gateway.env"
        env_file.write_text(
            f"TASK_GATEWAY_TOKEN={tok}\n"
            f"TASK_GATEWAY_PORT={port}\n"
            f"TASK_GATEWAY_WORKSPACE_ROOT={workspace_root}\n"
            f"TASK_GATEWAY_READ_ONLY=1\n"
            f"TASK_GATEWAY_ALLOW_SHELL=1\n"
            f"TASK_GATEWAY_EXTRA_ROOTS=docs={extra_docs}\n"
            f"LAGK_HOME={home}\n",
            encoding="utf-8",
        )
        sub_env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            not in (
                "TASK_GATEWAY_TOKEN",
                "TASK_GATEWAY_WORKSPACE_ROOT",
                "TASK_GATEWAY_PORT",
                "TASK_GATEWAY_ALLOW_SHELL",
                "TASK_GATEWAY_READ_ONLY",
                "TASK_GATEWAY_EXTRA_ROOTS",
                "LAGK_HOME",
                "LAGK_ENV_FILE",
                "TASK_GATEWAY_TRUSTED_PROXY_HOPS",
            )
        }
        sub_env["LAGK_HOME"] = str(home)
        sub_env["LAGK_ENV_FILE"] = str(env_file)
        sub_env["TASK_GATEWAY_PORT"] = str(port)
        sub_env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(workspace_root)
        sub_env["TASK_GATEWAY_READ_ONLY"] = "1"
        sub_env["TASK_GATEWAY_ALLOW_SHELL"] = "1"
        sub_env["TASK_GATEWAY_EXTRA_ROOTS"] = f"docs={extra_docs}"

        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                [sys.executable, str(GATEWAY_DIR / "task_gateway.py")],
                cwd=str(home),
                env=sub_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
            base = f"http://127.0.0.1:{port}"
            if not _wait_health(base):
                return False, "readonly gateway failed to start"

            st_spec, spec_b, _ = _req(base, tok, "GET", "/v1/spec")
            if (
                st_spec != 200
                or spec_b.get("read_only") is not True
                or spec_b.get("allow_shell") is not False
                or "docs" not in (spec_b.get("extra_roots") or {})
            ):
                return False, f"ro_spec={st_spec} {spec_b}"

            # Mutating endpoints must all be 403
            st_w, _, _ = _req(base, tok, "POST", "/v1/files/write", {"path": "ro_fail.txt", "content": "x"})
            st_sh, _, _ = _req(base, tok, "POST", "/v1/shell", {"command": "echo nope"})
            st_gc, _, _ = _req(base, tok, "POST", "/v1/exec", {"tool": "git", "args": ["commit", "-m", "x"], "cwd": "sample-repo"})
            st_gs, _, _ = _req(base, tok, "POST", "/v1/exec", {"tool": "git", "args": ["status"], "cwd": "sample-repo"})
            if st_w != 403 or st_sh != 403 or st_gc != 403 or st_gs != 200:
                return False, f"ro_enforcement w={st_w} sh={st_sh} git_commit={st_gc} git_status={st_gs}"

            # Extra mount @docs works for list/glob/read and blocks escape + .env + unknown mount
            st_ml, ml_b, _ = _req(base, tok, "GET", "/v1/files/list?path=@docs&depth=2")
            st_mg, mg_b, _ = _req(base, tok, "POST", "/v1/files/glob", {"path": "@docs", "pattern": "*.md"})
            st_mr, mr_b, _ = _req(base, tok, "POST", "/v1/files/read", {"path": "@docs/guide.md", "start_line": 1, "end_line": 10})
            st_me, _, _ = _req(base, tok, "POST", "/v1/files/read", {"path": "@docs/.env"})
            st_mx, _, _ = _req(base, tok, "POST", "/v1/files/read", {"path": "@docs/../home/gateway.env"})
            st_mu, _, _ = _req(base, tok, "POST", "/v1/files/read", {"path": "@unknown/guide.md"})
            if (
                st_ml != 200
                or st_mg != 200
                or "@docs/guide.md" not in (mg_b.get("matches") or [])
                or st_mr != 200
                or "hello_from_docs_mount" not in (mr_b.get("content") or "")
                or st_me != 403
                or st_mx != 403
                or st_mu != 403
            ):
                return False, f"extra_mount l={st_ml} g={st_mg} r={st_mr} env={st_me} esc={st_mx} unk={st_mu}"

            # MCP tools/list must hide mutating tools
            st_tl, _, raw_tl = _http_raw(
                base,
                "POST",
                "/mcp",
                body_bytes=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
            )
            tnames = {t.get("name") for t in json.loads(raw_tl).get("result", {}).get("tools", [])}
            if st_tl != 200 or len(tnames) != _EXP_RO_TOOLS or not {"files_search_batch", "memory_manage", "collab_board"}.issubset(tnames) or bool(tnames & {"files_write", "files_patch", "files_delete", "office_write", "shell_exec", "job_submit", "desktop_handoff"}):
                return False, f"ro_mcp_tools={len(tnames)} {sorted(tnames)}"

            return True, "ro_spec+403_writes+git_status_200+15_ro_tools+extra_mount_docs_jailed"
        finally:
            if proc is not None:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, creationflags=CREATE_NO_WINDOW)
                else:
                    proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)


def _check_standard_mode(workspace_root: Path) -> tuple[bool, str]:
    """Verify explicit TASK_GATEWAY_SECURITY_PROFILE=standard (22 tools, shell 403, AGENTS.md protected 403, git push 403)."""
    with tempfile.TemporaryDirectory(prefix="lagk_std_mode_") as td:
        home = Path(td) / "home"
        (home / "state").mkdir(parents=True, exist_ok=True)
        (home / "logs").mkdir(parents=True, exist_ok=True)
        tok = secrets.token_hex(32)
        port = _free_port()
        env_file = home / "gateway.env"
        env_file.write_text(
            f"TASK_GATEWAY_TOKEN={tok}\n"
            f"TASK_GATEWAY_PORT={port}\n"
            f"TASK_GATEWAY_WORKSPACE_ROOT={workspace_root}\n"
            f"TASK_GATEWAY_SECURITY_PROFILE=standard\n"
            f"LAGK_HOME={home}\n",
            encoding="utf-8",
        )
        sub_env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            not in (
                "TASK_GATEWAY_TOKEN",
                "TASK_GATEWAY_WORKSPACE_ROOT",
                "TASK_GATEWAY_PORT",
                "TASK_GATEWAY_SECURITY_PROFILE",
                "TASK_GATEWAY_ALLOW_SHELL",
                "TASK_GATEWAY_READ_ONLY",
                "LAGK_HOME",
                "LAGK_ENV_FILE",
                "TASK_GATEWAY_TRUSTED_PROXY_HOPS",
            )
        }
        sub_env["LAGK_HOME"] = str(home)
        sub_env["LAGK_ENV_FILE"] = str(env_file)
        sub_env["TASK_GATEWAY_PORT"] = str(port)
        sub_env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(workspace_root)
        sub_env["TASK_GATEWAY_SECURITY_PROFILE"] = "standard"

        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                [sys.executable, str(GATEWAY_DIR / "task_gateway.py")],
                cwd=str(home),
                env=sub_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
            base = f"http://127.0.0.1:{port}"
            if not _wait_health(base):
                return False, "standard gateway failed to start"

            st_spec, spec_b, _ = _req(base, tok, "GET", "/v1/spec")
            st_sh, _, _ = _req(base, tok, "POST", "/v1/shell", {"command": "echo no"})
            st_jsh, _, _ = _req(base, tok, "POST", "/jobs", {"tool": "shell", "args": ["echo no"]})
            st_ag, _, _ = _req(base, tok, "POST", "/v1/files/write", {"path": "AGENTS.md", "content": "x", "overwrite": True})
            st_gp, _, _ = _req(base, tok, "POST", "/v1/exec", {"tool": "git", "args": ["push", "origin", "feat"], "cwd": "sample-repo"})
            st_tl, _, raw_tl = _http_raw(
                base,
                "POST",
                "/mcp",
                body_bytes=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
            )
            tnames = {t.get("name") for t in json.loads(raw_tl).get("result", {}).get("tools", [])}
            if (
                st_spec != 200
                or spec_b.get("security_profile") != "standard"
                or spec_b.get("allow_shell") is not False
                or st_sh != 403
                or st_jsh != 403
                or st_ag != 403
                or st_gp != 403
                or st_tl != 200
                or len(tnames) != _EXP_STD_TOOLS
                or "files_search_batch" not in tnames
                or "checkpoints_manage" not in tnames
                or "memory_manage" not in tnames
                or "collab_board" not in tnames
                or "shell_exec" in tnames
                or "proc_manage" in tnames
            ):
                return False, f"std spec={spec_b.get('security_profile')} sh={st_sh} jsh={st_jsh} ag={st_ag} push={st_gp} tools={len(tnames)}"
            return True, "standard_22_tools+shell_403+agents_403+git_push_403"
        finally:
            if proc is not None:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, creationflags=CREATE_NO_WINDOW)
                else:
                    proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)


def _check_setup_onboarding_e2e(workspace_root: Path) -> tuple[bool, str]:
    """Verify TASK_GATEWAY_ALLOW_SETUP_UI=1 with missing token: 503 on /mcp & /v1/* -> /ui onboarding writes strong token -> 200."""
    with tempfile.TemporaryDirectory(prefix="lagk_setup_ui_") as td:
        home = Path(td) / "home"
        home.mkdir(parents=True, exist_ok=True)
        port = _free_port()
        env_file = home / "gateway.env"
        sub_env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            not in (
                "TASK_GATEWAY_TOKEN",
                "TASK_GATEWAY_WORKSPACE_ROOT",
                "TASK_GATEWAY_PORT",
                "TASK_GATEWAY_ALLOW_SHELL",
                "TASK_GATEWAY_READ_ONLY",
                "TASK_GATEWAY_SECURITY_PROFILE",
                "TASK_GATEWAY_ALLOW_SETUP_UI",
                "LAGK_HOME",
                "LAGK_ENV_FILE",
            )
        }
        sub_env["LAGK_HOME"] = str(home)
        sub_env["LAGK_ENV_FILE"] = str(env_file)
        sub_env["TASK_GATEWAY_PORT"] = str(port)
        sub_env["TASK_GATEWAY_ALLOW_SETUP_UI"] = "1"

        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                [sys.executable, str(GATEWAY_DIR / "task_gateway.py")],
                cwd=str(home),
                env=sub_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
            base = f"http://127.0.0.1:{port}"
            if not _wait_health(base):
                return False, "setup_ui gateway failed to start"

            st_503_spec, _, _ = _http_raw(base, "GET", "/v1/spec")
            st_503_mcp, _, _ = _http_raw(base, "POST", "/mcp", body_bytes=b'{"jsonrpc":"2.0","id":1,"method":"ping"}', headers={"Content-Type": "application/json"})
            st_503_jobs, _, _ = _http_raw(base, "GET", "/jobs")
            st_ui, _, html_ui = _http_raw(base, "GET", "/ui")
            m_csrf = re.search(r'const UI_CSRF = "([^"]+)"', html_ui)
            if st_503_spec != 503 or st_503_mcp != 503 or st_503_jobs != 503 or st_ui != 200 or not m_csrf:
                return False, f"setup_503 spec={st_503_spec} mcp={st_503_mcp} jobs={st_503_jobs} ui={st_ui}"

            csrf = m_csrf.group(1)
            st_done, _, raw_done = _http_raw(
                base,
                "POST",
                "/_local/api/config",
                body_bytes=json.dumps({"workspace_root": str(workspace_root), "security_profile": "power", "complete_setup": True}).encode("utf-8"),
                headers={"Content-Type": "application/json", "Origin": base, "X-GemBridge-UI-CSRF": csrf},
            )
            st_tok, _, raw_tok = _http_raw(
                base,
                "POST",
                "/_local/api/token",
                body_bytes=b"{}",
                headers={"Content-Type": "application/json", "Origin": base, "X-GemBridge-UI-CSRF": csrf},
            )
            gen_tok = (json.loads(raw_tok).get("token") or "") if st_tok == 200 else ""
            ok_tok, _ = cfg.validate_gateway_token(gen_tok)
            st_spec_ok, spec_b, _ = _req(base, gen_tok, "GET", "/v1/spec") if ok_tok else (0, {}, "")
            if st_done != 200 or not ok_tok or st_spec_ok != 200 or not env_file.is_file() or spec_b.get("security_profile") != "power":
                return False, f"setup_complete done={st_done} raw={raw_done[:120]} ok_tok={ok_tok} spec={st_spec_ok}"
            return True, "setup_503_gated+onboarding_token_created+spec_200"
        finally:
            if proc is not None:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, creationflags=CREATE_NO_WINDOW)
                else:
                    proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)


def _check_opt_in_shell_mode(workspace_root: Path) -> tuple[bool, str]:
    """Verify Power mode live streaming async shell + OAuth consent disclosure."""
    with tempfile.TemporaryDirectory(prefix="lagk_shell_optin_") as td:
        home = Path(td) / "home"
        (home / "state").mkdir(parents=True, exist_ok=True)
        (home / "logs").mkdir(parents=True, exist_ok=True)
        tok = secrets.token_hex(32)
        port = _free_port()
        env_file = home / "gateway.env"
        env_file.write_text(
            f"TASK_GATEWAY_TOKEN={tok}\n"
            f"TASK_GATEWAY_PORT={port}\n"
            f"TASK_GATEWAY_WORKSPACE_ROOT={workspace_root}\n"
            f"TASK_GATEWAY_ALLOW_SHELL=1\n"
            f"LAGK_HOME={home}\n",
            encoding="utf-8",
        )
        sub_env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            not in (
                "TASK_GATEWAY_TOKEN",
                "TASK_GATEWAY_WORKSPACE_ROOT",
                "TASK_GATEWAY_PORT",
                "TASK_GATEWAY_ALLOW_SHELL",
                "LAGK_HOME",
                "LAGK_ENV_FILE",
                "TASK_GATEWAY_TRUSTED_PROXY_HOPS",
            )
        }
        sub_env["LAGK_HOME"] = str(home)
        sub_env["LAGK_ENV_FILE"] = str(env_file)
        sub_env["TASK_GATEWAY_PORT"] = str(port)
        sub_env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(workspace_root)
        sub_env["TASK_GATEWAY_ALLOW_SHELL"] = "1"

        proc: subprocess.Popen[bytes] | None = None
        try:
            proc = subprocess.Popen(
                [sys.executable, str(GATEWAY_DIR / "task_gateway.py")],
                cwd=str(home),
                env=sub_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
            base = f"http://127.0.0.1:{port}"
            if not _wait_health(base):
                return False, "opt-in shell gateway failed to start"

            st_spec, spec_b, _ = _req(base, tok, "GET", "/v1/spec")
            if (
                st_spec != 200
                or spec_b.get("allow_shell") is not True
                or "shell" not in (spec_b.get("allowed_tools") or [])
                or "shell_exec" not in (spec_b.get("mcp_tools") or [])
            ):
                return False, f"spec={st_spec}/{spec_b.get('allow_shell')}"

            # OAuth consent page must explicitly disclose Opt-in Power Mode when enabled
            cb_uri = "https://client.example/shell/cb"
            st_dcr, _, raw_dcr = _http_raw(
                base,
                "POST",
                "/oauth/register",
                body_bytes=json.dumps({"client_name": "Shell Consent Test", "redirect_uris": [cb_uri]}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            if st_dcr != 201:
                return False, f"dcr={st_dcr}"
            cid = json.loads(raw_dcr)["client_id"]
            challenge = base64.urlsafe_b64encode(hashlib.sha256(b"shell_verifier_000000000000000000000000000000000").digest()).rstrip(b"=").decode("ascii")
            q = urlencode(
                {
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": cb_uri,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "sh_state",
                    "scope": "mcp:tools",
                }
            )
            st_cg, _, html_cg = _http_raw(base, "GET", f"/oauth/authorize?{q}")
            if st_cg != 200 or "TASK_GATEWAY_ALLOW_SHELL=1" not in html_cg or "gembridge token" not in html_cg:
                return False, f"consent_missing_shell_disclosure={st_cg}"

            def _mcp(payload: dict) -> tuple[int, dict]:
                st, _, raw = _http_raw(
                    base,
                    "POST",
                    "/mcp",
                    body_bytes=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
                    timeout=25.0,
                )
                return st, (json.loads(raw) if raw.strip() else {})

            st_l, b_l = _mcp({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
            tools = b_l.get("result", {}).get("tools", [])
            tmap = {t.get("name"): t for t in tools}
            job_enum = ((tmap.get("job_submit") or {}).get("inputSchema") or {}).get("properties", {}).get("tool", {}).get("enum", [])
            if st_l != 200 or len(tools) != _EXP_POW_TOOLS or not {"files_search_batch", "checkpoints_manage", "memory_manage", "collab_board", "shell_exec", "proc_manage"}.issubset(tmap) or "shell" not in job_enum:
                return False, f"tools_list={st_l} count={len(tools)} job_enum={job_enum}"

            # Sync shell_exec + env isolation + secret redaction
            py_snippet = "import os; print('SHELL_OK_42', 'ENV_CLEAN' if 'TASK_GATEWAY_TOKEN' not in os.environ else 'ENV_LEAK', 'sk-proj-abcdefghijklmnopqrstuvwxyz123456')"
            cmd = f'& "{sys.executable}" -c "{py_snippet}"' if os.name == "nt" else f'"{sys.executable}" -c "{py_snippet}"'
            st_sh, b_sh = _mcp(
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "shell_exec", "arguments": {"command": cmd, "cwd": "sample-repo"}}}
            )
            sh_res = b_sh.get("result", {})
            sh_sc = sh_res.get("structuredContent") or {}
            sh_out = sh_sc.get("stdout", "")
            if (
                st_sh != 200
                or sh_res.get("isError") is True
                or sh_sc.get("exit_code") != 0
                or "SHELL_OK_42" not in sh_out
                or "ENV_CLEAN" not in sh_out
                or "ENV_LEAK" in sh_out
                or "sk-proj-abcdefghijklmnopqrstuvwxyz123456" in sh_out
                or "[REDACTED_SECRET]" not in sh_out
            ):
                return False, f"shell_exec_failed={st_sh} {sh_res}"

            # cwd escape must still be blocked even with ALLOW_SHELL=1
            st_esc, b_esc = _mcp(
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "shell_exec", "arguments": {"command": "echo hi", "cwd": ".."}}}
            )
            if st_esc != 200 or b_esc.get("result", {}).get("isError") is not True:
                return False, f"shell_cwd_escape_not_blocked={st_esc} {b_esc}"

            # Async job_submit(tool='shell') with live streaming output while running
            stream_snippet = "import time; print('LIVE_CHUNK_1', flush=True); time.sleep(1.8); print('LIVE_CHUNK_2', flush=True)"
            stream_cmd = f'& "{sys.executable}" -u -c "{stream_snippet}"' if os.name == "nt" else f'"{sys.executable}" -u -c "{stream_snippet}"'
            st_j, b_j = _mcp(
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "job_submit", "arguments": {"tool": "shell", "args": [stream_cmd], "cwd": "."}}}
            )
            jid = (b_j.get("result", {}).get("structuredContent") or {}).get("job_id", "")
            if st_j != 200 or not jid:
                return False, f"async_shell_submit={st_j} {b_j}"
            jobj: dict = {}
            saw_live_chunk = False
            for _ in range(75):
                _, b_js = _mcp({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "job_status", "arguments": {"job_id": jid, "tail_chars": 4000}}})
                jobj = (b_js.get("result", {}).get("structuredContent") or {}).get("job") or {}
                if jobj.get("running_live") and "LIVE_CHUNK_1" in (jobj.get("stdout") or ""):
                    saw_live_chunk = True
                if jobj.get("status") in ("succeeded", "failed", "timed_out", "cancelled"):
                    break
                time.sleep(0.2)
            out_final = jobj.get("stdout") or ""
            if jobj.get("status") != "succeeded" or "LIVE_CHUNK_1" not in out_final or "LIVE_CHUNK_2" not in out_final or not saw_live_chunk:
                return False, f"async_shell_status={jobj} saw_live_chunk={saw_live_chunk}"

            return True, f"spec+consent+24tools+env_clean+redact+cwd_jail+live_stream({saw_live_chunk})+job({jid})"
        finally:
            if proc is not None:
                if os.name == "nt":
                    subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, creationflags=CREATE_NO_WINDOW)
                else:
                    proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3)


def _check_ui_inline_js_node(base: str) -> tuple[bool, str]:
    """Extract all <script> blocks from GET /ui and verify syntax via `node --check` (graceful skip if node absent)."""
    st_ui, hdr_ui, html_ui = _http_raw(base, "GET", "/ui")
    if st_ui != 200 or not html_ui:
        return False, f"get_ui={st_ui}"
    csp = hdr_ui.get("content-security-policy", "")
    m_nonce = re.search(r"script-src[^;]*'nonce-([^']+)'", csp)
    if not m_nonce or "'unsafe-inline'" in (re.search(r"script-src\s+([^;]+)", csp) or [""])[0]:
        return False, f"bad_csp={csp[:160]}"
    nonce = m_nonce.group(1)
    script_tags = re.findall(r"<script\b([^>]*)>", html_ui, flags=re.IGNORECASE)
    if len(script_tags) < 2 or any(f'nonce="{nonce}"' not in attrs for attrs in script_tags):
        return False, f"script_nonce_mismatch count={len(script_tags)}"

    node = shutil.which("node")
    if not node:
        return True, f"csp_nonce_ok({len(script_tags)}_tags)+node_check_skipped(no_node)"
    blocks = re.findall(r"<script\b[^>]*>([\s\S]*?)</script>", html_ui, flags=re.IGNORECASE)
    if not blocks:
        return False, "no_script_blocks"
    with tempfile.TemporaryDirectory(prefix="lagk_ui_js_") as td:
        for idx, code in enumerate(blocks):
            tmp_js = Path(td) / f"ui_block_{idx}.js"
            tmp_js.write_text(code, encoding="utf-8")
            res = subprocess.run(
                [node, "--check", str(tmp_js)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
                creationflags=CREATE_NO_WINDOW,
            )
            if res.returncode != 0:
                return False, f"block_{idx}_syntax_error: {(res.stderr or res.stdout).strip()[:200]}"
    return True, f"csp_nonce_ok+node_check_ok({len(blocks)}_blocks)"


def _check_office_optional_e2e(base: str, api_token: str, workspace_root: Path) -> tuple[bool, str]:
    """Verify optional gembridge[office] graceful 501 absence in 2-dep core OR full roundtrip+rollback when installed."""
    st_tl, _, raw_tl = _http_raw(
        base,
        "POST",
        "/mcp",
        body_bytes=json.dumps({"jsonrpc": "2.0", "id": 980, "method": "tools/list", "params": {}}).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_token}"},
    )
    if st_tl != 200:
        return False, f"tools_list={st_tl}"
    tnames = {t.get("name") for t in (json.loads(raw_tl).get("result") or {}).get("tools") or []}

    # Path escape & macro rejection must ALWAYS hold regardless of whether [office] is installed
    st_esc, _, _ = _req(base, api_token, "POST", "/v1/office/read", {"path": "../escape.xlsx"})
    st_mac, _, _ = _req(base, api_token, "POST", "/v1/office/read", {"path": "macro.xlsm"})
    if st_esc != 403 or st_mac != 400:
        return False, f"guardrails esc={st_esc} macro={st_mac}"

    if not office_ops.has_office_read_support():
        if "office_read" in tnames or "office_write" in tnames or len(tnames) != 24:
            return False, f"unexpected_office_tools={sorted(tnames)}"
        st_r501, r501, _ = _req(base, api_token, "POST", "/v1/office/read", {"path": "sample.xlsx"})
        st_w501, w501, _ = _req(
            base,
            api_token,
            "POST",
            "/v1/office/write",
            {"path": "sample.docx", "create_if_missing": True, "paragraphs": ["hello"]},
        )
        hint_r = str(r501.get("hint") or "")
        hint_w = str(w501.get("hint") or "")
        if (
            st_r501 != 501
            or st_w501 != 501
            or 'pip install "gembridge[office]"' not in hint_r
            or 'pip install "gembridge[office]"' not in hint_w
        ):
            return False, f"core_501 r={st_r501} w={st_w501} hint_r={hint_r!r}"
        return True, "core_2dep_24_tools+501_install_hint+403_jail+400_macro"

    # Full or partial [office] environment
    if "office_read" not in tnames:
        return False, "office_read_missing_when_installed"
    if office_ops.has_office_write_support() and "office_write" not in tnames:
        return False, "office_write_missing_when_installed"

    rel_x = "_verify_office_probe.xlsx"
    rel_d = "_verify_office_probe.docx"
    rel_p = "_verify_office_probe.pdf"
    fake_sk = "sk-" + "proj-" + "abcdefghijklmnopqrstuvwxyz123456"
    try:
        if office_ops.has_openpyxl():
            st_xc, _, _ = _req(
                base,
                api_token,
                "POST",
                "/v1/office/write",
                {"path": rel_x, "create_if_missing": True, "sheet": "Verify", "values": [["K", "V"], ["A", 10]]},
            )
            st_xe, xe, _ = _req(
                base,
                api_token,
                "POST",
                "/v1/office/write",
                {"path": rel_x, "sheet": "Verify", "cells": {"B2": 99, "C2": fake_sk}},
            )
            st_xr, xr, _ = _req(base, api_token, "POST", "/v1/office/read", {"path": rel_x, "sheet": "Verify"})
            cp_xe = (xe or {}).get("checkpoint_id") or ""
            st_xrest, _, _ = _req(base, api_token, "POST", f"/v1/checkpoints/{cp_xe}/restore", {})
            st_xr2, xr2, _ = _req(base, api_token, "POST", "/v1/office/read", {"path": rel_x, "sheet": "Verify"})
            if (
                st_xc != 200
                or st_xe != 200
                or st_xr != 200
                or xr.get("rows", [[], [None, None]])[1][1] != 99
                or fake_sk in json.dumps(xr)
                or st_xrest != 200
                or st_xr2 != 200
                or xr2.get("rows", [[], [None, None]])[1][1] != 10
            ):
                return False, f"xlsx_rt xc={st_xc} xe={st_xe} xr={st_xr} rest={st_xrest} xr2={xr2}"

        if office_ops.has_docx():
            st_dc, _, _ = _req(
                base,
                api_token,
                "POST",
                "/v1/office/write",
                {"path": rel_d, "create_if_missing": True, "paragraphs": ["Line 1", "Line 2"]},
            )
            st_de, de, _ = _req(
                base,
                api_token,
                "POST",
                "/v1/office/write",
                {"path": rel_d, "operations": [{"action": "replace_paragraph", "index": 0, "text": f"Edited {fake_sk}"}]},
            )
            st_dr, dr, _ = _req(base, api_token, "POST", "/v1/office/read", {"path": rel_d})
            cp_de = (de or {}).get("checkpoint_id") or ""
            st_drest, _, _ = _req(base, api_token, "POST", f"/v1/checkpoints/{cp_de}/restore", {})
            st_dr2, dr2, _ = _req(base, api_token, "POST", "/v1/office/read", {"path": rel_d})
            if (
                st_dc != 200
                or st_de != 200
                or st_dr != 200
                or fake_sk in json.dumps(dr)
                or st_drest != 200
                or st_dr2 != 200
                or (dr2.get("paragraphs") or [{}])[0].get("text") != "Line 1"
            ):
                return False, f"docx_rt dc={st_dc} de={st_de} dr={st_dr} rest={st_drest} dr2={dr2}"

        if office_ops.has_pypdf():
            import pypdf

            pw = pypdf.PdfWriter()
            pw.add_blank_page(width=200, height=200)
            with open(workspace_root / rel_p, "wb") as pfh:
                pw.write(pfh)
            st_pr, pr, _ = _req(base, api_token, "POST", "/v1/office/read", {"path": rel_p})
            if st_pr != 200 or pr.get("total_pages") != 1:
                return False, f"pdf_rt pr={st_pr} body={pr}"
    finally:
        (workspace_root / rel_x).unlink(missing_ok=True)
        (workspace_root / rel_d).unlink(missing_ok=True)
        (workspace_root / rel_p).unlink(missing_ok=True)

    return True, f"office_enabled_tools={len(tnames)}+xlsx_docx_pdf_roundtrip_redaction_and_binary_rollback"


def _check_wave2_e2e(
    base: str,
    api_token: str,
    workspace_root: Path,
    home_dir: Path,
    env_file: Path,
) -> tuple[bool, str]:
    """Verify Wave 2 web-speed, security hardening, pairing code, desktop handoff, presets, and SSE DELETE cleanup."""
    st_ui, _, html_ui = _http_raw(base, "GET", "/ui")
    m_csrf = re.search(r'const UI_CSRF = "([^"]+)"', html_ui)
    if st_ui != 200 or not m_csrf:
        return False, f"ui_csrf_fetch={st_ui}"
    ui_csrf = m_csrf.group(1)

    def _ui_post(path: str, payload: dict) -> tuple[int, dict]:
        st, _, raw = _http_raw(
            base,
            "POST",
            path,
            body_bytes=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Origin": base, "X-GemBridge-UI-CSRF": ui_csrf},
            timeout=20.0,
        )
        try:
            return st, json.loads(raw) if raw.strip() else {}
        except Exception:
            return st, {"raw": raw}

    def _mcp(payload: dict, *, sid: str = "") -> tuple[int, dict[str, str], dict]:
        hdrs = {"Content-Type": "application/json", "Authorization": f"Bearer {api_token}"}
        if sid:
            hdrs["Mcp-Session-Id"] = sid
        st, h, raw = _http_raw(base, "POST", "/mcp", body_bytes=json.dumps(payload).encode("utf-8"), headers=hdrs, timeout=30.0)
        try:
            parsed = json.loads(raw) if raw.strip() else {}
        except Exception:
            parsed = {"raw": raw}
        return st, h, parsed

    # 1. search_batch + files_search (output_mode, context_lines, single-file :80: non-drop) + files_read(line_numbers=True)
    colon_file = workspace_root / "_lagk_colon80.txt"
    outline_file = workspace_root / "_lagk_w2_outline.py"
    try:
        colon_file.write_text(
            "header_line=0\n"
            "addr=127.0.0.1:80:ok\n"
            ".env:80:keep_me\n"
            "footer_line=9\n",
            encoding="utf-8",
        )
        outline_file.write_text("def wave2_probe_fn():\n    return 42\n", encoding="utf-8")

        st_sb, sb_b, _ = _req(
            base,
            api_token,
            "POST",
            "/v1/files/search_batch",
            {
                "queries": [
                    {"type": "search", "pattern": "http://example.com", "path": "."},
                    {"type": "glob", "pattern": "**/*.txt", "path": "."},
                    {"type": "outline", "path": outline_file.name},
                ]
            },
        )
        sb_res = sb_b.get("results") or []
        if st_sb != 200 or len(sb_res) != 3 or not all(isinstance(r, dict) and r.get("ok") is True for r in sb_res):
            return False, f"search_batch st={st_sb} body={sb_b}"

        st_fwm, fwm_b, fwm_raw = _req(
            base,
            api_token,
            "POST",
            "/v1/files/search",
            {"pattern": "http://example.com", "path": ".", "output_mode": "files_with_matches"},
        )
        st_cnt, cnt_b, cnt_raw = _req(
            base,
            api_token,
            "POST",
            "/v1/files/search",
            {"pattern": "http://example.com", "path": ".", "output_mode": "count"},
        )
        st_ctx, ctx_b, ctx_raw = _req(
            base,
            api_token,
            "POST",
            "/v1/files/search",
            {"pattern": "127.0.0.1:80:ok", "path": colon_file.name, "context_lines": 1},
        )
        st_c80, c80_b, c80_raw = _req(
            base,
            api_token,
            "POST",
            "/v1/files/search",
            {"pattern": ":80:", "path": colon_file.name},
        )
        if (
            st_fwm != 200
            or "sample-repo/hello.txt" not in fwm_raw
            or st_cnt != 200
            or cnt_b.get("count", 0) < 1
            or st_ctx != 200
            or "header_line=0" not in ctx_raw
            or st_c80 != 200
            or c80_b.get("count", 0) < 2
            or "127.0.0.1:80:ok" not in c80_raw
            or ".env:80:keep_me" not in c80_raw
        ):
            return False, f"search_modes fwm={st_fwm} cnt={st_cnt} ctx={st_ctx}({ctx_raw[:100]}) c80={st_c80}({c80_b})"

        st_ln, ln_b, _ = _req(
            base,
            api_token,
            "POST",
            "/v1/files/read",
            {"path": colon_file.name, "start_line": 1, "end_line": 4, "line_numbers": True},
        )
        ln_content = str(ln_b.get("content") or "")
        if st_ln != 200 or "L1: header_line=0" not in ln_content or "L2: addr=127.0.0.1:80:ok" not in ln_content:
            return False, f"read_line_numbers st={st_ln} content={ln_content[:140]!r}"
    finally:
        colon_file.unlink(missing_ok=True)
        outline_file.unlink(missing_ok=True)

    # 2. GET /v1/spec?include=tree,git,runtime,ports,hub (and BIND_PORT excluded from ports)
    gw_port = int(urlparse(base).port or 8787)
    st_inc, inc_b, _ = _req(base, api_token, "GET", "/v1/spec?include=tree,git,runtime,ports,hub")
    ports_sec = inc_b.get("ports") or {}
    port_nums = [p.get("port") for p in (ports_sec.get("ports") or []) if isinstance(p, dict)]
    if (
        st_inc != 200
        or not all(k in inc_b for k in ("tree", "git", "runtime", "ports", "hub"))
        or gw_port in port_nums
    ):
        return False, f"spec_include st={st_inc} keys={sorted(inc_b.keys())} gw_port={gw_port} ports={port_nums}"

    # 3. Pure Start-Sleep/sleep -> 400 sleep_rejected, while compound sleep + cmd succeeds
    pure_sleep = "Start-Sleep -Seconds 3" if os.name == "nt" else "sleep 3"
    comp_sleep = "Start-Sleep -Seconds 1; Write-Output SLEEP_COMPOUND_OK" if os.name == "nt" else "sleep 0.1; echo SLEEP_COMPOUND_OK"
    st_psl, psl_b, _ = _req(base, api_token, "POST", "/v1/shell", {"command": pure_sleep})
    st_csl, csl_b, _ = _req(base, api_token, "POST", "/v1/shell", {"command": comp_sleep})
    if (
        st_psl != 400
        or psl_b.get("code") != "sleep_rejected"
        or st_csl != 200
        or "SLEEP_COMPOUND_OK" not in str(csl_b.get("stdout") or "")
    ):
        return False, f"sleep_guard pure={st_psl}/{psl_b} comp={st_csl}/{csl_b}"

    # 4. Event-driven job_submit(wait_sec=25) + job_status stdout_offset delta logs
    t_j0 = time.monotonic()
    st_j25, j25_b, _ = _req(
        base,
        api_token,
        "POST",
        "/jobs",
        {"tool": "session_sync", "args": ["list", "--json"], "wait_sec": 25},
        timeout=30.0,
    )
    dt_j25 = time.monotonic() - t_j0
    if st_j25 != 200 or j25_b.get("status") != "succeeded" or dt_j25 > 8.0:
        return False, f"job_wait25 st={st_j25} dt={dt_j25:.2f}s body={j25_b}"

    delta_snip = "import time; print('DELTA_ONE', flush=True); time.sleep(0.7); print('DELTA_TWO', flush=True)"
    delta_cmd = f'& "{sys.executable}" -u -c "{delta_snip}"' if os.name == "nt" else f'"{sys.executable}" -u -c "{delta_snip}"'
    st_dj, dj_b, _ = _req(base, api_token, "POST", "/jobs", {"tool": "shell", "args": [delta_cmd], "cwd": "."})
    djid = str(dj_b.get("job_id") or "")
    if st_dj != 202 or not djid:
        return False, f"delta_job_submit st={st_dj} body={dj_b}"
    first_off = 0
    saw_first = False
    for _ in range(25):
        st_p1, p1_b, _ = _req(base, api_token, "GET", f"/jobs/{djid}?stdout_offset=0")
        j1 = p1_b.get("job") or {}
        if st_p1 == 200 and "DELTA_ONE" in str(j1.get("stdout") or ""):
            first_off = int(j1.get("stdout_next_offset") or 0)
            saw_first = True
            break
        if j1.get("status") in ("succeeded", "failed", "timed_out", "cancelled"):
            break
        time.sleep(0.1)
    st_p2, p2_b, _ = _req(base, api_token, "GET", f"/jobs/{djid}?wait_sec=25&stdout_offset={first_off}", timeout=30.0)
    j2 = p2_b.get("job") or {}
    delta_tail = str(j2.get("stdout") or "")
    if (
        st_p2 != 200
        or j2.get("status") != "succeeded"
        or "DELTA_TWO" not in delta_tail
        or (saw_first and first_off > 0 and "DELTA_ONE" in delta_tail)
        or int(j2.get("stdout_next_offset") or 0) != int(j2.get("stdout_total_len") or -1)
    ):
        return False, f"job_delta st={st_p2} off={first_off} saw1={saw_first} tail={delta_tail!r} job={j2}"

    # 5. files_patch_multi mid-write rollback test (real read-only target/dir write failure restores file #1 byte-for-byte)
    rb_a = workspace_root / "_lagk_rb_a.txt"
    rb_dir = workspace_root / "_lagk_rb_dir"
    rb_b = rb_dir / "_lagk_rb_b.txt"
    is_posix_root = hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        rb_dir.mkdir(exist_ok=True)
        rb_a.write_text("rb_alpha_orig\n", encoding="utf-8")
        rb_b.write_text("rb_beta_orig\n", encoding="utf-8")
        if not is_posix_root:
            if os.name == "nt":
                os.chmod(rb_b, stat.S_IREAD)
            else:
                os.chmod(rb_dir, 0o555)
            st_rb, rb_body, _ = _req(
                base,
                api_token,
                "POST",
                "/v1/files/patch_multi",
                {
                    "files": [
                        {"path": rb_a.name, "edits": [{"target": "rb_alpha_orig", "replacement": "rb_alpha_MUTATED"}]},
                        {"path": f"{rb_dir.name}/{rb_b.name}", "edits": [{"target": "rb_beta_orig", "replacement": "rb_beta_MUTATED"}]},
                    ]
                },
            )
            if (
                st_rb != 500
                or rb_a.read_text(encoding="utf-8") != "rb_alpha_orig\n"
                or rb_a.name not in (rb_body.get("rolled_back") or [])
            ):
                return False, f"patch_multi_rollback st={st_rb} body={rb_body} a_content={rb_a.read_text(encoding='utf-8')!r}"
    finally:
        try:
            if os.name == "nt" and rb_b.exists():
                os.chmod(rb_b, stat.S_IWRITE | stat.S_IREAD)
            elif rb_dir.exists():
                os.chmod(rb_dir, 0o755)
        except OSError:
            pass
        rb_a.unlink(missing_ok=True)
        shutil.rmtree(rb_dir, ignore_errors=True)

    # 6. files_move rejects directory containing .env / .git
    mv_sens_env = workspace_root / "_lagk_mv_sens_env"
    mv_sens_git = workspace_root / "_lagk_mv_sens_git"
    try:
        mv_sens_env.mkdir(exist_ok=True)
        (mv_sens_env / ".env").write_text("SECRET=1\n", encoding="utf-8")
        (mv_sens_git / ".git").mkdir(parents=True, exist_ok=True)
        (mv_sens_git / ".git" / "config").write_text("[core]\n", encoding="utf-8")
        st_mve, _, _ = _req(base, api_token, "POST", "/v1/files/move", {"src": mv_sens_env.name, "dst": "_lagk_mv_dst_env"})
        st_mvg, _, _ = _req(base, api_token, "POST", "/v1/files/move", {"src": mv_sens_git.name, "dst": "_lagk_mv_dst_git"})
        if st_mve != 403 or st_mvg != 403 or not mv_sens_env.exists() or not mv_sens_git.exists():
            return False, f"files_move_sensitive env={st_mve} git={st_mvg}"
    finally:
        shutil.rmtree(mv_sens_env, ignore_errors=True)
        shutil.rmtree(mv_sens_git, ignore_errors=True)

    # 7. Destructive git push refspecs/flags blocked (403) in Power mode
    for gp_args in (
        ["push", "origin", ":main"],
        ["push", "-d", "origin", "main"],
        ["push", "--mirror"],
    ):
        st_gp, _, _ = _req(base, api_token, "POST", "/v1/exec", {"tool": "git", "args": gp_args, "cwd": "sample-repo"})
        if st_gp != 403:
            return False, f"git_push_destructive_not_403 args={gp_args} st={st_gp}"

    # 8. Disabling allow_broad_roots rejects/prunes broad roots
    user_home_str = str(Path.home().resolve())
    try:
        st_br_deny, _ = _ui_post(
            "/_local/api/config",
            {"allow_broad_roots": False, "extra_mounts": [{"alias": "homebroad", "path": user_home_str, "mode": "ro"}]},
        )
        st_br_on, _ = _ui_post(
            "/_local/api/config",
            {"allow_broad_roots": True, "extra_mounts": [{"alias": "homebroad", "path": user_home_str, "mode": "ro"}]},
        )
        st_br_off, _ = _ui_post("/_local/api/config", {"allow_broad_roots": False})
        _, _, raw_ov_br = _http_raw(base, "GET", "/_local/api/overview")
        ov_br = json.loads(raw_ov_br) if raw_ov_br.strip() else {}
        aliases_after = [m.get("alias") for m in (ov_br.get("extra_mounts") or []) if isinstance(m, dict)]
        if st_br_deny not in (400, 403) or st_br_on != 200 or st_br_off != 200 or "homebroad" in aliases_after:
            return False, f"broad_roots_prune deny={st_br_deny} on={st_br_on} off={st_br_off} aliases={aliases_after}"
    finally:
        _ui_post("/_local/api/config", {"allow_broad_roots": False, "extra_mounts": []})

    # 9. POST /_local/api/runtime-url hot-updates mcp_url with persist=False WITHOUT writing gateway.env
    ephem_url = "https://ephemeral-verify.trycloudflare.com"
    try:
        st_ru, ru_b = _ui_post("/_local/api/runtime-url", {"public_url": ephem_url, "persist": False})
        _, _, raw_ov_ru = _http_raw(base, "GET", "/_local/api/overview")
        ov_ru = json.loads(raw_ov_ru) if raw_ov_ru.strip() else {}
        env_text_ru = env_file.read_text(encoding="utf-8") if env_file.is_file() else ""
        if (
            st_ru != 200
            or ru_b.get("mcp_url") != f"{ephem_url}/mcp"
            or ov_ru.get("mcp_url") != f"{ephem_url}/mcp"
            or ephem_url in env_text_ru
        ):
            return False, f"runtime_url st={st_ru} ru={ru_b} ov_mcp={ov_ru.get('mcp_url')} in_env={ephem_url in env_text_ru}"
    finally:
        _ui_post("/_local/api/runtime-url", {"public_url": "", "persist": False})

    # 10. POST /_local/api/oauth/pairing-code -> 1-shot XXXX-XXXX accepted on /oauth/authorize POST, 2nd reuse rejected!
    st_pc, pc_b = _ui_post("/_local/api/oauth/pairing-code", {})
    pcode = str(pc_b.get("code") or "")
    if st_pc != 200 or not re.fullmatch(r"[A-Z0-9]{4}-[A-Z0-9]{4}", pcode):
        return False, f"pairing_code_create st={st_pc} body={pc_b}"

    cb_uri = "https://pair-client.example/cb"
    st_pdcr, _, raw_pdcr = _http_raw(
        base,
        "POST",
        "/oauth/register",
        body_bytes=json.dumps({"client_name": "PairVerifyClient", "redirect_uris": [cb_uri]}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    if st_pdcr != 201:
        return False, f"pair_dcr={st_pdcr}"
    p_cid = json.loads(raw_pdcr)["client_id"]
    p_ver = secrets.token_urlsafe(40)
    p_chal = base64.urlsafe_b64encode(hashlib.sha256(p_ver.encode("ascii")).digest()).rstrip(b"=").decode("ascii")

    def _pair_post(st_val: str) -> int:
        q = urlencode(
            {
                "response_type": "code",
                "client_id": p_cid,
                "redirect_uri": cb_uri,
                "code_challenge": p_chal,
                "code_challenge_method": "S256",
                "state": st_val,
                "scope": "mcp:tools",
            }
        )
        stg, _, hg = _http_raw(base, "GET", f"/oauth/authorize?{q}")
        mc = re.search(r'name="csrf"\s+value="([^"]+)"', hg)
        if stg != 200 or not mc:
            return 500
        form_b = urlencode(
            {
                "csrf": mc.group(1),
                "response_type": "code",
                "client_id": p_cid,
                "redirect_uri": cb_uri,
                "code_challenge": p_chal,
                "code_challenge_method": "S256",
                "state": st_val,
                "scope": "mcp:tools",
                "gateway_token": pcode,
                "decision": "approve",
            }
        ).encode("utf-8")
        stp, _, _ = _http_raw(
            base,
            "POST",
            "/oauth/authorize",
            body_bytes=form_b,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        return stp

    st_pair1 = _pair_post("pair_st_1")
    st_pair2 = _pair_post("pair_st_2")
    if st_pair1 != 302 or st_pair2 != 401:
        return False, f"pairing_code_use first={st_pair1} second={st_pair2}"

    # 11. Desktop Handoff 403 default -> toggle ON exposes desktop_handoff (25 tools) while clipboard_read stays 403 -> restore OFF (24 tools)
    try:
        st_dh0, _, _ = _req(base, api_token, "POST", "/v1/desktop/handoff", {"action": "open_url", "url": "https://example.com"})
        st_dh_on, _ = _ui_post("/_local/api/config", {"allow_desktop_handoff": True, "allow_clipboard_read": False})
        _, _, tl_dh = _mcp({"jsonrpc": "2.0", "id": 910, "method": "tools/list", "params": {}})
        dh_names = {t.get("name") for t in ((tl_dh.get("result") or {}).get("tools") or [])}
        st_cr0, _, _ = _req(base, api_token, "POST", "/v1/desktop/handoff", {"action": "clipboard_read"})
        st_dh_off, _ = _ui_post("/_local/api/config", {"allow_desktop_handoff": False, "allow_clipboard_read": False})
        _, _, tl_off = _mcp({"jsonrpc": "2.0", "id": 911, "method": "tools/list", "params": {}})
        off_names = {t.get("name") for t in ((tl_off.get("result") or {}).get("tools") or [])}
        if (
            st_dh0 != 403
            or st_dh_on != 200
            or "desktop_handoff" not in dh_names
            or len(dh_names) != (_EXP_POW_TOOLS + 1)
            or st_cr0 != 403
            or st_dh_off != 200
            or "desktop_handoff" in off_names
            or len(off_names) != _EXP_POW_TOOLS
        ):
            return False, f"desktop_handoff dh0={st_dh0} on={st_dh_on} n_on={len(dh_names)} cr0={st_cr0} off={st_dh_off} n_off={len(off_names)}"
    finally:
        _ui_post("/_local/api/config", {"allow_desktop_handoff": False, "allow_clipboard_read": False})

    # 11b. MCP checkpoints_manage (list -> diff -> restore) + files_search_batch glob default cap (30)
    cp_probe = workspace_root / "_lagk_mcp_cp_probe.txt"
    glob_dir = workspace_root / "_lagk_glob_cap_dir"
    try:
        cp_probe.write_text("before_mcp_cp\n", encoding="utf-8")
        st_cpw, cpw_b, _ = _req(base, api_token, "POST", "/v1/files/write", {"path": cp_probe.name, "content": "after_mcp_cp\n", "overwrite": True})
        cp_id_mcp = str(cpw_b.get("checkpoint_id") or "")
        st_cpl, _, cpl_b = _mcp({"jsonrpc": "2.0", "id": 912, "method": "tools/call", "params": {"name": "checkpoints_manage", "arguments": {"action": "list", "limit": 10}}})
        st_cpd, _, cpd_b = _mcp({"jsonrpc": "2.0", "id": 913, "method": "tools/call", "params": {"name": "checkpoints_manage", "arguments": {"action": "diff", "cp_id": cp_id_mcp}}})
        st_cpr, _, cpr_b = _mcp({"jsonrpc": "2.0", "id": 914, "method": "tools/call", "params": {"name": "checkpoints_manage", "arguments": {"action": "restore", "cp_id": cp_id_mcp}}})
        restored_txt = cp_probe.read_text(encoding="utf-8") if cp_probe.exists() else ""
        if (
            st_cpw != 200
            or not cp_id_mcp
            or st_cpl != 200
            or (cpl_b.get("result") or {}).get("isError") is True
            or st_cpd != 200
            or (cpd_b.get("result") or {}).get("isError") is True
            or st_cpr != 200
            or (cpr_b.get("result") or {}).get("isError") is True
            or restored_txt != "before_mcp_cp\n"
        ):
            return False, f"mcp_checkpoints cp={cp_id_mcp} l={st_cpl} d={st_cpd} r={st_cpr} txt={restored_txt!r}"

        glob_dir.mkdir(exist_ok=True)
        for i in range(40):
            (glob_dir / f"f_{i:02d}.txt").write_text("x\n", encoding="utf-8")
        st_g30, g30_b, _ = _req(base, api_token, "POST", "/v1/files/search_batch", {"queries": [{"type": "glob", "pattern": "*.txt", "path": glob_dir.name}]})
        g30_res = (g30_b.get("results") or [{}])[0]
        if st_g30 != 200 or g30_res.get("count") != 30 or g30_res.get("truncated") is not True:
            return False, f"search_batch_glob_default_30 st={st_g30} res={g30_res}"
    finally:
        cp_probe.unlink(missing_ok=True)
        shutil.rmtree(glob_dir, ignore_errors=True)

    # 12. GET /_local/api/hub/presets (5 presets) + invalid hub/batch & hub/{bad}/delete -> 400 (never 500)
    st_pr, _, raw_pr = _http_raw(base, "GET", "/_local/api/hub/presets")
    pr_obj = json.loads(raw_pr) if st_pr == 200 else {}
    pr_ids = {p.get("id") for p in (pr_obj.get("presets") or []) if isinstance(p, dict)}
    expected_presets = {"chrome-devtools", "playwright", "context7", "memory", "sequential-thinking"}
    st_hb_bad, _ = _ui_post("/_local/api/hub/batch", {"action": "invalid_action_xyz", "names": ["x"]})
    st_hd_bad, _ = _ui_post("/_local/api/hub/bad!name/delete", {})
    st_hr_bad, _ = _ui_post("/_local/api/hub/bad!name/refresh", {})
    if st_pr != 200 or pr_ids != expected_presets or st_hb_bad != 400 or st_hd_bad != 400 or st_hr_bad != 400:
        return False, f"hub_presets_and_400 pr={st_pr}/{sorted(pr_ids)} batch={st_hb_bad} del={st_hd_bad} ref={st_hr_bad}"

    # 13. DELETE /mcp closes SSE stream cleanly without leaking notify_hub slots
    st_mi, hdr_mi, _ = _mcp({"jsonrpc": "2.0", "id": 920, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}})
    sse_sid = hdr_mi.get("mcp-session-id", "")
    if st_mi != 200 or not sse_sid:
        return False, f"sse_init={st_mi} sid={sse_sid}"

    sse_opened = threading.Event()
    sse_closed = threading.Event()
    sse_status = {"code": 0, "err": ""}

    def _sse_reader() -> None:
        req = urllib.request.Request(
            base + "/mcp",
            headers={
                "Accept": "text/event-stream",
                "Authorization": f"Bearer {api_token}",
                "Mcp-Session-Id": sse_sid,
            },
            method="GET",
        )
        try:
            with _LOOPBACK_OPENER.open(req, timeout=8.0) as resp:
                sse_status["code"] = resp.status
                sse_opened.set()
                while True:
                    chunk = resp.readline()
                    if not chunk:
                        break
        except Exception as exc:
            sse_status["err"] = str(exc)
            sse_opened.set()
        finally:
            sse_closed.set()

    sse_th = threading.Thread(target=_sse_reader, daemon=True)
    sse_th.start()
    if not sse_opened.wait(timeout=4.0) or sse_status["code"] != 200:
        return False, f"sse_open failed status={sse_status}"

    st_del, _, raw_del = _http_raw(
        base,
        "DELETE",
        "/mcp",
        headers={"Authorization": f"Bearer {api_token}", "Mcp-Session-Id": sse_sid},
    )
    del_obj = json.loads(raw_del) if raw_del.strip() else {}
    closed_cleanly = sse_closed.wait(timeout=4.0)
    if st_del != 200 or del_obj.get("closed_streams") != 1 or not closed_cleanly:
        return False, f"sse_delete st={st_del} body={del_obj} closed={closed_cleanly} sse={sse_status}"

    return True, "search_batch+modes+c80+ln+spec_inc+sleep400+job_wait25_delta+patch_rb+mv_sens+git_push+broad_prune+rt_url+pair1shot+desktop403+5presets_400+sse_del"


def _check_rg_shim(shim_exe: Path) -> tuple[bool, str]:
    real_rg = cfg.find_real_rg(shim_exe.parent)
    if not real_rg:
        return False, "real rg not found"

    def _parse_lines(stdout: str) -> tuple[bool, list[dict], int]:
        lines = stdout.splitlines()
        if not lines:
            return False, [], 0
        max_len = max(len(x) for x in lines)
        objs: list[dict] = []
        for ln in lines:
            try:
                obj = json.loads(ln)
            except json.JSONDecodeError:
                return False, [], max_len
            if not isinstance(obj, dict) or not obj.get("type"):
                return False, [], max_len
            objs.append(obj)
        return True, objs, max_len

    with tempfile.TemporaryDirectory(prefix="lagk_shim_test_") as td:
        root = Path(td)
        # 1. 120 KB match line
        huge = root / "huge.json"
        huge.write_text('{"needle":"hit","pad":"' + ("a" * 120000) + '"}\n', encoding="utf-8")

        # 2. 120 KB context line (line 1 matches, line 2 is 120 KB context)
        ctx_file = root / "ctx.txt"
        ctx_file.write_text("hit_marker\n" + ("b" * 120000) + "\n", encoding="utf-8")

        # 3. 120 KB non-UTF-8 binary/Latin-1 match line (emits "lines":{"bytes":...})
        bin_file = root / "bin_huge.dat"
        bin_file.write_bytes(b"needle_\xff\xfe_" + (b"c" * 120000) + b"\n")

        # Test PATH-based resolution (WITHOUT LAGK_REAL_RG_PATH) with forward-slash self-dir on PATH!
        env_path = os.environ.copy()
        env_path.pop("LAGK_REAL_RG_PATH", None)
        env_path.pop("LAGK_RG_SHIM_DEPTH", None)
        fwd_self_dir = shim_exe.parent.as_posix()
        real_rg_dir = str(Path(real_rg).parent)
        env_path["PATH"] = f'{fwd_self_dir};"{real_rg_dir}";{env_path.get("PATH", "")}'

        p1 = subprocess.run(
            [str(shim_exe), "--json", "needle", str(huge)],
            env=env_path,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
        )
        ok1, objs1, max1 = _parse_lines(p1.stdout)
        if p1.returncode != 0 or not ok1 or not (0 < max1 < 4096) or not any(o.get("type") == "match" for o in objs1):
            return False, f"match_120kb failed rc={p1.returncode} ok={ok1} max={max1}"

        p2 = subprocess.run(
            [str(shim_exe), "--json", "-C", "1", "hit_marker", str(ctx_file)],
            env=env_path,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
        )
        ok2, objs2, max2 = _parse_lines(p2.stdout)
        if p2.returncode != 0 or not ok2 or not (0 < max2 < 4096) or not any(o.get("type") == "context" for o in objs2):
            return False, f"context_120kb failed rc={p2.returncode} ok={ok2} max={max2}"

        p3 = subprocess.run(
            [str(shim_exe), "--json", "-a", "needle_", str(bin_file)],
            env=env_path,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
        )
        ok3, objs3, max3 = _parse_lines(p3.stdout)
        bytes_matches = [o for o in objs3 if o.get("type") == "match" and isinstance((o.get("data") or {}).get("lines"), dict) and "bytes" in o["data"]["lines"]]
        b64_ok = False
        if bytes_matches:
            try:
                base64.b64decode(bytes_matches[0]["data"]["lines"]["bytes"], validate=True)
                b64_ok = True
            except Exception:
                b64_ok = False
        if p3.returncode != 0 or not ok3 or not (0 < max3 < 4096) or not b64_ok:
            return False, f"bytes_120kb failed rc={p3.returncode} ok={ok3} max={max3} b64={b64_ok}"

        return True, f"match={max1}B ctx={max2}B bytes={max3}B path_self_skip=ok"


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Verify GemBridge security & endpoints")
    parser.add_argument("--home", default="", help="Control-plane home dir (default: ~/.local-agent-gateway)")
    parser.add_argument("--spawn-temp", action="store_true", help="Spawn a fully isolated temporary gateway instance")
    parser.add_argument(
        "--public-url",
        default="",
        help="Optional live public HTTPS URL to probe (Tailscale Funnel or Cloudflare Quick Tunnel)",
    )
    args = parser.parse_args(argv)

    orig_home = Path(args.home).expanduser().resolve() if args.home else cfg.resolve_home()
    shim_exe = orig_home / "bin" / "rg.exe"

    temp_ctx: tempfile.TemporaryDirectory | None = None
    proc: subprocess.Popen | None = None
    stderr_log: Path | None = None
    is_temp = bool(args.spawn_temp)

    try:
        if is_temp:
            # Fully isolated throwaway home, workspace, and 64-hex token (never mutates live DB or user workspace).
            temp_ctx = tempfile.TemporaryDirectory(prefix="lagk_verify_")
            tmp_root = Path(temp_ctx.name)
            home_dir = tmp_root / "home"
            workspace_root = tmp_root / "workspace"
            (home_dir / "state").mkdir(parents=True, exist_ok=True)
            (home_dir / "logs").mkdir(parents=True, exist_ok=True)
            workspace_root.mkdir(parents=True, exist_ok=True)
            _setup_temp_workspace(workspace_root)

            token = secrets.token_hex(32)
            port = _free_port()
            env_file = home_dir / "gateway.env"
            env_file.write_text(
                f"TASK_GATEWAY_TOKEN={token}\n"
                f"TASK_GATEWAY_PORT={port}\n"
                f"TASK_GATEWAY_WORKSPACE_ROOT={workspace_root}\n"
                f"LAGK_HOME={home_dir}\n",
                encoding="utf-8",
            )
            stderr_log = home_dir / "logs" / "verify_stderr.log"

            sub_env = {
                k: v
                for k, v in os.environ.items()
                if k.upper()
                not in (
                    "TASK_GATEWAY_TOKEN",
                    "TASK_GATEWAY_WORKSPACE_ROOT",
                    "TASK_GATEWAY_PORT",
                    "TASK_GATEWAY_SECURITY_PROFILE",
                    "TASK_GATEWAY_ALLOW_SHELL",
                    "TASK_GATEWAY_READ_ONLY",
                    "TASK_GATEWAY_EXTRA_ROOTS",
                    "TASK_GATEWAY_ALLOW_SETUP_UI",
                    "LAGK_HOME",
                    "LAGK_ENV_FILE",
                    "TASK_GATEWAY_TRUSTED_PROXY_HOPS",
                )
            }
            sub_env["LAGK_HOME"] = str(home_dir)
            sub_env["LAGK_ENV_FILE"] = str(env_file)
            sub_env["TASK_GATEWAY_PORT"] = str(port)
            sub_env["TASK_GATEWAY_WORKSPACE_ROOT"] = str(workspace_root)

            stderr_fh = stderr_log.open("wb")
            try:
                proc = subprocess.Popen(
                    [sys.executable, str(GATEWAY_DIR / "task_gateway.py")],
                    cwd=str(home_dir),
                    env=sub_env,
                    stdout=stderr_fh,
                    stderr=stderr_fh,
                    creationflags=CREATE_NO_WINDOW,
                )
            finally:
                stderr_fh.close()

            if not _wait_health(f"http://127.0.0.1:{port}"):
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                diag = stderr_log.read_text(encoding="utf-8", errors="replace").strip()[-800:] if stderr_log.is_file() else ""
                raise SystemExit(f"[ERROR] Temporary task_gateway.py failed to start.\n{diag}")
        else:
            home_dir = orig_home
            env_file = home_dir / "gateway.env"
            if not env_file.is_file():
                raise SystemExit(f"[ERROR] Missing {env_file}. Run `python init.py` first.")
            env_map = cfg.parse_env_file(env_file)
            token = env_map.get("TASK_GATEWAY_TOKEN", "").strip()
            ws_raw = env_map.get("TASK_GATEWAY_WORKSPACE_ROOT", "").strip() or os.environ.get("TASK_GATEWAY_WORKSPACE_ROOT", "").strip()
            if not ws_raw:
                raise SystemExit(f"[ERROR] Missing TASK_GATEWAY_WORKSPACE_ROOT in {env_file}")
            workspace_root = Path(ws_raw).expanduser().resolve()
            port = int(env_map.get("TASK_GATEWAY_PORT", "8787"))

        base = f"http://127.0.0.1:{port}"
        results: list[tuple[str, bool, str]] = []

        def check(name: str, cond: bool, detail: str = "") -> None:
            results.append((name, cond, detail))
            print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" :: {detail}" if detail else ""))

        # --- 1. Auth & /health ---
        st, body, _ = _req(base, token, "GET", "/health", auth=False)
        check("health_unauth_200", st == 200 and body.get("authenticated") is False, f"status={st}")
        st, _, _ = _req(base, token, "GET", "/health", auth=True, token_override="invalid_bearer_token_for_verify_0000")
        check("health_bad_bearer_401", st == 401, f"status={st}")
        st, body, _ = _req(base, token, "GET", "/health", auth=True)
        check("health_auth_200", st == 200 and body.get("authenticated") is True, f"status={st}")
        st, _, _ = _req(base, token, "GET", "/v1/spec", auth=False)
        check("spec_unauth_401", st == 401, f"status={st}")
        st, body, raw = _req(base, token, "GET", "/v1/spec", auth=True)
        expected_tools = 11 if body.get("allow_shell") else (4 if body.get("read_only") else 10)
        check(
            "spec_auth_200",
            st == 200
            and len(body.get("allowed_tools") or []) == expected_tools
            and token not in raw
            and (not is_temp or (body.get("allow_shell") is True and body.get("security_profile") == "power")),
            f"tools={len(body.get('allowed_tools') or [])} profile={body.get('security_profile')} allow_shell={body.get('allow_shell')}",
        )

        # --- 2. Workspace jail & path protection ---
        st, _, _ = _req(base, token, "POST", "/v1/files/read", {"path": "../gateway.env"})
        check("workspace_escape_dotdot_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/files/read", {"path": str(env_file)})
        check("workspace_escape_abs_env_403", st == 403, f"status={st}")
        if body.get("security_profile") == "power":
            if is_temp:
                orig_ag = (workspace_root / "AGENTS.md").read_text(encoding="utf-8") if (workspace_root / "AGENTS.md").is_file() else "# root governance\n"
                st_ag_p, _, _ = _req(base, token, "POST", "/v1/files/write", {"path": "AGENTS.md", "content": orig_ag + "# power edit\n", "overwrite": True})
                (workspace_root / "AGENTS.md").write_text(orig_ag, encoding="utf-8")
                check("workspace_power_agents_md_editable_200", st_ag_p == 200, f"status={st_ag_p}")
        else:
            st, _, _ = _req(base, token, "POST", "/v1/files/write", {"path": "AGENTS.md", "content": "x", "overwrite": True})
            check("workspace_protect_agents_md_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/files/write", {"path": "ACTIVE_SESSIONS.md", "content": "x", "overwrite": True})
        check("workspace_protect_board_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/files/write", {"path": ".git/hooks/pre-commit", "content": "#!/bin/sh\n", "overwrite": True})
        check("workspace_protect_git_hooks_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/files/write", {"path": "NOEXIST.key.", "content": "x", "overwrite": True})
        check("workspace_trailing_dot_sensitive_403", st == 403, f"status={st}")

        # --- 3. Allowlist & git / rg / runner hardening ---
        st, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "powershell", "args": ["whoami"]})
        check("exec_forbidden_shell_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "git", "args": ["push", "--force"]})
        check("exec_forbidden_git_push_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "git", "args": ["-C", "..", "status"]})
        check("exec_git_dash_c_outside_403", st == 403, f"status={st}")
        st1, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "git", "args": ["diff", "--no-index", "--", str(env_file), "AGENTS.md"]})
        st2, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "git", "args": ["diff", str(env_file), "AGENTS.md"]})
        check("exec_git_diff_external_403", st1 == 403 and st2 == 403, f"no_index={st1} implicit={st2}")
        show_req = {"tool": "git", "args": ["show", "--no-patch", f"--output={home_dir / 'pwn.txt'}", "HEAD"]}
        if is_temp:
            show_req["cwd"] = "sample-repo"
        st, _, _ = _req(base, token, "POST", "/v1/exec", show_req)
        check("exec_git_show_output_403", st == 403, f"status={st}")

        st, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "rg", "args": ["needle", "/etc/hosts"]})
        check("exec_rg_leading_slash_403", st == 403, f"status={st}")

        runner_probes = [
            ("go_test", ["test", "-toolexec=whoami"]),
            ("cargo_check", ["check", "--config", 'build.rustc-wrapper="whoami"']),
            ("pytest", ["--override-ini=addopts=-s"]),
            ("npm_test", ["test", "--prefix=.."]),
            ("bun_test", ["test", "--preload=../x.js"]),
            ("python_check", ["unittest", "discover", "-s", ".."]),
        ]
        runner_statuses = {t: _req(base, token, "POST", "/v1/exec", {"tool": t, "args": a})[0] for t, a in runner_probes}
        check("exec_runner_dangerous_flags_403", all(s == 403 for s in runner_statuses.values()), str(runner_statuses))

        st, body, _ = _req(base, token, "POST", "/v1/exec", {"tool": "session_sync", "args": ["list", "--json"]})
        check("exec_session_sync_200", st == 200 and body.get("exit_code") == 0, f"status={st} rc={body.get('exit_code')}")
        st, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "session_sync", "args": ["report", "s_verify01", "--file", str(env_file)]})
        check("exec_session_sync_file_outside_403", st == 403, f"status={st}")
        st, _, _ = _req(base, token, "POST", "/v1/exec", {"tool": "wt", "args": ["list", ".."]})
        check("exec_wt_outside_403", st == 403, f"status={st}")

        # --- 4. Temp-fixture positive UX & nested-secret exclusion checks ---
        if is_temp:
            st, body, _ = _req(base, token, "POST", "/v1/exec", {"tool": "git", "args": ["-C", "sample-repo", "status"]})
            check("exec_git_dash_c_inside_200", st == 200 and body.get("exit_code") == 0, f"status={st} rc={body.get('exit_code')}")
            has_rg = bool(cfg.find_real_rg(orig_home / "bin"))
            st, body, raw_rg = _req(base, token, "POST", "/v1/exec", {"tool": "rg", "args": ["http://example.com", "sample-repo"]})
            if has_rg:
                check(
                    "exec_rg_colon_pattern_200",
                    st == 200 and body.get("exit_code") == 0 and "http://example.com" in (body.get("stdout") or ""),
                    f"status={st} rc={body.get('exit_code')}",
                )
            else:
                check(
                    "exec_rg_missing_hint_400",
                    st == 400 and "/v1/files/search" in raw_rg,
                    f"status={st} (rg not installed; fallback hint verified)",
                )
            st_hit, hit_body, hit_raw = _req(base, token, "POST", "/v1/files/search", {"pattern": "http://example.com", "path": "."})
            check(
                "files_search_positive_hit_200",
                st_hit == 200
                and hit_body.get("engine") in ("rg", "python")
                and hit_body.get("count", 0) >= 1
                and "http://example.com" in hit_raw,
                f"status={st_hit} engine={hit_body.get('engine')} count={hit_body.get('count')}",
            )
            st, body, raw = _req(base, token, "POST", "/v1/files/search", {"pattern": "LAGK_SENTINEL_", "path": ".", "glob": "*"})
            check(
                "files_search_excludes_git_and_env",
                st == 200
                and body.get("engine") in ("rg", "python")
                and "LAGK_SENTINEL_ENV_9911" not in raw
                and "LAGK_SENTINEL_GITCFG_9922" not in raw,
                f"status={st} engine={body.get('engine')} count={body.get('count')}",
            )
            ok_py, detail_py = _check_python_search_fallback(workspace_root)
            check("files_search_python_fallback_e2e", ok_py, detail_py)

        # --- 5. File write + secret redaction on read + cleanup ---
        probe_name = "_lagk_verify_probe.txt"
        probe_path = workspace_root / probe_name
        fake_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----\n"
        # NEVER write a live production token to the user's real workspace; only include the throwaway token in --spawn-temp.
        probe_content = f"fake=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n{fake_pem}"
        if is_temp:
            probe_content += f"tok={token}\n"
        try:
            st, _, _ = _req(
                base,
                token,
                "POST",
                "/v1/files/write",
                {"path": probe_name, "content": probe_content, "overwrite": True},
            )
            st2, rbody, rraw = _req(base, token, "POST", "/v1/files/read", {"path": probe_name, "start_line": 1, "end_line": 3})
            redacted_ok = (
                st == 200
                and st2 == 200
                and "sk-proj-abcdefghijklmnopqrstuvwxyz123456" not in rraw
                and "MIIEvQIBADAN" not in rraw
                and "[REDACTED_SECRET]" in rbody.get("content", "")
            )
            if is_temp:
                st3, rbody3, rraw3 = _req(base, token, "POST", "/v1/files/read", {"path": probe_name, "start_line": 1, "end_line": 20})
                redacted_ok = (
                    redacted_ok
                    and st3 == 200
                    and token not in rraw3
                    and "[REDACTED_GATEWAY_TOKEN]" in rbody3.get("content", "")
                )
            check("file_read_secret_redaction", redacted_ok, f"w={st} r={st2}")
        finally:
            probe_path.unlink(missing_ok=True)

        # --- 6. Async job roundtrip ---
        st, body, _ = _req(base, token, "POST", "/jobs", {"tool": "session_sync", "args": ["list", "--json"]})
        job_id = body.get("job_id", "")
        job_ok = False
        if st == 202 and job_id:
            for _ in range(30):
                jst, jbody, _ = _req(base, token, "GET", f"/jobs/{job_id}")
                if jst == 200 and (jbody.get("job") or {}).get("status") == "succeeded":
                    job_ok = True
                    break
                time.sleep(0.2)
        check("async_job_roundtrip_succeeded", job_ok, f"job_id={job_id}")

        # --- 7. Placeholder token startup gate ---
        ok_ph, detail_ph = _check_placeholder_token_rejected()
        check("placeholder_token_rejected", ok_ph, detail_ph)

        # --- 7b. Native MCP Streamable HTTP + OAuth 2.1 PKCE / DCR + v0.6.0 E2E ---
        if is_temp:
            ok_mcp, detail_mcp = _check_mcp_and_oauth(base, token, workspace_root)
            check("mcp_streamable_http_and_oauth_pkce_e2e", ok_mcp, detail_mcp)
            ok_v060, detail_v060 = _check_v060_core_features(base, token, workspace_root)
            check("v060_procs_checkpoints_patch_crlf_recdel_e2e", ok_v060, detail_v060)
            ok_ui, detail_ui = _check_local_dashboard_and_pause(base, token, workspace_root, home_dir)
            check("local_ui_hotreload_mounts_and_mcp_hub_e2e", ok_ui, detail_ui)
            ok_std, detail_std = _check_standard_mode(workspace_root)
            check("standard_profile_mode_e2e", ok_std, detail_std)
            ok_sh, detail_sh = _check_opt_in_shell_mode(workspace_root)
            check("power_mode_live_stream_shell_e2e", ok_sh, detail_sh)
            ok_ro, detail_ro = _check_readonly_and_extra_roots(workspace_root)
            check("readonly_audit_and_extra_roots_e2e", ok_ro, detail_ro)
            ok_setup, detail_setup = _check_setup_onboarding_e2e(workspace_root)
            check("setup_onboarding_503_to_200_e2e", ok_setup, detail_setup)
            ok_w2, detail_w2 = _check_wave2_e2e(base, token, workspace_root, home_dir, env_file)
            check("wave2_speed_security_pairing_desktop_presets_sse_e2e", ok_w2, detail_w2)
            ok_uijs, detail_uijs = _check_ui_inline_js_node(base)
            check("ui_inline_js_csp_and_node_check", ok_uijs, detail_uijs)
            ok_off, detail_off = _check_office_optional_e2e(base, token, workspace_root)
            check("optional_office_pack_e2e", ok_off, detail_off)

        # --- 8. Rightmost XFF spoof 429 + throttled valid-token recovery ---
        test_client_ip = "203.0.113.9"
        for i in range(10):
            _req(
                base,
                token,
                "GET",
                "/v1/spec",
                auth=True,
                token_override=f"bad_token_attempt_{i:02d}_000000000000",
                extra_headers={"X-Forwarded-For": f"198.51.100.{i + 1}, {test_client_ip}"},
            )
        st_429, _, _ = _req(
            base,
            token,
            "GET",
            "/v1/spec",
            auth=True,
            token_override="bad_token_attempt_11_000000000000",
            extra_headers={"X-Forwarded-For": f"198.51.100.99, {test_client_ip}"},
        )
        time.sleep(2.1)
        st_rec, _, _ = _req(
            base,
            token,
            "GET",
            "/v1/spec",
            auth=True,
            extra_headers={"X-Forwarded-For": test_client_ip},
        )
        check("auth_xff_spoof_429_and_recovery", st_429 == 429 and st_rec == 200, f"spoof={st_429} recovery={st_rec}")

        # --- 9. Native Windows rg.exe shim 120 KB JSON guard ---
        if sys.platform == "win32" and shim_exe.is_file():
            ok_shim, detail_shim = _check_rg_shim(shim_exe)
            check("native_rg_shim_120kb_json_guard", ok_shim, detail_shim)

        # --- 10. Optional live Tailscale Funnel probe ---
        if args.public_url:
            pub = args.public_url.rstrip("/")
            st, body, _ = _req(pub, token, "GET", "/health", auth=True)
            check("public_funnel_health_200", st == 200 and body.get("authenticated") is True, f"url={pub}")
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        if temp_ctx is not None:
            temp_ctx.cleanup()

    passed = sum(1 for _, ok, _ in results if ok)
    print(f"\nSUMMARY: {passed}/{len(results)} PASSED")
    sys.exit(0 if passed == len(results) else 1)


if __name__ == "__main__":
    main()
