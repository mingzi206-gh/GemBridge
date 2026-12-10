"""Unit and ASGI tests for image dimension parsing, files_read_image metadata, and MCP Hub media fallback."""

from __future__ import annotations

import asyncio
import base64
from contextlib import asynccontextmanager
import email.message
import io
import json
import os
from pathlib import Path
import re
import secrets
import struct
import subprocess
import tempfile
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request
import urllib.response
from typing import Any

from starlette.applications import Starlette

from gateway import config as cfg, file_ops, mcp_hub, task_gateway, vision_bridge


def _make_png(width: int, height: int) -> bytes:
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + b"\x00\x00\x00\x00"


def _make_gif(width: int, height: int, version: bytes = b"GIF89a") -> bytes:
    return version + struct.pack("<HH", width, height) + b"\x00\x00\x00;"


def _make_jpeg(width: int, height: int, sof_marker: int = 0xC0) -> bytes:
    # SOI + APP0 + padding 0xFFs + DQT + SOFn + SOS + EOI
    app0_body = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    app0 = b"\xff\xe0" + struct.pack(">H", len(app0_body) + 2) + app0_body
    dqt = b"\xff\xff\xff\xdb" + struct.pack(">H", 6) + b"\x00\x01\x02\x03"
    sof_body = struct.pack(">BHHB", 8, height, width, 3) + b"\x01\x11\x00"
    sof = bytes([0xFF, sof_marker]) + struct.pack(">H", len(sof_body) + 2) + sof_body
    return b"\xff\xd8" + app0 + b"\xff\x01" + dqt + sof + b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\xff\xd9"


def _make_webp_vp8(width: int, height: int, scale_bits: int = 0) -> bytes:
    # 3-byte keyframe tag (bit0=0), start code 9d 01 2a, 14-bit w/h + 2-bit scale
    payload = (
        b"\x10\x00\x00"
        + b"\x9d\x01\x2a"
        + struct.pack("<HH", (width & 0x3FFF) | ((scale_bits & 0x3) << 14), (height & 0x3FFF) | ((scale_bits & 0x3) << 14))
    )
    chunk = b"VP8 " + struct.pack("<I", len(payload)) + payload
    return b"RIFF" + struct.pack("<I", 4 + len(chunk)) + b"WEBP" + chunk


def _make_webp_vp8l(width: int, height: int) -> bytes:
    bits = ((width - 1) & 0x3FFF) | (((height - 1) & 0x3FFF) << 14) | (1 << 28)
    payload = b"\x2f" + struct.pack("<I", bits)
    chunk = b"VP8L" + struct.pack("<I", len(payload)) + payload
    return b"RIFF" + struct.pack("<I", 4 + len(chunk)) + b"WEBP" + chunk


def _make_webp_vp8x(width: int, height: int) -> bytes:
    wm1 = width - 1
    hm1 = height - 1
    payload = (
        b"\x10\x00\x00\x00"
        + bytes([wm1 & 0xFF, (wm1 >> 8) & 0xFF, (wm1 >> 16) & 0xFF])
        + bytes([hm1 & 0xFF, (hm1 >> 8) & 0xFF, (hm1 >> 16) & 0xFF])
    )
    chunk = b"VP8X" + struct.pack("<I", len(payload)) + payload
    return b"RIFF" + struct.pack("<I", 4 + len(chunk)) + b"WEBP" + chunk


async def _asgi_post_json(
    app: Starlette,
    path: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    port: int = 18787,
) -> tuple[int, dict[str, str], bytes]:
    body = json.dumps(payload).encode("utf-8")
    raw_headers = [
        (b"host", f"127.0.0.1:{port}".encode("ascii")),
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    for k, v in (headers or {}).items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", port),
    }
    sent = False

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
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
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


@asynccontextmanager
async def _asgi_lifespan(app: Starlette):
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


class TestImageDimensionsAndHubMedia(unittest.TestCase):
    def test_parse_image_dimensions_all_four_formats(self) -> None:
        # PNG (1x1 real + synthetic)
        real_1x1_png = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        )
        self.assertEqual(file_ops._parse_image_dimensions("image/png", real_1x1_png), (1, 1))
        self.assertEqual(file_ops._parse_image_dimensions("image/png", _make_png(1920, 1080)), (1920, 1080))

        # GIF87a and GIF89a
        self.assertEqual(file_ops._parse_image_dimensions("image/gif", _make_gif(320, 240, b"GIF87a")), (320, 240))
        self.assertEqual(file_ops._parse_image_dimensions("image/gif", _make_gif(800, 600, b"GIF89a")), (800, 600))

        # JPEG baseline SOF0 and progressive SOF2
        self.assertEqual(file_ops._parse_image_dimensions("image/jpeg", _make_jpeg(1280, 720, 0xC0)), (1280, 720))
        self.assertEqual(file_ops._parse_image_dimensions("image/jpeg", _make_jpeg(640, 480, 0xC2)), (640, 480))

        # WebP VP8 (with scale bits set), VP8L, and VP8X (>16384 canvas)
        self.assertEqual(file_ops._parse_image_dimensions("image/webp", _make_webp_vp8(1024, 768, scale_bits=3)), (1024, 768))
        self.assertEqual(file_ops._parse_image_dimensions("image/webp", _make_webp_vp8l(512, 384)), (512, 384))
        self.assertEqual(file_ops._parse_image_dimensions("image/webp", _make_webp_vp8x(20000, 12000)), (20000, 12000))

        # Real repository PNG asset sanity check if present
        repo_png = Path(__file__).resolve().parent.parent / "assets" / "console-overview-dark.png"
        if repo_png.is_file():
            w, h = file_ops._parse_image_dimensions("image/png", repo_png.read_bytes())
            self.assertIsInstance(w, int)
            self.assertIsInstance(h, int)
            assert w is not None and h is not None
            self.assertGreater(w, 100)
            self.assertGreater(h, 100)

    def test_parse_image_dimensions_fail_open_on_malformed_bytes(self) -> None:
        bad_cases = [
            ("image/png", b""),
            ("image/png", b"\x89PNG\r\n\x1a\n"),  # truncated before IHDR
            ("image/png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dXXXX" + struct.pack(">II", 10, 10)),
            ("image/png", _make_png(0, 10)),
            ("image/gif", b"GIF89a"),  # truncated before screen descriptor
            ("image/gif", _make_gif(0, 10)),
            ("image/jpeg", b"\xff\xd8\xff"),  # truncated header
            ("image/jpeg", b"\xff\xd8\xff\xd9"),  # EOI only
            ("image/jpeg", b"\xff\xd8\xff\xda\x00\x00"),  # SOS before SOF
            ("image/jpeg", b"\xff\xd8\xff\xe0\x00\x01"),  # invalid seg_len < 2
            ("image/jpeg", b"\xff\xd8\xff\xc0\x00\x04\x08\x00"),  # truncated SOF
            ("image/webp", b"RIFF\x04\x00\x00\x00WEBP"),  # no chunk
            ("image/webp", b"RIFF\x0c\x00\x00\x00WEBPVP8 \x00\x00\x00\x00"),  # truncated VP8
            ("image/webp", b"RIFF\x16\x00\x00\x00WEBPVP8 \x0a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"),  # bad sync
            ("image/webp", b"RIFF\x12\x00\x00\x00WEBPVP8L\x05\x00\x00\x00\x00\x00\x00\x00\x00"),  # bad 0x2f sig
            ("image/webp", b"RIFF\x12\x00\x00\x00WEBPVP8X\x04\x00\x00\x00\x00\x00\x00\x00"),  # truncated VP8X
            ("image/bmp", b"BM\x00\x00"),  # unsupported mime
        ]
        for mime, raw in bad_cases:
            with self.subTest(mime=mime, raw_len=len(raw)):
                self.assertEqual(file_ops._parse_image_dimensions(mime, raw), (None, None))

    def test_mcp_and_rest_files_read_image_metadata_and_fail_open(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_img_meta_") as td:
            root = Path(td)
            ws = root / "ws"
            home = root / "home"
            ws.mkdir()
            home.mkdir()

            ok_png = _make_png(640, 360)
            trunc_png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 6  # passes magic-byte check, fails IHDR parse
            (ws / "sample.png").write_bytes(ok_png)
            (ws / "trunc.png").write_bytes(trunc_png)

            token = secrets.token_hex(24)
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": token,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "readonly",
                    "TASK_GATEWAY_PORT": "18787",
                    "TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF": "0",
                    "TASK_GATEWAY_ALLOW_SETUP_UI": "0",
                    "TASK_GATEWAY_TRUSTED_PROXY_HOPS": "1",
                },
            )
            auth_hdr = {"Authorization": f"Bearer {token}"}

            async def _exercise() -> None:
                async with _asgi_lifespan(app):
                    # 1. REST endpoint includes width/height on valid PNG
                    st, _h, body = await _asgi_post_json(
                        app, "/v1/files/read_image", {"path": "sample.png"}, headers=auth_hdr
                    )
                    self.assertEqual(st, 200)
                    rest_data = json.loads(body.decode("utf-8"))
                    self.assertTrue(rest_data["ok"])
                    self.assertEqual(rest_data["width"], 640)
                    self.assertEqual(rest_data["height"], 360)
                    self.assertEqual(base64.b64decode(rest_data["data_base64"]), ok_png)

                    # 2. REST endpoint fails open (200 OK without width/height) on header-only PNG
                    st_t, _ht, body_t = await _asgi_post_json(
                        app, "/v1/files/read_image", {"path": "trunc.png"}, headers=auth_hdr
                    )
                    self.assertEqual(st_t, 200)
                    trunc_data = json.loads(body_t.decode("utf-8"))
                    self.assertTrue(trunc_data["ok"])
                    self.assertNotIn("width", trunc_data)
                    self.assertNotIn("height", trunc_data)

                    # 3. MCP initialize + tools/call files_read_image on valid PNG
                    st_i, h_i, _ = await _asgi_post_json(
                        app,
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "initialize",
                            "params": {"protocolVersion": "2025-11-25"},
                        },
                        headers=auth_hdr,
                    )
                    self.assertEqual(st_i, 200)
                    sid = h_i.get("mcp-session-id", "")
                    self.assertTrue(sid)
                    mcp_hdr = {**auth_hdr, "Mcp-Session-Id": sid}

                    st_m, _hm, body_m = await _asgi_post_json(
                        app,
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {"name": "files_read_image", "arguments": {"path": "sample.png"}},
                        },
                        headers=mcp_hdr,
                    )
                    self.assertEqual(st_m, 200)
                    res = json.loads(body_m.decode("utf-8"))["result"]
                    self.assertFalse(res.get("isError"))
                    content = res["content"]
                    self.assertEqual(len(content), 2)
                    self.assertEqual(content[0]["type"], "text")
                    self.assertNotIn("data_base64", content[0]["text"])
                    meta = json.loads(content[0]["text"])
                    self.assertEqual(meta["width"], 640)
                    self.assertEqual(meta["height"], 360)
                    self.assertIn("ImageContent", meta["note"])
                    self.assertIn("Gemini Web", meta["note"])
                    self.assertEqual(content[1]["type"], "image")
                    self.assertEqual(content[1]["mimeType"], "image/png")
                    self.assertEqual(base64.b64decode(content[1]["data"]), ok_png)

                    # 4. MCP files_read_image on truncated-IHDR PNG fails open (still returns 2 blocks, no width/height)
                    st_mt, _hmt, body_mt = await _asgi_post_json(
                        app,
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "files_read_image", "arguments": {"path": "trunc.png"}},
                        },
                        headers=mcp_hdr,
                    )
                    self.assertEqual(st_mt, 200)
                    res_t = json.loads(body_mt.decode("utf-8"))["result"]
                    self.assertFalse(res_t.get("isError"))
                    meta_t = json.loads(res_t["content"][0]["text"])
                    self.assertNotIn("width", meta_t)
                    self.assertNotIn("height", meta_t)
                    self.assertIn("note", meta_t)
                    self.assertEqual(res_t["content"][1]["type"], "image")

            asyncio.run(_exercise())

    def test_mcp_hub_sanitize_prepends_text_note_for_media_only_results(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_hub_media_") as td:
            hub = mcp_hub.McpHub(home_dir=Path(td))
            b64_png = base64.b64encode(_make_png(120, 80)).decode("ascii")

            # 1. Pure image result -> prepends compact TextContent metadata note before ImageContent
            res_img = hub._sanitize_tool_result(
                {"content": [{"type": "image", "mimeType": "image/png", "data": b64_png}], "isError": False},
                extra_secrets=[],
            )
            self.assertEqual(len(res_img["content"]), 2)
            self.assertEqual(res_img["content"][0]["type"], "text")
            note_txt = res_img["content"][0]["text"]
            self.assertIn("[GemBridge Hub]", note_txt)
            self.assertIn("image/png", note_txt)
            self.assertIn("Gemini Web", note_txt)
            self.assertEqual(res_img["content"][1]["type"], "image")
            self.assertEqual(res_img["content"][1]["data"], b64_png)

            # 2. Mixed text + image result -> untouched (no duplicate note inserted)
            res_mixed = hub._sanitize_tool_result(
                {
                    "content": [
                        {"type": "text", "text": "Captured viewport screenshot."},
                        {"type": "image", "mimeType": "image/png", "data": b64_png},
                    ],
                    "isError": False,
                },
                extra_secrets=[],
            )
            self.assertEqual(len(res_mixed["content"]), 2)
            self.assertEqual(res_mixed["content"][0]["text"], "Captured viewport screenshot.")
            self.assertEqual(res_mixed["content"][1]["type"], "image")

            # 3. Oversized media omitted into a text block -> no extra fallback note prepended
            huge_b64 = "A" * ((mcp_hub.MAX_MEDIA_PAYLOAD_BYTES * 4 // 3) + 128)
            res_big = hub._sanitize_tool_result(
                {"content": [{"type": "image", "mimeType": "image/png", "data": huge_b64}], "isError": False},
                extra_secrets=[],
            )
            self.assertEqual(len(res_big["content"]), 1)
            self.assertEqual(res_big["content"][0]["type"], "text")
            self.assertIn("OMITTED image payload", res_big["content"][0]["text"])

    def test_vision_bridge_validators_gemini_openai_redirect_and_redaction(self) -> None:
        # 1. Strict validators reject bad inputs
        with self.assertRaises(ValueError):
            vision_bridge.normalize_vision_provider("anthropic", strict=True)
        with self.assertRaises(ValueError):
            vision_bridge.validate_vision_base_url("ftp://example.com", strict=True)
        with self.assertRaises(ValueError):
            vision_bridge.validate_vision_base_url("https://user:pass@example.com/v1", strict=True)
        with self.assertRaises(ValueError):
            vision_bridge.validate_vision_model("bad model with spaces", strict=True)
        with self.assertRaises(ValueError):
            vision_bridge.validate_vision_api_key("line1\nline2", strict=True)

        # 2. _NoRedirectHandler blocks redirects so keys never leak across hosts
        handler = vision_bridge._NoRedirectHandler()
        dummy_req = urllib.request.Request("https://generativelanguage.googleapis.com/v1beta/models/x:generateContent")
        with self.assertRaises(urllib.error.HTTPError):
            handler.redirect_request(dummy_req, io.BytesIO(b""), 302, "Found", {}, "https://evil.example/")

        # 3. Gemini REST call sends x-goog-api-key header (not query param) and skips thought parts
        fake_gem_key = "AIza" + "SyDummyVisionKeyForTest12345"
        captured_reqs: list[Any] = []

        class _FakeResp:
            def __init__(self, payload: dict[str, Any]) -> None:
                self._raw = json.dumps(payload).encode("utf-8")

            def read(self, _n: int = -1) -> bytes:
                return self._raw

            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *_a: Any) -> None:
                return None

        class _FakeOpener:
            def __init__(self, payload: dict[str, Any]) -> None:
                self._payload = payload

            def open(self, req: Any, timeout: float = 0) -> _FakeResp:
                captured_reqs.append(req)
                return _FakeResp(self._payload)

        gem_opener = _FakeOpener(
            {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {"text": "internal hidden thought", "thought": True},
                                {"text": "CODE: 948271 above a blue circle and red square."},
                            ]
                        }
                    }
                ]
            }
        )
        b64_png = base64.b64encode(_make_png(320, 180)).decode("ascii")
        res_gem = vision_bridge.analyze_image_fallback(
            image_path=Path("sample.png"),
            mime="image/png",
            b64=b64_png,
            provider="gemini",
            model="gemini-2.5-flash",
            api_key=fake_gem_key,
            question="Read the code and shapes",
            opener=gem_opener,
        )
        self.assertEqual(res_gem["vision_provider"], "gemini")
        self.assertEqual(res_gem["vision_model"], "gemini-2.5-flash")
        self.assertIn("CODE: 948271", res_gem["vision_description"])
        self.assertNotIn("internal hidden thought", res_gem["vision_description"])
        self.assertEqual(len(captured_reqs), 1)
        self.assertNotIn(fake_gem_key, captured_reqs[0].full_url)
        self.assertEqual(captured_reqs[0].get_header("X-goog-api-key"), fake_gem_key)

        # 4. OpenAI-compatible (Ollama/LM Studio) works with empty API key (no Authorization header)
        captured_reqs.clear()
        oai_opener = _FakeOpener(
            {
                "choices": [
                    {
                        "message": {
                            "content": [{"type": "text", "text": "Dark dashboard with green status dot."}]
                        }
                    }
                ]
            }
        )
        res_oai = vision_bridge.analyze_image_fallback(
            image_path=Path("sample.png"),
            mime="image/png",
            b64=b64_png,
            provider="openai",
            base_url="http://127.0.0.1:11434/v1",
            model="qwen2.5vl:7b",
            api_key="",
            opener=oai_opener,
        )
        self.assertEqual(res_oai["vision_provider"], "openai")
        self.assertEqual(res_oai["vision_model"], "qwen2.5vl:7b")
        self.assertIn("Dark dashboard", res_oai["vision_description"])
        self.assertIsNone(captured_reqs[0].get_header("Authorization"))
        self.assertTrue(captured_reqs[0].full_url.endswith("/v1/chat/completions"))

        # 5. Upstream error echoing API key is fail-open and redacted
        class _ErrOpener:
            def open(self, req: Any, timeout: float = 0) -> Any:
                raise urllib.error.HTTPError(
                    req.full_url,
                    401,
                    "Unauthorized",
                    {},
                    io.BytesIO(f'{{"error":{{"message":"Bad key {fake_gem_key}"}}}}'.encode("utf-8")),
                )

        res_err = vision_bridge.analyze_image_fallback(
            image_path=Path("sample.png"),
            mime="image/png",
            b64=b64_png,
            provider="gemini",
            api_key=fake_gem_key,
            opener=_ErrOpener(),
        )
        self.assertIn("vision_error", res_err)
        self.assertNotIn(fake_gem_key, res_err["vision_error"])
        self.assertIn("[REDACTED_SECRET]", res_err["vision_error"])

    def test_aimlapi_vision_preset_targets_exact_host_and_blocks_redirect_key_leak(self) -> None:
        # 1. /ui quick template is wired in HTML, app.js and both i18n locales
        ui_dir = Path(__file__).resolve().parent.parent / "gateway" / "ui_assets"
        html = (ui_dir / "console.html").read_text(encoding="utf-8")
        i18n = (ui_dir / "i18n.js").read_text(encoding="utf-8")
        app_js = (ui_dir / "app.js").read_text(encoding="utf-8")
        self.assertIn('id="vdlg-preset-aimlapi" data-action="vision-preset" data-vp="aimlapi"', html)
        self.assertEqual(i18n.count('vdlgPresetAimlapi: "AI/ML API"'), 2)
        self.assertIn('setText("vdlg-preset-aimlapi", L.vdlgPresetAimlapi);', app_js)
        m = re.search(
            r'vp === "aimlapi"\) \{\s*'
            r'if \(provEl\) provEl\.value = "([^"]+)";\s*'
            r'if \(urlEl\) urlEl\.value = "([^"]+)";\s*'
            r'if \(modelEl\) modelEl\.value = "([^"]+)";',
            app_js,
        )
        self.assertIsNotNone(m, "AI/ML API vision preset missing in app.js")
        assert m is not None
        provider, base_url, model = m.group(1), m.group(2), m.group(3)
        self.assertEqual(provider, "openai")
        self.assertEqual(base_url, "https://api.aimlapi.com/v1")
        self.assertEqual(model, "openai/gpt-4o-mini")
        # Template values pass the same strict validators the /ui save path uses
        self.assertEqual(vision_bridge.normalize_vision_provider(provider, strict=True), "openai")
        self.assertEqual(vision_bridge.validate_vision_base_url(base_url, strict=True), base_url)
        self.assertEqual(vision_bridge.validate_vision_model(model, strict=True), model)

        fake_key = "sk-" + secrets.token_hex(16)
        b64_png = base64.b64encode(_make_png(64, 48)).decode("ascii")
        seen: list[tuple[str, str | None]] = []

        def _make_handler(redirect_to: str | None) -> urllib.request.BaseHandler:
            class _Handler(urllib.request.BaseHandler):
                handler_order = 100  # run before the default HTTPSHandler, no real network

                def https_open(self, req: Any) -> Any:
                    seen.append((req.full_url, req.get_header("Authorization")))
                    host = urllib.parse.urlsplit(req.full_url).hostname
                    if host == "api.aimlapi.com" and redirect_to:
                        hdrs = email.message.Message()
                        hdrs["Location"] = redirect_to
                        resp = urllib.response.addinfourl(io.BytesIO(b""), hdrs, req.full_url, 302)
                        resp.msg = "Found"
                        return resp
                    body = json.dumps({"choices": [{"message": {"content": "A red square."}}]}).encode("utf-8")
                    hdrs = email.message.Message()
                    hdrs["Content-Type"] = "application/json"
                    resp = urllib.response.addinfourl(io.BytesIO(body), hdrs, req.full_url, 200)
                    resp.msg = "OK"
                    return resp

            return _Handler()

        # 2. Key goes as Bearer header to exactly api.aimlapi.com/v1/chat/completions
        ok_opener = urllib.request.build_opener(vision_bridge._NoRedirectHandler(), _make_handler(None))
        res_ok = vision_bridge.analyze_image_fallback(
            image_path=Path("sample.png"),
            mime="image/png",
            b64=b64_png,
            provider=provider,
            base_url=base_url,
            model=model,
            api_key=fake_key,
            opener=ok_opener,
        )
        self.assertIn("A red square.", res_ok.get("vision_description", ""), res_ok)
        self.assertEqual(seen, [("https://api.aimlapi.com/v1/chat/completions", f"Bearer {fake_key}")])
        self.assertNotIn(fake_key, seen[0][0])

        # 3. A redirect to a foreign host is refused: the key never reaches it
        seen.clear()
        redir_opener = urllib.request.build_opener(
            vision_bridge._NoRedirectHandler(), _make_handler("https://api.aimlapi.com.evil.example/v1/chat/completions")
        )
        res_redir = vision_bridge.analyze_image_fallback(
            image_path=Path("sample.png"),
            mime="image/png",
            b64=b64_png,
            provider=provider,
            base_url=base_url,
            model=model,
            api_key=fake_key,
            opener=redir_opener,
        )
        self.assertIn("vision_error", res_redir)
        self.assertNotIn(fake_key, json.dumps(res_redir))
        self.assertEqual([urllib.parse.urlsplit(u).hostname for u, _ in seen], ["api.aimlapi.com"])

    def test_mcp_files_read_image_vision_ocr_and_ui_config_secret_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_vis_e2e_") as td:
            root = Path(td)
            ws = root / "ws"
            home = root / "home"
            ws.mkdir()
            home.mkdir()
            (ws / "ui.png").write_bytes(_make_png(400, 200))

            token = secrets.token_hex(24)
            fake_key = "AIza" + "SySecretKeyNeverEchoed99999"
            app = task_gateway.create_app(
                home_dir=home,
                env_overrides={
                    "TASK_GATEWAY_TOKEN": token,
                    "TASK_GATEWAY_WORKSPACE_ROOT": str(ws),
                    "TASK_GATEWAY_SECURITY_PROFILE": "readonly",
                    "TASK_GATEWAY_PORT": "18787",
                    "TASK_GATEWAY_ALLOW_DESKTOP_HANDOFF": "0",
                    "TASK_GATEWAY_ALLOW_SETUP_UI": "0",
                    "TASK_GATEWAY_TRUSTED_PROXY_HOPS": "1",
                },
            )
            auth_hdr = {"Authorization": f"Bearer {token}"}

            async def _exercise() -> None:
                async with _asgi_lifespan(app):
                    # Extract UI CSRF token from /ui
                    st_ui, _h_ui, raw_ui = await _asgi_post_json_or_get(app, "GET", "/ui")
                    self.assertEqual(st_ui, 200)
                    m_csrf = re.search(r'const\s+UI_CSRF\s*=\s*("[^"]+")', raw_ui.decode("utf-8"))
                    assert m_csrf is not None
                    csrf = json.loads(m_csrf.group(1))
                    ui_hdr = {
                        "Origin": "http://127.0.0.1:18787",
                        "X-GemBridge-UI-CSRF": csrf,
                    }

                    # 1. Configure Gemini vision via /_local/api/config -> key saved, never echoed
                    st_cfg, _hc, body_cfg = await _asgi_post_json(
                        app,
                        "/_local/api/config",
                        {
                            "vision_provider": "gemini",
                            "vision_model": "gemini-2.5-flash",
                            "vision_api_key": fake_key,
                            "vision_auto": True,
                        },
                        headers=ui_hdr,
                    )
                    self.assertEqual(st_cfg, 200, body_cfg)
                    self.assertNotIn(fake_key, body_cfg.decode("utf-8"))
                    cfg_obj = json.loads(body_cfg.decode("utf-8"))
                    self.assertEqual(cfg_obj["vision_provider"], "gemini")
                    self.assertTrue(cfg_obj["vision_has_api_key"])

                    # Updating model with blank api_key preserves saved key
                    st_cfg2, _hc2, body_cfg2 = await _asgi_post_json(
                        app,
                        "/_local/api/config",
                        {"vision_model": "gemini-2.5-flash-lite", "vision_api_key": ""},
                        headers=ui_hdr,
                    )
                    self.assertEqual(st_cfg2, 200)
                    self.assertTrue(json.loads(body_cfg2.decode("utf-8"))["vision_has_api_key"])

                    # Overview never echoes raw key
                    st_ov, _hov, raw_ov = await _asgi_post_json_or_get(app, "GET", "/_local/api/overview")
                    self.assertEqual(st_ov, 200)
                    self.assertNotIn(fake_key, raw_ov.decode("utf-8"))
                    ov = json.loads(raw_ov.decode("utf-8"))
                    self.assertEqual(ov["vision_provider"], "gemini")
                    self.assertEqual(ov["vision_model"], "gemini-2.5-flash-lite")
                    self.assertTrue(ov["vision_has_api_key"])

                    # 2. Initialize MCP session & test files_read_image with mocked vision fallback
                    st_i, h_i, _ = await _asgi_post_json(
                        app,
                        "/mcp",
                        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
                        headers=auth_hdr,
                    )
                    self.assertEqual(st_i, 200)
                    mcp_hdr = {**auth_hdr, "Mcp-Session-Id": h_i["mcp-session-id"]}

                    with mock.patch.object(
                        vision_bridge,
                        "_call_gemini_vision",
                        return_value=("CODE: TEST-42 on white canvas with green triangle.", "gemini-2.5-flash-lite"),
                    ):
                        st_m, _hm, body_m = await _asgi_post_json(
                            app,
                            "/mcp",
                            {
                                "jsonrpc": "2.0",
                                "id": 2,
                                "method": "tools/call",
                                "params": {
                                    "name": "files_read_image",
                                    "arguments": {"path": "ui.png", "question": "What code and shape?"},
                                },
                            },
                            headers=mcp_hdr,
                        )
                    self.assertEqual(st_m, 200)
                    res = json.loads(body_m.decode("utf-8"))["result"]
                    self.assertFalse(res.get("isError"))
                    self.assertNotIn("data_base64", res["content"][0]["text"])
                    meta = json.loads(res["content"][0]["text"])
                    self.assertEqual(meta["width"], 400)
                    self.assertEqual(meta["height"], 200)
                    self.assertEqual(meta["vision_provider"], "gemini")
                    self.assertIn("CODE: TEST-42", meta["vision_description"])
                    self.assertIn("vision_description", meta["note"])
                    self.assertEqual(res["content"][1]["type"], "image")

                    # 3. Clear key and switch provider back to off; verify ocr=true still works on demand
                    st_clr, _hclr, body_clr = await _asgi_post_json(
                        app,
                        "/_local/api/config",
                        {"vision_provider": "off", "vision_clear_api_key": True},
                        headers=ui_hdr,
                    )
                    self.assertEqual(st_clr, 200)
                    self.assertFalse(json.loads(body_clr.decode("utf-8"))["vision_has_api_key"])
                    self.assertNotIn("TASK_GATEWAY_VISION_API_KEY", cfg.parse_env_file(home / "gateway.env"))

                    with mock.patch.object(
                        vision_bridge,
                        "run_local_os_ocr",
                        return_value=("ERROR 503 Gateway Timeout", "windows_media_ocr"),
                    ):
                        st_ocr, _hocr, body_ocr = await _asgi_post_json(
                            app,
                            "/mcp",
                            {
                                "jsonrpc": "2.0",
                                "id": 3,
                                "method": "tools/call",
                                "params": {"name": "files_read_image", "arguments": {"path": "ui.png", "ocr": True}},
                            },
                            headers=mcp_hdr,
                        )
                    self.assertEqual(st_ocr, 200)
                    ocr_meta = json.loads(json.loads(body_ocr.decode("utf-8"))["result"]["content"][0]["text"])
                    self.assertEqual(ocr_meta["vision_provider"], "ocr")
                    self.assertEqual(ocr_meta["ocr_engine"], "windows_media_ocr")
                    self.assertIn("ERROR 503", ocr_meta["ocr_text"])
                    self.assertIn("ocr_text", ocr_meta["note"])

            asyncio.run(_exercise())

    @unittest.skipUnless(os.name == "nt", "Windows.Media.Ocr smoke test is Windows-only")
    def test_windows_native_ocr_real_asset_smoke(self) -> None:
        repo_png = Path(__file__).resolve().parent.parent / "assets" / "console-overview-dark.png"
        if not repo_png.is_file():
            self.skipTest("Sample asset not present")
        try:
            txt, engine = vision_bridge.run_local_os_ocr(repo_png)
        except RuntimeError as exc:
            if "language pack" in str(exc).lower() or "winrt" in str(exc).lower():
                self.skipTest(f"Windows OCR language pack unavailable in runner: {exc}")
            raise
        self.assertEqual(engine, "windows_media_ocr")
        self.assertTrue(any(tok in txt for tok in ("GemBridge", "Overview", "Workspace", "Power")), txt[:200])


async def _asgi_post_json_or_get(
    app: Starlette,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    raw_headers = [(b"host", b"127.0.0.1:18787")]
    for k, v in (headers or {}).items():
        raw_headers.append((k.lower().encode("latin-1"), v.encode("latin-1")))
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": raw_headers,
        "client": ("127.0.0.1", 54321),
        "server": ("127.0.0.1", 18787),
    }
    sent = False

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": b"", "more_body": False}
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
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


if __name__ == "__main__":
    unittest.main()
