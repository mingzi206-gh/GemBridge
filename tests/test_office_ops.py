"""Unit and ASGI E2E tests for optional Office & PDF support (`gembridge[office]`)."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import datetime
import io
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
from typing import Any
import unittest
from unittest import mock
import zipfile

from starlette.applications import Starlette

from gateway import mcp_server, office_ops, task_gateway


def _make_app(
    home: Path,
    workspace: Path,
    token: str,
    *,
    profile: str = "power",
    port: int = 18940,
    extra_env: dict[str, str] | None = None,
) -> Starlette:
    (home / "state").mkdir(parents=True, exist_ok=True)
    (home / "logs").mkdir(parents=True, exist_ok=True)
    workspace.mkdir(parents=True, exist_ok=True)
    env_overrides: dict[str, str] = {
        "TASK_GATEWAY_TOKEN": token,
        "TASK_GATEWAY_WORKSPACE_ROOT": str(workspace),
        "TASK_GATEWAY_SECURITY_PROFILE": profile,
        "TASK_GATEWAY_PORT": str(port),
    }
    if extra_env:
        env_overrides.update(extra_env)
    lines = [f"{k}={v}" for k, v in env_overrides.items()]
    lines.append(f"LAGK_HOME={home}")
    (home / "gateway.env").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return task_gateway.create_app(home_dir=home, env_overrides=env_overrides)


@asynccontextmanager
async def _asgi_lifespan(app: Starlette):
    started = asyncio.Event()
    stopping = asyncio.Event()

    async def receive() -> dict[str, Any]:
        if not started.is_set():
            return {"type": "lifespan.startup"}
        await stopping.wait()
        return {"type": "lifespan.shutdown"}

    async def send(message: dict[str, Any]) -> None:
        mtype = message.get("type")
        if mtype == "lifespan.startup.complete":
            started.set()
        elif mtype == "lifespan.startup.failed":
            started.set()
            raise RuntimeError(f"Lifespan startup failed: {message}")

    task = asyncio.create_task(app({"type": "lifespan", "asgi": {"version": "3.0"}}, receive, send))
    await started.wait()
    try:
        yield
    finally:
        stopping.set()
        await task


async def _asgi_json(
    app: Starlette,
    method: str,
    path: str,
    json_body: dict[str, Any] | None = None,
    *,
    query: str = "",
    headers: dict[str, str] | None = None,
    port: int = 18940,
) -> tuple[int, dict[str, str], Any]:
    raw_body = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    hdr_list: list[tuple[bytes, bytes]] = [(b"host", f"127.0.0.1:{port}".encode("latin-1"))]
    if json_body is not None:
        hdr_list.append((b"content-type", b"application/json"))
        hdr_list.append((b"content-length", str(len(raw_body)).encode("latin-1")))
    for k, v in (headers or {}).items():
        hdr_list.append((k.lower().encode("latin-1"), v.encode("latin-1")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin-1"),
        "query_string": query.encode("latin-1"),
        "headers": hdr_list,
        "client": ("127.0.0.1", 55200),
        "server": ("127.0.0.1", port),
    }
    sent = False
    status_code = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    resp_done = asyncio.Event()

    async def receive() -> dict:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": raw_body, "more_body": False}
        await resp_done.wait()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for hk, hv in message.get("headers", []):
                resp_headers[hk.decode("latin-1").lower()] = hv.decode("latin-1")
        elif message["type"] == "http.response.body":
            if not message.get("more_body", False):
                resp_done.set()
            chunks.append(message.get("body", b""))

    await app(scope, receive, send)
    raw_out = b"".join(chunks).decode("utf-8", errors="replace")
    parsed = json.loads(raw_out) if raw_out.strip() else {}
    return status_code, resp_headers, parsed


def _build_minimal_pdf_with_text(pages_text: list[str]) -> bytes:
    """Build a valid multi-page PDF 1.4 byte stream containing uncompressed BT/ET Tj text operators."""

    def _pdf_escape(s: str) -> str:
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    objs: list[bytes] = []
    # 1: Catalog, 2: Pages, 3: Font
    page_obj_ids: list[int] = []
    next_id = 4
    page_entries: list[tuple[int, int, bytes]] = []
    for txt in pages_text:
        p_id = next_id
        c_id = next_id + 1
        next_id += 2
        page_obj_ids.append(p_id)
        stream_data = f"BT /F1 12 Tf 72 720 Td ({_pdf_escape(txt)}) Tj ET".encode("latin-1", errors="replace")
        page_entries.append((p_id, c_id, stream_data))

    objs.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    kids_refs = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objs.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids_refs}] /Count {len(page_obj_ids)} >>\nendobj\n".encode("ascii"))
    objs.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")

    for p_id, c_id, stream_data in page_entries:
        p_obj = (
            f"{p_id} 0 obj\n"
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 3 0 R >> >> /Contents {c_id} 0 R >>\n"
            f"endobj\n"
        ).encode("ascii")
        c_obj = (
            f"{c_id} 0 obj\n<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
            + stream_data
            + b"\nendstream\nendobj\n"
        )
        objs.append(p_obj)
        objs.append(c_obj)

    buf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(buf)


class TestOfficeOptionalSupport(unittest.TestCase):
    def test_01_conditional_registration_24_22_15_and_partial_pypdf_gating(self) -> None:
        # 1. Core 2-dep baseline (none of openpyxl / docx / pypdf installed): strictly 24 / 22 / 15
        with mock.patch.dict(sys.modules, {"openpyxl": None, "docx": None, "pypdf": None}):
            self.assertFalse(office_ops.has_office_read_support())
            self.assertFalse(office_ops.has_office_write_support())
            ro = mcp_server.list_effective_tool_names(allow_shell=False, read_only=True)
            std = mcp_server.list_effective_tool_names(allow_shell=False, read_only=False)
            pwr = mcp_server.list_effective_tool_names(allow_shell=True, read_only=False)
            self.assertEqual(len(ro), 15)
            self.assertEqual(len(std), 22)
            self.assertEqual(len(pwr), 24)
            for names in (ro, std, pwr):
                self.assertNotIn("office_read", names)
                self.assertNotIn("office_write", names)

        # 2. pypdf-only partial install: exposes office_read (+1) across all profiles, NEVER office_write
        with mock.patch.object(
            office_ops,
            "_has_module",
            side_effect=lambda name: name == "pypdf",
        ):
            self.assertTrue(office_ops.has_office_read_support())
            self.assertFalse(office_ops.has_office_write_support())
            ro_pdf = mcp_server.list_effective_tool_names(allow_shell=False, read_only=True)
            std_pdf = mcp_server.list_effective_tool_names(allow_shell=False, read_only=False)
            pwr_pdf = mcp_server.list_effective_tool_names(allow_shell=True, read_only=False)
            self.assertEqual(len(ro_pdf), 16)
            self.assertEqual(len(std_pdf), 23)
            self.assertEqual(len(pwr_pdf), 25)
            for names in (ro_pdf, std_pdf, pwr_pdf):
                self.assertIn("office_read", names)
                self.assertNotIn("office_write", names)

        # 3. Full [office] install: readonly gets office_read (16); standard/power get office_read + office_write (24 / 26)
        with mock.patch.object(office_ops, "_has_module", return_value=True):
            ro_all = mcp_server.list_effective_tool_names(allow_shell=False, read_only=True)
            std_all = mcp_server.list_effective_tool_names(allow_shell=False, read_only=False)
            pwr_all = mcp_server.list_effective_tool_names(allow_shell=True, read_only=False)
            self.assertEqual(len(ro_all), 16)
            self.assertEqual(len(std_all), 24)
            self.assertEqual(len(pwr_all), 26)
            self.assertIn("office_read", ro_all)
            self.assertNotIn("office_write", ro_all)
            self.assertIn("office_read", std_all)
            self.assertIn("office_write", std_all)
            self.assertIn("office_read", pwr_all)
            self.assertIn("office_write", pwr_all)

    def test_02_graceful_501_when_uninstalled_and_instructions_budget(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="lagk_off_501_") as td:
                root = Path(td)
                tok = secrets.token_hex(32)
                app = _make_app(root / "home", root / "ws", tok)
                auth = {"Authorization": f"Bearer {tok}"}
                async with _asgi_lifespan(app):
                    with mock.patch.object(office_ops, "_has_module", return_value=False):
                        # tools/list strictly 24 in power mode without [office]
                        st_tl, _, tl = await _asgi_json(
                            app,
                            "POST",
                            "/mcp",
                            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                            headers=auth,
                        )
                        self.assertEqual(st_tl, 200)
                        tnames = [t["name"] for t in tl["result"]["tools"]]
                        self.assertEqual(len(tnames), 24)
                        self.assertNotIn("office_read", tnames)
                        self.assertNotIn("office_write", tnames)

                        # GET /v1/spec hides /v1/office/* when uninstalled
                        st_sp, _, sp = await _asgi_json(app, "GET", "/v1/spec", headers=auth)
                        self.assertEqual(st_sp, 200)
                        self.assertNotIn("POST /v1/office/read", sp["endpoints"])
                        self.assertNotIn("POST /v1/office/write", sp["endpoints"])

                        # Direct REST calls return 501 with pip install & uvx hints
                        for ep, body in (
                            ("/v1/office/read", {"path": "report.xlsx"}),
                            ("/v1/office/read", {"path": "manual.pdf"}),
                            ("/v1/office/read", {}),
                            ("/v1/office/write", {"path": "doc.docx", "create_if_missing": True, "paragraphs": ["hi"]}),
                            ("/v1/office/write", {}),
                        ):
                            st, _, res = await _asgi_json(app, "POST", ep, body, headers=auth)
                            self.assertEqual(st, 501, f"Expected 501 for {ep} {body}, got {st}: {res}")
                            self.assertIn('pip install "gembridge[office]"', res.get("hint", ""))
                            self.assertIn("uvx --with", res.get("hint", ""))

                        # Path escape STILL returns 403 even when [office] is uninstalled
                        st_esc, _, _ = await _asgi_json(
                            app, "POST", "/v1/office/read", {"path": "../escape.xlsx"}, headers=auth
                        )
                        self.assertEqual(st_esc, 403)

                    # initialize.instructions stays strictly <= 1400 chars even when [office] is enabled
                    with mock.patch.object(office_ops, "_has_module", return_value=True):
                        st_in, _, init_res = await _asgi_json(
                            app,
                            "POST",
                            "/mcp",
                            {
                                "jsonrpc": "2.0",
                                "id": 2,
                                "method": "initialize",
                                "params": {"protocolVersion": "2025-11-25"},
                            },
                            headers=auth,
                        )
                        self.assertEqual(st_in, 200)
                        instr = init_res["result"]["instructions"]
                        self.assertLessEqual(len(instr), 1400)

        asyncio.run(_run())

    def test_03_archive_magic_macro_zipbomb_xml_and_policy_guardrails(self) -> None:
        """Runs in BOTH .venv-core and .venv-office (pre-parser guardrails require stdlib only)."""

        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="lagk_off_sec_") as td:
                root = Path(td)
                ws = root / "ws"
                ro_mount = root / "ro_docs"
                ws.mkdir(parents=True, exist_ok=True)
                ro_mount.mkdir(parents=True, exist_ok=True)
                outside = root / "outside.pdf"
                outside.write_bytes(b"%PDF-1.4\n%%EOF\n")

                # Magic mismatches
                (ws / "fake.pdf").write_bytes(b"<html>not a pdf</html>")
                (ws / "fake.xlsx").write_bytes(b"not a zip archive")
                (ws / "macro.xlsm").write_bytes(b"PK\x03\x04fake")
                (ws / "macro.docm").write_bytes(b"PK\x03\x04fake")
                (ws / "legacy.xls").write_bytes(b"\xd0\xcf\x11\xe0legacy")
                (ws / "legacy.doc").write_bytes(b"\xd0\xcf\x11\xe0legacy")
                (ws / "secrets.xlsx").write_bytes(b"PK\x03\x04secret")

                # Disguised macro payload inside .xlsx (both literal vbaProject.bin and renamed part via .rels)
                vba_buf = io.BytesIO()
                with zipfile.ZipFile(vba_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("[Content_Types].xml", "<Types/>")
                    zf.writestr("xl/vbaProject.bin", b"MALICIOUS_VBA_PAYLOAD")
                (ws / "disguised_macro.xlsx").write_bytes(vba_buf.getvalue())

                vba_rel_buf = io.BytesIO()
                with zipfile.ZipFile(vba_rel_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr(
                        "xl/_rels/workbook.xml.rels",
                        '<Relationships><Relationship Type="http://schemas.microsoft.com/office/2006/relationships/vbaProject" Target="macros.bin"/></Relationships>',
                    )
                    zf.writestr("xl/macros.bin", b"RENAMED_VBA_PAYLOAD")
                (ws / "renamed_vba_rel.xlsx").write_bytes(vba_rel_buf.getvalue())

                # XML Billion-Laughs / entity declarations: UTF-8, UTF-16LE, and non-.xml OOXML part
                xxe_buf = io.BytesIO()
                with zipfile.ZipFile(xxe_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("word/document.xml", '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe "boom">]><w/>')
                (ws / "entity_bomb.docx").write_bytes(xxe_buf.getvalue())

                utf16_xxe_buf = io.BytesIO()
                with zipfile.ZipFile(utf16_xxe_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr(
                        "xl/workbook.xml",
                        '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE foo [<!ENTITY xxe "boom">]><workbook/>'.encode("utf-16"),
                    )
                (ws / "utf16_entity_bomb.xlsx").write_bytes(utf16_xxe_buf.getvalue())

                nonxml_xxe_buf = io.BytesIO()
                with zipfile.ZipFile(nonxml_xxe_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("xl/worksheets/sheet1.bin", '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY a "1">]><ws/>')
                (ws / "nonxml_part_entity.xlsx").write_bytes(nonxml_xxe_buf.getvalue())

                # File size cap violations (>20 MiB read, >10 MiB write)
                with open(ws / "oversize_read.pdf", "wb") as fh:
                    fh.write(b"%PDF-1.4\n")
                    fh.truncate(20 * 1024 * 1024 + 64)
                with open(ws / "oversize_write.xlsx", "wb") as fh:
                    fh.write(b"PK\x03\x04")
                    fh.truncate(10 * 1024 * 1024 + 64)

                # Entry-count zip bomb (> 2000 entries)
                many_buf = io.BytesIO()
                with zipfile.ZipFile(many_buf, "w", compression=zipfile.ZIP_STORED) as zf:
                    for i in range(2005):
                        zf.writestr(f"e/{i}.txt", "x")
                (ws / "many_entries.xlsx").write_bytes(many_buf.getvalue())

                # Streamed decompression ratio zip bomb (> 32 MiB uncompressed from ~35 KiB deflate)
                bomb_buf = io.BytesIO()
                with zipfile.ZipFile(bomb_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("xl/sharedStrings.xml", b"0" * (33 * 1024 * 1024))
                self.assertLess(len(bomb_buf.getvalue()), 512 * 1024)
                (ws / "deflate_bomb.xlsx").write_bytes(bomb_buf.getvalue())

                # Symlink escape (if supported by OS)
                has_symlink = False
                try:
                    (ws / "link_out.pdf").symlink_to(outside)
                    has_symlink = True
                except OSError:
                    pass

                tok = secrets.token_hex(32)
                app = _make_app(
                    root / "home",
                    ws,
                    tok,
                    extra_env={"TASK_GATEWAY_EXTRA_ROOTS": f"rodocs={ro_mount}:ro"},
                )
                auth = {"Authorization": f"Bearer {tok}"}

                async with _asgi_lifespan(app):
                    # Mock has_* True so pre-parser security checks run even in .venv-core
                    with mock.patch.object(office_ops, "_has_module", return_value=True):
                        # 1. Macro & legacy formats -> 400
                        for bad_fmt in ("macro.xlsm", "macro.docm", "legacy.xls", "legacy.doc"):
                            st_r, _, res_r = await _asgi_json(
                                app, "POST", "/v1/office/read", {"path": bad_fmt}, headers=auth
                            )
                            st_w, _, res_w = await _asgi_json(
                                app,
                                "POST",
                                "/v1/office/write",
                                {"path": bad_fmt, "cells": {"A1": "x"}},
                                headers=auth,
                            )
                            self.assertEqual(st_r, 400, f"{bad_fmt} read: {res_r}")
                            self.assertEqual(st_w, 400, f"{bad_fmt} write: {res_w}")

                        # 2. PDF write rejected with 400
                        st_pw, _, _ = await _asgi_json(
                            app, "POST", "/v1/office/write", {"path": "fake.pdf"}, headers=auth
                        )
                        self.assertEqual(st_pw, 400)

                        # 3. Magic mismatches, disguised/renamed vbaProject, and UTF-8/UTF-16/non-.xml XML entity expansion -> 400
                        for bad_file in (
                            "fake.pdf",
                            "fake.xlsx",
                            "disguised_macro.xlsx",
                            "renamed_vba_rel.xlsx",
                            "entity_bomb.docx",
                            "utf16_entity_bomb.xlsx",
                            "nonxml_part_entity.xlsx",
                        ):
                            st_m, _, res_m = await _asgi_json(
                                app, "POST", "/v1/office/read", {"path": bad_file}, headers=auth
                            )
                            self.assertEqual(st_m, 400, f"{bad_file}: {res_m}")

                        # 4. Zip bombs (>2000 entries and >100 MiB actual decompressed stream) & file size caps -> 413
                        for bomb_name in ("many_entries.xlsx", "deflate_bomb.xlsx", "oversize_read.pdf"):
                            st_b, _, res_b = await _asgi_json(
                                app, "POST", "/v1/office/read", {"path": bomb_name}, headers=auth
                            )
                            self.assertEqual(st_b, 413, f"{bomb_name}: {res_b}")

                        st_ow, _, res_ow = await _asgi_json(
                            app,
                            "POST",
                            "/v1/office/write",
                            {"path": "oversize_write.xlsx", "cells": {"A1": 1}},
                            headers=auth,
                        )
                        self.assertEqual(st_ow, 413, res_ow)

                        # 5. Path escape, sensitive filename, symlink, and :ro mount write -> 403
                        for forbidden_read in ("../outside.pdf", str(outside), "secrets.xlsx"):
                            st_f, _, _ = await _asgi_json(
                                app, "POST", "/v1/office/read", {"path": forbidden_read}, headers=auth
                            )
                            self.assertEqual(st_f, 403, forbidden_read)

                        if has_symlink:
                            st_sl, _, _ = await _asgi_json(
                                app, "POST", "/v1/office/read", {"path": "link_out.pdf"}, headers=auth
                            )
                            self.assertEqual(st_sl, 403)

                        st_rom, _, _ = await _asgi_json(
                            app,
                            "POST",
                            "/v1/office/write",
                            {"path": "@rodocs/out.xlsx", "create_if_missing": True, "cells": {"A1": 1}},
                            headers=auth,
                        )
                        self.assertEqual(st_rom, 403)

                        # 6. Pause writes -> 423
                        app.state.ctx.set_writes_paused(True)
                        try:
                            st_423, _, _ = await _asgi_json(
                                app,
                                "POST",
                                "/v1/office/write",
                                {"path": "paused.xlsx", "create_if_missing": True, "cells": {"A1": 1}},
                                headers=auth,
                            )
                            self.assertEqual(st_423, 423)
                        finally:
                            app.state.ctx.set_writes_paused(False)

                # 7. Readonly profile -> 403 on office_write
                tok_ro = secrets.token_hex(32)
                app_ro = _make_app(root / "home_ro", ws, tok_ro, profile="readonly", port=18941)
                async with _asgi_lifespan(app_ro):
                    with mock.patch.object(office_ops, "_has_module", return_value=True):
                        st_ro_w, _, _ = await _asgi_json(
                            app_ro,
                            "POST",
                            "/v1/office/write",
                            {"path": "ro.xlsx", "create_if_missing": True, "cells": {"A1": 1}},
                            headers={"Authorization": f"Bearer {tok_ro}"},
                            port=18941,
                        )
                        self.assertEqual(st_ro_w, 403)

        asyncio.run(_run())

    @unittest.skipUnless(
        office_ops.has_openpyxl() and office_ops.has_docx() and office_ops.has_pypdf(),
        "Full [office] extra not installed in this environment",
    )
    def test_04_full_xlsx_docx_pdf_roundtrip_redaction_truncation_and_rollback(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="lagk_off_rt_") as td:
                root = Path(td)
                ws = root / "ws"
                tok = "tok_" + secrets.token_hex(24)
                fake_sk = "sk-" + "proj-" + "abcdefghijklmnopqrstuvwxyz123456"
                sheet_sk = "sk-" + "proj-" + "0123456789abcdefghijklm"  # 31 chars (fits Excel sheet title limit)
                app = _make_app(root / "home", ws, tok)
                auth = {"Authorization": f"Bearer {tok}"}

                async with _asgi_lifespan(app):
                    # --- A. Excel (.xlsx) create -> edit -> read (dates, range, redaction, truncation) -> rollback ---
                    st_xc, _, xc = await _asgi_json(
                        app,
                        "POST",
                        "/v1/office/write",
                        {
                            "path": "reports/q4.xlsx",
                            "create_if_missing": True,
                            "sheet": "Metrics",
                            "values": [
                                ["Metric", "Value", "Note"],
                                ["LatencyMs", 12.5, "baseline"],
                            ],
                            "cells": {"D2": True},
                        },
                        headers=auth,
                    )
                    self.assertEqual(st_xc, 200, xc)
                    self.assertTrue(xc["created"])
                    cp_xlsx_create = xc["checkpoint_id"]
                    self.assertTrue(cp_xlsx_create)

                    # Inject a real datetime cell via openpyxl on disk to verify JSON-safe date serialization,
                    # then run a second office_write to create a binary modification checkpoint.
                    import openpyxl

                    wb_disk = openpyxl.load_workbook(ws / "reports/q4.xlsx")
                    wb_disk["Metrics"]["E2"] = datetime.date(2026, 12, 9)
                    wb_disk.create_sheet(title=sheet_sk)
                    wb_disk.save(ws / "reports/q4.xlsx")
                    wb_disk.close()

                    st_xe, _, xe = await _asgi_json(
                        app,
                        "POST",
                        "/v1/office/write",
                        {
                            "path": "reports/q4.xlsx",
                            "sheet": "Metrics",
                            "cells": {"B2": 9.25},
                            "append_rows": [["LeakTest", 0, f"key={fake_sk} gw={tok}"]],
                        },
                        headers=auth,
                    )
                    self.assertEqual(st_xe, 200, xe)
                    self.assertNotIn(sheet_sk, json.dumps(xe))
                    cp_xlsx_edit = xe["checkpoint_id"]
                    self.assertTrue(cp_xlsx_edit)

                    # Invalid / empty A1 coordinates and inverted cell_range cleanly return 400
                    for bad_edit in (
                        {"path": "reports/q4.xlsx", "sheet": "Metrics", "cells": {"": 1}},
                        {"path": "reports/q4.xlsx", "sheet": "Metrics", "cells": {"A0": 1}},
                        {"path": "reports/q4.xlsx", "sheet": "Metrics", "cell_range": "C5:A1", "values": [[1]]},
                    ):
                        st_be, _, _ = await _asgi_json(app, "POST", "/v1/office/write", bad_edit, headers=auth)
                        self.assertEqual(st_be, 400, bad_edit)
                    st_br, _, _ = await _asgi_json(
                        app,
                        "POST",
                        "/v1/office/read",
                        {"path": "reports/q4.xlsx", "sheet": "Metrics", "cell_range": "C5:A1"},
                        headers=auth,
                    )
                    self.assertEqual(st_br, 400)

                    # Read via MCP tools/call office_read
                    st_xr, _, xr_mcp = await _asgi_json(
                        app,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 11,
                            "method": "tools/call",
                            "params": {"name": "office_read", "arguments": {"path": "reports/q4.xlsx"}},
                        },
                        headers=auth,
                    )
                    self.assertEqual(st_xr, 200)
                    self.assertFalse(xr_mcp["result"]["isError"], xr_mcp)
                    xr = xr_mcp["result"]["structuredContent"]
                    self.assertEqual(xr["sheet"], "Metrics")
                    self.assertEqual(xr["rows"][1][1], 9.25)
                    self.assertEqual(xr["rows"][1][3], True)
                    self.assertTrue(str(xr["rows"][1][4]).startswith("2026-12-09"))
                    raw_xr_str = json.dumps(xr)
                    self.assertNotIn(fake_sk, raw_xr_str)
                    self.assertNotIn(tok, raw_xr_str)

                    # Cell-range read
                    st_rng, _, rng_res = await _asgi_json(
                        app,
                        "POST",
                        "/v1/office/read",
                        {"path": "reports/q4.xlsx", "sheet": "Metrics", "cell_range": "A1:B2"},
                        headers=auth,
                    )
                    self.assertEqual(st_rng, 200)
                    self.assertEqual(rng_res["rows"], [["Metric", "Value"], ["LatencyMs", 9.25]])

                    # Restore binary checkpoint -> B2 reverts to 12.5 and appended row disappears
                    st_rest_x, _, rest_x = await _asgi_json(
                        app,
                        "POST",
                        f"/v1/checkpoints/{cp_xlsx_edit}/restore",
                        {},
                        headers=auth,
                    )
                    self.assertEqual(st_rest_x, 200, rest_x)
                    st_xr2, _, xr2 = await _asgi_json(
                        app, "POST", "/v1/office/read", {"path": "reports/q4.xlsx"}, headers=auth
                    )
                    self.assertEqual(st_xr2, 200)
                    self.assertEqual(len(xr2["rows"]), 2)
                    self.assertEqual(xr2["rows"][1][1], 12.5)

                    # Restore creation checkpoint -> newly created .xlsx is removed cleanly
                    st_rest_xc, _, _ = await _asgi_json(
                        app, "POST", f"/v1/checkpoints/{cp_xlsx_create}/restore", {}, headers=auth
                    )
                    self.assertEqual(st_rest_xc, 200)
                    self.assertFalse((ws / "reports/q4.xlsx").exists())

                    # --- B. Word (.docx) create -> targeted edit -> read (redaction + truncation) -> rollback ---
                    st_dc, _, dc = await _asgi_json(
                        app,
                        "POST",
                        "/v1/office/write",
                        {
                            "path": "specs/plan.docx",
                            "create_if_missing": True,
                            "paragraphs": ["Header v1", "Body draft placeholder", "Obsolete line"],
                            "tables": [[["Item", "State"], ["OfficePack", "WIP"]]],
                        },
                        headers=auth,
                    )
                    self.assertEqual(st_dc, 200, dc)

                    st_de, _, de = await _asgi_json(
                        app,
                        "POST",
                        "/v1/office/write",
                        {
                            "path": "specs/plan.docx",
                            "operations": [
                                {"action": "replace_paragraph", "index": 0, "text": "Header v2"},
                                {"action": "delete_paragraph", "index": 2},
                                {"action": "insert_paragraph", "index": 1, "text": f"Inserted secret {fake_sk}"},
                                {"action": "replace_text", "old": "placeholder", "new": "approved"},
                                {"action": "set_table_cell", "table_index": 0, "row": 1, "col": 1, "text": "READY"},
                                {"action": "append_table", "rows": [["Extra", "Col"], ["Big", "X" * 700]]},
                            ],
                        },
                        headers=auth,
                    )
                    self.assertEqual(st_de, 200, de)
                    cp_docx_edit = de["checkpoint_id"]

                    st_dr, _, dr = await _asgi_json(
                        app, "POST", "/v1/office/read", {"path": "specs/plan.docx"}, headers=auth
                    )
                    self.assertEqual(st_dr, 200, dr)
                    p_texts = [p["text"] for p in dr["paragraphs"]]
                    self.assertEqual(p_texts[0], "Header v2")
                    self.assertIn("Body draft approved", p_texts[2])
                    self.assertEqual(dr["tables"][0]["rows"][1][1], "READY")
                    self.assertNotIn(fake_sk, json.dumps(dr))

                    # Shared max_chars budget truncates across paragraphs + tables
                    st_dtr, _, dtr = await _asgi_json(
                        app,
                        "POST",
                        "/v1/office/read",
                        {"path": "specs/plan.docx", "max_chars": 500},
                        headers=auth,
                    )
                    self.assertEqual(st_dtr, 200)
                    self.assertTrue(dtr["truncated"])

                    # Rollback .docx edit via MCP checkpoints_manage
                    st_drest, _, drest_mcp = await _asgi_json(
                        app,
                        "POST",
                        "/mcp",
                        {
                            "jsonrpc": "2.0",
                            "id": 22,
                            "method": "tools/call",
                            "params": {
                                "name": "checkpoints_manage",
                                "arguments": {"action": "restore", "cp_id": cp_docx_edit},
                            },
                        },
                        headers=auth,
                    )
                    self.assertEqual(st_drest, 200)
                    self.assertFalse(drest_mcp["result"]["isError"], drest_mcp)
                    st_dr2, _, dr2 = await _asgi_json(
                        app, "POST", "/v1/office/read", {"path": "specs/plan.docx"}, headers=auth
                    )
                    self.assertEqual(st_dr2, 200)
                    self.assertEqual([p["text"] for p in dr2["paragraphs"]], ["Header v1", "Body draft placeholder", "Obsolete line"])
                    self.assertEqual(dr2["tables"][0]["rows"][1][1], "WIP")

                    # --- C. PDF (.pdf) paginated text extraction + secret redaction ---
                    pdf_bytes = _build_minimal_pdf_with_text(
                        [
                            "GemBridge Office Spec Page One",
                            f"Page Two Confidential {fake_sk}",
                        ]
                    )
                    (ws / "manual.pdf").write_bytes(pdf_bytes)

                    st_p1, _, p1 = await _asgi_json(
                        app,
                        "POST",
                        "/v1/office/read",
                        {"path": "manual.pdf", "start_page": 1, "max_pages": 1},
                        headers=auth,
                    )
                    self.assertEqual(st_p1, 200, p1)
                    self.assertEqual(p1["total_pages"], 2)
                    self.assertEqual(len(p1["pages"]), 1)
                    self.assertIn("Page One", p1["pages"][0]["text"])
                    self.assertTrue(p1["truncated"])

                    st_p2, _, p2 = await _asgi_json(
                        app,
                        "POST",
                        "/v1/office/read",
                        {"path": "manual.pdf", "start_page": 2, "end_page": 2},
                        headers=auth,
                    )
                    self.assertEqual(st_p2, 200, p2)
                    self.assertIn("Page Two", p2["pages"][0]["text"])
                    self.assertNotIn(fake_sk, json.dumps(p2))

                    # --- D. Partial install (pypdf-only): .pdf returns 200 while .docx returns 501 naming python-docx ---
                    with mock.patch.object(office_ops, "_has_module", side_effect=lambda name: name == "pypdf"):
                        st_pp, _, _ = await _asgi_json(
                            app, "POST", "/v1/office/read", {"path": "manual.pdf"}, headers=auth
                        )
                        self.assertEqual(st_pp, 200)
                        st_pd, _, pd_err = await _asgi_json(
                            app, "POST", "/v1/office/read", {"path": "specs/plan.docx"}, headers=auth
                        )
                        self.assertEqual(st_pd, 501)
                        self.assertIn("python-docx>=1.1", pd_err.get("hint", ""))
                        self.assertIn('pip install "gembridge[office]"', pd_err.get("hint", ""))

        asyncio.run(_run())

    def test_05_v096_audit_hardening_and_bounds(self) -> None:
        # 1. ZIP uncompressed limits lowered to 32 MiB read / 20 MiB write
        self.assertEqual(office_ops.MAX_OFFICE_ZIP_READ_UNCOMPRESSED_BYTES, 32 * 1024 * 1024)
        self.assertEqual(office_ops.MAX_OFFICE_ZIP_WRITE_UNCOMPRESSED_BYTES, 20 * 1024 * 1024)

        # 2. _parse_bool rejects truthy string trap ("false" -> False)
        self.assertFalse(office_ops._parse_bool("false", True, "include_paragraphs"))
        self.assertFalse(office_ops._parse_bool("0", True, "include_tables"))
        self.assertTrue(office_ops._parse_bool("true", False, "create_sheet"))
        with self.assertRaises(office_ops.OfficeValidationError):
            office_ops._parse_bool("notabool", False, "create_sheet")

        # 3. _normalize_cell_value charges >= 2 chars for None / NaN / empty strings
        _, cost_none, _ = office_ops._normalize_cell_value(None, lambda s: s, 100)
        _, cost_nan, _ = office_ops._normalize_cell_value(float("nan"), lambda s: s, 100)
        _, cost_empty, _ = office_ops._normalize_cell_value("", lambda s: s, 100)
        self.assertGreaterEqual(cost_none, 2)
        self.assertGreaterEqual(cost_nan, 2)
        self.assertGreaterEqual(cost_empty, 2)

        # 4. _validate_write_scalar blocks Excel formula/DDE injection strings, allows numeric negatives
        for bad in ("=CMD|' /C calc'!A0", "+1+1", "-1+1", "@SUM(A1)", "\t=1", "\r=1"):
            with self.subTest(formula_payload=bad):
                with self.assertRaises(office_ops.OfficeValidationError):
                    office_ops._validate_write_scalar(bad)
        self.assertEqual(office_ops._validate_write_scalar(-42), -42)
        self.assertEqual(office_ops._validate_write_scalar(-3.14), -3.14)

        # 5. Archive guards: >256 leading spaces XML DTD, TargetMode="External", macrosheets/activeX/embeddings
        def _zip_bytes(entries: dict[str, bytes]) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for k, v in entries.items():
                    zf.writestr(k, v)
            return buf.getvalue()

        padded_xml = (b" " * 320) + b'<!DOCTYPE foo [<!ENTITY xxe "boom">]><root/>'
        with self.assertRaises(office_ops.OfficeValidationError):
            office_ops._validate_magic_and_archive(_zip_bytes({"word/custom.dat": padded_xml}), ".docx")

        ext_rels = b'<Relationships><Relationship Id="rId1" Target="https://evil.example/t.dotm" TargetMode="External"/></Relationships>'
        with self.assertRaises(office_ops.OfficeValidationError):
            office_ops._validate_magic_and_archive(_zip_bytes({"word/_rels/settings.xml.rels": ext_rels}), ".docx")

        # Benign clickable hyperlinks (http/https/mailto) in .docx and .xlsx must PASS
        ok_rels = (
            b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://example.com/docs?a=1&amp;b=2#top" TargetMode="External"/>'
            b'<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="http://example.org/page" TargetMode="External"/>'
            b'<Relationship Id="rId3" Type="http://purl.oclc.org/ooxml/officeDocument/relationships/hyperlink" Target="mailto:team@example.com?subject=Hi" TargetMode="External"/>'
            b'<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
            b"</Relationships>"
        )
        office_ops._validate_magic_and_archive(_zip_bytes({"word/_rels/document.xml.rels": ok_rels}), ".docx")
        office_ops._validate_magic_and_archive(_zip_bytes({"xl/worksheets/_rels/sheet1.xml.rels": ok_rels}), ".xlsx")

        # Dangerous TargetMode="External" relationships, bad hyperlink schemes, obfuscation, and malformed .rels MUST fail
        bad_rels_cases = [
            (
                "attachedTemplate",
                b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://evil.example/t.dotm" TargetMode="External"/>'
                b"</Relationships>",
            ),
            (
                "externalLink",
                b'<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/externalLink" Target="https://evil.example/book.xlsx" TargetMode="External"/></Relationships>',
            ),
            (
                "oleObject",
                b'<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" Target="https://evil.example/obj.bin" TargetMode="External"/></Relationships>',
            ),
            (
                "image",
                b'<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="https://evil.example/pixel.png" TargetMode="External"/></Relationships>',
            ),
            (
                "subDocument",
                b'<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/subDocument" Target="https://evil.example/sub.docx" TargetMode="External"/></Relationships>',
            ),
            (
                "file_hyperlink",
                b'<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="file:///C:/Windows/win.ini" TargetMode="External"/></Relationships>',
            ),
            (
                "unc_hyperlink",
                b'<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="\\\\evil-host\\share\\doc.docx" TargetMode="External"/></Relationships>',
            ),
            (
                "whitespace_hyperlink",
                b'<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://example.com/a b" TargetMode="External"/></Relationships>',
            ),
            (
                "ctrl_hyperlink",
                b'<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://example.com/&#10;x" TargetMode="External"/></Relationships>',
            ),
            (
                "javascript_hyperlink",
                b'<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="javascript:alert(1)" TargetMode="External"/></Relationships>',
            ),
            (
                "wrong_root_tag",
                b'<NotRelationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="https://example.com" TargetMode="External"/></NotRelationships>',
            ),
            (
                "charref_obfuscated_external",
                b'<Relationships><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" Target="https://evil.example/t.dotm" TargetMode="&#69;xternal"/></Relationships>',
            ),
            (
                "malformed_rels_xml",
                b'<Relationships><Relationship Id="rId1" TargetMode="External"',
            ),
        ]
        for label, bad_rels in bad_rels_cases:
            with self.subTest(bad_rels=label):
                with self.assertRaises(office_ops.OfficeValidationError):
                    office_ops._validate_magic_and_archive(_zip_bytes({"word/_rels/document.xml.rels": bad_rels}), ".docx")

        for active_path in ("xl/macrosheets/sheet1.xml", "word/activeX/activeX1.bin", "word/embeddings/oleObject1.bin"):
            with self.subTest(active_path=active_path):
                with self.assertRaises(office_ops.OfficeValidationError):
                    office_ops._validate_magic_and_archive(_zip_bytes({active_path: b"payload"}), ".docx")

        # 6. Required index rejection + DoS bounds + 0-page PDF rel_path redaction (when [office] installed)
        if office_ops.has_docx():
            base_docx, _ = office_ops._apply_docx_edits(
                None,
                {"paragraphs": ["First", "Last"], "tables": [[["A", "B"], ["C", "D"]]]},
                create_if_missing=True,
            )
            for bad_op in (
                {"action": "replace_paragraph", "text": "oops"},
                {"action": "insert_paragraph", "text": "oops"},
                {"action": "delete_paragraph"},
                {"action": "set_table_cell", "row": 0, "col": 0, "text": "x"},
                {"action": "set_table_cell", "table_index": 0, "col": 0, "text": "x"},
                {"action": "set_table_cell", "table_index": 0, "row": 0, "text": "x"},
            ):
                with self.subTest(missing_index_op=bad_op):
                    with self.assertRaises(office_ops.OfficeValidationError):
                        office_ops._apply_docx_edits(base_docx, {"operations": [bad_op]}, create_if_missing=False)

            # append_table total cell cap (> 10_000) - single op and cumulative across ops
            huge_rows = [["x"] * 100 for _ in range(101)]
            with self.assertRaises(office_ops.OfficePayloadTooLargeError):
                office_ops._apply_docx_edits(
                    base_docx,
                    {"operations": [{"action": "append_table", "rows": huge_rows}]},
                    create_if_missing=False,
                )

            # Cumulative append_table cell cap across multiple smaller tables (3 * 4_000 = 12_000 > 10_000)
            mid_rows = [["x"] * 100 for _ in range(40)]
            with self.assertRaises(office_ops.OfficePayloadTooLargeError):
                office_ops._apply_docx_edits(
                    base_docx,
                    {
                        "operations": [
                            {"action": "append_table", "rows": mid_rows},
                            {"action": "append_table", "rows": mid_rows},
                            {"action": "append_table", "rows": mid_rows},
                        ]
                    },
                    create_if_missing=False,
                )

            # replace_text growth cap
            big_seed, _ = office_ops._apply_docx_edits(
                None, {"paragraphs": ["a" * 5000]}, create_if_missing=True
            )
            with self.assertRaises(office_ops.OfficePayloadTooLargeError):
                office_ops._apply_docx_edits(
                    big_seed,
                    {"operations": [{"action": "replace_text", "old": "a", "new": "b" * 1000}]},
                    create_if_missing=False,
                )

        if office_ops.has_openpyxl():
            too_many_rows = [[1] * 200 for _ in range(251)]  # 50,200 cells > 50,000
            with self.assertRaises(office_ops.OfficePayloadTooLargeError):
                office_ops._apply_xlsx_edits(
                    None,
                    {"values": too_many_rows},
                    create_if_missing=True,
                    redact_fn=lambda s: s,
                )

        if office_ops.has_pypdf():
            import pypdf

            empty_pdf = io.BytesIO()
            pypdf.PdfWriter().write(empty_pdf)
            secret_tok = "sk-" + "proj-" + "0123456789abcdefghijklmnop"
            res = office_ops._read_pdf_bytes(
                empty_pdf.getvalue(),
                f"dir/{secret_tok}.pdf",
                {},
                redact_fn=lambda s: s.replace(secret_tok, "[REDACTED]"),
                char_limit=4000,
            )
            self.assertEqual(res["total_pages"], 0)
            self.assertNotIn(secret_tok, res["path"])
            self.assertIn("[REDACTED]", res["path"])

    def test_security_and_codesimple_round2_regressions(self) -> None:
        def _zip_bytes(entries: dict[str, bytes]) -> bytes:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for name, data in entries.items():
                    zf.writestr(name, data)
            return buf.getvalue()

        # 1. Spoofed file_size=1 streamed zip-bomb (header lies, streamed decompressor catches 3 MiB > 2 MiB)
        bomb_raw = _zip_bytes({"xl/sharedStrings.xml": b"0" * (3 * 1024 * 1024)})
        orig_infolist = zipfile.ZipFile.infolist
        orig_open = zipfile.ZipFile.open

        def _spoofed_infolist(zf_self: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
            infos = orig_infolist(zf_self)
            for info in infos:
                info.file_size = 1
            return infos

        def _real_open(zf_self: zipfile.ZipFile, name: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
            if isinstance(name, zipfile.ZipInfo):
                name.file_size = 3 * 1024 * 1024
            return orig_open(zf_self, name, mode, *args, **kwargs)

        with (
            mock.patch.object(zipfile.ZipFile, "infolist", _spoofed_infolist),
            mock.patch.object(zipfile.ZipFile, "open", _real_open),
        ):
            with self.assertRaises(office_ops.OfficePayloadTooLargeError) as ctx_bomb:
                office_ops._validate_magic_and_archive(bomb_raw, ".xlsx", max_uncompressed_bytes=2 * 1024 * 1024)
            self.assertIn("decompressed stream", str(ctx_bomb.exception))

        # 2. XML character-reference bypass in .rels & active paths / content types
        encoded_ext_rels = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
            b'Target="https://evil.example/t.dotm" TargetMode="&#x45;xternal"/>'
            b"</Relationships>"
        )
        with self.assertRaises(office_ops.OfficeValidationError):
            office_ops._validate_magic_and_archive(_zip_bytes({"word/_rels/settings.xml.rels": encoded_ext_rels}), ".docx")

        bad_ct = (
            b'<?xml version="1.0" encoding="UTF-8"?>'
            b'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            b'<Override PartName="/xl/custom.bin" ContentType="application/vnd.ms-excel.vbaData+xml"/>'
            b"</Types>"
        )
        with self.assertRaises(office_ops.OfficeValidationError):
            office_ops._validate_magic_and_archive(_zip_bytes({"[Content_Types].xml": bad_ct}), ".xlsx")

        for active_path in ("xl/externalLinks/externalLink1.xml", "xl/vbaData.xml"):
            with self.subTest(active_path=active_path):
                with self.assertRaises(office_ops.OfficeValidationError):
                    office_ops._validate_magic_and_archive(_zip_bytes({active_path: b"<x/>"}), ".xlsx")

        # Internal .rels with blocked active/external Type, empty .rels, oversized meta-XML, and compat alias
        self.assertEqual(
            office_ops.MAX_OFFICE_ZIP_UNCOMPRESSED_BYTES,
            office_ops.MAX_OFFICE_ZIP_READ_UNCOMPRESSED_BYTES,
        )
        for bad_internal_type in ("externalLink", "macrosheet", "attachedTemplate"):
            with self.subTest(internal_rel_type=bad_internal_type):
                internal_rels = (
                    b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                    + f'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/{bad_internal_type}" Target="target.xml"/>'.encode()
                    + b"</Relationships>"
                )
                with self.assertRaises(office_ops.OfficeValidationError):
                    office_ops._validate_magic_and_archive(_zip_bytes({"xl/_rels/workbook.xml.rels": internal_rels}), ".xlsx")
        with self.assertRaises(office_ops.OfficeValidationError):
            office_ops._validate_magic_and_archive(_zip_bytes({"word/_rels/document.xml.rels": b""}), ".docx")
        # XML namespace-attribute shadowing in .rels must be rejected
        shadowed_rels = (
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships" xmlns:x="urn:x">'
            b'<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" '
            b'x:Type="safe" Target="https://evil.example/t.dotm" TargetMode="External" x:TargetMode="Internal"/>'
            b"</Relationships>"
        )
        with self.assertRaises(office_ops.OfficeValidationError):
            office_ops._validate_magic_and_archive(_zip_bytes({"word/_rels/settings.xml.rels": shadowed_rels}), ".docx")
        with self.assertRaises(office_ops.OfficeValidationError):
            office_ops._validate_magic_and_archive(_zip_bytes({"[Content_Types].xml": b"<WrongRoot/>"}), ".xlsx")
        huge_rels = (
            b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + (b" " * (office_ops._OOXML_META_XML_MAX_BYTES + 1024))
            + b"</Relationships>"
        )
        with self.assertRaises(office_ops.OfficePayloadTooLargeError):
            office_ops._validate_magic_and_archive(_zip_bytes({"word/_rels/document.xml.rels": huge_rels}), ".docx")

        # 3. Formula/DDE prefix hardening (leading space, newline, BOM, NBSP, fullwidth)
        for bad_formula in (" =1+1", "\n=CMD|' /C calc'!A0", "\ufeff=1+1", "\u00a0+1", "\uff1d1+1", "\x00safe"):
            with self.subTest(bad_formula=bad_formula):
                with self.assertRaises(office_ops.OfficeValidationError):
                    office_ops._validate_write_scalar(bad_formula)
        self.assertEqual(office_ops._validate_write_scalar(-42), -42)
        self.assertEqual(office_ops._validate_write_scalar(-3.14), -3.14)

        # 4. Excel read truncation + XFD sparse read + write sheet/empty-row bounds
        if office_ops.has_openpyxl():
            # Sheet name validation (>31 chars & formula prefix)
            with self.assertRaises(office_ops.OfficeValidationError):
                office_ops._apply_xlsx_edits(
                    None,
                    {"sheet": "S" * 32, "cells": {"A1": "x"}},
                    create_if_missing=True,
                    redact_fn=lambda s: s,
                )
            with self.assertRaises(office_ops.OfficeValidationError):
                office_ops._apply_xlsx_edits(
                    None,
                    {"sheet": "=BadSheet", "cells": {"A1": "x"}},
                    create_if_missing=True,
                    redact_fn=lambda s: s,
                )
            # Empty-row append_rows cannot bypass _EXCEL_MAX_CELLS_UPDATED
            with self.assertRaises(office_ops.OfficePayloadTooLargeError):
                office_ops._apply_xlsx_edits(
                    None,
                    {"append_rows": [[] for _ in range(50_001)]},
                    create_if_missing=True,
                    redact_fn=lambda s: s,
                )
            # append_rows exceeding Excel's 1,048,576 max row limit is rejected
            max_row_xlsx, _ = office_ops._apply_xlsx_edits(
                None,
                {"cells": {"A1048576": "tail"}},
                create_if_missing=True,
                redact_fn=lambda s: s,
            )
            with self.assertRaises(office_ops.OfficeValidationError):
                office_ops._apply_xlsx_edits(
                    max_row_xlsx,
                    {"append_rows": [["overflow"]]},
                    create_if_missing=False,
                    redact_fn=lambda s: s,
                )

            # Truncation bug fix: ["X"*500] + [12345]*20 with char_limit=500 must truncate
            xlsx_trunc, _ = office_ops._apply_xlsx_edits(
                None,
                {"values": [["X" * 500] + [12345] * 20]},
                create_if_missing=True,
                redact_fn=lambda s: s,
            )
            read_trunc = office_ops._read_xlsx_bytes(
                xlsx_trunc, "trunc.xlsx", {}, redact_fn=lambda s: s, char_limit=500
            )
            self.assertTrue(read_trunc["truncated"])
            self.assertEqual(len(read_trunc["rows"]), 1)
            self.assertLess(len(read_trunc["rows"][0]), 21)

            # Sparse XFD column DoS bound
            xlsx_sparse, _ = office_ops._apply_xlsx_edits(
                None,
                {"cells": {"A1": "near", "XFD1": "far"}},
                create_if_missing=True,
                redact_fn=lambda s: s,
            )
            read_sparse = office_ops._read_xlsx_bytes(
                xlsx_sparse, "sparse.xlsx", {"max_cols": 5, "max_rows": 5}, redact_fn=lambda s: s, char_limit=4000
            )
            self.assertTrue(read_sparse["truncated"])
            self.assertEqual(len(read_sparse["rows"][0]), 5)
            self.assertEqual(read_sparse["rows"][0][0], "near")

            # Small 2x2 sheet default read must NOT falsely set truncated=True or pad to max_cols
            xlsx_small, _ = office_ops._apply_xlsx_edits(
                None,
                {"values": [["a", "b"], ["c", "d"]]},
                create_if_missing=True,
                redact_fn=lambda s: s,
            )
            read_small = office_ops._read_xlsx_bytes(
                xlsx_small, "small.xlsx", {}, redact_fn=lambda s: s, char_limit=4000
            )
            self.assertFalse(read_small["truncated"])
            self.assertEqual(read_small["rows"], [["a", "b"], ["c", "d"]])

        # 5. Cumulative docx append_table cap across multiple ops (> 10,000 total cells)
        if office_ops.has_docx():
            half_tbl = [["a"] * 100 for _ in range(60)]  # 6,000 cells each
            with self.assertRaises(office_ops.OfficePayloadTooLargeError):
                office_ops._apply_docx_edits(
                    None,
                    {
                        "operations": [
                            {"action": "append_table", "rows": half_tbl},
                            {"action": "append_table", "rows": half_tbl},
                        ]
                    },
                    create_if_missing=True,
                )

        # 6. PDF start_page > total_pages redacts rel_path
        if office_ops.has_pypdf():
            import pypdf

            one_page_pdf = io.BytesIO()
            w = pypdf.PdfWriter()
            w.add_blank_page(width=200, height=200)
            w.write(one_page_pdf)
            secret_tok = "sk-" + "proj-" + "9876543210abcdefghijklmnop"
            with self.assertRaises(office_ops.OfficeValidationError) as ctx_err:
                office_ops._read_pdf_bytes(
                    one_page_pdf.getvalue(),
                    f"dir/{secret_tok}.pdf",
                    {"start_page": 5},
                    redact_fn=lambda s: s.replace(secret_tok, "[REDACTED]"),
                    char_limit=4000,
                )
            self.assertNotIn(secret_tok, str(ctx_err.exception))
            self.assertIn("[REDACTED]", str(ctx_err.exception))

    def test_06_office_read_benign_hyperlinks_and_audit_redaction(self) -> None:
        """Verify end-to-end office_read accepts benign https/mailto hyperlinks and redacts audit/activity paths."""

        def _inject_benign_hyperlink_rels(ooxml_bytes: bytes, rels_member: str) -> bytes:
            hyperlinks_xml = (
                b'<Relationship Id="rIdLinkHttps" '
                b'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" '
                b'Target="https://example.com/docs?ref=1" TargetMode="External"/>'
                b'<Relationship Id="rIdLinkMailto" '
                b'Type="http://purl.oclc.org/ooxml/officeDocument/relationships/hyperlink" '
                b'Target="mailto:team@example.com?subject=Hello" TargetMode="External"/>'
            )
            out_buf = io.BytesIO()
            replaced = False
            with zipfile.ZipFile(io.BytesIO(ooxml_bytes), "r") as zin, zipfile.ZipFile(
                out_buf, "w", compression=zipfile.ZIP_DEFLATED
            ) as zout:
                for info in zin.infolist():
                    data = zin.read(info.filename)
                    if info.filename.replace("\\", "/").lstrip("/").lower() == rels_member.lower():
                        close_tag = b"</Relationships>"
                        idx = data.rfind(close_tag)
                        self.assertGreater(idx, 0)
                        data = data[:idx] + hyperlinks_xml + data[idx:]
                        replaced = True
                    zout.writestr(info, data)
                if not replaced:
                    zout.writestr(
                        rels_member,
                        b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                        b'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                        + hyperlinks_xml
                        + b"</Relationships>",
                    )
            return out_buf.getvalue()

        async def _run() -> None:
            with tempfile.TemporaryDirectory(prefix="lagk_off_lnk_aud_") as td:
                root = Path(td)
                ws = root / "ws"
                tok = "tok_" + secrets.token_hex(24)
                sec_tok = "sk-" + "proj-" + "auditread0123456789abcdef"
                rel_secret_xlsx = f"reports/{sec_tok}.xlsx"
                app = _make_app(root / "home", ws, tok, port=18946)
                auth = {"Authorization": f"Bearer {tok}"}

                async with _asgi_lifespan(app):
                    # 1. Benign https:// and mailto: hyperlinks must succeed end-to-end through /v1/office/read
                    if office_ops.has_docx():
                        raw_docx, _ = office_ops._apply_docx_edits(
                            None, {"paragraphs": ["Doc with benign links"]}, create_if_missing=True
                        )
                        linked_docx = _inject_benign_hyperlink_rels(raw_docx, "word/_rels/document.xml.rels")
                        (ws / "linked.docx").write_bytes(linked_docx)
                        st_dr, _, dr = await _asgi_json(
                            app, "POST", "/v1/office/read", {"path": "linked.docx"}, headers=auth, port=18946
                        )
                        self.assertEqual(st_dr, 200, dr)
                        self.assertTrue(dr["ok"])
                        self.assertEqual([p["text"] for p in dr["paragraphs"]], ["Doc with benign links"])

                    if office_ops.has_openpyxl():
                        raw_xlsx, _ = office_ops._apply_xlsx_edits(
                            None,
                            {"values": [["Site", "Contact"], ["Docs", "Team"]]},
                            create_if_missing=True,
                            redact_fn=lambda s: s,
                        )
                        linked_xlsx = _inject_benign_hyperlink_rels(raw_xlsx, "xl/worksheets/_rels/sheet1.xml.rels")
                        (ws / "linked.xlsx").write_bytes(linked_xlsx)
                        st_xr, _, xr = await _asgi_json(
                            app, "POST", "/v1/office/read", {"path": "linked.xlsx"}, headers=auth, port=18946
                        )
                        self.assertEqual(st_xr, 200, xr)
                        self.assertTrue(xr["ok"])
                        self.assertEqual(xr["rows"], [["Site", "Contact"], ["Docs", "Team"]])

                    # 2. handle_office_read (and handle_office_write) audit/activity path redaction
                    if office_ops.has_openpyxl():
                        st_w, _, w_res = await _asgi_json(
                            app,
                            "POST",
                            "/v1/office/write",
                            {"path": rel_secret_xlsx, "create_if_missing": True, "cells": {"A1": "ok"}},
                            headers=auth,
                            port=18946,
                        )
                        self.assertEqual(st_w, 200, w_res)
                        self.assertNotIn(sec_tok, json.dumps(w_res))
                        st_r, _, r_res = await _asgi_json(
                            app, "POST", "/v1/office/read", {"path": rel_secret_xlsx}, headers=auth, port=18946
                        )
                        self.assertEqual(st_r, 200, r_res)
                        self.assertNotIn(sec_tok, json.dumps(r_res))
                    else:
                        fake_doc = {
                            "ok": True,
                            "format": "xlsx",
                            "path": "reports/[REDACTED].xlsx",
                            "bytes": 64,
                            "rows": [["ok"]],
                            "row_count": 1,
                            "truncated": False,
                        }
                        with (
                            mock.patch.object(office_ops, "_has_module", return_value=True),
                            mock.patch.object(office_ops, "read_office_document", return_value=fake_doc),
                        ):
                            st_r, _, r_res = await _asgi_json(
                                app, "POST", "/v1/office/read", {"path": rel_secret_xlsx}, headers=auth, port=18946
                            )
                            self.assertEqual(st_r, 200, r_res)

                    for h in app.state.ctx.audit_logger.handlers:
                        h.flush()
                    audit_text = app.state.ctx.audit_log.read_text(encoding="utf-8")
                    self.assertNotIn(sec_tok, audit_text)
                    events = [json.loads(ln) for ln in audit_text.splitlines() if ln.strip()]
                    read_events = [
                        ev for ev in events if ev.get("path") == "/v1/office/read" and ev.get("status") == 200
                    ]
                    self.assertTrue(read_events, f"Expected /v1/office/read 200 audit event in {events}")
                    self.assertTrue(
                        any("[REDACTED" in str(ev.get("detail", {}).get("path", "")) for ev in read_events),
                        f"Expected redacted path in /v1/office/read audit event: {read_events}",
                    )
                    if office_ops.has_openpyxl():
                        write_events = [
                            ev for ev in events if ev.get("path") == "/v1/office/write" and ev.get("status") == 200
                        ]
                        self.assertTrue(write_events, f"Expected /v1/office/write 200 audit event in {events}")
                        self.assertTrue(
                            any("[REDACTED" in str(ev.get("detail", {}).get("path", "")) for ev in write_events),
                            f"Expected redacted path in /v1/office/write audit event: {write_events}",
                        )
                        activity_rows = app.state.ctx.collab.get_recent_activity(limit=20)
                        self.assertTrue(activity_rows)
                        self.assertNotIn(sec_tok, json.dumps(activity_rows))

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
