"""Unit tests for PersistentProcessManager, CheckpointStore, and desktop_bridge (pure stdlib)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from gateway import config as cfg
from gateway import desktop_bridge
from gateway.runtime_extras import CheckpointStore, PersistentProcessManager


def _kill_tree_simple(pid: int) -> None:
    if pid <= 0:
        return
    try:
        os.kill(pid, signal.SIGTERM if os.name == "nt" else signal.SIGKILL)
    except OSError:
        pass


class TestPersistentProcessManager(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="gb_proc_unit_")
        self.ws = Path(self._td.name)
        self.mgr = PersistentProcessManager(
            max_procs=4,
            kill_tree_fn=_kill_tree_simple,
            env_fn=lambda: os.environ.copy(),
            redact_fn=lambda s: s,
            clean_fn=lambda s: s,
        )

    def tearDown(self) -> None:
        try:
            self.mgr.close_all()
        finally:
            self._td.cleanup()

    def test_stop_does_not_deadlock_when_stdin_pipe_is_full(self) -> None:
        # Child never reads stdin, just sleeps after printing READY
        script = self.ws / "ignore_stdin.py"
        script.write_text(
            "import time\nprint('ST_READY', flush=True)\ntime.sleep(30)\n",
            encoding="utf-8",
        )
        res = self.mgr.start(
            [sys.executable, "-u", str(script)],
            self.ws,
            ".",
            label="stdin-full",
            ready_pattern="ST_READY",
            wait_timeout_sec=5.0,
        )
        proc_id = res["proc_id"]
        self.assertTrue(res["ready"])

        # Flood stdin from a worker thread so write() blocks on a full OS pipe buffer
        writer_done = threading.Event()
        big_chunk = ("A" * 65536 + "\n") * 8  # 512 KiB > typical OS pipe buffer

        def _flood() -> None:
            try:
                for _ in range(16):
                    self.mgr.write(proc_id, big_chunk)
            except Exception:
                pass
            finally:
                writer_done.set()

        th = threading.Thread(target=_flood, daemon=True)
        th.start()
        time.sleep(0.15)  # let writer block inside stdin write

        t0 = time.monotonic()
        stop_res = self.mgr.stop(proc_id)
        elapsed = time.monotonic() - t0
        self.assertTrue(stop_res.get("ok"))
        self.assertLess(elapsed, 4.0, f"stop() deadlocked or hung too long: {elapsed:.2f}s")
        self.assertTrue(writer_done.wait(timeout=3.0), "blocked stdin writer did not unblock after stop()")

    def test_read_and_write_wait_sec_and_wait_pattern(self) -> None:
        script = self.ws / "interactive.py"
        script.write_text(
            "import sys, time\n"
            "print('BOOT_OK', flush=True)\n"
            "for line in sys.stdin:\n"
            "    s = line.strip()\n"
            "    time.sleep(0.05)\n"
            "    print('REPLY:' + s, flush=True)\n"
            "    if s == 'BYE':\n"
            "        break\n",
            encoding="utf-8",
        )
        res = self.mgr.start(
            [sys.executable, "-u", str(script)],
            self.ws,
            ".",
            label="wait-test",
            ready_pattern="BOOT_OK",
            wait_timeout_sec=5.0,
        )
        pid = res["proc_id"]
        self.assertTrue(res["ready"])

        # write() with wait_sec + wait_pattern wakes quickly and returns post-write output
        t0 = time.monotonic()
        w_res = self.mgr.write(pid, "PING_42\n", wait_sec=5.0, wait_pattern=r"REPLY:PING_42")
        elapsed = time.monotonic() - t0
        self.assertTrue(w_res.get("ok"))
        self.assertTrue(w_res.get("matched_pattern"))
        self.assertIn("REPLY:PING_42", w_res.get("output", ""))
        self.assertLess(elapsed, 3.0)

        # Follow-up write without wait, then read() with wait_sec + wait_pattern
        cur = int(w_res["next_cursor"])
        self.mgr.write(pid, "SECOND_99\n")
        r_res = self.mgr.read(pid, cursor=cur, wait_sec=5.0, wait_pattern=r"REPLY:SECOND_99")
        self.assertTrue(r_res.get("matched_pattern"))
        self.assertIn("REPLY:SECOND_99", r_res.get("output", ""))

        self.mgr.stop(pid)


class TestCheckpointStore(unittest.TestCase):
    def test_sensitive_filter_and_confinement_checks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_cp_unit_") as td:
            root = Path(td)
            ws = root / "ws"
            state = root / "state"
            outside = root / "outside.txt"
            ws.mkdir()
            state.mkdir()
            outside.write_text("OUTSIDE_SECRET\n", encoding="utf-8")

            sub = ws / "bundle"
            (sub / ".git").mkdir(parents=True)
            (sub / ".git" / "config").write_text("[core]\n", encoding="utf-8")
            (sub / ".env").write_text("SECRET=123\n", encoding="utf-8")
            (sub / "app.txt").write_text("hello_v1\n", encoding="utf-8")

            def _is_sensitive(p: Path) -> bool:
                parts = {part.lower() for part in p.parts}
                return ".env" in parts or ".git" in parts

            def _in_ws(p: Path) -> bool:
                try:
                    p.resolve().relative_to(ws.resolve())
                    return True
                except ValueError:
                    return False

            store = CheckpointStore(state, path_validator=_in_ws, sensitive_filter=_is_sensitive)
            cp = store.create_checkpoint("test_dir", [(sub, "bundle")])
            self.assertIsNotNone(cp)
            assert cp is not None
            cp_id = cp["id"]

            # Sensitive files (.env, .git/config) must have been skipped
            meta_path = state / "checkpoints" / cp_id / "meta.json"
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            snap_names = [f["display_path"] for f in meta["files"]]
            self.assertIn("bundle/app.txt", snap_names)
            self.assertFalse(any(".env" in n or ".git" in n for n in snap_names))

            # Tampering backup_rel to escape cp_dir must be rejected in BOTH diff and restore
            bad_meta = json.loads(json.dumps(meta))
            bad_meta["files"][0]["backup_rel"] = "../../outside.txt"
            meta_path.write_text(json.dumps(bad_meta), encoding="utf-8")
            with self.assertRaises((PermissionError, ValueError)):
                store.diff_checkpoint(cp_id)
            with self.assertRaises((PermissionError, ValueError)):
                store.restore_checkpoint(cp_id)

            # Tampering abs_path outside workspace must be rejected by path_validator in BOTH diff and restore
            bad_target = json.loads(json.dumps(meta))
            bad_target["files"][0]["abs_path"] = str(outside)
            meta_path.write_text(json.dumps(bad_target), encoding="utf-8")
            with self.assertRaises(PermissionError):
                store.diff_checkpoint(cp_id)
            with self.assertRaises(PermissionError):
                store.restore_checkpoint(cp_id)

            # Ancestor symlink/junction guard in diff & restore
            meta_path.write_text(json.dumps(meta), encoding="utf-8")
            with mock.patch("gateway.runtime_extras._has_link_or_junction_ancestor", return_value=True):
                with self.assertRaises(PermissionError):
                    store.diff_checkpoint(cp_id)
                with self.assertRaises(PermissionError):
                    store.restore_checkpoint(cp_id)

            # Normal diff & restore works
            (sub / "app.txt").write_text("hello_v2\n", encoding="utf-8")
            diff_res = store.diff_checkpoint(cp_id)
            self.assertEqual(len(diff_res["diffs"]), 1)
            store.restore_checkpoint(cp_id)
            self.assertEqual((sub / "app.txt").read_text(encoding="utf-8"), "hello_v1\n")


class TestDesktopBridge(unittest.TestCase):
    def setUp(self) -> None:
        desktop_bridge._reset_notify_rate_limit_for_tests()

    def tearDown(self) -> None:
        desktop_bridge._reset_notify_rate_limit_for_tests()

    def test_disabled_raises_permission_error(self) -> None:
        with self.assertRaises(PermissionError):
            desktop_bridge.execute_desktop_handoff(
                "open_url",
                {"url": "https://example.com"},
                allow_desktop_handoff=False,
                allow_clipboard_read=False,
            )

    def test_open_url_blocks_bad_schemes_and_userinfo(self) -> None:
        for bad_url in (
            "file:///etc/passwd",
            "javascript:alert(1)",
            "ftp://example.com/file",
            "ms-msdt:/id",
            "https://good.example@evil.example/cb",
            "http://user:pass@127.0.0.1:8080/",
            "https://example.com/bad\nline",
            "",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    desktop_bridge.execute_desktop_handoff(
                        "open_url",
                        {"url": bad_url},
                        allow_desktop_handoff=True,
                        allow_clipboard_read=False,
                    )

        with mock.patch.object(desktop_bridge.webbrowser, "open", return_value=True) as m_open:
            res = desktop_bridge.execute_desktop_handoff(
                "open_url",
                {"url": "https://example.com/docs"},
                allow_desktop_handoff=True,
                allow_clipboard_read=False,
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["opened"])
            m_open.assert_called_once_with("https://example.com/docs", new=2)

    def test_open_file_blocks_executable_extensions_and_outside_paths(self) -> None:
        with tempfile.TemporaryDirectory(prefix="gb_desk_open_") as td:
            ws = Path(td)
            for ext in (
                ".exe",
                ".bat",
                ".cmd",
                ".ps1",
                ".py",
                ".sh",
                ".vbs",
                ".lnk",
                ".js",
                ".msi",
                ".xlsm",
                ".docm",
                ".pptm",
                ".xlam",
                ".xlsb",
                ".xltm",
                ".dotm",
                ".iqy",
                ".slk",
            ):
                f = ws / f"payload{ext}"
                f.write_text("x", encoding="utf-8")
                with self.subTest(ext=ext):
                    with self.assertRaises(PermissionError):
                        desktop_bridge.execute_desktop_handoff(
                            "open_file",
                            {"path": str(f)},
                            allow_desktop_handoff=True,
                            allow_clipboard_read=False,
                            path_validator=lambda p: Path(p),
                        )

            # Validator returning False -> PermissionError
            doc = ws / "report.pdf"
            doc.write_bytes(b"%PDF-1.4\n")
            with self.assertRaises(PermissionError):
                desktop_bridge.execute_desktop_handoff(
                    "open_file",
                    {"path": str(doc)},
                    allow_desktop_handoff=True,
                    allow_clipboard_read=False,
                    path_validator=lambda _p: False,
                )

    def test_clipboard_read_double_opt_in_and_redaction(self) -> None:
        # Parent ON, clipboard_read OFF -> PermissionError
        with self.assertRaises(PermissionError):
            desktop_bridge.execute_desktop_handoff(
                "clipboard_read",
                {},
                allow_desktop_handoff=True,
                allow_clipboard_read=False,
            )

        # Parent OFF, clipboard_read ON -> still PermissionError
        with self.assertRaises(PermissionError):
            desktop_bridge.execute_desktop_handoff(
                "clipboard_read",
                {},
                allow_desktop_handoff=False,
                allow_clipboard_read=True,
            )

        # Both ON -> succeeds and redacts secrets
        fake_cp = subprocess.CompletedProcess(
            args=["mock"],
            returncode=0,
            stdout=b"copied sk-proj-abcdefghijklmnopqrstuvwxyz123456 ok",
            stderr=b"",
        )
        with mock.patch.object(desktop_bridge.subprocess, "run", return_value=fake_cp):
            with mock.patch.object(desktop_bridge.shutil, "which", return_value="mockbin"):
                res = desktop_bridge.execute_desktop_handoff(
                    "clipboard_read",
                    {},
                    allow_desktop_handoff=True,
                    allow_clipboard_read=True,
                    redact_fn=cfg.redact_secrets,
                )
        self.assertTrue(res["ok"])
        self.assertNotIn("sk-proj-abcdefghijklmnopqrstuvwxyz123456", res["text"])
        self.assertIn("[REDACTED_SECRET]", res["text"])

    def test_notify_rate_limit(self) -> None:
        fake_cp = subprocess.CompletedProcess(args=["mock"], returncode=0, stdout=b"", stderr=b"")
        with mock.patch.object(desktop_bridge.subprocess, "run", return_value=fake_cp):
            with mock.patch.object(desktop_bridge.shutil, "which", return_value="mockbin"):
                for i in range(desktop_bridge.NOTIFY_RATE_LIMIT_MAX):
                    res = desktop_bridge.execute_desktop_handoff(
                        "notify",
                        {"title": "Test", "body": f"msg {i}"},
                        allow_desktop_handoff=True,
                        allow_clipboard_read=False,
                    )
                    self.assertTrue(res["ok"])
                with self.assertRaises(desktop_bridge.DesktopRateLimitError):
                    desktop_bridge.execute_desktop_handoff(
                        "notify",
                        {"title": "Test", "body": "msg overflow"},
                        allow_desktop_handoff=True,
                        allow_clipboard_read=False,
                    )


if __name__ == "__main__":
    unittest.main()
