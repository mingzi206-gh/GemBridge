#!/usr/bin/env python3
"""
SQLite WAL Node Registry with Hot/Cold State Separation for GemBridge Hub.

Design guarantees:
- Pure Python 3.11+ stdlib (`sqlite3`, `hashlib`, `hmac`, `secrets`, `threading`).
- SQLite WAL mode with `PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;` and owner-only ACLs.
- Hot/Cold separation: frequent `last_seen_at`, `probe_rtt_ms`, and transient status updates stay
  in memory and flush to SQLite only on state transitions (`join`/`revoke`/online-offline/mesh-IP
  change/profile change) or a background 60s batch flush.
- Boot-safe monotonic `conn_gen = f"{hub_boot_id}:{seq}"` preventing split-brain across restarts.
- Anti-DoS enrollment: 128-bit single-use join codes (120s TTL), per-code 5-failure auto-revoke
  (never invalidating other valid codes) + per-IP sliding-window rate limiter.
"""

from __future__ import annotations

import collections
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from typing import Any, Sequence

from . import config as cfg
from . import mesh_security

DEFAULT_JOIN_CODE_TTL_S = 120
MAX_JOIN_CODE_FAILURES = 5
MAX_ACTIVE_JOIN_CODES = 32
JOIN_IP_WINDOW_S = 60.0
JOIN_IP_MAX_FAILS = 15
JOIN_MAX_TRACKED_IPS = 1024
DEFAULT_FLUSH_INTERVAL_S = 60.0

VALID_NODE_STATUSES = frozenset({"online", "reconnecting", "offline", "revoked"})
VALID_TRANSPORT_PREFS = frozenset({"auto", "direct_mesh", "reverse_sse"})


def _sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _parse_join_code_id(raw_code: str) -> str | None:
    if not isinstance(raw_code, str):
        return None
    s = raw_code.strip()
    if not s.startswith("gbj_"):
        return None
    parts = s.split("_")
    if len(parts) != 3:
        return None
    code_id, secret_part = parts[1], parts[2]
    if len(code_id) != 8 or len(secret_part) != 32:
        return None
    try:
        bytes.fromhex(code_id)
        bytes.fromhex(secret_part)
    except ValueError:
        return None
    return code_id.lower()


class NodeRegistry:
    """Thread-safe Hub node registry with hot/cold separation and SQLite WAL persistence."""

    def __init__(
        self,
        db_path: Path,
        *,
        flush_interval_sec: float = DEFAULT_FLUSH_INTERVAL_S,
        hub_boot_id: str | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.hub_boot_id = (hub_boot_id or secrets.token_hex(6)).strip()
        self.flush_interval_sec = max(0.05, float(flush_interval_sec))

        self._lock = threading.RLock()
        self._db_lock = threading.Lock()
        self._hot: dict[str, dict[str, Any]] = {}
        self._secrets: dict[str, tuple[str, bytes, bytes]] = {}
        self._conn_gen_seq: int = 0

        # Per-IP join failure rate limiter
        self._ip_fails: collections.OrderedDict[str, collections.deque[float]] = collections.OrderedDict()

        self._stop_event = threading.Event()
        self._flush_thread: threading.Thread | None = None
        self._closed = False

        self._init_db()
        self._load_into_memory()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_db(self) -> None:
        with self._db_lock:
            conn = self._connect()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS nodes (
                        node_id TEXT PRIMARY KEY,
                        alias TEXT NOT NULL DEFAULT '',
                        os TEXT NOT NULL DEFAULT '',
                        shell_dialect TEXT NOT NULL DEFAULT '',
                        path_sep TEXT NOT NULL DEFAULT '/',
                        profile TEXT NOT NULL DEFAULT 'power',
                        writes_paused INTEGER NOT NULL DEFAULT 0,
                        capabilities_json TEXT NOT NULL DEFAULT '{}',
                        mesh_endpoints_json TEXT NOT NULL DEFAULT '[]',
                        transport_pref TEXT NOT NULL DEFAULT 'auto',
                        master_secret TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'offline',
                        active_transport TEXT NOT NULL DEFAULT 'reverse_sse',
                        conn_gen_seq INTEGER NOT NULL DEFAULT 0,
                        lease_epoch INTEGER NOT NULL DEFAULT 1,
                        last_seen_at REAL NOT NULL DEFAULT 0,
                        created_at REAL NOT NULL,
                        revoked_at REAL
                    );
                    CREATE TABLE IF NOT EXISTS node_pairing_codes (
                        code_id TEXT PRIMARY KEY,
                        code_hash TEXT NOT NULL,
                        node_id TEXT NOT NULL,
                        alias TEXT NOT NULL DEFAULT '',
                        expires_at REAL NOT NULL,
                        failed_attempts INTEGER NOT NULL DEFAULT 0,
                        consumed_at REAL
                    );
                    CREATE INDEX IF NOT EXISTS idx_node_pairing_expires ON node_pairing_codes(expires_at);
                    """
                )
                conn.commit()
            finally:
                conn.close()
        try:
            cfg.tighten_file_acl(self.db_path)
        except Exception:
            if os.name != "nt":
                try:
                    os.chmod(self.db_path, 0o600)
                except OSError:
                    pass

    def _load_into_memory(self) -> None:
        with self._db_lock:
            conn = self._connect()
            try:
                rows = conn.execute("SELECT * FROM nodes").fetchall()
            finally:
                conn.close()
        with self._lock:
            max_seq = 0
            for r in rows:
                nid = str(r["node_id"])
                status = str(r["status"] or "offline")
                # On cold Hub boot, previously online/reconnecting nodes start offline until they reconnect.
                if status in ("online", "reconnecting"):
                    status = "offline"
                seq = int(r["conn_gen_seq"] or 0)
                if seq > max_seq:
                    max_seq = seq
                try:
                    caps = json.loads(str(r["capabilities_json"] or "{}"))
                    if not isinstance(caps, dict):
                        caps = {}
                except Exception:
                    caps = {}
                try:
                    eps = json.loads(str(r["mesh_endpoints_json"] or "[]"))
                    if not isinstance(eps, list):
                        eps = []
                except Exception:
                    eps = []
                self._hot[nid] = {
                    "node_id": nid,
                    "alias": str(r["alias"] or ""),
                    "os": str(r["os"] or ""),
                    "shell_dialect": str(r["shell_dialect"] or ""),
                    "path_sep": str(r["path_sep"] or "/"),
                    "profile": str(r["profile"] or "power"),
                    "writes_paused": bool(int(r["writes_paused"] or 0)),
                    "capabilities": caps,
                    "mesh_endpoints": [str(x) for x in eps if isinstance(x, str)],
                    "transport_pref": str(r["transport_pref"] or "auto"),
                    "status": status,
                    "active_transport": str(r["active_transport"] or "reverse_sse"),
                    "active_mesh_url": "",
                    "active_mesh_provider": "",
                    "conn_gen": "",
                    "conn_gen_seq": seq,
                    "lease_epoch": max(1, int(r["lease_epoch"] or 1)),
                    "probe_rtt_ms": None,
                    "last_seen_at": float(r["last_seen_at"] or 0.0),
                    "created_at": float(r["created_at"] or 0.0),
                    "revoked_at": float(r["revoked_at"]) if r["revoked_at"] is not None else None,
                    "_dirty": False,
                }
                secret_val = str(r["master_secret"] or "")
                if secret_val and status != "revoked":
                    try:
                        k_n2h, k_h2n = mesh_security.derive_node_subkeys(secret_val, nid)
                        self._secrets[nid] = (secret_val, k_n2h, k_h2n)
                    except Exception:
                        pass
            self._conn_gen_seq = max_seq

    # ------------------------------------------------------------------
    # Background 60s Batch Flush Lifecycle
    # ------------------------------------------------------------------

    def start_background_flush(self) -> None:
        with self._lock:
            if self._closed or (self._flush_thread is not None and self._flush_thread.is_alive()):
                return
            self._stop_event.clear()

            def _loop() -> None:
                while not self._stop_event.wait(self.flush_interval_sec):
                    try:
                        self.flush_dirty()
                    except Exception:
                        pass

            self._flush_thread = threading.Thread(
                target=_loop,
                name=f"gembridge-nodes-flush-{self.hub_boot_id[:6]}",
                daemon=True,
            )
            self._flush_thread.start()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._stop_event.set()
            thr = self._flush_thread
            self._flush_thread = None
        if thr is not None and thr.is_alive():
            thr.join(timeout=2.0)
        try:
            self.flush_dirty()
        except Exception:
            pass

    def flush_dirty(self) -> int:
        """Persist all dirty hot node records to SQLite in a single transaction."""
        batch: list[tuple[Any, ...]] = []
        dirty_ids: list[str] = []
        with self._lock:
            for nid, rec in self._hot.items():
                if not rec.get("_dirty"):
                    continue
                dirty_ids.append(nid)
                batch.append(
                    (
                        rec["alias"],
                        rec["os"],
                        rec["shell_dialect"],
                        rec["path_sep"],
                        rec["profile"],
                        1 if rec["writes_paused"] else 0,
                        json.dumps(rec["capabilities"], ensure_ascii=False),
                        json.dumps(rec["mesh_endpoints"], ensure_ascii=False),
                        rec["transport_pref"],
                        rec["status"],
                        rec["active_transport"],
                        int(rec["conn_gen_seq"]),
                        int(rec["lease_epoch"]),
                        float(rec["last_seen_at"]),
                        rec["revoked_at"],
                        nid,
                    )
                )
        if not batch:
            return 0
        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.executemany(
                    """
                    UPDATE nodes SET
                        alias=?, os=?, shell_dialect=?, path_sep=?, profile=?,
                        writes_paused=?, capabilities_json=?, mesh_endpoints_json=?,
                        transport_pref=?, status=?, active_transport=?, conn_gen_seq=?,
                        lease_epoch=?, last_seen_at=?, revoked_at=?
                    WHERE node_id=?
                    """,
                    batch,
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()
        with self._lock:
            for nid in dirty_ids:
                if nid in self._hot:
                    self._hot[nid]["_dirty"] = False
        return len(batch)

    def _persist_single_node(self, rec: dict[str, Any], master_secret: str | None = None) -> None:
        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                if master_secret is not None:
                    conn.execute(
                        """
                        INSERT INTO nodes (
                            node_id, alias, os, shell_dialect, path_sep, profile,
                            writes_paused, capabilities_json, mesh_endpoints_json,
                            transport_pref, master_secret, status, active_transport,
                            conn_gen_seq, lease_epoch, last_seen_at, created_at, revoked_at
                        ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                        ON CONFLICT(node_id) DO UPDATE SET
                            alias=excluded.alias,
                            os=excluded.os,
                            shell_dialect=excluded.shell_dialect,
                            path_sep=excluded.path_sep,
                            profile=excluded.profile,
                            writes_paused=excluded.writes_paused,
                            capabilities_json=excluded.capabilities_json,
                            mesh_endpoints_json=excluded.mesh_endpoints_json,
                            transport_pref=excluded.transport_pref,
                            master_secret=excluded.master_secret,
                            status=excluded.status,
                            active_transport=excluded.active_transport,
                            conn_gen_seq=excluded.conn_gen_seq,
                            lease_epoch=excluded.lease_epoch,
                            last_seen_at=excluded.last_seen_at,
                            revoked_at=NULL
                        """,
                        (
                            rec["node_id"],
                            rec["alias"],
                            rec["os"],
                            rec["shell_dialect"],
                            rec["path_sep"],
                            rec["profile"],
                            1 if rec["writes_paused"] else 0,
                            json.dumps(rec["capabilities"], ensure_ascii=False),
                            json.dumps(rec["mesh_endpoints"], ensure_ascii=False),
                            rec["transport_pref"],
                            master_secret,
                            rec["status"],
                            rec["active_transport"],
                            int(rec["conn_gen_seq"]),
                            int(rec["lease_epoch"]),
                            float(rec["last_seen_at"]),
                            float(rec["created_at"]),
                            rec["revoked_at"],
                        ),
                    )
                else:
                    conn.execute(
                        """
                        UPDATE nodes SET
                            alias=?, os=?, shell_dialect=?, path_sep=?, profile=?,
                            writes_paused=?, capabilities_json=?, mesh_endpoints_json=?,
                            transport_pref=?, status=?, active_transport=?, conn_gen_seq=?,
                            lease_epoch=?, last_seen_at=?, revoked_at=?
                        WHERE node_id=?
                        """,
                        (
                            rec["alias"],
                            rec["os"],
                            rec["shell_dialect"],
                            rec["path_sep"],
                            rec["profile"],
                            1 if rec["writes_paused"] else 0,
                            json.dumps(rec["capabilities"], ensure_ascii=False),
                            json.dumps(rec["mesh_endpoints"], ensure_ascii=False),
                            rec["transport_pref"],
                            rec["status"],
                            rec["active_transport"],
                            int(rec["conn_gen_seq"]),
                            int(rec["lease_epoch"]),
                            float(rec["last_seen_at"]),
                            rec["revoked_at"],
                            rec["node_id"],
                        ),
                    )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    # ------------------------------------------------------------------
    # Anti-DoS Join Codes (128-bit, 120s TTL, 5-fail per-code lockout)
    # ------------------------------------------------------------------

    def _is_join_ip_limited(self, ip: str, now: float) -> bool:
        key = str(ip or "unknown")[:64]
        with self._lock:
            dq = self._ip_fails.get(key)
            if dq is None:
                return False
            while dq and now - dq[0] > JOIN_IP_WINDOW_S:
                dq.popleft()
            if not dq:
                self._ip_fails.pop(key, None)
                return False
            self._ip_fails.move_to_end(key)
            return len(dq) >= JOIN_IP_MAX_FAILS

    def _record_join_ip_failure(self, ip: str, now: float) -> None:
        key = str(ip or "unknown")[:64]
        with self._lock:
            dq = self._ip_fails.get(key)
            if dq is None:
                dq = collections.deque()
                self._ip_fails[key] = dq
            dq.append(now)
            self._ip_fails.move_to_end(key)
            while dq and now - dq[0] > JOIN_IP_WINDOW_S:
                dq.popleft()
            while len(self._ip_fails) > JOIN_MAX_TRACKED_IPS:
                self._ip_fails.popitem(last=False)

    def create_join_code(
        self,
        node_id: str,
        *,
        alias: str = "",
        ttl_sec: int = DEFAULT_JOIN_CODE_TTL_S,
    ) -> dict[str, Any]:
        """Mint a single-use 128-bit join code with 120s TTL for a strict node_id."""
        nid = mesh_security.validate_remote_node_id(node_id)
        clean_alias = str(alias or "").strip()[:48] or nid
        ttl = max(10, min(600, int(ttl_sec)))
        code_id = secrets.token_hex(4)
        secret_part = secrets.token_hex(16)  # 128-bit entropy
        raw_code = f"gbj_{code_id}_{secret_part}"
        code_hash = _sha256_hex(raw_code)
        now = time.time()
        expires_at = now + ttl

        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM node_pairing_codes WHERE expires_at < ? OR consumed_at IS NOT NULL", (now,))
                conn.execute(
                    """
                    INSERT INTO node_pairing_codes
                      (code_id, code_hash, node_id, alias, expires_at, failed_attempts, consumed_at)
                    VALUES (?,?,?,?,?,0,NULL)
                    """,
                    (code_id, code_hash, nid, clean_alias, expires_at),
                )
                conn.execute(
                    """
                    DELETE FROM node_pairing_codes
                    WHERE code_id NOT IN (
                        SELECT code_id FROM node_pairing_codes ORDER BY expires_at DESC LIMIT ?
                    )
                    """,
                    (MAX_ACTIVE_JOIN_CODES,),
                )
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

        return {
            "code": raw_code,
            "code_id": code_id,
            "node_id": nid,
            "alias": clean_alias,
            "expires_at": int(expires_at),
            "ttl_sec": ttl,
        }

    def consume_join_code(
        self,
        raw_code: str,
        *,
        client_ip: str = "unknown",
        os_name: str = "",
        shell_dialect: str = "",
        path_sep: str = "/",
        profile: str = "power",
        writes_paused: bool = False,
        capabilities: dict[str, Any] | None = None,
        mesh_endpoints: Sequence[str] = (),
        transport_pref: str = "auto",
    ) -> tuple[bool, int, str, dict[str, Any] | None]:
        """
        Verify and consume a 128-bit join code with per-IP rate limiting and per-code 5-failure lockout.
        Returns `(ok, status_code, error_msg, join_result_dict)`.
        """
        now_mono = time.monotonic()
        if self._is_join_ip_limited(client_ip, now_mono):
            return False, 429, "Too many failed join attempts from this IP", None

        code_id = _parse_join_code_id(raw_code)
        if not code_id:
            self._record_join_ip_failure(client_ip, now_mono)
            return False, 401, "Invalid or expired join code", None

        now = time.time()
        provided_hash = _sha256_hex(raw_code.strip())
        nid = ""
        alias = ""

        with self._db_lock:
            conn = self._connect()
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT * FROM node_pairing_codes WHERE code_id = ?",
                    (code_id,),
                ).fetchone()
                if not row:
                    conn.commit()
                    self._record_join_ip_failure(client_ip, now_mono)
                    return False, 401, "Invalid or expired join code", None
                if row["consumed_at"] is not None or float(row["expires_at"]) < now:
                    conn.execute("DELETE FROM node_pairing_codes WHERE code_id = ?", (code_id,))
                    conn.commit()
                    self._record_join_ip_failure(client_ip, now_mono)
                    return False, 401, "Invalid or expired join code", None

                fails = int(row["failed_attempts"] or 0)
                if fails >= MAX_JOIN_CODE_FAILURES:
                    conn.execute("DELETE FROM node_pairing_codes WHERE code_id = ?", (code_id,))
                    conn.commit()
                    self._record_join_ip_failure(client_ip, now_mono)
                    return False, 401, "Invalid or expired join code", None

                if not hmac.compare_digest(provided_hash, str(row["code_hash"])):
                    new_fails = fails + 1
                    if new_fails >= MAX_JOIN_CODE_FAILURES:
                        # Auto-revoke ONLY this single pairing code (no global DoS).
                        conn.execute("DELETE FROM node_pairing_codes WHERE code_id = ?", (code_id,))
                    else:
                        conn.execute(
                            "UPDATE node_pairing_codes SET failed_attempts = ? WHERE code_id = ?",
                            (new_fails, code_id),
                        )
                    conn.commit()
                    self._record_join_ip_failure(client_ip, now_mono)
                    return False, 401, "Invalid or expired join code", None

                nid = str(row["node_id"])
                alias = str(row["alias"] or nid)
                conn.execute("UPDATE node_pairing_codes SET consumed_at = ? WHERE code_id = ?", (now, code_id))
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

        # Enroll / re-key node with fresh 256-bit master secret.
        master_secret = secrets.token_hex(32)
        k_n2h, k_h2n = mesh_security.derive_node_subkeys(master_secret, nid)
        tpref = str(transport_pref or "auto").strip().lower()
        if tpref not in VALID_TRANSPORT_PREFS:
            tpref = "auto"
        prof = str(profile or "power").strip().lower()
        if prof not in ("power", "standard", "readonly"):
            prof = "power"

        with self._lock:
            prev = self._hot.get(nid)
            next_epoch = (int(prev["lease_epoch"]) + 1) if prev else 1
            rec = {
                "node_id": nid,
                "alias": alias,
                "os": str(os_name or "")[:32],
                "shell_dialect": str(shell_dialect or "")[:32],
                "path_sep": "\\" if str(path_sep) == "\\" else "/",
                "profile": prof,
                "writes_paused": bool(writes_paused),
                "capabilities": dict(capabilities) if isinstance(capabilities, dict) else {},
                "mesh_endpoints": [str(ep) for ep in mesh_endpoints if isinstance(ep, str)][:8],
                "transport_pref": tpref,
                "status": "online",
                "active_transport": "reverse_sse",
                "active_mesh_url": "",
                "active_mesh_provider": "",
                "conn_gen": "",
                "conn_gen_seq": int(prev["conn_gen_seq"]) if prev else 0,
                "lease_epoch": next_epoch,
                "probe_rtt_ms": None,
                "last_seen_at": now,
                "created_at": float(prev["created_at"]) if prev else now,
                "revoked_at": None,
                "_dirty": False,
            }
            self._hot[nid] = rec
            self._secrets[nid] = (master_secret, k_n2h, k_h2n)
            snap = dict(rec)

        self._persist_single_node(snap, master_secret=master_secret)
        return (
            True,
            200,
            "",
            {
                "ok": True,
                "node_id": nid,
                "alias": alias,
                "node_master_secret": master_secret,
                "lease_epoch": snap["lease_epoch"],
                "hub_boot_id": self.hub_boot_id,
            },
        )

    # ------------------------------------------------------------------
    # Boot-Safe conn_gen & Hot/Cold Node Mutations
    # ------------------------------------------------------------------

    def issue_conn_gen(self, node_id: str) -> str | None:
        """Issue a boot-safe monotonically increasing conn_gen for a connected node."""
        with self._lock:
            rec = self._hot.get(node_id)
            if not rec or rec["status"] == "revoked":
                return None
            self._conn_gen_seq += 1
            seq = self._conn_gen_seq
            gen = f"{self.hub_boot_id}:{seq}"
            prev_status = rec["status"]
            rec["conn_gen"] = gen
            rec["conn_gen_seq"] = seq
            rec["status"] = "online"
            rec["last_seen_at"] = time.time()
            rec["_dirty"] = True
            should_persist = prev_status != "online"
            snap = dict(rec) if should_persist else None
        if snap is not None:
            self._persist_single_node(snap)
            with self._lock:
                if node_id in self._hot:
                    self._hot[node_id]["_dirty"] = False
        return gen

    def update_hot_state(
        self,
        node_id: str,
        *,
        status: str | None = None,
        active_transport: str | None = None,
        active_mesh_url: str | None = None,
        active_mesh_provider: str | None = None,
        probe_rtt_ms: float | None = None,
        last_seen_at: float | None = None,
        writes_paused: bool | None = None,
        profile: str | None = None,
        os_name: str | None = None,
        shell_dialect: str | None = None,
        path_sep: str | None = None,
        capabilities: dict[str, Any] | None = None,
        mesh_endpoints: Sequence[str] | None = None,
    ) -> bool:
        """
        Update node hot state in memory. Persists immediately to SQLite ONLY on state
        transitions (online/offline/revoked, mesh endpoints change, profile/writes_paused change);
        routine last_seen_at and probe_rtt_ms updates stay hot until the 60s batch flush.
        """
        persist_snap: dict[str, Any] | None = None
        with self._lock:
            rec = self._hot.get(node_id)
            if not rec or rec["status"] == "revoked":
                return False
            transition = False
            if status is not None and status in VALID_NODE_STATUSES and status != "revoked":
                if rec["status"] != status:
                    rec["status"] = status
                    transition = True
            if active_transport is not None and active_transport != rec["active_transport"]:
                rec["active_transport"] = active_transport
                transition = True
            if active_mesh_url is not None:
                rec["active_mesh_url"] = active_mesh_url
            if active_mesh_provider is not None:
                rec["active_mesh_provider"] = active_mesh_provider
            if probe_rtt_ms is not None:
                rec["probe_rtt_ms"] = round(float(probe_rtt_ms), 2)
            if last_seen_at is not None:
                rec["last_seen_at"] = float(last_seen_at)
            if writes_paused is not None and bool(writes_paused) != rec["writes_paused"]:
                rec["writes_paused"] = bool(writes_paused)
                transition = True
            if profile is not None:
                prof = str(profile).strip().lower()
                if prof in ("power", "standard", "readonly") and prof != rec["profile"]:
                    rec["profile"] = prof
                    transition = True
            if os_name is not None and os_name != rec["os"]:
                rec["os"] = str(os_name)[:32]
                transition = True
            if shell_dialect is not None and shell_dialect != rec["shell_dialect"]:
                rec["shell_dialect"] = str(shell_dialect)[:32]
                transition = True
            if path_sep is not None:
                psep = "\\" if str(path_sep) == "\\" else "/"
                if psep != rec["path_sep"]:
                    rec["path_sep"] = psep
                    transition = True
            if capabilities is not None and isinstance(capabilities, dict):
                if capabilities != rec["capabilities"]:
                    rec["capabilities"] = dict(capabilities)
                    transition = True
            if mesh_endpoints is not None:
                clean_eps = [str(ep) for ep in mesh_endpoints if isinstance(ep, str)][:8]
                if clean_eps != rec["mesh_endpoints"]:
                    rec["mesh_endpoints"] = clean_eps
                    transition = True
            rec["_dirty"] = True
            if transition:
                persist_snap = dict(rec)

        if persist_snap is not None:
            self._persist_single_node(persist_snap)
            with self._lock:
                if node_id in self._hot:
                    self._hot[node_id]["_dirty"] = False
        return True

    def bump_lease_epoch(self, node_id: str) -> int | None:
        """Increment lease_epoch for a node (invalidating stale pre-epoch leases on reconnect)."""
        persist_snap: dict[str, Any] | None = None
        with self._lock:
            rec = self._hot.get(node_id)
            if not rec or rec["status"] == "revoked":
                return None
            rec["lease_epoch"] = int(rec["lease_epoch"]) + 1
            rec["_dirty"] = True
            persist_snap = dict(rec)
        if persist_snap is not None:
            self._persist_single_node(persist_snap)
            with self._lock:
                if node_id in self._hot:
                    self._hot[node_id]["_dirty"] = False
            return int(persist_snap["lease_epoch"])
        return None

    def revoke_node(self, node_id: str) -> bool:
        """Immediately revoke a node, clearing its cached subkeys and persisting to SQLite."""
        persist_snap: dict[str, Any] | None = None
        now = time.time()
        with self._lock:
            rec = self._hot.get(node_id)
            if not rec:
                return False
            rec["status"] = "revoked"
            rec["revoked_at"] = now
            rec["conn_gen"] = ""
            rec["active_mesh_url"] = ""
            rec["_dirty"] = False
            self._secrets.pop(node_id, None)
            persist_snap = dict(rec)
        self._persist_single_node(persist_snap)
        return True

    # ------------------------------------------------------------------
    # Read Helpers (Zero Secret Leakage)
    # ------------------------------------------------------------------

    def get_node_keys(self, node_id: str) -> tuple[bytes, bytes] | None:
        """Return `(k_node_to_hub, k_hub_to_node)` for an active (non-revoked) node."""
        with self._lock:
            entry = self._secrets.get(node_id)
            if entry is None:
                return None
            rec = self._hot.get(node_id)
            if not rec or rec["status"] == "revoked":
                return None
            return entry[1], entry[2]

    def _public_view(self, rec: dict[str, Any]) -> dict[str, Any]:
        return {
            "node_id": rec["node_id"],
            "alias": rec["alias"],
            "os": rec["os"],
            "shell_dialect": rec["shell_dialect"],
            "path_sep": rec["path_sep"],
            "profile": rec["profile"],
            "writes_paused": rec["writes_paused"],
            "capabilities": dict(rec["capabilities"]),
            "mesh_endpoints": list(rec["mesh_endpoints"]),
            "transport_pref": rec["transport_pref"],
            "status": rec["status"],
            "active_transport": rec["active_transport"],
            "active_mesh_url": rec["active_mesh_url"],
            "active_mesh_provider": rec["active_mesh_provider"],
            "conn_gen": rec["conn_gen"],
            "lease_epoch": rec["lease_epoch"],
            "probe_rtt_ms": rec["probe_rtt_ms"],
            "last_seen_at": rec["last_seen_at"],
            "created_at": rec["created_at"],
            "revoked_at": rec["revoked_at"],
        }

    def get_node(self, node_id: str, *, include_revoked: bool = False) -> dict[str, Any] | None:
        with self._lock:
            rec = self._hot.get(node_id)
            if not rec:
                return None
            if not include_revoked and rec["status"] == "revoked":
                return None
            return self._public_view(rec)

    def list_nodes(self, *, include_revoked: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            out = [
                self._public_view(rec)
                for rec in self._hot.values()
                if include_revoked or rec["status"] != "revoked"
            ]
        out.sort(key=lambda item: (item["status"] != "online", item["node_id"]))
        return out

    def active_remote_node_ids(self) -> list[str]:
        with self._lock:
            return sorted(
                nid for nid, rec in self._hot.items() if rec["status"] != "revoked"
            )

    def has_registered_remote_nodes(self) -> bool:
        with self._lock:
            return any(rec["status"] != "revoked" for rec in self._hot.values())
