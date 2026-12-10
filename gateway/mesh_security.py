#!/usr/bin/env python3
"""
Pure-stdlib cryptographic, ACL, handle-encoding, and SSRF security primitives
for GemBridge Multi-Device Mesh & Multi-Account Routing (M:1:N).

Zero external dependencies: strictly Python 3.11+ standard library.
"""

from __future__ import annotations

import collections
from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import math
import re
import secrets
import threading
import time
from typing import Any, Iterable, Sequence
from urllib.parse import urlsplit

# Strict remote node_id allowlist: lowercase alphanumeric + hyphen, 1..32 chars.
NODE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
RESERVED_NODE_IDS = frozenset({"local", "all", "*"})

# Anti-oracle byte-identical 404 payload for unauthorized vs. nonexistent nodes.
GENERIC_NOT_FOUND_STATUS = 404
GENERIC_NOT_FOUND_PAYLOAD: dict[str, Any] = {"ok": False, "error": "Resource not found"}

# HKDF-SHA256 directional info labels (strict key separation).
HKDF_INFO_NODE_TO_HUB = b"gembridge-v1-node-to-hub"
HKDF_INFO_HUB_TO_NODE = b"gembridge-v1-hub-to-node"

DIRECTION_NODE_TO_HUB = "node_to_hub"
DIRECTION_HUB_TO_NODE = "hub_to_node"

# HMAC request signature validation constants.
HMAC_MAX_SKEW_SEC = 30.0
NONCE_TTL_SEC = 65.0  # > 2 * HMAC_MAX_SKEW_SEC
NONCE_MAX_ENTRIES = 16384
_NONCE_RE = re.compile(r"^[A-Za-z0-9._-]{16,128}$")

# Protected local control / proxy / debugger ports blocked by mesh SSRF guard.
PROTECTED_MESH_PORTS = frozenset({9222, 7890, 7897, 2375, 9229})

# Default trusted encrypted overlay CIDRs (Tailscale CGNAT/ULA + EasyTier default subnet).
DEFAULT_TRUSTED_MESH_CIDRS: tuple[str, ...] = (
    "100.64.0.0/10",
    "10.126.126.0/24",
    "fd7a:115c:a1e0::/48",
)

# Request signing HTTP headers.
HDR_NODE_ID = "X-GemBridge-Node-Id"
HDR_TIMESTAMP = "X-GemBridge-Timestamp"
HDR_NONCE = "X-GemBridge-Nonce"
HDR_SIGNATURE = "X-GemBridge-Signature"


class NodeValidationError(ValueError):
    """Raised on malformed node_id, handle mismatch, or invalid mesh endpoint."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


class NodeNotFoundOrDeniedError(PermissionError):
    """Anti-oracle 404 raised for both unauthorized and nonexistent nodes."""

    def __init__(self) -> None:
        super().__init__(str(GENERIC_NOT_FOUND_PAYLOAD["error"]))
        self.status_code = GENERIC_NOT_FOUND_STATUS
        self.payload = dict(GENERIC_NOT_FOUND_PAYLOAD)


# ---------------------------------------------------------------------------
# Node ID & Handle Encoding (Hub-boundary only)
# ---------------------------------------------------------------------------

def is_valid_remote_node_id(node_id: str) -> bool:
    if not isinstance(node_id, str):
        return False
    if node_id in RESERVED_NODE_IDS:
        return False
    return bool(NODE_ID_RE.fullmatch(node_id))


def validate_remote_node_id(node_id: str) -> str:
    """Validate a remote Edge node_id (rejects reserved 'local'/'all'/'*')."""
    if not isinstance(node_id, str):
        raise NodeValidationError("node_id must be a string", status_code=400)
    cleaned = node_id.strip()
    if cleaned in RESERVED_NODE_IDS:
        raise NodeValidationError(f"node_id {cleaned!r} is reserved", status_code=400)
    if not NODE_ID_RE.fullmatch(cleaned):
        raise NodeValidationError(
            "Invalid node_id: must match ^[a-z0-9][a-z0-9-]{0,31}$",
            status_code=400,
        )
    return cleaned


def validate_target_node_id(node_id: str) -> str:
    """Validate a routing target node_id ('local' or valid remote node_id)."""
    if not isinstance(node_id, str):
        raise NodeValidationError("node must be a string", status_code=400)
    cleaned = node_id.strip()
    if cleaned == "local":
        return "local"
    return validate_remote_node_id(cleaned)


def parse_allowed_nodes_value(raw: Any, *, default_local: bool = True) -> tuple[str, ...]:
    """
    Parse an allowed_nodes list or comma/semicolon-separated string into a canonical tuple.
    Allowed entries: 'local', '*', or valid remote node_id.
    Fail-closed: returns ('local',) if default_local=True and input is empty/invalid, else ().
    """
    items: list[str] = []
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return ("local",) if default_local else ()
        if s.startswith("["):
            import json

            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    if len(parsed) == 0:
                        return ()
                    items = [str(x).strip() for x in parsed]
                else:
                    return ("local",) if default_local else ()
            except Exception:
                return ("local",) if default_local else ()
        else:
            items = [part.strip() for part in re.split(r"[,;\s]+", s) if part.strip()]
    elif isinstance(raw, (list, tuple, set, frozenset)):
        if len(raw) == 0:
            return ()
        items = [str(x).strip() for x in raw]
    else:
        return ("local",) if default_local else ()

    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if not item:
            continue
        if item == "*" or item == "local" or is_valid_remote_node_id(item):
            if item not in seen:
                seen.add(item)
                out.append(item)
        else:
            # Reject invalid entries cleanly instead of silently expanding privilege.
            continue
    if not out:
        return ("local",) if default_local else ()
    return tuple(out)


def validate_allowed_nodes_strict(raw: Sequence[str]) -> list[str]:
    """Strictly validate an explicit allowed_nodes update (e.g. from /ui or API)."""
    if not isinstance(raw, (list, tuple)):
        raise ValueError("allowed_nodes must be a list of node IDs")
    out: list[str] = []
    seen: set[str] = set()
    for item in raw:
        if not isinstance(item, str):
            raise ValueError("Every allowed_nodes entry must be a string")
        cleaned = item.strip()
        if cleaned in ("*", "local") or is_valid_remote_node_id(cleaned):
            if cleaned not in seen:
                seen.add(cleaned)
                out.append(cleaned)
        else:
            raise ValueError(f"Invalid allowed_nodes entry: {cleaned!r}")
    return out


def pack_node_handle(node_id: str, local_id: str) -> str:
    """
    Pack a stateful handle strictly at the Hub boundary as `n:<node_id>:<local_id>`.
    Local handles remain unwrapped so single-device mode has zero format change.
    """
    lid = str(local_id or "").strip()
    if not lid:
        raise NodeValidationError("local_id must not be empty", status_code=400)
    nid = validate_target_node_id(node_id)
    if nid == "local":
        return lid
    return f"n:{nid}:{lid}"


def unpack_node_handle(handle: str) -> tuple[str | None, str]:
    """
    Unpack `n:<node_id>:<local_id>` using split(":", 2) strictly at the Hub boundary.
    Returns `(node_id, local_id)` for packed handles, or `(None, raw_handle)` for plain handles.
    """
    if not isinstance(handle, str):
        raise NodeValidationError("handle must be a string", status_code=400)
    raw = handle.strip()
    if not raw.startswith("n:"):
        return None, raw
    parts = raw.split(":", 2)
    if len(parts) != 3:
        raise NodeValidationError("Malformed packed node handle", status_code=400)
    _, raw_node, local_id = parts
    if not raw_node or not local_id:
        raise NodeValidationError("Malformed packed node handle", status_code=400)
    # Do NOT validate against registry here; caller must authorize before distinguishing 404 vs 400.
    return raw_node, local_id


# ---------------------------------------------------------------------------
# Unified AuthPrincipal & Fail-Closed ACL
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AuthPrincipal:
    """Unified authenticated principal for OAuth grants, static Bearer tokens, and local UI."""

    auth_type: str  # "oauth" | "bearer" | "local_ui"
    subject: str
    allowed_nodes: tuple[str, ...] = ("local",)
    global_write: bool = False

    def has_wildcard(self) -> bool:
        return "*" in self.allowed_nodes

    def can_access(self, node_id: str) -> bool:
        if not self.allowed_nodes or not isinstance(node_id, str):
            return False
        nid = node_id.strip()
        if not nid:
            return False
        if nid != "local" and not is_valid_remote_node_id(nid):
            return False
        return "*" in self.allowed_nodes or nid in self.allowed_nodes

    def filter_visible_nodes(self, registered_node_ids: Iterable[str]) -> list[str]:
        """Return visible node IDs (always filtered strictly by allowed_nodes, never leaking others)."""
        visible: list[str] = []
        seen: set[str] = set()
        candidates = ["local", *registered_node_ids]
        for nid in candidates:
            if nid in seen:
                continue
            if self.can_access(nid):
                seen.add(nid)
                visible.append(nid)
        return visible

    def static_authorized_node_count(self, registered_remote_ids: Sequence[str] = ()) -> int:
        """
        Compute the static count of authorized nodes for schema-required decisions.
        Depends ONLY on static ACL + registered nodes (never on live online/offline status).
        """
        if self.has_wildcard():
            unique_remote = {n for n in registered_remote_ids if is_valid_remote_node_id(n)}
            return 1 + len(unique_remote)
        valid_allowed = {n for n in self.allowed_nodes if n == "local" or is_valid_remote_node_id(n)}
        return len(valid_allowed)


def authorize_node(principal: AuthPrincipal | None, target_node: str) -> None:
    """
    Fail-closed node ACL gate. MUST be called BEFORE node registry lookup or parameter
    validation so unauthorized and nonexistent nodes produce byte-identical 404 responses.
    """
    if principal is None or not isinstance(principal, AuthPrincipal):
        raise NodeNotFoundOrDeniedError()
    if not isinstance(target_node, str):
        raise NodeNotFoundOrDeniedError()
    nid = target_node.strip()
    if not nid or not principal.can_access(nid):
        raise NodeNotFoundOrDeniedError()


def resolve_target_node_and_handle(
    principal: AuthPrincipal | None,
    *,
    explicit_node: str | None = None,
    packed_handle: str | None = None,
    default_node: str = "local",
    require_explicit: bool = False,
) -> tuple[str, str]:
    """
    Resolve target node_id and unwrapped local_id at the Hub boundary.

    Security invariants:
    1. If either `explicit_node` or the node embedded in `packed_handle` is unauthorized,
       raises `NodeNotFoundOrDeniedError` (byte-identical 404) BEFORE any mismatch error
       or registry lookup.
    2. If both `explicit_node` and `packed_handle` specify a node and they disagree,
       raises `NodeValidationError` (400) before dispatch.
    3. Returned `local_id` never carries the `n:<node_id>:` prefix.
    """
    handle_node: str | None = None
    local_id = ""
    if packed_handle is not None and str(packed_handle).strip() != "":
        handle_node, local_id = unpack_node_handle(str(packed_handle))

    exp_clean = str(explicit_node).strip() if explicit_node is not None and str(explicit_node).strip() != "" else None

    # Authorize BOTH nodes first (anti-oracle: unauthorized node always yields generic 404).
    if exp_clean is not None:
        authorize_node(principal, exp_clean)
    if handle_node is not None:
        authorize_node(principal, handle_node)

    # Dual-parameter conflict check (both nodes are authorized at this point).
    if exp_clean is not None and handle_node is not None and exp_clean != handle_node:
        raise NodeValidationError(
            "Target node mismatch between 'node' parameter and packed handle",
            status_code=400,
        )

    if exp_clean is not None:
        target = exp_clean
    elif handle_node is not None:
        target = handle_node
    else:
        if require_explicit:
            raise NodeValidationError(
                "Explicit 'node' parameter is required when multiple nodes are authorized",
                status_code=400,
            )
        target = default_node
        authorize_node(principal, target)

    return target, local_id


# ---------------------------------------------------------------------------
# Pure-Stdlib RFC 5869 HKDF-SHA256 & HMAC-SHA256 Request Signing
# ---------------------------------------------------------------------------

def _secret_to_bytes(secret: bytes | bytearray | str) -> bytes:
    if isinstance(secret, (bytes, bytearray)):
        raw = bytes(secret)
        if not raw:
            raise ValueError("master_secret must not be empty")
        return raw
    if not isinstance(secret, str) or not secret:
        raise ValueError("master_secret must not be empty")
    s = secret.strip()
    if len(s) == 64:
        try:
            return bytes.fromhex(s)
        except ValueError:
            pass
    return s.encode("utf-8")


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 HKDF-Extract using HMAC-SHA256."""
    eff_salt = salt if salt else (b"\x00" * hashlib.sha256().digest_size)
    return hmac.new(eff_salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-Expand using HMAC-SHA256."""
    hash_len = hashlib.sha256().digest_size
    if length <= 0 or length > 255 * hash_len:
        raise ValueError(f"Invalid HKDF output length: {length}")
    n = (length + hash_len - 1) // hash_len
    okm = bytearray()
    t = b""
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm.extend(t)
    return bytes(okm[:length])


def hkdf_sha256(ikm: bytes, *, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hkdf_extract(salt, ikm)
    return hkdf_expand(prk, info, length=length)


def derive_node_subkeys(master_secret: bytes | bytearray | str, node_id: str) -> tuple[bytes, bytes]:
    """
    Derive strictly separated directional 256-bit subkeys via HKDF-SHA256:
      - k_node_to_hub = HKDF-SHA256(master, salt=node_id, info="gembridge-v1-node-to-hub")
      - k_hub_to_node = HKDF-SHA256(master, salt=node_id, info="gembridge-v1-hub-to-node")
    """
    nid = validate_remote_node_id(node_id)
    ikm = _secret_to_bytes(master_secret)
    salt = nid.encode("utf-8")
    k_node_to_hub = hkdf_sha256(ikm, salt=salt, info=HKDF_INFO_NODE_TO_HUB, length=32)
    k_hub_to_node = hkdf_sha256(ikm, salt=salt, info=HKDF_INFO_HUB_TO_NODE, length=32)
    return k_node_to_hub, k_hub_to_node


def _canonical_signing_input(
    *,
    direction: str,
    method: str,
    path: str,
    node_id: str,
    timestamp: str,
    nonce: str,
    body: bytes,
    meta_header: str = "",
) -> bytes:
    body_sha256 = hashlib.sha256(body or b"").hexdigest()
    msg = f"{direction}|{method.upper()}|{path}|{node_id}|{timestamp}|{nonce}|{body_sha256}"
    if meta_header:
        meta_sha256 = hashlib.sha256(meta_header.encode("utf-8")).hexdigest()
        msg = f"{msg}|{meta_sha256}"
    return msg.encode("utf-8")


def sign_mesh_request(
    *,
    subkey: bytes,
    direction: str,
    method: str,
    path: str,
    node_id: str,
    body: bytes = b"",
    timestamp: float | None = None,
    nonce: str | None = None,
    meta_header: str = "",
) -> dict[str, str]:
    """Generate HMAC-SHA256 signed authentication headers for a directional mesh/reverse request."""
    if direction not in (DIRECTION_NODE_TO_HUB, DIRECTION_HUB_TO_NODE):
        raise ValueError(f"Invalid signing direction: {direction!r}")
    nid = validate_remote_node_id(node_id)
    ts_str = f"{(time.time() if timestamp is None else float(timestamp)):.3f}"
    nonce_str = nonce if nonce is not None else secrets.token_hex(16)
    signing_input = _canonical_signing_input(
        direction=direction,
        method=method,
        path=path,
        node_id=nid,
        timestamp=ts_str,
        nonce=nonce_str,
        body=body,
        meta_header=meta_header,
    )
    sig = hmac.new(subkey, signing_input, hashlib.sha256).hexdigest()
    return {
        HDR_NODE_ID: nid,
        HDR_TIMESTAMP: ts_str,
        HDR_NONCE: nonce_str,
        HDR_SIGNATURE: sig,
    }


class NonceReplayCache:
    """Thread-safe bounded LRU+TTL cache rejecting replayed request nonces."""

    def __init__(self, *, ttl_sec: float = NONCE_TTL_SEC, max_entries: int = NONCE_MAX_ENTRIES) -> None:
        self._ttl_sec = max(1.0, float(ttl_sec))
        self._max_entries = max(64, int(max_entries))
        self._lock = threading.Lock()
        self._entries: collections.OrderedDict[tuple[str, str, str], float] = collections.OrderedDict()

    def check_and_record(self, direction: str, node_id: str, nonce: str, *, now: float | None = None) -> bool:
        """Return True if nonce is fresh and recorded; False if replayed."""
        ts = time.monotonic() if now is None else float(now)
        key = (direction, node_id, nonce)
        with self._lock:
            # Prune expired entries from front (FIFO/LRU order).
            while self._entries:
                first_k = next(iter(self._entries))
                if self._entries[first_k] < ts:
                    self._entries.popitem(last=False)
                else:
                    break
            exp = self._entries.get(key)
            if exp is not None and exp >= ts:
                return False
            self._entries[key] = ts + self._ttl_sec
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            return True

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


def verify_mesh_request(
    *,
    subkey: bytes,
    direction: str,
    method: str,
    path: str,
    headers: dict[str, str] | Any,
    body: bytes = b"",
    expected_node_id: str | None = None,
    nonce_cache: NonceReplayCache | None = None,
    now: float | None = None,
    max_skew_sec: float = HMAC_MAX_SKEW_SEC,
    meta_header: str = "",
) -> tuple[bool, str]:
    """
    Verify HMAC-SHA256 request headers within ±30s window and optional NonceReplayCache.
    Returns `(ok, error_reason)`.
    """
    if direction not in (DIRECTION_NODE_TO_HUB, DIRECTION_HUB_TO_NODE):
        return False, "invalid_direction"

    def _hdr(name: str) -> str:
        # Support both Starlette case-insensitive Headers and plain dicts.
        val = headers.get(name)
        if val is None:
            val = headers.get(name.lower())
        return str(val or "").strip()

    node_id = _hdr(HDR_NODE_ID)
    ts_raw = _hdr(HDR_TIMESTAMP)
    nonce = _hdr(HDR_NONCE)
    sig = _hdr(HDR_SIGNATURE).lower()

    if not node_id or not ts_raw or not nonce or not sig:
        return False, "missing_signature_headers"
    if not is_valid_remote_node_id(node_id):
        return False, "invalid_node_id"
    if expected_node_id is not None and node_id != expected_node_id:
        return False, "node_id_mismatch"
    if not _NONCE_RE.fullmatch(nonce):
        return False, "invalid_nonce"
    if len(sig) != 64:
        return False, "invalid_signature_format"

    try:
        ts_val = float(ts_raw)
    except ValueError:
        return False, "invalid_timestamp"
    if not math.isfinite(ts_val):
        return False, "invalid_timestamp"

    cur_now = time.time() if now is None else float(now)
    if abs(cur_now - ts_val) > max_skew_sec:
        return False, "timestamp_out_of_window"

    signing_input = _canonical_signing_input(
        direction=direction,
        method=method,
        path=path,
        node_id=node_id,
        timestamp=ts_raw,
        nonce=nonce,
        body=body,
        meta_header=meta_header,
    )
    expected_sig = hmac.new(subkey, signing_input, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        return False, "invalid_signature"

    # Record nonce ONLY after signature and timestamp pass to prevent unauthenticated cache flooding.
    if nonce_cache is not None:
        if not nonce_cache.check_and_record(direction, node_id, nonce):
            return False, "nonce_replayed"

    return True, ""


# ---------------------------------------------------------------------------
# Zero-Token Challenge-Response /internal/node/ping
# ---------------------------------------------------------------------------

def generate_ping_nonce() -> str:
    """Generate a 256-bit random challenge nonce (64 hex chars) for /internal/node/ping."""
    return secrets.token_hex(32)


def compute_ping_proof(
    *,
    k_node_to_hub: bytes,
    node_id: str,
    nonce: str,
    advertised_url: str,
) -> str:
    """Compute HMAC-SHA256(k_node_to_hub, 'ping|<node_id>|<nonce>|<advertised_url>')."""
    nid = validate_remote_node_id(node_id)
    if not nonce or not _NONCE_RE.fullmatch(nonce):
        raise ValueError("Invalid ping challenge nonce")
    msg = f"ping|{nid}|{nonce}|{advertised_url}".encode("utf-8")
    return hmac.new(k_node_to_hub, msg, hashlib.sha256).hexdigest()


def verify_ping_proof(
    *,
    k_node_to_hub: bytes,
    node_id: str,
    nonce: str,
    advertised_url: str,
    proof: str,
) -> bool:
    if not isinstance(proof, str) or len(proof.strip()) != 64:
        return False
    try:
        expected = compute_ping_proof(
            k_node_to_hub=k_node_to_hub,
            node_id=node_id,
            nonce=nonce,
            advertised_url=advertised_url,
        )
    except ValueError:
        return False
    return hmac.compare_digest(proof.strip().lower(), expected)


# ---------------------------------------------------------------------------
# SSRF Guard for mesh_endpoints & Edge Hub URL Validation
# ---------------------------------------------------------------------------

def parse_trusted_mesh_cidrs(
    raw: str | Sequence[str] | None,
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """
    Parse GEMBRIDGE_TRUSTED_MESH_CIDRS into validated IP network objects.
    Falls back to DEFAULT_TRUSTED_MESH_CIDRS when raw is None or empty.
    """
    entries: list[str] = []
    if raw is None:
        entries = list(DEFAULT_TRUSTED_MESH_CIDRS)
    elif isinstance(raw, str):
        s = raw.strip()
        if not s:
            entries = list(DEFAULT_TRUSTED_MESH_CIDRS)
        else:
            entries = [p.strip() for p in re.split(r"[,;\s]+", s) if p.strip()]
    else:
        entries = [str(x).strip() for x in raw if str(x).strip()]
        if not entries:
            entries = list(DEFAULT_TRUSTED_MESH_CIDRS)

    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for item in entries:
        try:
            net = ipaddress.ip_network(item, strict=False)
            nets.append(net)
        except ValueError:
            continue
    return tuple(nets)


def _is_forbidden_mesh_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Return a non-empty rejection reason if ip_obj is inherently forbidden for direct_mesh."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return "ipv4_mapped_ipv6_blocked"
    if ip_obj.is_loopback:
        return "loopback_blocked"
    if ip_obj.is_link_local:
        return "link_local_blocked"
    if ip_obj.is_multicast:
        return "multicast_blocked"
    if ip_obj.is_unspecified:
        return "unspecified_ip_blocked"
    if ip_obj.is_reserved:
        return "reserved_ip_blocked"
    return None


def validate_mesh_endpoint(
    raw_url: str,
    *,
    trusted_cidrs: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network] | None = None,
    allow_loopback_for_test: bool = False,
) -> tuple[str, str, int]:
    """
    Strict SSRF guard for advertised `mesh_endpoints`.

    Rules:
    - Scheme must be http or https; no userinfo, path, query, or fragment.
    - Host MUST be a literal IPv4 or IPv6 address (DNS hostnames are rejected).
    - Always rejects IPv4-mapped IPv6 (::ffff:0:0/96), loopback (127.0.0.0/8, ::1),
      link-local (169.254.0.0/16, fe80::/10), multicast, unspecified, and reserved IPs.
    - Rejects protected local control ports (9222, 7890, 7897, 2375, 9229).
    - IP MUST belong to one of `trusted_cidrs` (defaults to DEFAULT_TRUSTED_MESH_CIDRS).

    Returns canonical `(normalized_url, ip_str, port)`.
    """
    if not isinstance(raw_url, str):
        raise NodeValidationError("mesh_endpoint must be a string", status_code=400)
    s = raw_url.strip()
    if not s or len(s) > 256 or any(ch in s for ch in ("\r", "\n", "\x00", " ")):
        raise NodeValidationError("Invalid mesh_endpoint URL", status_code=400)

    parts = urlsplit(s)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise NodeValidationError("mesh_endpoint scheme must be http or https", status_code=400)
    if parts.username is not None or parts.password is not None:
        raise NodeValidationError("mesh_endpoint must not contain credentials", status_code=400)
    if parts.query or parts.fragment:
        raise NodeValidationError("mesh_endpoint must not contain query or fragment", status_code=400)
    if parts.path not in ("", "/"):
        raise NodeValidationError("mesh_endpoint must be a bare origin (scheme://ip:port)", status_code=400)

    host = parts.hostname
    if not host:
        raise NodeValidationError("mesh_endpoint missing host", status_code=400)

    # Reject zone IDs like fe80::1%en0 and DNS hostnames; require pure literal IP.
    if "%" in host:
        raise NodeValidationError("mesh_endpoint must not contain IPv6 zone identifier", status_code=400)
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError as exc:
        raise NodeValidationError("mesh_endpoint host must be a literal IP address (DNS forbidden)", status_code=400) from exc

    # Explicitly reject IPv4-mapped IPv6 even if loopback test flag is set.
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        raise NodeValidationError("IPv4-mapped IPv6 addresses are forbidden in mesh_endpoints", status_code=400)

    if not (allow_loopback_for_test and ip_obj.is_loopback):
        bad_reason = _is_forbidden_mesh_ip(ip_obj)
        if bad_reason:
            raise NodeValidationError(f"Forbidden mesh_endpoint IP ({bad_reason})", status_code=400)

    try:
        port = parts.port
    except ValueError as exc:
        raise NodeValidationError("Invalid mesh_endpoint port", status_code=400) from exc
    if port is None:
        port = 443 if scheme == "https" else 80
    if not (1 <= port <= 65535):
        raise NodeValidationError("mesh_endpoint port out of range", status_code=400)
    if port in PROTECTED_MESH_PORTS:
        raise NodeValidationError(f"mesh_endpoint port {port} is protected", status_code=400)

    if not (allow_loopback_for_test and ip_obj.is_loopback):
        nets = parse_trusted_mesh_cidrs(None) if trusted_cidrs is None else tuple(trusted_cidrs)
        if not any(ip_obj.version == net.version and ip_obj in net for net in nets):
            raise NodeValidationError(
                "mesh_endpoint IP is outside GEMBRIDGE_TRUSTED_MESH_CIDRS",
                status_code=400,
            )

    ip_str = str(ip_obj)
    host_fmt = f"[{ip_str}]" if ip_obj.version == 6 else ip_str
    return f"{scheme}://{host_fmt}:{port}", ip_str, port


def infer_mesh_provider(url: str) -> str:
    """Infer overlay provider label from a validated mesh endpoint URL."""
    try:
        host = urlsplit(str(url or "")).hostname or ""
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.version == 4:
            if ip_obj in ipaddress.ip_network("10.126.126.0/24"):
                return "easytier"
            if ip_obj in ipaddress.ip_network("100.64.0.0/10"):
                return "tailscale"
        elif ip_obj.version == 6 and ip_obj in ipaddress.ip_network("fd7a:115c:a1e0::/48"):
            return "tailscale"
    except Exception:
        pass
    return "overlay"


def validate_edge_hub_url(
    raw_url: str,
    *,
    allow_insecure_hub_http: bool = False,
    trusted_cidrs: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network] | None = None,
) -> str:
    """
    Validate Hub URL used by Edge Node (`gembridge node join` / `gembridge node up`).
    Requires `https://` by default; `http://` is accepted ONLY when `allow_insecure_hub_http=True`
    AND the target host is loopback (`127.0.0.1` / `::1` / `localhost`) or a literal IP inside
    `trusted_cidrs`.
    """
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise NodeValidationError("hub_url must not be empty", status_code=400)
    s = raw_url.strip().rstrip("/")
    parts = urlsplit(s)
    scheme = parts.scheme.lower()
    if scheme not in ("https", "http"):
        raise NodeValidationError("hub_url must use https:// (or http:// with --allow-insecure-hub-http on loopback/overlay)", status_code=400)
    if not parts.hostname:
        raise NodeValidationError("hub_url missing hostname", status_code=400)
    if parts.username is not None or parts.password is not None:
        raise NodeValidationError("hub_url must not contain embedded credentials", status_code=400)
    if parts.query or parts.fragment:
        raise NodeValidationError("hub_url must not contain query or fragment", status_code=400)

    if scheme == "http":
        if not allow_insecure_hub_http:
            raise NodeValidationError(
                "Refusing insecure http:// hub_url without --allow-insecure-hub-http",
                status_code=400,
            )
        host = parts.hostname.lower()
        if host != "localhost":
            try:
                ip_obj = ipaddress.ip_address(host)
            except ValueError as exc:
                raise NodeValidationError(
                    "--allow-insecure-hub-http is only permitted for loopback or trusted overlay IPs",
                    status_code=400,
                ) from exc
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
                raise NodeValidationError("IPv4-mapped IPv6 is not permitted for hub_url", status_code=400)
            if not ip_obj.is_loopback:
                nets = parse_trusted_mesh_cidrs(None) if trusted_cidrs is None else tuple(trusted_cidrs)
                if not any(ip_obj.version == net.version and ip_obj in net for net in nets):
                    raise NodeValidationError(
                        "--allow-insecure-hub-http target IP must be loopback or within GEMBRIDGE_TRUSTED_MESH_CIDRS",
                        status_code=400,
                    )
    return s
