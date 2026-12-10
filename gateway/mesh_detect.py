#!/usr/bin/env python3
"""
Pure-stdlib Overlay-Only Mesh Interface Discovery for GemBridge Edge Nodes.

Discovers private encrypted overlay IPs (EasyTier, Tailscale Tailnet, WireGuard)
within a strict <= 2.5s concurrent budget while NEVER exposing physical Wi-Fi/LAN NICs
or virtual container/host-only bridges by default.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Sequence

# Priority order: easytier (1) > tailscale (2) > wireguard (3) > generic overlay (4) > explicit (0)
PROVIDER_PRIORITY: dict[str, int] = {
    "explicit": 0,
    "easytier": 1,
    "tailscale": 2,
    "wireguard": 3,
    "overlay": 4,
}

TAILSCALE_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_ULA_NET = ipaddress.ip_network("fd7a:115c:a1e0::/48")
EASYTIER_DEFAULT_NET = ipaddress.ip_network("10.126.126.0/24")

DEFAULT_TOTAL_BUDGET_SEC = 2.5
DEFAULT_CMD_TIMEOUT_SEC = 1.8

# Explicitly excluded physical & virtual non-overlay interface prefixes/substrings.
_EXCLUDED_IFACE_PREFIXES = (
    "lo",
    "en",
    "eth",
    "wlan",
    "wlp",
    "wlx",
    "enp",
    "ens",
    "eno",
    "docker",
    "veth",
    "br-",
    "virbr",
    "cni",
    "flannel",
    "cali",
    "kube",
    "vbox",
    "vmnet",
    "awdl",
    "llw",
    "anpi",
    "ap1",
    "bridge",
    "gif",
    "stf",
    "pdp_ip",
)
_EXCLUDED_IFACE_SUBSTRINGS = (
    "wi-fi",
    "wifi",
    "wireless",
    "ethernet",
    "virtualbox",
    "vmware",
    "hyper-v",
    "vethernet",
    "wsl",
    "docker",
    "loopback",
    "bluetooth",
    "teredo",
    "isatap",
    "本地连接",
    "无线局域网",
    "以太网",
)

# Strictly allowed encrypted overlay/tunnel interface prefixes & keywords.
_OVERLAY_IFACE_RE = re.compile(r"^(?:utun\d*|wg\d*|tailscale\d*|et(?:_[a-z0-9_]+|\d*)|easytier[a-z0-9_-]*)$", re.IGNORECASE)
_IPV4_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")


@dataclass(frozen=True)
class MeshCandidate:
    ip: str
    provider: str  # "easytier" | "tailscale" | "wireguard" | "overlay" | "explicit"
    iface: str = ""
    priority: int = 4

    def endpoint_url(self, port: int, scheme: str = "http") -> str:
        ip_obj = ipaddress.ip_address(self.ip)
        host = f"[{self.ip}]" if ip_obj.version == 6 else self.ip
        return f"{scheme}://{host}:{int(port)}"


def is_allowed_overlay_ip(raw_ip: str) -> bool:
    """
    Validate that an IP is suitable for private overlay direct mesh:
    - Literal IPv4 or IPv6
    - Rejects 0.0.0.0, ::, loopback, link-local (169.254.0.0/16, fe80::/10),
      multicast, IPv4-mapped IPv6, reserved, and public routable IPs.
    - Accepts RFC1918 private, CGNAT 100.64.0.0/10 (Tailscale), and ULA fc00::/7.
    """
    try:
        ip_obj = ipaddress.ip_address(str(raw_ip or "").strip())
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return False
    if (
        ip_obj.is_unspecified
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
    ):
        return False
    if ip_obj.version == 4:
        return ip_obj.is_private or (ip_obj in TAILSCALE_CGNAT_NET)
    # IPv6: allow ULA (fc00::/7, includes Tailscale fd7a:115c:a1e0::/48)
    return ip_obj.is_private


def classify_overlay_interface(iface_name: str, ip_str: str = "") -> str | None:
    """
    Determine whether an interface name belongs to an allowed encrypted overlay NIC.
    Returns provider name ('easytier' | 'tailscale' | 'wireguard' | 'overlay') or None if excluded.
    """
    raw = str(iface_name or "").strip()
    if not raw:
        return None
    low = raw.lower()

    # Check explicit overlay names FIRST for Windows adapters like "Unknown adapter EasyTier",
    # "未知适配器 et_10_dwfd", or "Ethernet adapter Tailscale" that contain generic OS prefixes!
    if "easytier" in low or re.search(r"(?:^|[\s:])et(?:_[a-z0-9_]+|\d+)$", low):
        return "easytier"
    if "tailscale" in low:
        return "tailscale"
    if "wireguard" in low or re.search(r"(?:^|[\s:])wg\d+$", low):
        return "wireguard"

    # Reject physical & container/VM adapters strictly.
    for sub in _EXCLUDED_IFACE_SUBSTRINGS:
        if sub in low:
            return None
    for pref in _EXCLUDED_IFACE_PREFIXES:
        if low == pref or (low.startswith(pref) and (len(low) == len(pref) or low[len(pref)].isdigit() or low[len(pref)] in ("-", "_"))):
            return None

    if _OVERLAY_IFACE_RE.fullmatch(low):
        # utun* on macOS can back Tailscale, EasyTier, or WireGuard; infer provider from IP range.
        if ip_str:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                if ip_obj.version == 4 and ip_obj in EASYTIER_DEFAULT_NET:
                    return "easytier"
                if (ip_obj.version == 4 and ip_obj in TAILSCALE_CGNAT_NET) or (
                    ip_obj.version == 6 and ip_obj in TAILSCALE_ULA_NET
                ):
                    return "tailscale"
            except ValueError:
                pass
        return "wireguard" if low.startswith("wg") else "overlay"

    return None


def _run_probe_cmd(args: Sequence[str], *, timeout_sec: float) -> tuple[int, bytes]:
    try:
        proc = subprocess.run(
            list(args),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=max(0.2, float(timeout_sec)),
            check=False,
        )
        return int(proc.returncode), proc.stdout or b""
    except (OSError, subprocess.TimeoutExpired):
        return -1, b""


# ---------------------------------------------------------------------------
# Pure Parsers (Cross-Platform & Unit-Testable Without OS Binaries)
# ---------------------------------------------------------------------------

def parse_windows_ipconfig(raw_output: bytes | str) -> list[tuple[str, str]]:
    """
    Locale-agnostic parser for Windows `ipconfig` output (handles GBK/CP936 Chinese Windows
    and English Windows via `errors='replace'` and language-agnostic section + IPv4 regex).
    Returns list of `(adapter_name, ipv4_str)`.
    """
    if isinstance(raw_output, bytes):
        # Decode safely without raising UnicodeDecodeError on GBK/CP936/UTF-8.
        try:
            text = raw_output.decode("utf-8")
        except UnicodeDecodeError:
            text = raw_output.decode("gbk", errors="replace")
    else:
        text = str(raw_output)

    results: list[tuple[str, str]] = []
    current_adapter = ""
    for line in text.splitlines():
        if not line.strip():
            continue
        # Adapter header lines start at column 0 and end with ':' (ASCII or full-width '：')
        if not line[0].isspace() and line.rstrip().endswith((":", "：")):
            current_adapter = line.rstrip().rstrip(":：").strip()
            continue
        if not current_adapter:
            continue
        # Skip subnet mask / default gateway lines by checking line label hints or filtering netmasks.
        low_line = line.lower()
        if any(skip in low_line for skip in ("mask", "掩码", "gateway", "网关", "dns", "dhcp")):
            continue
        if "ipv4" in low_line or "ip address" in low_line or "ip 地址" in low_line or "ip地址" in low_line:
            m = _IPV4_RE.search(line)
            if m:
                ip_cand = m.group(1)
                if is_allowed_overlay_ip(ip_cand):
                    results.append((current_adapter, ip_cand))
    return results


def parse_posix_ifconfig(text: str) -> list[tuple[str, str]]:
    """Parse macOS/BSD/Linux `ifconfig` output into `(iface_name, ip_str)` pairs."""
    results: list[tuple[str, str]] = []
    cur_iface = ""
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            head = line.split(":", 1)[0].split()[0].strip()
            cur_iface = head
            continue
        if not cur_iface:
            continue
        stripped = line.strip()
        if stripped.startswith("inet "):
            parts = stripped.split()
            if len(parts) >= 2:
                ip_cand = parts[1].split("/", 1)[0].replace("addr:", "")
                if is_allowed_overlay_ip(ip_cand):
                    results.append((cur_iface, ip_cand))
        elif stripped.startswith("inet6 "):
            parts = stripped.split()
            if len(parts) >= 2:
                ip_cand = parts[1].split("%", 1)[0].split("/", 1)[0]
                if is_allowed_overlay_ip(ip_cand):
                    results.append((cur_iface, ip_cand))
    return results


def parse_linux_ip_addr(text: str) -> list[tuple[str, str]]:
    """Parse `ip -o addr show` output into `(iface_name, ip_str)` pairs."""
    results: list[tuple[str, str]] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        iface = parts[1].rstrip(":")
        fam = parts[2]
        if fam not in ("inet", "inet6"):
            continue
        ip_cand = parts[3].split("/", 1)[0].split("%", 1)[0]
        if is_allowed_overlay_ip(ip_cand):
            results.append((iface, ip_cand))
    return results


def parse_easytier_cli_output(text: str) -> list[str]:
    """Parse `easytier-cli -o json node` or plain `easytier-cli node` output for virtual IPs."""
    ips: list[str] = []
    s = (text or "").strip()
    if not s:
        return ips
    try:
        data = json.loads(s)

        def _walk(obj: Any) -> None:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    kl = str(k).lower()
                    if any(tok in kl for tok in ("ipv4", "virtual_ip", "ip")) and isinstance(v, str):
                        cand = v.split("/", 1)[0].strip()
                        if is_allowed_overlay_ip(cand) and cand not in ips:
                            ips.append(cand)
                    else:
                        _walk(v)
            elif isinstance(obj, list):
                for item in obj:
                    _walk(item)

        _walk(data)
        if ips:
            return ips
    except Exception:
        pass

    for line in s.splitlines():
        low = line.lower()
        if any(tok in low for tok in ("virtual", "ipv4", "ip")):
            for m in _IPV4_RE.finditer(line):
                cand = m.group(1)
                if is_allowed_overlay_ip(cand) and cand not in ips:
                    ips.append(cand)
    return ips


# ---------------------------------------------------------------------------
# Concurrent Probes (shutil.which pre-check + <= 2.5s hard budget)
# ---------------------------------------------------------------------------

def _probe_easytier(*, easytier_cli: str = "", timeout_sec: float = DEFAULT_CMD_TIMEOUT_SEC) -> list[MeshCandidate]:
    bin_path = (
        str(easytier_cli or "").strip()
        or os.environ.get("GEMBRIDGE_EASYTIER_CLI", "").strip()
        or shutil.which("easytier-cli")
    )
    if not bin_path or not (os.path.isfile(bin_path) or shutil.which(bin_path)):
        return []
    rc, raw = _run_probe_cmd([bin_path, "-o", "json", "node"], timeout_sec=timeout_sec)
    if rc != 0 or not raw:
        rc, raw = _run_probe_cmd([bin_path, "node"], timeout_sec=timeout_sec)
    if rc != 0 or not raw:
        return []
    ips = parse_easytier_cli_output(raw.decode("utf-8", errors="replace"))
    return [
        MeshCandidate(ip=ip, provider="easytier", iface="easytier-cli", priority=PROVIDER_PRIORITY["easytier"])
        for ip in ips
    ]


def _probe_tailscale(*, timeout_sec: float = DEFAULT_CMD_TIMEOUT_SEC) -> list[MeshCandidate]:
    bin_path = shutil.which("tailscale")
    if not bin_path:
        return []
    rc, raw = _run_probe_cmd([bin_path, "ip", "-4"], timeout_sec=timeout_sec)
    if rc != 0 or not raw:
        return []
    out: list[MeshCandidate] = []
    for line in raw.decode("utf-8", errors="replace").splitlines():
        cand = line.strip()
        if not cand:
            continue
        try:
            ip_obj = ipaddress.ip_address(cand)
        except ValueError:
            continue
        if ip_obj.version == 4 and ip_obj in TAILSCALE_CGNAT_NET and is_allowed_overlay_ip(cand):
            out.append(
                MeshCandidate(
                    ip=str(ip_obj),
                    provider="tailscale",
                    iface="tailscale",
                    priority=PROVIDER_PRIORITY["tailscale"],
                )
            )
    return out


def _probe_os_interfaces(
    *,
    explicit_iface: str = "",
    timeout_sec: float = DEFAULT_CMD_TIMEOUT_SEC,
) -> list[MeshCandidate]:
    pairs: list[tuple[str, str]] = []
    if os.name == "nt":
        ipcfg = shutil.which("ipconfig")
        if ipcfg:
            rc, raw = _run_probe_cmd([ipcfg], timeout_sec=timeout_sec)
            if rc == 0 and raw:
                pairs = parse_windows_ipconfig(raw)
    elif sys.platform.startswith("linux"):
        ip_bin = shutil.which("ip")
        if ip_bin:
            rc, raw = _run_probe_cmd([ip_bin, "-o", "addr", "show"], timeout_sec=timeout_sec)
            if rc == 0 and raw:
                pairs = parse_linux_ip_addr(raw.decode("utf-8", errors="replace"))
        if not pairs:
            ifcfg = shutil.which("ifconfig")
            if ifcfg:
                rc, raw = _run_probe_cmd([ifcfg], timeout_sec=timeout_sec)
                if rc == 0 and raw:
                    pairs = parse_posix_ifconfig(raw.decode("utf-8", errors="replace"))
    else:
        ifcfg = shutil.which("ifconfig")
        if ifcfg:
            rc, raw = _run_probe_cmd([ifcfg], timeout_sec=timeout_sec)
            if rc == 0 and raw:
                pairs = parse_posix_ifconfig(raw.decode("utf-8", errors="replace"))

    out: list[MeshCandidate] = []
    exp_low = str(explicit_iface or "").strip().lower()
    for iface, ip_str in pairs:
        if not is_allowed_overlay_ip(ip_str):
            continue
        if exp_low:
            if iface.strip().lower() == exp_low:
                out.append(
                    MeshCandidate(
                        ip=ip_str,
                        provider="explicit",
                        iface=iface,
                        priority=PROVIDER_PRIORITY["explicit"],
                    )
                )
            continue
        provider = classify_overlay_interface(iface, ip_str)
        if provider is None:
            continue
        out.append(
            MeshCandidate(
                ip=ip_str,
                provider=provider,
                iface=iface,
                priority=PROVIDER_PRIORITY.get(provider, 4),
            )
        )
    return out


def detect_mesh_candidates(
    mode: str = "auto",
    *,
    explicit_iface: str = "",
    easytier_cli: str = "",
    total_budget_sec: float = DEFAULT_TOTAL_BUDGET_SEC,
) -> list[MeshCandidate]:
    """
    Discover candidate encrypted overlay IPs sorted by priority:
    `easytier > tailscale > wireguard > overlay`.

    Supported `mode` values:
    - `"off"` / `"none"`: returns `[]` immediately.
    - `"auto"`: runs EasyTier, Tailscale, and OS overlay-interface probes concurrently within `<= 2.5s`.
    - `"easytier"` / `"tailscale"` / `"wireguard"`: filters to that provider.
    - Literal IPv4/IPv6 string: validates private/overlay IP and returns it directly.
    - Interface name (or `explicit_iface` set): resolves that specific interface.
    """
    m = str(mode or "auto").strip()
    m_low = m.lower()
    if m_low in ("off", "none", "false", "0"):
        return []

    # Direct literal IP specification (e.g. --mesh 10.126.126.2)
    try:
        ip_obj = ipaddress.ip_address(m)
    except ValueError:
        ip_obj = None
    if ip_obj is not None:
        if not is_allowed_overlay_ip(str(ip_obj)):
            raise ValueError(f"Refusing disallowed mesh bind IP: {m!r}")
        return [MeshCandidate(ip=str(ip_obj), provider="explicit", iface="explicit", priority=0)]

    # Explicit interface specified via mode or explicit_iface
    target_iface = explicit_iface.strip()
    if not target_iface and m_low not in ("auto", "easytier", "tailscale", "wireguard"):
        target_iface = m

    budget = max(0.3, min(DEFAULT_TOTAL_BUDGET_SEC, float(total_budget_sec)))
    deadline = time.monotonic() + budget
    per_cmd_timeout = min(DEFAULT_CMD_TIMEOUT_SEC, budget)

    tasks: list[tuple[str, Any]] = []
    if target_iface:
        tasks.append(("os", lambda: _probe_os_interfaces(explicit_iface=target_iface, timeout_sec=per_cmd_timeout)))
    else:
        if m_low in ("auto", "easytier"):
            tasks.append(("easytier", lambda: _probe_easytier(easytier_cli=easytier_cli, timeout_sec=per_cmd_timeout)))
        if m_low in ("auto", "tailscale"):
            tasks.append(("tailscale", lambda: _probe_tailscale(timeout_sec=per_cmd_timeout)))
        tasks.append(("os", lambda: _probe_os_interfaces(explicit_iface="", timeout_sec=per_cmd_timeout)))

    collected: list[MeshCandidate] = []
    pool = ThreadPoolExecutor(max_workers=len(tasks))
    try:
        futs = [pool.submit(fn) for _, fn in tasks]
        remaining = max(0.05, deadline - time.monotonic())
        try:
            for fut in as_completed(futs, timeout=remaining):
                try:
                    res = fut.result(timeout=0.01)
                    if res:
                        collected.extend(res)
                except Exception:
                    continue
        except TimeoutError:
            pass
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    # Filter by requested provider if not auto/explicit
    if not target_iface and m_low in ("easytier", "tailscale", "wireguard"):
        collected = [c for c in collected if c.provider == m_low]

    # Deduplicate by IP keeping the highest priority (lowest priority number)
    best_by_ip: dict[str, MeshCandidate] = {}
    for c in collected:
        prev = best_by_ip.get(c.ip)
        if prev is None or c.priority < prev.priority:
            best_by_ip[c.ip] = c

    ordered = sorted(best_by_ip.values(), key=lambda c: (c.priority, c.ip))
    return ordered
