#!/usr/bin/env python3
"""Session-deduplicated hierarchical memory & path-scoped rule loader for file reads."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
import functools
import hashlib
import os
from pathlib import Path
import re
import stat
from typing import TYPE_CHECKING, Any

from . import config as cfg
from .exec_policy import _decode_bytes
from .project_identity import _has_link_between, resolve_project_root_and_scope
from .security import _format_display_rel, _is_link_or_junction, _is_sensitive_path

if TYPE_CHECKING:
    from starlette.requests import Request
    from .context import GatewayContext


MEMORY_FILE_PRECEDENCE: tuple[str, ...] = ("AGENTS.md", "CLAUDE.md", "GEMINI.md")
GLOBAL_MEMORY_CANDIDATES: tuple[tuple[str, str], ...] = (
    (".agents", "AGENTS.md"),
    (".codex", "AGENTS.md"),
    (".claude", "CLAUDE.md"),
    (".gemini", "GEMINI.md"),
)
VENDORED_SKIP_DIRS: frozenset[str] = frozenset(
    {
        "node_modules",
        "vendor",
        "third_party",
        ".venv",
        "venv",
        "site-packages",
        "dist",
        "build",
        "target",
    }
)
MAX_TRACKED_SESSIONS = 256
MAX_RULES_PER_SESSION = 512
MAX_INDEXED_PROJECTS = 64
MAX_INDEXED_RULES_PER_PROJECT = 128
_FRONTMATTER_SCAN_BYTES = 4096


@dataclass(frozen=True)
class IndexedRule:
    path: Path
    canon_key: str
    rel_to_project: str
    disp_path: str
    source: str
    globs: tuple[str, ...]
    unconditional: bool


def redact_and_hash_rule_text(ctx: GatewayContext, raw_bytes: bytes) -> tuple[str, str]:
    """Decode, strip PEM blocks, redact secrets, strip edges, and compute 16-hex ETag."""
    decoded_lines: list[str] = []
    in_pem = False
    for ln in _decode_bytes(raw_bytes).replace("\r\n", "\n").split("\n"):
        has_begin = ("-----BEGIN " in ln) and bool(cfg.PEM_BEGIN_RE.search(ln))
        has_end = ("-----END " in ln) and bool(cfg.PEM_END_RE.search(ln))
        if has_begin:
            in_pem = True
        if in_pem or has_begin or has_end:
            decoded_lines.append("[REDACTED_SECRET]")
        else:
            decoded_lines.append(ln)
        if has_end:
            in_pem = False
    redacted = ctx.redact("\n".join(decoded_lines)).strip()
    etag = hashlib.sha256(redacted.encode("utf-8")).hexdigest()[:16]
    return redacted, etag


def _trim_safe(text: str, max_bytes: int) -> str:
    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    cut = raw[:max_bytes].decode("utf-8", errors="ignore")
    marker = "[REDACTED_SECRET]"
    idx = cut.rfind("[REDACTED")
    if idx != -1 and idx + len(marker) > len(cut) and text[idx : idx + len(marker)] == marker:
        cut = cut[:idx]
    return cut


def _safe_read_regular_file(path: Path, max_bytes: int) -> tuple[bytes, bool] | None:
    """Open with O_NOFOLLOW, reject non-regular/hardlinked/binary files, read up to max_bytes."""
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(str(path), open_flags)
    except OSError:
        return None
    try:
        fh = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    try:
        with fh:
            fst = os.fstat(fh.fileno())
            if not stat.S_ISREG(fst.st_mode) or fst.st_nlink > 1:
                return None
            raw = fh.read(max_bytes + 1)
    except OSError:
        return None
    if b"\x00" in raw[:4096]:
        return None
    truncated = len(raw) > max_bytes
    return (raw[:max_bytes] if truncated else raw), truncated


def _strip_quotes(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        return s[1:-1]
    return s


def parse_rule_frontmatter(text: str) -> dict[str, Any]:
    """Minimal zero-dependency YAML frontmatter parser (first 4 KiB only)."""
    head = text[:_FRONTMATTER_SCAN_BYTES].lstrip("\ufeff").replace("\r\n", "\n")
    if not head.startswith("---\n"):
        return {}
    m_end = re.search(r"\n---[ \t]*(?:\n|$)", head[3:])
    if not m_end:
        return {}
    block = head[4 : 3 + m_end.start()]
    out: dict[str, Any] = {}
    cur_list_key: str | None = None
    for raw_ln in block.split("\n"):
        ln = raw_ln.rstrip()
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if cur_list_key and (ln.startswith("  ") or ln.startswith("\t") or stripped.startswith("- ")):
            if stripped.startswith("- "):
                val = _strip_quotes(stripped[2:].strip())
                if val:
                    out.setdefault(cur_list_key, []).append(val)
                continue
        cur_list_key = None
        if ":" not in ln:
            continue
        k_raw, v_raw = ln.split(":", 1)
        key = k_raw.strip()
        if not key or " " in key:
            continue
        val_s = v_raw.strip()
        if not val_s:
            out[key] = []
            cur_list_key = key
        elif val_s.startswith("[") and val_s.endswith("]"):
            inner = val_s[1:-1].strip()
            items = [_strip_quotes(p) for p in _split_csv_globs(inner) if _strip_quotes(p)] if inner else []
            out[key] = items
        elif val_s.lower() == "true":
            out[key] = True
        elif val_s.lower() == "false":
            out[key] = False
        else:
            out[key] = _strip_quotes(val_s)
    return out


def _split_csv_globs(s: str) -> list[str]:
    """Split comma-separated globs while respecting {...} brace groups and quotes."""
    parts: list[str] = []
    buf: list[str] = []
    brace_depth = 0
    quote_char: str | None = None
    escaped = False
    for ch in s:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and quote_char is not None:
            buf.append(ch)
            escaped = True
            continue
        if ch in ("'", '"'):
            if quote_char is None:
                quote_char = ch
            elif quote_char == ch:
                quote_char = None
            buf.append(ch)
            continue
        if quote_char is None:
            if ch == "{":
                brace_depth += 1
            elif ch == "}" and brace_depth > 0:
                brace_depth -= 1
            elif ch == "," and brace_depth == 0:
                item = "".join(buf).strip()
                if item:
                    parts.append(item)
                buf.clear()
                continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _expand_braces(pattern: str) -> list[str]:
    m = re.search(r"\{([^{}]+)\}", pattern)
    if not m:
        return [pattern]
    prefix = pattern[: m.start()]
    suffix = pattern[m.end() :]
    out: list[str] = []
    for opt in m.group(1).split(","):
        for sub in _expand_braces(prefix + opt.strip() + suffix):
            out.append(sub)
            if len(out) >= 32:
                return out
    return out


@functools.lru_cache(maxsize=512)
def _glob_to_regex(pat: str) -> re.Pattern[str]:
    p = pat.strip().replace("\\", "/")
    if p.startswith("./"):
        p = p[2:]
    p = p.lstrip("/")
    p = re.sub(r"(?:\*\*/)+", "**/", p)
    if p.count("**") > 8:
        # Cap excessive '**' segments to prevent catastrophic backtracking on untrusted rules.
        parts_split = p.split("**")
        p = "**".join(parts_split[:9]) + "".join(parts_split[9:]).replace("*", "")
    i = 0
    n = len(p)
    parts: list[str] = ["^"]
    while i < n:
        ch = p[i]
        if ch == "*":
            if i + 1 < n and p[i + 1] == "*":
                if i + 2 < n and p[i + 2] == "/":
                    parts.append("(?:.*/)?")
                    i += 3
                else:
                    parts.append(".*")
                    i += 2
            else:
                parts.append("[^/]*")
                i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    flags = re.IGNORECASE if os.name == "nt" else 0
    return re.compile("".join(parts), flags)


def match_rule_globs(rel_posix: str, patterns: Sequence[str]) -> bool:
    """Match a project-relative POSIX path against glob patterns (supports **, {a,b}, !negation)."""
    norm = rel_posix.replace("\\", "/").lstrip("/")
    if norm.startswith("./"):
        norm = norm[2:]
    pos_pats: list[str] = []
    neg_pats: list[str] = []
    for raw in patterns:
        p = str(raw or "").strip()
        if not p:
            continue
        if p.startswith("!"):
            neg_pats.extend(_expand_braces(p[1:]))
        else:
            pos_pats.extend(_expand_braces(p))
    if not pos_pats:
        return False
    matched = any(_glob_to_regex(p).match(norm) for p in pos_pats)
    if not matched:
        return False
    if neg_pats and any(_glob_to_regex(p).match(norm) for p in neg_pats):
        return False
    return True


def _normalize_glob_list(raw: Any, *, split_commas: bool = False) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, list):
        out = [str(x).strip() for x in raw if str(x).strip()]
        return tuple(out)
    s = str(raw).strip()
    if not s:
        return ()
    if split_commas:
        return tuple(_split_csv_globs(s))
    return (s,)


def _index_project_rules(
    ctx: GatewayContext,
    project_root: Path,
    base_root: Path,
) -> list[IndexedRule]:
    """Return mtime-cached path-scoped rules for `project_root`."""
    rule_specs: tuple[tuple[Path, str, tuple[str, ...]], ...] = (
        (project_root / ".claude" / "rules", "claude_rules", (".md",)),
        (project_root / ".gemini" / "rules", "gemini_rules", (".md",)),
        (project_root / ".cursor" / "rules", "cursor_rules", (".mdc", ".md")),
        (project_root / ".github" / "instructions", "github_instructions", (".instructions.md",)),
    )
    fp_items: list[tuple[str, int]] = []
    existing_specs: list[tuple[Path, str, tuple[str, ...]]] = []
    for rdir, src, exts in rule_specs:
        try:
            if not os.path.lexists(rdir) or _is_link_or_junction(rdir) or _has_link_between(base_root, rdir):
                continue
            st = os.stat(rdir, follow_symlinks=False)
            if not stat.S_ISDIR(st.st_mode):
                continue
            fp_items.append((str(rdir), st.st_mtime_ns))
            existing_specs.append((rdir, src, exts))
        except OSError:
            continue

    if not existing_specs:
        return []

    cache_key = (
        cfg._canonical_key(base_root),
        cfg._canonical_key(project_root),
        tuple(sorted((k, cfg._canonical_key(v)) for k, v in ctx.runtime.get_extra_roots().items())),
    )
    fp = tuple(fp_items)
    with ctx.rules_cache_lock:
        hit = ctx.rules_index_cache.get(cache_key)
    if hit is not None and hit[0] == fp:
        dir_fps, cached_rules = hit[1]
        stale = False
        for d_path_str, d_mtime in dir_fps:
            try:
                dst = os.stat(d_path_str, follow_symlinks=False)
                if dst.st_mtime_ns != d_mtime:
                    stale = True
                    break
            except OSError:
                stale = True
                break
        if not stale:
            for r in cached_rules:
                try:
                    rst = os.stat(r.path, follow_symlinks=False)
                    if (rst.st_mtime_ns, rst.st_size) != getattr(r, "_stat_fp", None):
                        stale = True
                        break
                except OSError:
                    stale = True
                    break
        if not stale:
            with ctx.rules_cache_lock:
                if cache_key in ctx.rules_index_cache:
                    ctx.rules_index_cache.move_to_end(cache_key)
            return list(cached_rules)

    indexed: list[IndexedRule] = []
    dir_fps_collected: list[tuple[str, int]] = []
    jail = base_root.resolve(strict=False)
    for rdir, src, exts in existing_specs:
        stack: list[Path] = [rdir]
        while stack and len(indexed) < MAX_INDEXED_RULES_PER_PROJECT:
            cur_d = stack.pop()
            try:
                dst_cur = os.stat(cur_d, follow_symlinks=False)
                dir_fps_collected.append((str(cur_d), dst_cur.st_mtime_ns))
                with os.scandir(cur_d) as it:
                    entries = sorted(it, key=lambda e: e.name.lower())
            except OSError:
                continue
            for ent in entries:
                if len(indexed) >= MAX_INDEXED_RULES_PER_PROJECT:
                    break
                try:
                    if ent.is_symlink():
                        continue
                    cp = Path(ent.path)
                    if _is_link_or_junction(cp):
                        continue
                    if ent.is_dir(follow_symlinks=False):
                        if src in ("claude_rules", "gemini_rules"):
                            stack.append(cp)
                        continue
                    if not ent.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                name_low = ent.name.lower()
                if not any(name_low.endswith(ext) for ext in exts):
                    continue
                try:
                    rel_jail = cp.resolve(strict=False).relative_to(jail).as_posix()
                    rel_proj = cp.resolve(strict=False).relative_to(project_root.resolve(strict=False)).as_posix()
                except ValueError:
                    continue
                if _is_sensitive_path(ctx, cp, rel_jail, base_root=jail):
                    continue
                res = _safe_read_regular_file(cp, _FRONTMATTER_SCAN_BYTES)
                if res is None:
                    continue
                fm = parse_rule_frontmatter(_decode_bytes(res[0]))
                globs: tuple[str, ...] = ()
                unconditional = False
                if src == "claude_rules":
                    globs = _normalize_glob_list(fm.get("paths"))
                    unconditional = "paths" not in fm or not globs
                elif src == "gemini_rules":
                    raw_g = fm.get("paths") if "paths" in fm else fm.get("globs")
                    globs = _normalize_glob_list(raw_g)
                    unconditional = ("paths" not in fm and "globs" not in fm) or not globs
                elif src == "cursor_rules":
                    always_apply = fm.get("alwaysApply") is True
                    globs = _normalize_glob_list(fm.get("globs"), split_commas=True)
                    if always_apply:
                        unconditional = True
                    elif not globs:
                        continue  # agent-requested-only rule -> skip
                elif src == "github_instructions":
                    globs = _normalize_glob_list(fm.get("applyTo"), split_commas=True)
                    if not globs:
                        continue
                    unconditional = any(g in ("**", "**/*") for g in globs) and not any(g.startswith("!") for g in globs)
                rule_obj = IndexedRule(
                    path=cp,
                    canon_key=cfg._canonical_key(cp),
                    rel_to_project=rel_proj,
                    disp_path=_format_display_rel(ctx, cp),
                    source=src,
                    globs=globs,
                    unconditional=unconditional,
                )
                try:
                    rst_cur = os.stat(cp, follow_symlinks=False)
                    object.__setattr__(rule_obj, "_stat_fp", (rst_cur.st_mtime_ns, rst_cur.st_size))
                except OSError:
                    pass
                indexed.append(rule_obj)

    src_priority = {"claude_rules": 0, "gemini_rules": 1, "cursor_rules": 2, "github_instructions": 3}
    indexed.sort(key=lambda r: (src_priority.get(r.source, 99), r.rel_to_project.lower()))

    with ctx.rules_cache_lock:
        ctx.rules_index_cache[cache_key] = (fp, (tuple(dir_fps_collected), list(indexed)))
        ctx.rules_index_cache.move_to_end(cache_key)
        while len(ctx.rules_index_cache) > MAX_INDEXED_PROJECTS:
            ctx.rules_index_cache.popitem(last=False)
    return indexed


def should_auto_load_rules(
    ctx: GatewayContext,
    request: Request,
    include_rules: bool | None = None,
) -> bool:
    """Evaluate whether memory/rule files should be loaded for this request."""
    if include_rules is False:
        return False
    if include_rules is True:
        return True
    sid = (request.headers.get("mcp-session-id") or "").strip()
    if not sid:
        return False
    mode = ctx.runtime.get_auto_load_rules()
    if mode == "off":
        return False
    if mode == "on":
        return True
    state = getattr(request, "state", None)
    return bool(getattr(state, "is_web_ai_client", False)) if state is not None else False


def mark_session_rule_loaded(
    ctx: GatewayContext,
    session_id: str,
    canon_key: str,
    etag: str,
    *,
    is_global: bool = False,
) -> None:
    """Record a delivered rule's ETag in the bounded per-session LRU cache."""
    sid = (session_id or "").strip()
    if not sid or not canon_key or not etag:
        return
    with ctx.rules_cache_lock:
        entry = ctx.rules_session_cache.get(sid)
        if entry is None:
            entry = {"files": {}, "global_key": "", "global_etag": ""}
            ctx.rules_session_cache[sid] = entry
        ctx.rules_session_cache.move_to_end(sid)
        files_map: dict[str, str] = entry["files"]
        files_map[canon_key] = etag
        if len(files_map) > MAX_RULES_PER_SESSION:
            oldest = next(iter(files_map))
            files_map.pop(oldest, None)
        if is_global:
            entry["global_key"] = canon_key
            entry["global_etag"] = etag
        while len(ctx.rules_session_cache) > MAX_TRACKED_SESSIONS:
            ctx.rules_session_cache.popitem(last=False)


def _find_global_memory_candidate(ctx: GatewayContext) -> tuple[Path, str, str] | None:
    """Find first jail-reachable global memory file in precedence order."""
    try:
        home = Path.home().resolve(strict=False)
    except (RuntimeError, OSError):
        return None
    ws_root = ctx.get_workspace_root().resolve(strict=False)
    extra_roots = {k: v.resolve(strict=False) for k, v in ctx.runtime.get_extra_roots().items()}
    allow_broad = ctx.runtime.is_allow_broad_roots()

    for dot_dir, fname in GLOBAL_MEMORY_CANDIDATES:
        cand = home / dot_dir / fname
        try:
            if not os.path.lexists(cand) or _is_link_or_junction(cand):
                continue
            resolved = cand.resolve(strict=False)
            matched_base: Path | None = None
            if allow_broad and resolved.is_relative_to(ws_root) and not _has_link_between(ws_root, cand):
                matched_base = ws_root
            else:
                for eroot in extra_roots.values():
                    if resolved.is_relative_to(eroot) and not _has_link_between(eroot, cand):
                        matched_base = eroot
                        break
            if matched_base is None:
                continue
            rel_jail = resolved.relative_to(matched_base).as_posix()
            if _is_sensitive_path(ctx, resolved, rel_jail, base_root=matched_base):
                continue
            st = os.stat(resolved, follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                continue
            return resolved, cfg._canonical_key(resolved), _format_display_rel(ctx, resolved)
        except OSError:
            continue
    return None


def _pick_dir_memory_file(ctx: GatewayContext, dir_path: Path, base_root: Path) -> Path | None:
    """Pick exclusive winner (AGENTS.md > CLAUDE.md > GEMINI.md) in `dir_path`."""
    jail = base_root.resolve(strict=False)
    try:
        with os.scandir(dir_path) as it:
            by_low: dict[str, os.DirEntry[str]] = {}
            for ent in it:
                low = ent.name.lower()
                if low in ("agents.md", "claude.md", "gemini.md"):
                    by_low[low] = ent
    except OSError:
        return None
    for name in MEMORY_FILE_PRECEDENCE:
        ent = by_low.get(name.lower())
        if ent is None:
            continue
        try:
            if ent.is_symlink() or not ent.is_file(follow_symlinks=False):
                continue
            cp = Path(ent.path)
            if _is_link_or_junction(cp):
                continue
            st = os.stat(cp, follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                continue
            rel_jail = cp.resolve(strict=False).relative_to(jail).as_posix()
            if _is_sensitive_path(ctx, cp, rel_jail, base_root=jail):
                continue
            return cp
        except (OSError, ValueError):
            continue
    return None


def collect_applicable_rules(
    ctx: GatewayContext,
    target_paths: Sequence[Path],
    *,
    session_id: str = "",
) -> list[dict[str, Any]]:
    """Collect, deduplicate, redact, and hybrid-budget applicable memory/rule files."""
    if not target_paths:
        return []
    sid = (session_id or "").strip()
    self_keys = {cfg._canonical_key(p) for p in target_paths}
    # Ordered list of (canon_key, Path, disp_path, scope, source)
    candidates: list[tuple[str, Path, str, str, str]] = []
    seen_cand: set[str] = set()

    def _add_cand(ck: str, p: Path, disp: str, scope: str, src: str) -> None:
        if ck in self_keys or ck in seen_cand:
            return
        seen_cand.add(ck)
        candidates.append((ck, p, disp, scope, src))

    # 1. Global memory file (ETag-deduplicated per session, strictly jailed)
    g_hit = _find_global_memory_candidate(ctx)
    if g_hit is not None:
        g_path, g_key, g_disp = g_hit
        _add_cand(g_key, g_path, g_disp, "global", "global")

    # 2 & 3. Ancestor memory files + path-scoped rules per target
    ws_root = ctx.get_workspace_root().resolve(strict=False)

    for tp in target_paths:
        resolved_tp = tp.resolve(strict=False)
        disp_tp = _format_display_rel(ctx, resolved_tp)
        p_res = resolve_project_root_and_scope(ctx, [disp_tp])
        base_root = p_res.base_root.resolve(strict=False) if p_res.base_root is not None else ws_root
        proj_root = p_res.project_root.resolve(strict=False) if p_res.project_root is not None else None
        scope_label = p_res.scope or "workspace"

        # Ancestor walk
        is_broad = cfg.is_broad_root_dir(base_root)
        walk_start = proj_root if is_broad else base_root
        if walk_start is not None and resolved_tp.parent.is_relative_to(walk_start):
            rel_parts = resolved_tp.parent.relative_to(walk_start).parts
            cur = walk_start
            dirs_to_check: list[Path] = [cur]
            for part in rel_parts:
                if part.lower() in VENDORED_SKIP_DIRS:
                    break
                cur = cur / part
                dirs_to_check.append(cur)
            for d in dirs_to_check:
                if _has_link_between(base_root, d):
                    continue
                picked = _pick_dir_memory_file(ctx, d, base_root)
                if picked is not None:
                    ck = cfg._canonical_key(picked)
                    d_scope = "workspace" if d == base_root and proj_root != base_root else scope_label
                    _add_cand(ck, picked, _format_display_rel(ctx, picked), d_scope, "ancestor")

        # Path-scoped rules
        if proj_root is not None and resolved_tp.is_relative_to(proj_root):
            rel_to_proj = resolved_tp.relative_to(proj_root).as_posix()
            rules = _index_project_rules(ctx, proj_root, base_root)
            for rule in rules:
                if rule.unconditional or match_rule_globs(rel_to_proj, rule.globs):
                    _add_cand(rule.canon_key, rule.path, rule.disp_path, scope_label, rule.source)

    if not candidates:
        return []

    max_file_bytes = int(getattr(ctx, "rules_max_file_bytes", cfg.DEFAULT_RULES_MAX_FILE_BYTES))
    max_call_bytes = int(getattr(ctx, "rules_max_call_bytes", cfg.DEFAULT_RULES_MAX_CALL_BYTES))
    used_bytes = 0
    results: list[dict[str, Any]] = []

    with ctx.rules_cache_lock:
        sess_files = dict(ctx.rules_session_cache.get(sid, {}).get("files", {})) if sid else {}

    for ck, path, disp, scope, src in candidates:
        read_res = _safe_read_regular_file(path, max_file_bytes)
        if read_res is None:
            continue
        raw_bytes, bytes_trunc = read_res
        redacted, etag = redact_and_hash_rule_text(ctx, raw_bytes)
        if not redacted:
            continue
        if sid and sess_files.get(ck) == etag:
            continue

        body = redacted
        truncated = bytes_trunc
        if len(body.encode("utf-8")) > max_file_bytes:
            body = _trim_safe(body, max_file_bytes)
            truncated = True
        if truncated and not body.endswith("[truncated]"):
            marker = "\n... [truncated]"
            marker_bytes = len(marker.encode("utf-8"))
            if max_file_bytes > marker_bytes:
                body = _trim_safe(body, max_file_bytes - marker_bytes).rstrip() + marker

        body_bytes = len(body.encode("utf-8"))
        if used_bytes + body_bytes > max_call_bytes:
            line_count = redacted.count("\n") + 1
            results.append(
                {
                    "path": disp,
                    "scope": scope,
                    "source": src,
                    "etag": etag,
                    "lines": line_count,
                    "omitted": True,
                    "reason": "budget_exceeded",
                }
            )
            continue

        used_bytes += body_bytes
        results.append(
            {
                "path": disp,
                "scope": scope,
                "source": src,
                "etag": etag,
                "chars": len(body),
                "truncated": truncated,
                "content": body,
            }
        )
        if sid:
            mark_session_rule_loaded(ctx, sid, ck, etag, is_global=(src == "global"))
            sess_files[ck] = etag

    return results
