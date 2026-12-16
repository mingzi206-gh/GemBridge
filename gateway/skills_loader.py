#!/usr/bin/env python3
"""Session-deduplicated global and project-scoped SKILL.md discovery & 4-tier ranking."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Sequence
from dataclasses import dataclass
import fnmatch
import json
import os
from pathlib import Path
import re
import stat
from typing import TYPE_CHECKING, Any

from . import config as cfg
from .exec_policy import _decode_bytes
from .project_identity import _has_link_between, resolve_project_root_and_scope
from .rules_loader import _safe_read_regular_file, _strip_quotes, should_auto_load_rules
from .security import _format_display_rel, _is_link_or_junction, _is_sensitive_path

if TYPE_CHECKING:
    from starlette.requests import Request
    from .context import GatewayContext


PROJECT_SKILL_DIRS: tuple[tuple[str, str], ...] = (
    (".agents", ".agents/skills"),
    (".claude", ".claude/skills"),
    (".gemini", ".gemini/skills"),
    (".cursor", ".cursor/skills"),
)
GLOBAL_SKILL_DIRS: tuple[tuple[str, str], ...] = (
    (".agents", ".agents/skills"),
    (".codex", ".codex/skills"),
    (".claude", ".claude/skills"),
    (".gemini", ".gemini/skills"),
)
SOURCE_PRECEDENCE: dict[str, int] = {
    ".agents": 0,
    ".codex": 1,
    ".claude": 2,
    ".gemini": 3,
    ".cursor": 4,
}

MAX_SKILLS_RETURNED = 50
MAX_SKILLS_PAYLOAD_BYTES = 8192
MAX_NAME_CHARS = 80
MAX_DESCRIPTION_CHARS = 160
MAX_SKILL_SCAN_BYTES = 16384
MAX_LOCKFILE_BYTES = 262144
MAX_INDEXED_SKILL_ROOTS = 32
MAX_TRACKED_SESSIONS = 64
MAX_SCOPES_PER_SESSION = 32

_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_WS_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class SkillEntry:
    name: str
    description: str
    path: str
    scope: str
    source_dir: str
    tier: int
    canonical_key: str


def _parse_skill_frontmatter(text: str) -> tuple[dict[str, str], str]:
    """Parse minimal YAML frontmatter for SKILL.md and return (meta, body)."""
    norm = text.lstrip("\ufeff").replace("\r\n", "\n")
    if not norm.startswith("---\n"):
        return {}, norm
    m_end = re.search(r"\n---[ \t]*(?:\n|$)", norm[3:])
    if not m_end:
        return {}, norm
    block = norm[4 : 3 + m_end.start()]
    after = norm[3 + m_end.end() :]

    meta: dict[str, str] = {}
    lines = block.split("\n")
    i = 0
    while i < len(lines):
        raw_ln = lines[i].rstrip()
        stripped = raw_ln.strip()
        i += 1
        if not stripped or stripped.startswith("#") or ":" not in raw_ln:
            continue
        if raw_ln[0] in (" ", "\t"):
            continue
        k_raw, v_raw = raw_ln.split(":", 1)
        key = k_raw.strip().lower()
        val = v_raw.strip()
        if not key:
            continue
        if val in ("|", ">", "|-", ">-", "|+", ">+"):
            buf: list[str] = []
            while i < len(lines):
                nxt = lines[i]
                if nxt.strip() == "":
                    buf.append("")
                    i += 1
                    continue
                if nxt[0] in (" ", "\t"):
                    buf.append(nxt.strip())
                    i += 1
                    continue
                break
            meta[key] = " ".join(p for p in buf if p).strip()
        else:
            meta[key] = _strip_quotes(val)
    return meta, after


def _extract_fallback_description(body: str) -> str:
    """Return first non-empty, non-heading prose line from SKILL.md body."""
    in_fence = False
    for raw_ln in body.split("\n"):
        ln = raw_ln.strip()
        if ln.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence or not ln or ln.startswith("#") or ln.startswith("---"):
            continue
        return ln
    return ""


def _sanitize_name(ctx: GatewayContext, raw_name: str, fallback: str) -> str:
    cleaned = _WS_RE.sub(" ", _CTRL_RE.sub(" ", raw_name or "")).strip() or fallback
    redacted = ctx.redact(cleaned)
    if len(redacted) <= MAX_NAME_CHARS:
        return redacted
    cut = redacted[:MAX_NAME_CHARS]
    marker = "[REDACTED_SECRET]"
    idx = cut.rfind("[REDACTED")
    if idx != -1 and idx + len(marker) > len(cut) and redacted[idx : idx + len(marker)] == marker:
        cut = cut[:idx]
    return cut.rstrip() or fallback


def _sanitize_description(ctx: GatewayContext, raw_desc: str) -> str:
    cleaned = _WS_RE.sub(" ", _CTRL_RE.sub(" ", raw_desc or "")).strip()
    if not cleaned:
        return ""
    redacted = ctx.redact(cleaned)
    if len(redacted) <= MAX_DESCRIPTION_CHARS:
        return redacted
    cut = redacted[:MAX_DESCRIPTION_CHARS]
    marker = "[REDACTED_SECRET]"
    idx = cut.rfind("[REDACTED")
    if idx != -1 and idx + len(marker) > len(cut) and redacted[idx : idx + len(marker)] == marker:
        cut = cut[:idx]
    return cut.rstrip()


def _safe_read_json(path: Path) -> Any | None:
    try:
        if not os.path.lexists(path) or _is_link_or_junction(path):
            return None
        res = _safe_read_regular_file(path, MAX_LOCKFILE_BYTES)
        if res is None:
            return None
        raw, truncated = res
        if truncated:
            return None
        return json.loads(_decode_bytes(raw))
    except Exception:
        return None


def _collect_manifest_names(obj: Any, out: set[str]) -> None:
    if isinstance(obj, dict):
        for k in obj:
            if isinstance(k, str) and k.strip():
                out.add(k.strip().lower())
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, str) and item.strip():
                out.add(item.strip().lower())
            elif isinstance(item, dict):
                nm = str(item.get("name") or item.get("skill") or "").strip().lower()
                if nm:
                    out.add(nm)


def _extract_names_from_manifest(data: Any) -> set[str]:
    names: set[str] = set()
    if isinstance(data, dict):
        for key in ("skills", "installations", "installed"):
            if key in data:
                _collect_manifest_names(data[key], names)
    elif isinstance(data, list):
        _collect_manifest_names(data, names)
    return names


def _resolve_jail_base(ctx: GatewayContext, path: Path) -> Path | None:
    """Return matching jail base root if `path` is inside workspace (broad) or an @mount."""
    ws_root = ctx.get_workspace_root().resolve(strict=False)
    extra_roots = {k: v.resolve(strict=False) for k, v in ctx.runtime.get_extra_roots().items()}
    allow_broad = ctx.runtime.is_allow_broad_roots()
    resolved = path.resolve(strict=False)
    if allow_broad and resolved.is_relative_to(ws_root) and not _has_link_between(ws_root, path):
        return ws_root
    for eroot in extra_roots.values():
        if resolved.is_relative_to(eroot) and not _has_link_between(eroot, path):
            return eroot
    return None


def _matches_any_pattern(low_name: str, patterns: tuple[str, ...]) -> bool:
    for pat in patterns:
        if pat and fnmatch.fnmatchcase(low_name, pat):
            return True
    return False


def _compute_tier(
    *,
    low_name: str,
    scope: str,
    meta: dict[str, str],
    disp_path: str,
    installed_names: set[str],
    priority_skills: tuple[str, ...],
    deprioritized_skills: tuple[str, ...],
) -> int:
    prio = (meta.get("priority") or "").strip().lower()
    if prio == "high" or _matches_any_pattern(low_name, priority_skills):
        return 1
    if prio == "low" or _matches_any_pattern(low_name, deprioritized_skills):
        return 4
    if scope == "project":
        return 1
    low_path = disp_path.replace("\\", "/").lower()
    norm_low_path = "/" + low_path.lstrip("/")
    is_installed = (
        low_name in installed_names
        or "/builtin/skills/" in norm_low_path
        or "/plugins/" in norm_low_path
        or bool((meta.get("source") or "").strip())
        or bool((meta.get("repository") or "").strip())
    )
    if is_installed:
        return 3
    return 2


def _stat_fp(path: Path) -> tuple[str, int, int]:
    try:
        st = os.stat(path, follow_symlinks=False)
        return (str(path), int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return (str(path), -1, -1)


def _collect_dir_skills(
    ctx: GatewayContext,
    *,
    skills_dir: Path,
    base_root: Path,
    scope: str,
    source_dir: str,
    installed_names: set[str],
    fp_parts: list[tuple[str, int, int]],
) -> list[SkillEntry]:
    fp_parts.append(_stat_fp(skills_dir))
    if not os.path.lexists(skills_dir) or _is_link_or_junction(skills_dir):
        return []
    resolved_dir = skills_dir.resolve(strict=False)
    jail = base_root.resolve(strict=False)
    if not resolved_dir.is_relative_to(jail) or _has_link_between(jail, skills_dir):
        return []
    dir_fp = _stat_fp(resolved_dir)
    if dir_fp[1] == -1:
        return []
    if str(resolved_dir) != str(skills_dir):
        fp_parts.append(dir_fp)

    manifest_path = resolved_dir / ".craftwork-wizard-installations.json"
    local_installed = set(installed_names)
    mf_fp = _stat_fp(manifest_path)
    fp_parts.append(mf_fp)
    if mf_fp[1] != -1:
        mf_data = _safe_read_json(manifest_path)
        if mf_data is not None:
            local_installed.update(_extract_names_from_manifest(mf_data))

    out: list[SkillEntry] = []
    try:
        with os.scandir(resolved_dir) as it:
            entries = sorted(it, key=lambda e: e.name.lower())
    except OSError:
        return []

    for ent in entries:
        try:
            if ent.is_symlink() or not ent.is_dir(follow_symlinks=False):
                continue
            sub_dir = Path(ent.path)
            if _is_link_or_junction(sub_dir):
                continue
            fp_parts.append(_stat_fp(sub_dir))
            skill_md = sub_dir / "SKILL.md"
            fp_parts.append(_stat_fp(skill_md))
            if not os.path.lexists(skill_md) or _is_link_or_junction(skill_md):
                continue
            resolved_md = skill_md.resolve(strict=False)
            if not resolved_md.is_relative_to(jail) or _has_link_between(jail, skill_md):
                continue
            rel_jail = resolved_md.relative_to(jail).as_posix()
            if _is_sensitive_path(ctx, resolved_md, rel_jail, base_root=jail):
                continue
            read_res = _safe_read_regular_file(resolved_md, MAX_SKILL_SCAN_BYTES)
            if read_res is None:
                continue
            raw_bytes, _ = read_res
            text = _decode_bytes(raw_bytes)
            meta, body = _parse_skill_frontmatter(text)
            name = _sanitize_name(ctx, meta.get("name") or "", ent.name)
            low_name = name.lower()
            raw_desc = (meta.get("description") or "").strip() or _extract_fallback_description(body)
            desc = _sanitize_description(ctx, raw_desc)
            disp_path = _format_display_rel(ctx, resolved_md)
            tier = _compute_tier(
                low_name=low_name,
                scope=scope,
                meta=meta,
                disp_path=disp_path,
                installed_names=local_installed,
                priority_skills=ctx.priority_skills,
                deprioritized_skills=ctx.deprioritized_skills,
            )
            out.append(
                SkillEntry(
                    name=name,
                    description=desc,
                    path=disp_path,
                    scope=scope,
                    source_dir=source_dir,
                    tier=tier,
                    canonical_key=low_name,
                )
            )
        except OSError:
            continue
    return out


def _build_skill_index(
    ctx: GatewayContext,
    *,
    project_root: Path | None,
    base_root: Path,
) -> list[SkillEntry]:
    try:
        home: Path | None = Path.home().resolve(strict=False)
    except (RuntimeError, OSError):
        home = None
    proj_key = cfg._canonical_key(project_root) if project_root is not None else ""
    cache_key = (
        proj_key,
        cfg._canonical_key(base_root),
        cfg._canonical_key(ctx.get_workspace_root()),
        ctx.runtime.is_allow_broad_roots(),
        tuple(sorted((k, cfg._canonical_key(v)) for k, v in ctx.runtime.get_extra_roots().items())),
        ctx.priority_skills,
        ctx.deprioritized_skills,
    )

    with ctx.skills_cache_lock:
        cached = ctx.skills_index_cache.get(cache_key)
    if cached is not None:
        saved_fp, saved_entries = cached
        if saved_fp and all(_stat_fp(Path(p)) == (p, mt, sz) for p, mt, sz in saved_fp):
            with ctx.skills_cache_lock:
                if cache_key in ctx.skills_index_cache:
                    ctx.skills_index_cache.move_to_end(cache_key)
            return list(saved_entries)

    fp_parts: list[tuple[str, int, int]] = []
    installed_names: set[str] = set()

    # Global lockfile (~/.agents/.skill-lock.json) if jail-reachable
    if home is not None:
        global_lock = home / ".agents" / ".skill-lock.json"
        if _resolve_jail_base(ctx, global_lock) is not None:
            gl_fp = _stat_fp(global_lock)
            fp_parts.append(gl_fp)
            if gl_fp[1] != -1:
                gl_data = _safe_read_json(global_lock)
                if gl_data is not None:
                    installed_names.update(_extract_names_from_manifest(gl_data))

    # Project lockfile (<project_root>/skills-lock.json)
    if project_root is not None:
        proj_lock = project_root / "skills-lock.json"
        pl_fp = _stat_fp(proj_lock)
        fp_parts.append(pl_fp)
        if pl_fp[1] != -1:
            pl_data = _safe_read_json(proj_lock)
            if pl_data is not None:
                installed_names.update(_extract_names_from_manifest(pl_data))

    candidates: list[SkillEntry] = []
    if project_root is not None:
        for src_dir, rel_dir in PROJECT_SKILL_DIRS:
            candidates.extend(
                _collect_dir_skills(
                    ctx,
                    skills_dir=project_root / rel_dir,
                    base_root=base_root,
                    scope="project",
                    source_dir=src_dir,
                    installed_names=installed_names,
                    fp_parts=fp_parts,
                )
            )

    for src_dir, rel_dir in GLOBAL_SKILL_DIRS:
        if home is None:
            continue
        g_dir = home / rel_dir
        g_jail = _resolve_jail_base(ctx, g_dir)
        if g_jail is None:
            continue
        candidates.extend(
            _collect_dir_skills(
                ctx,
                skills_dir=g_dir,
                base_root=g_jail,
                scope="global",
                source_dir=src_dir,
                installed_names=installed_names,
                fp_parts=fp_parts,
            )
        )

    # Deduplicate by normalized name: project > global, then SOURCE_PRECEDENCE
    best_by_name: dict[str, SkillEntry] = {}
    for entry in candidates:
        existing = best_by_name.get(entry.canonical_key)
        if existing is None:
            best_by_name[entry.canonical_key] = entry
            continue
        new_rank = (0 if entry.scope == "project" else 1, SOURCE_PRECEDENCE.get(entry.source_dir, 99))
        old_rank = (0 if existing.scope == "project" else 1, SOURCE_PRECEDENCE.get(existing.source_dir, 99))
        if new_rank < old_rank:
            best_by_name[entry.canonical_key] = entry

    ranked = sorted(best_by_name.values(), key=lambda e: (e.tier, e.canonical_key, e.path))
    fp_tuple = tuple(fp_parts)
    with ctx.skills_cache_lock:
        ctx.skills_index_cache[cache_key] = (fp_tuple, list(ranked))
        ctx.skills_index_cache.move_to_end(cache_key)
        while len(ctx.skills_index_cache) > MAX_INDEXED_SKILL_ROOTS:
            ctx.skills_index_cache.popitem(last=False)
    return ranked


def collect_available_skills(
    ctx: GatewayContext,
    *,
    project_root: Path | None,
    base_root: Path,
) -> tuple[list[dict[str, str]], bool, int]:
    """Return `(items, truncated, total_count)` within 50-item and 8 KiB caps."""
    entries = _build_skill_index(ctx, project_root=project_root, base_root=base_root)
    total_count = len(entries)
    items: list[dict[str, str]] = []
    truncated = False
    used_bytes = 2  # "[]"
    for entry in entries:
        if len(items) >= MAX_SKILLS_RETURNED:
            truncated = True
            break
        item = {
            "name": entry.name,
            "description": entry.description,
            "path": entry.path,
            "scope": entry.scope,
        }
        item_bytes = len(json.dumps(item, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        sep_bytes = 1 if items else 0
        if used_bytes + sep_bytes + item_bytes > MAX_SKILLS_PAYLOAD_BYTES:
            truncated = True
            break
        used_bytes += sep_bytes + item_bytes
        items.append(item)
    return items, truncated, total_count


def has_delivered_skills(ctx: GatewayContext, session_id: str, project_scope: str) -> bool:
    sid = (session_id or "").strip()[:128]
    scope = (project_scope or "global").strip() or "global"
    if not sid:
        return False
    with ctx.skills_cache_lock:
        scopes = ctx.skills_session_cache.get(sid)
        if scopes is None:
            return False
        ctx.skills_session_cache.move_to_end(sid)
        return scope in scopes


def mark_skills_delivered(ctx: GatewayContext, session_id: str, project_scope: str) -> None:
    sid = (session_id or "").strip()[:128]
    scope = (project_scope or "global").strip() or "global"
    if not sid:
        return
    with ctx.skills_cache_lock:
        scopes = ctx.skills_session_cache.get(sid)
        if scopes is None:
            scopes = OrderedDict()
            ctx.skills_session_cache[sid] = scopes
        ctx.skills_session_cache.move_to_end(sid)
        scopes[scope] = True
        scopes.move_to_end(scope)
        while len(scopes) > MAX_SCOPES_PER_SESSION:
            scopes.popitem(last=False)
        while len(ctx.skills_session_cache) > MAX_TRACKED_SESSIONS:
            ctx.skills_session_cache.popitem(last=False)


def maybe_attach_skills(
    ctx: GatewayContext,
    request: Request,
    *,
    target_paths: Sequence[str] | None = None,
    project_res: Any | None = None,
    explicit: bool = False,
) -> dict[str, Any] | tuple[list[dict[str, str]], bool, int] | None:
    """Collect skills for explicit `workspace_spec(include=['skills'])` or once-per-scope auto-attach."""
    p_res = project_res if project_res is not None else resolve_project_root_and_scope(ctx, target_paths)
    scope = str(getattr(p_res, "scope", "") or "global")
    proj_root = getattr(p_res, "project_root", None)
    base_root = getattr(p_res, "base_root", None) or ctx.get_workspace_root()
    sid = (request.headers.get("mcp-session-id") or "").strip()

    if explicit:
        items, truncated, total_count = collect_available_skills(
            ctx, project_root=proj_root, base_root=base_root
        )
        if sid:
            mark_skills_delivered(ctx, sid, scope)
        return {
            "ok": True,
            "skills": items,
            "truncated": truncated,
            "total_count": total_count,
        }

    if not sid or not should_auto_load_rules(ctx, request, None):
        return None
    if has_delivered_skills(ctx, sid, scope):
        return None

    items, truncated, total_count = collect_available_skills(
        ctx, project_root=proj_root, base_root=base_root
    )
    mark_skills_delivered(ctx, sid, scope)
    if not items:
        return None
    return items, truncated, total_count
