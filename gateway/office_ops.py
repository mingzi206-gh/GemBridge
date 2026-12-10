"""
Optional Office & PDF document operations (`gembridge[office]`).

Responsibilities:
- Zero-cost `importlib.util.find_spec` capability detection for conditional MCP registration.
- Independent lazy imports for `openpyxl` (.xlsx), `docx` (.docx), and `pypdf` (.pdf).
- Single-open `O_NOFOLLOW` bounded in-memory reads (`<= 20 MiB` read, `<= 10 MiB` write),
  magic-byte verification (`%PDF-`, `PK\\x03\\x04`), macro/legacy format rejection, and
  streamed `zipfile` zip-bomb / `vbaProject.bin` / XML entity-expansion (`<!DOCTYPE`/`<!ENTITY`) guards.
- Bounded, `ctx.redact`-sanitized `.xlsx`, `.docx`, and `.pdf` readers (`<= MAX_OUTPUT_CHARS`).
- Targeted `.xlsx` and `.docx` writers with sibling temp-file serialization, `<= 10 MiB` output cap,
  pre-mutation checkpoint callback, and atomic `os.replace`.
"""

from __future__ import annotations

import datetime
import errno
import importlib
import importlib.util
import io
import math
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any, Callable
import unicodedata
import urllib.parse
import xml.etree.ElementTree as ET
import zipfile

DEFAULT_MAX_OUTPUT_CHARS = 32000
_IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_IO_REPARSE_TAG_SYMLINK = 0xA000000C


def _is_link_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except OSError:
        pass
    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc):
        try:
            if is_junc():
                return True
        except OSError:
            pass
    if os.name == "nt":
        try:
            st = os.lstat(path)
            if getattr(st, "st_reparse_tag", 0) in (_IO_REPARSE_TAG_SYMLINK, _IO_REPARSE_TAG_MOUNT_POINT):
                return True
        except OSError:
            pass
    return False

MAX_OFFICE_READ_BYTES = 20 * 1024 * 1024
MAX_OFFICE_WRITE_BYTES = 10 * 1024 * 1024
MAX_OFFICE_ZIP_ENTRIES = 2000
MAX_OFFICE_ZIP_READ_UNCOMPRESSED_BYTES = 32 * 1024 * 1024
MAX_OFFICE_ZIP_WRITE_UNCOMPRESSED_BYTES = 20 * 1024 * 1024
MAX_OFFICE_ZIP_UNCOMPRESSED_BYTES = MAX_OFFICE_ZIP_READ_UNCOMPRESSED_BYTES
_OOXML_META_XML_MAX_BYTES = 2 * 1024 * 1024
_ZIP_STREAM_CHUNK_BYTES = 64 * 1024
_EXCEL_MAX_ROWS = 1_048_576
_EXCEL_MAX_COLS = 16_384
_EXCEL_MAX_SHEET_NAME_CHARS = 31
_EXCEL_MAX_CELLS_UPDATED = 50_000
_DOCX_MAX_TABLE_ROWS = 2000
_DOCX_MAX_TABLE_COLS = 200
_DOCX_MAX_TABLE_CELLS = 10_000
_DOCX_MAX_OPS = 500
_DOCX_MAX_REPLACE_TEXT_GROWTH_CHARS = 2 * 1024 * 1024
_EXCEL_FORMULA_CHARS = frozenset({"=", "+", "-", "@"})
_OOXML_FORBIDDEN_FILES = ("vbaproject.bin", "vbadata.xml")
_OOXML_FORBIDDEN_DIRS = ("macrosheets/", "activex/", "embeddings/", "externallinks/")
_ALLOWED_OOXML_HYPERLINK_REL_TYPES: frozenset[str] = frozenset(
    {
        "http://schemas.openxmlformats.org/officedocument/2006/relationships/hyperlink",
        "http://purl.oclc.org/ooxml/officedocument/relationships/hyperlink",
    }
)
_A1_COORD_RE = re.compile(r"^\$?[A-Za-z]{1,3}\$?[1-9][0-9]{0,6}$")

PDF_MAGIC = b"%PDF-"
ZIP_MAGIC = b"PK\x03\x04"

SUPPORTED_READ_EXTS = (".xlsx", ".docx", ".pdf")
SUPPORTED_WRITE_EXTS = (".xlsx", ".docx")

MACRO_OFFICE_EXTS = frozenset(
    {
        ".xlsm",
        ".docm",
        ".xltm",
        ".dotm",
        ".pptm",
        ".xlam",
        ".ppam",
    }
)
LEGACY_BINARY_OFFICE_EXTS = frozenset(
    {
        ".xls",
        ".doc",
        ".xlsb",
        ".ppt",
        ".xlt",
        ".dot",
    }
)


class OfficeError(Exception):
    """Base structured error for Office/PDF operations."""

    status_code: int = 400
    code: str = "office_error"

    def __init__(self, message: str, *, hint: str = "") -> None:
        super().__init__(message)
        self.hint = hint


class OfficeDependencyError(OfficeError):
    """Raised when a required optional `gembridge[office]` package is not installed (HTTP 501)."""

    status_code = 501
    code = "office_dependency_missing"


class OfficePayloadTooLargeError(OfficeError):
    """Raised when an Office/PDF file or archive exceeds bounded size/entry limits (HTTP 413)."""

    status_code = 413
    code = "office_payload_too_large"


class OfficeValidationError(OfficeError):
    """Raised on unsupported/macro formats, magic mismatch, malformed archives, or bad edit args (HTTP 400)."""

    status_code = 400
    code = "office_validation_error"


def office_install_hint(missing_pkg: str = "") -> str:
    pkg_note = f" (missing package: {missing_pkg})" if missing_pkg else ""
    return (
        f'Install optional Office/PDF support{pkg_note} via: pip install "gembridge[office]" '
        '(or run ephemerally with: uvx --with "gembridge[office]" gembridge up ...).'
    )


def _has_module(mod_name: str) -> bool:
    try:
        return importlib.util.find_spec(mod_name) is not None
    except (ImportError, ValueError, AttributeError):
        return False


def has_openpyxl() -> bool:
    return _has_module("openpyxl")


def has_docx() -> bool:
    return _has_module("docx")


def has_pypdf() -> bool:
    return _has_module("pypdf")


def has_office_read_support() -> bool:
    return has_openpyxl() or has_docx() or has_pypdf()


def has_office_write_support() -> bool:
    return has_openpyxl() or has_docx()


def get_office_capabilities() -> dict[str, Any]:
    ox = has_openpyxl()
    dx = has_docx()
    pdf = has_pypdf()
    read_fmts: list[str] = []
    write_fmts: list[str] = []
    if ox:
        read_fmts.append(".xlsx")
        write_fmts.append(".xlsx")
    if dx:
        read_fmts.append(".docx")
        write_fmts.append(".docx")
    if pdf:
        read_fmts.append(".pdf")
    return {
        "read_enabled": bool(read_fmts),
        "write_enabled": bool(write_fmts),
        "openpyxl": ox,
        "docx": dx,
        "pypdf": pdf,
        "read_formats": read_fmts,
        "write_formats": write_fmts,
    }


_FORMAT_DEPS: dict[str, tuple[str, str, str, Callable[[], bool]]] = {
    ".xlsx": ("openpyxl", "openpyxl", "openpyxl>=3.1", has_openpyxl),
    ".docx": ("docx", "python-docx", "python-docx>=1.1", has_docx),
    ".pdf": ("pypdf", "pypdf", "pypdf>=4.0", has_pypdf),
}


def _require_module(ext: str) -> Any:
    mod_name, pkg_label, spec_hint, probe_fn = _FORMAT_DEPS[ext]
    if not probe_fn():
        raise OfficeDependencyError(
            f"Optional dependency '{pkg_label}' is not installed (required for {ext} support)",
            hint=office_install_hint(spec_hint),
        )
    try:
        return importlib.import_module(mod_name)
    except ImportError as exc:
        raise OfficeDependencyError(
            f"Optional dependency '{pkg_label}' is not installed (required for {ext} support)",
            hint=office_install_hint(spec_hint),
        ) from exc


def _require_openpyxl() -> Any:
    return _require_module(".xlsx")


def _require_docx() -> Any:
    return _require_module(".docx")


def _require_pypdf() -> Any:
    return _require_module(".pdf")


def validate_office_extension(raw_suffix: str, *, for_write: bool = False) -> str:
    ext = (raw_suffix or "").strip().lower()
    if ext in MACRO_OFFICE_EXTS:
        raise OfficeValidationError(
            f"Macro-enabled Office format '{ext}' is blocked for security",
            hint="Convert the document to macro-free .xlsx or .docx before reading or editing.",
        )
    if ext in LEGACY_BINARY_OFFICE_EXTS:
        raise OfficeValidationError(
            f"Legacy binary Office format '{ext}' is not supported",
            hint="Convert legacy .xls / .doc files to modern .xlsx or .docx first.",
        )
    if for_write:
        if ext == ".pdf":
            raise OfficeValidationError(
                "PDF files (.pdf) are read-only; office_write supports .xlsx and .docx only",
                hint="Use office_read for paginated PDF text extraction, or target an .xlsx / .docx file for edits.",
            )
        if ext not in SUPPORTED_WRITE_EXTS:
            raise OfficeValidationError(
                f"Unsupported Office write format '{ext or '(no extension)'}'; supported formats: .xlsx, .docx",
                hint="Target a .xlsx spreadsheet or .docx Word document (or use files_write / files_patch for plain text).",
            )
    else:
        if ext not in SUPPORTED_READ_EXTS:
            raise OfficeValidationError(
                f"Unsupported Office/PDF format '{ext or '(no extension)'}'; supported formats: .xlsx, .docx, .pdf",
                hint="Pass a .xlsx, .docx, or .pdf path (or use files_read for plain-text files).",
            )
    return ext


def ensure_format_dependency(ext: str) -> None:
    dep = _FORMAT_DEPS.get(ext)
    if dep is None:
        return
    _, pkg_label, spec_hint, probe_fn = dep
    if not probe_fn():
        raise OfficeDependencyError(
            f"Optional dependency '{pkg_label}' is not installed (required for {ext} support)",
            hint=office_install_hint(spec_hint),
        )


def _read_bounded_office_bytes(path: Path, *, max_bytes: int, label: str) -> bytes:
    if _is_link_or_junction(path):
        raise PermissionError(f"Refusing symlink or junction path: {label}")
    try:
        pre_st = os.lstat(path)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Path not found: {label}") from exc
    except OSError as exc:
        raise PermissionError(f"Unable to stat file safely: {label} ({exc})") from exc

    if stat.S_ISLNK(pre_st.st_mode):
        raise PermissionError(f"Refusing symlink or junction path: {label}")
    if stat.S_ISDIR(pre_st.st_mode):
        raise OfficeValidationError(f"Target path is a directory, expected a regular file: {label}")
    if not stat.S_ISREG(pre_st.st_mode):
        raise OfficeValidationError(f"Target path is not a regular file: {label}")
    if pre_st.st_nlink > 1:
        raise PermissionError(f"Refusing hardlinked file: {label}")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except FileNotFoundError as exc:
        raise FileNotFoundError(f"Path not found: {label}") from exc
    except OSError as exc:
        if exc.errno in (getattr(errno, "ELOOP", 62), getattr(errno, "EACCES", 13), getattr(errno, "EPERM", 1)):
            if _is_link_or_junction(path):
                raise PermissionError(f"Refusing symlink or junction path: {label}") from exc
        raise PermissionError(f"Unable to open file safely: {label} ({exc})") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OfficeValidationError(f"Target path is not a regular file: {label}")
        if st.st_nlink > 1:
            raise PermissionError(f"Refusing hardlinked file: {label}")
        limit_mib = max_bytes // (1024 * 1024)
        if st.st_size <= 0:
            raise OfficeValidationError(f"Document file is empty (0 bytes): {label}")
        if st.st_size > max_bytes:
            raise OfficePayloadTooLargeError(
                f"Document exceeds {limit_mib} MiB size limit ({st.st_size} bytes): {label}",
                hint=f"Keep Office/PDF files under {limit_mib} MiB for this operation.",
            )

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, _ZIP_STREAM_CHUNK_BYTES)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OfficePayloadTooLargeError(
                    f"Document exceeds {limit_mib} MiB size limit: {label}",
                    hint=f"Keep Office/PDF files under {limit_mib} MiB for this operation.",
                )
            chunks.append(chunk)
        if total <= 0:
            raise OfficeValidationError(f"Document file is empty (0 bytes): {label}")
        return b"".join(chunks)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _classify_xml_stream_chunk(chunk: bytes, *, is_first_chunk: bool) -> bool | None:
    """Return True if first non-whitespace byte is '<', False if non-XML, or None if all whitespace so far."""
    data = chunk
    if is_first_chunk:
        for bom in (b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff", b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff"):
            if data.startswith(bom):
                data = data[len(bom) :]
                break
    stripped = data.replace(b"\x00", b"").lstrip(b" \t\r\n")
    if not stripped:
        return None
    return stripped.startswith(b"<")


def _is_safe_external_hyperlink_target(raw_target: str) -> bool:
    if not raw_target:
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_target):
        return False
    if "\\" in raw_target or raw_target.startswith("//"):
        return False
    low = raw_target.lower()
    if low.startswith("file:"):
        return False
    if low.startswith("http://") or low.startswith("https://"):
        parsed = urllib.parse.urlsplit(raw_target)
        return parsed.scheme.lower() in ("http", "https") and bool(parsed.hostname)
    if low.startswith("mailto:"):
        rest = raw_target[len("mailto:") :]
        return bool(rest) and not rest.startswith(("/", "\\"))
    return False


def _validate_ooxml_rels(rels_bytes: bytes, ext: str) -> None:
    try:
        root = ET.fromstring(rels_bytes)
    except (ET.ParseError, UnicodeError, ValueError) as exc:
        raise OfficeValidationError(
            f"Malformed OOXML relationship XML (.rels) inside {ext} archive: {exc}",
            hint=f"Verify the {ext} archive has valid OOXML relationship metadata.",
        ) from exc

    if root.tag.rsplit("}", 1)[-1] != "Relationships":
        raise OfficeValidationError(
            f"Invalid OOXML relationship root element inside {ext} archive",
            hint=f"Verify the {ext} archive has valid OOXML relationship metadata.",
        )

    for el in root.iter():
        attrs: dict[str, str] = {}
        for k, v in el.attrib.items():
            local_k = k.rsplit("}", 1)[-1].lower()
            if local_k in attrs:
                raise OfficeValidationError(
                    f"Duplicate/ambiguous OOXML relationship attribute ({local_k}) detected inside {ext} archive and blocked for security",
                    hint=f"Verify the {ext} archive has clean OOXML relationship metadata.",
                )
            attrs[local_k] = v
        rel_type_low = (attrs.get("type") or "").strip().lower()
        if "vbaproject" in rel_type_low:
            raise OfficeValidationError(
                f"Embedded VBA macro relationship/content-type detected inside {ext} archive and blocked for security",
                hint="Strip macros and save as a clean macro-free .xlsx or .docx file.",
            )
        if any(tok in rel_type_low for tok in ("externallink", "macrosheet", "attachedtemplate")):
            raise OfficeValidationError(
                f"Active/external OOXML relationship type detected inside {ext} archive and blocked for security",
                hint="Remove macros, external links, or remote templates from the document.",
            )
        target_mode = (attrs.get("targetmode") or "").strip().lower()
        raw_target = attrs.get("target") or ""
        if target_mode in ("", "internal"):
            if raw_target.strip().lower().startswith("file:") or raw_target.lstrip().startswith("\\\\"):
                raise OfficeValidationError(
                    f"Unsafe OOXML relationship target detected inside {ext} archive and blocked for security",
                    hint="Remove file:// or UNC targets from the document.",
                )
            continue

        el_local = el.tag.rsplit("}", 1)[-1]
        if (
            target_mode == "external"
            and el_local == "Relationship"
            and rel_type_low in _ALLOWED_OOXML_HYPERLINK_REL_TYPES
            and _is_safe_external_hyperlink_target(raw_target)
        ):
            continue

        raise OfficeValidationError(
            f"External OOXML relationship target (TargetMode='External') detected inside {ext} archive and blocked for security",
            hint="Remove external templates, links, media, or non-HTTP(S)/mailto targets from the document.",
        )


def _validate_ooxml_content_types(ct_bytes: bytes, ext: str) -> None:
    try:
        root = ET.fromstring(ct_bytes)
    except (ET.ParseError, UnicodeError, ValueError) as exc:
        raise OfficeValidationError(
            f"Malformed OOXML [Content_Types].xml inside {ext} archive: {exc}",
            hint=f"Verify the {ext} archive has valid OOXML content types metadata.",
        ) from exc

    if root.tag.rsplit("}", 1)[-1] != "Types":
        raise OfficeValidationError(
            f"Invalid OOXML [Content_Types].xml root element inside {ext} archive",
            hint=f"Verify the {ext} archive has valid OOXML content types metadata.",
        )

    for el in root.iter():
        for attr_name, attr_val in el.attrib.items():
            local_name = attr_name.rsplit("}", 1)[-1].lower()
            if local_name == "contenttype":
                val_low = (attr_val or "").strip().lower()
                if any(
                    tok in val_low
                    for tok in ("vbaproject", "vbadata", "externallink", "activex", "macrosheet", "macroenabled")
                ):
                    raise OfficeValidationError(
                        f"Active/macro OOXML content type detected inside {ext} archive and blocked for security",
                        hint="Strip macros, ActiveX controls, or external links and save as a clean document.",
                    )


def _validate_magic_and_archive(
    raw: bytes,
    ext: str,
    *,
    max_uncompressed_bytes: int = MAX_OFFICE_ZIP_READ_UNCOMPRESSED_BYTES,
) -> None:
    if ext == ".pdf":
        if not raw.startswith(PDF_MAGIC):
            raise OfficeValidationError(
                "Invalid PDF file signature (expected '%PDF-' magic bytes at offset 0)",
                hint="Verify the file is a genuine PDF document and not a renamed text/HTML/archive file.",
            )
        return

    if not raw.startswith(ZIP_MAGIC):
        raise OfficeValidationError(
            f"Invalid {ext} file signature (expected 'PK\\x03\\x04' ZIP archive magic bytes at offset 0)",
            hint=f"Verify the file is a valid OOXML {ext} archive and not a legacy binary or plain-text file.",
        )

    try:
        zf_ctx = zipfile.ZipFile(io.BytesIO(raw), "r")
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, EOFError, ValueError) as exc:
        raise OfficeValidationError(f"Corrupted or invalid {ext} ZIP archive: {exc}") from exc

    max_mib = max(1, max_uncompressed_bytes // (1024 * 1024))
    with zf_ctx as zf:
        infos = zf.infolist()
        if len(infos) > MAX_OFFICE_ZIP_ENTRIES:
            raise OfficePayloadTooLargeError(
                f"Archive entry count ({len(infos)}) exceeds {MAX_OFFICE_ZIP_ENTRIES} limit (zip bomb blocked)",
                hint=f"OOXML {ext} archives must contain at most {MAX_OFFICE_ZIP_ENTRIES} entries.",
            )

        declared_total = 0
        for zinfo in infos:
            fname_low = zinfo.filename.replace("\\", "/").lstrip("/").lower()
            if zinfo.flag_bits & 0x1:
                raise OfficeValidationError(
                    f"Encrypted {ext} archive entries are not supported",
                    hint=f"Provide an unencrypted {ext} document.",
                )
            for forbidden_file in _OOXML_FORBIDDEN_FILES:
                if fname_low == forbidden_file or fname_low.endswith(f"/{forbidden_file}"):
                    raise OfficeValidationError(
                        f"Embedded VBA macro payload ({forbidden_file}) detected inside {ext} archive and blocked for security",
                        hint="Strip macros and save as a clean macro-free .xlsx or .docx file.",
                    )
            for forbidden_dir in _OOXML_FORBIDDEN_DIRS:
                if fname_low.startswith(forbidden_dir) or f"/{forbidden_dir}" in fname_low:
                    raise OfficeValidationError(
                        f"Active/embedded OOXML payload ({forbidden_dir.rstrip('/')}) detected inside {ext} archive and blocked for security",
                        hint=f"Remove embedded OLE objects, ActiveX controls, external links, or macro sheets and save as a clean {ext} file.",
                    )
            declared_total += max(0, int(zinfo.file_size))
            if declared_total > max_uncompressed_bytes:
                raise OfficePayloadTooLargeError(
                    f"Archive uncompressed size ({declared_total} bytes) exceeds "
                    f"{max_mib} MiB limit (zip bomb blocked)",
                    hint="Reduce embedded media or split oversized workbooks/documents before reading.",
                )

        actual_total = 0
        for zinfo in infos:
            if zinfo.is_dir():
                continue
            fname_low = zinfo.filename.replace("\\", "/").lstrip("/").lower()
            is_rels = fname_low.endswith(".rels")
            is_content_types = fname_low == "[content_types].xml"
            collect_meta = is_rels or is_content_types
            meta_chunks: list[bytes] | None = [] if collect_meta else None
            meta_size = 0
            is_xml: bool | None = True if (is_rels or fname_low.endswith(".xml")) else None
            first_chunk = True
            tail = b""
            try:
                with zf.open(zinfo, "r") as entry_fp:
                    while True:
                        chunk = entry_fp.read(_ZIP_STREAM_CHUNK_BYTES)
                        if not chunk:
                            break
                        actual_total += len(chunk)
                        if actual_total > max_uncompressed_bytes:
                            raise OfficePayloadTooLargeError(
                                f"Archive decompressed stream exceeds "
                                f"{max_mib} MiB limit (zip bomb blocked)",
                                hint="Archive decompression ratio exceeded safety guardrails.",
                            )
                        if meta_chunks is not None:
                            meta_size += len(chunk)
                            if meta_size > _OOXML_META_XML_MAX_BYTES:
                                raise OfficePayloadTooLargeError(
                                    f"OOXML metadata member ({zinfo.filename}) exceeds {_OOXML_META_XML_MAX_BYTES // (1024 * 1024)} MiB limit"
                                )
                            meta_chunks.append(chunk)
                        if is_xml is None:
                            is_xml = _classify_xml_stream_chunk(chunk, is_first_chunk=first_chunk)
                        first_chunk = False
                        if is_xml:
                            norm_chunk = chunk.replace(b"\x00", b"").lower()
                            probe = tail + norm_chunk
                            if b"<!doctype" in probe or b"<!entity" in probe:
                                raise OfficeValidationError(
                                    f"XML DTD/entity declarations (<!DOCTYPE / <!ENTITY) are blocked in {ext} archives"
                                )
                            if b"vnd.ms-office.vbaproject" in probe or b"relationships/vbaproject" in probe:
                                raise OfficeValidationError(
                                    f"Embedded VBA macro relationship/content-type detected inside {ext} archive and blocked for security",
                                    hint="Strip macros and save as a clean macro-free .xlsx or .docx file.",
                                )
                            tail = probe[-96:]
                if meta_chunks is not None:
                    meta_bytes = b"".join(meta_chunks)
                    if is_rels:
                        _validate_ooxml_rels(meta_bytes, ext)
                    else:
                        _validate_ooxml_content_types(meta_bytes, ext)
            except OfficeError:
                raise
            except Exception as exc:
                raise OfficeValidationError(f"Malformed compressed member in {ext} archive: {exc}") from exc


def _parse_bool(raw_val: Any, default: bool, field_name: str) -> bool:
    if raw_val is None:
        return default
    if isinstance(raw_val, bool):
        return raw_val
    if isinstance(raw_val, str):
        low = raw_val.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off"):
            return False
    raise OfficeValidationError(f"'{field_name}' must be a boolean")


def _require_int(raw_val: Any, minimum: int, maximum: int, field_name: str) -> int:
    if raw_val is None:
        raise OfficeValidationError(f"'{field_name}' is required and must be an integer >= {minimum}")
    return _clamp_int(raw_val, minimum, minimum, maximum, field_name)


def _clamp_int(raw_val: Any, default: int, minimum: int, maximum: int, field_name: str) -> int:
    if raw_val is None:
        return default
    if isinstance(raw_val, bool):
        raise OfficeValidationError(f"'{field_name}' must be an integer")
    try:
        val = int(raw_val)
    except (TypeError, ValueError) as exc:
        raise OfficeValidationError(f"'{field_name}' must be an integer") from exc
    if val < minimum:
        raise OfficeValidationError(f"'{field_name}' must be >= {minimum}")
    return min(maximum, val)


def _normalize_cell_value(
    val: Any,
    redact_fn: Callable[[str], str],
    remaining_chars: int,
) -> tuple[Any, int, bool]:
    """Return `(json_safe_redacted_value, char_cost, was_truncated)`."""
    if val is None:
        return None, 2, False
    if isinstance(val, bool):
        return val, (4 if val else 5), False
    if isinstance(val, int):
        s = str(val)
        return val, max(2, len(s)), False
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            return None, 2, False
        return val, max(2, len(str(val))), False
    if isinstance(val, (datetime.datetime, datetime.date, datetime.time)):
        raw_s = val.isoformat()
    elif isinstance(val, str):
        raw_s = val
    else:
        raw_s = str(val)

    safe_s = redact_fn(raw_s)
    if len(safe_s) > remaining_chars:
        clipped = safe_s[: max(0, remaining_chars)]
        return clipped, max(2, len(clipped)), True
    return safe_s, max(2, len(safe_s)), False


def _parse_a1_coord(coord_raw: Any, field_name: str = "cell coordinate") -> tuple[int, int]:
    openpyxl = _require_openpyxl()
    from openpyxl.utils.cell import coordinate_to_tuple

    coord = str(coord_raw or "").strip()
    if not coord or not _A1_COORD_RE.match(coord):
        raise OfficeValidationError(
            f"Invalid Excel {field_name} {coord!r}",
            hint="Use A1 cell notation within Excel bounds (e.g. 'A1', 'F50').",
        )
    try:
        row_i, col_i = coordinate_to_tuple(coord)
    except Exception as exc:
        raise OfficeValidationError(f"Invalid Excel {field_name} {coord!r}: {exc}") from exc
    if not (1 <= row_i <= _EXCEL_MAX_ROWS and 1 <= col_i <= _EXCEL_MAX_COLS):
        raise OfficeValidationError(
            f"Excel {field_name} {coord!r} exceeds worksheet limits (max {_EXCEL_MAX_ROWS} rows x {_EXCEL_MAX_COLS} cols)"
        )
    return row_i, col_i


def _parse_a1_range(cell_range: str) -> tuple[int, int, int, int]:
    parts = [p.strip() for p in cell_range.split(":")]
    if len(parts) == 1:
        r1, c1 = _parse_a1_coord(parts[0], "cell_range")
        return c1, r1, c1, r1
    if len(parts) == 2:
        r1, c1 = _parse_a1_coord(parts[0], "cell_range")
        r2, c2 = _parse_a1_coord(parts[1], "cell_range")
        if r2 < r1 or c2 < c1:
            raise OfficeValidationError(
                f"Inverted Excel cell_range {cell_range!r} (end coordinate must be >= start coordinate)",
                hint="Order cell_range from top-left to bottom-right, e.g. 'A1:C5'.",
            )
        return c1, r1, c2, r2
    raise OfficeValidationError(
        f"Invalid Excel cell_range {cell_range!r}",
        hint="Use A1 notation such as 'A1:F50' or 'B2'.",
    )


def _read_xlsx_bytes(
    raw: bytes,
    rel_path: str,
    params: dict[str, Any],
    *,
    redact_fn: Callable[[str], str],
    char_limit: int,
) -> dict[str, Any]:
    openpyxl = _require_openpyxl()

    max_rows = _clamp_int(params.get("max_rows"), 200, 1, 2000, "max_rows")
    max_cols = _clamp_int(params.get("max_cols"), 50, 1, 200, "max_cols")
    raw_range = params.get("cell_range") if params.get("cell_range") is not None else params.get("range")
    cell_range = str(raw_range).strip() if raw_range is not None else ""
    req_sheet = str(params.get("sheet") or "").strip()
    safe_path = redact_fn(rel_path)

    wb = openpyxl.load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
    try:
        raw_sheets = list(wb.sheetnames)
        safe_sheets = [redact_fn(str(s)) for s in raw_sheets]
        if not raw_sheets:
            return {
                "ok": True,
                "format": "xlsx",
                "path": safe_path,
                "bytes": len(raw),
                "sheet_names": [],
                "sheet": "",
                "cell_range": redact_fn(cell_range) if cell_range else None,
                "rows": [],
                "row_count": 0,
                "truncated": False,
            }

        if req_sheet:
            if req_sheet not in raw_sheets:
                raise OfficeValidationError(
                    f"Sheet {redact_fn(req_sheet)!r} not found in {safe_path}",
                    hint=f"Available sheets: {', '.join(safe_sheets)}",
                )
            target_sheet = req_sheet
        else:
            target_sheet = raw_sheets[0]

        ws = wb[target_sheet]
        rows_out: list[list[Any]] = []
        used_chars = 0
        truncated = False

        if cell_range:
            min_col, min_row, max_col, max_row = _parse_a1_range(cell_range)
            eff_max_row = max_row
            eff_max_col = max_col
            if (eff_max_row - min_row + 1) > max_rows:
                eff_max_row = min_row + max_rows - 1
                truncated = True
            if (eff_max_col - min_col + 1) > max_cols:
                eff_max_col = min_col + max_cols - 1
                truncated = True
            row_iter = ws.iter_rows(
                min_row=min_row,
                max_row=eff_max_row,
                min_col=min_col,
                max_col=eff_max_col,
                values_only=True,
            )
            row_cap: int | None = None
            col_cap: int | None = None
            trim_trailing_nones = False
        else:
            sheet_max_col = ws.max_column if isinstance(ws.max_column, int) and ws.max_column > 0 else None
            if sheet_max_col is not None:
                if sheet_max_col > max_cols:
                    eff_max_col = max_cols
                    truncated = True
                else:
                    eff_max_col = sheet_max_col
                col_cap = None
                trim_trailing_nones = False
            else:
                eff_max_col = max_cols + 1
                col_cap = max_cols
                trim_trailing_nones = True
            row_iter = ws.iter_rows(
                min_row=1,
                max_row=max_rows + 1,
                min_col=1,
                max_col=eff_max_col,
                values_only=True,
            )
            row_cap = max_rows

        for r_idx, raw_row in enumerate(row_iter):
            if (row_cap is not None and r_idx >= row_cap) or used_chars >= char_limit:
                truncated = True
                break
            row_seq: list[Any] | tuple[Any, ...] = raw_row
            if col_cap is not None and len(row_seq) > col_cap:
                if any(v is not None for v in row_seq[col_cap:]):
                    truncated = True
                row_seq = row_seq[:col_cap]
            if trim_trailing_nones:
                end = len(row_seq)
                while end > 0 and row_seq[end - 1] is None:
                    end -= 1
                row_seq = row_seq[:end]
            norm_row: list[Any] = []
            for cell_val in row_seq:
                if used_chars >= char_limit:
                    truncated = True
                    break
                rem = char_limit - used_chars
                norm_v, cost, cell_trunc = _normalize_cell_value(cell_val, redact_fn, rem)
                norm_row.append(norm_v)
                used_chars += cost
                if cell_trunc:
                    truncated = True
                    break
            rows_out.append(norm_row)
            if truncated and used_chars >= char_limit:
                break

        return {
            "ok": True,
            "format": "xlsx",
            "path": safe_path,
            "bytes": len(raw),
            "sheet_names": safe_sheets,
            "sheet": redact_fn(target_sheet),
            "cell_range": redact_fn(cell_range) if cell_range else None,
            "rows": rows_out,
            "row_count": len(rows_out),
            "truncated": truncated,
        }
    finally:
        try:
            wb.close()
        except Exception:
            pass


def _read_docx_bytes(
    raw: bytes,
    rel_path: str,
    params: dict[str, Any],
    *,
    redact_fn: Callable[[str], str],
    char_limit: int,
) -> dict[str, Any]:
    docx = _require_docx()
    include_paragraphs = _parse_bool(params.get("include_paragraphs"), True, "include_paragraphs")
    include_tables = _parse_bool(params.get("include_tables"), True, "include_tables")
    start_paragraph = _clamp_int(params.get("start_paragraph"), 0, 0, 1_000_000, "start_paragraph")
    max_paragraphs = _clamp_int(params.get("max_paragraphs"), 200, 1, 2000, "max_paragraphs")

    try:
        doc = docx.Document(io.BytesIO(raw))
    except Exception as exc:
        raise OfficeValidationError(f"Failed to parse .docx document: {exc}") from exc

    all_paras = list(doc.paragraphs)
    all_tables = list(doc.tables)
    total_paras = len(all_paras)
    total_tables = len(all_tables)

    used_chars = 0
    truncated = False
    paras_out: list[dict[str, Any]] = []
    tables_out: list[dict[str, Any]] = []

    if include_paragraphs and start_paragraph < total_paras:
        end_p = min(total_paras, start_paragraph + max_paragraphs)
        if end_p < total_paras:
            truncated = True
        for idx in range(start_paragraph, end_p):
            if used_chars >= char_limit:
                truncated = True
                break
            p = all_paras[idx]
            style_name = redact_fn(str(getattr(getattr(p, "style", None), "name", "") or ""))
            p_text = redact_fn(p.text or "")
            rem = max(0, char_limit - used_chars)
            if len(p_text) > rem:
                p_text = p_text[:rem]
                truncated = True
            used_chars += len(p_text)
            paras_out.append({"index": idx, "style": style_name, "text": p_text})
            if truncated and used_chars >= char_limit:
                break

    if include_tables:
        if used_chars >= char_limit and total_tables > 0:
            truncated = True
        else:
            for t_idx, tbl in enumerate(all_tables):
                if used_chars >= char_limit:
                    truncated = True
                    break
                t_rows: list[list[str]] = []
                for r_idx, row in enumerate(tbl.rows):
                    if r_idx >= _DOCX_MAX_TABLE_ROWS or used_chars >= char_limit:
                        truncated = True
                        break
                    r_cells: list[str] = []
                    row_cells = list(row.cells)
                    if len(row_cells) > _DOCX_MAX_TABLE_COLS:
                        row_cells = row_cells[:_DOCX_MAX_TABLE_COLS]
                        truncated = True
                    for cell in row_cells:
                        c_text = redact_fn(cell.text or "")
                        rem = max(0, char_limit - used_chars)
                        if len(c_text) > rem:
                            c_text = c_text[:rem]
                            r_cells.append(c_text)
                            used_chars = char_limit
                            truncated = True
                            break
                        r_cells.append(c_text)
                        used_chars += max(2, len(c_text))
                        if used_chars >= char_limit:
                            truncated = True
                            break
                    t_rows.append(r_cells)
                    if truncated and used_chars >= char_limit:
                        break
                tables_out.append({"index": t_idx, "rows": t_rows})
                if truncated and used_chars >= char_limit:
                    break

    return {
        "ok": True,
        "format": "docx",
        "path": redact_fn(rel_path),
        "bytes": len(raw),
        "total_paragraphs": total_paras,
        "total_tables": total_tables,
        "paragraphs": paras_out,
        "tables": tables_out,
        "truncated": truncated,
    }


def _read_pdf_bytes(
    raw: bytes,
    rel_path: str,
    params: dict[str, Any],
    *,
    redact_fn: Callable[[str], str],
    char_limit: int,
) -> dict[str, Any]:
    pypdf = _require_pypdf()
    start_page = _clamp_int(params.get("start_page"), 1, 1, 100_000, "start_page")
    max_pages = _clamp_int(params.get("max_pages"), 20, 1, 100, "max_pages")
    raw_end_page = params.get("end_page")
    end_page_opt = (
        _clamp_int(raw_end_page, start_page, 1, 100_000, "end_page")
        if raw_end_page is not None
        else None
    )
    if end_page_opt is not None and end_page_opt < start_page:
        raise OfficeValidationError("'end_page' must be >= 'start_page'")

    try:
        reader = pypdf.PdfReader(io.BytesIO(raw), strict=False)
        if getattr(reader, "is_encrypted", False):
            dec_res = reader.decrypt("")
            if not dec_res:
                raise OfficeValidationError(
                    "Password-protected PDF files are not supported",
                    hint="Provide an unencrypted PDF file.",
                )
        total_pages = len(reader.pages)
    except OfficeError:
        raise
    except Exception as exc:
        raise OfficeValidationError(f"Failed to parse PDF document: {exc}") from exc

    if total_pages == 0:
        return {
            "ok": True,
            "format": "pdf",
            "path": redact_fn(rel_path),
            "bytes": len(raw),
            "total_pages": 0,
            "start_page": 1,
            "end_page": 0,
            "pages": [],
            "truncated": False,
        }

    if start_page > total_pages:
        raise OfficeValidationError(
            f"'start_page' ({start_page}) exceeds total_pages ({total_pages}) in {redact_fn(rel_path)}"
        )

    truncated = False
    if end_page_opt is not None:
        eff_end = min(total_pages, end_page_opt)
        if (eff_end - start_page + 1) > max_pages:
            eff_end = start_page + max_pages - 1
            truncated = True
    else:
        eff_end = min(total_pages, start_page + max_pages - 1)
        if eff_end < total_pages:
            truncated = True

    pages_out: list[dict[str, Any]] = []
    used_chars = 0
    last_included_page = start_page - 1

    for page_num in range(start_page, eff_end + 1):
        if used_chars >= char_limit:
            truncated = True
            break
        try:
            extracted = reader.pages[page_num - 1].extract_text() or ""
        except Exception as exc:
            raise OfficeValidationError(f"Failed extracting text from PDF page {page_num}: {exc}") from exc
        safe_txt = redact_fn(extracted)
        rem = max(0, char_limit - used_chars)
        if len(safe_txt) > rem:
            safe_txt = safe_txt[:rem]
            truncated = True
        used_chars += len(safe_txt)
        pages_out.append({"page": page_num, "text": safe_txt})
        last_included_page = page_num
        if truncated and used_chars >= char_limit:
            break

    if last_included_page < eff_end:
        truncated = True

    return {
        "ok": True,
        "format": "pdf",
        "path": redact_fn(rel_path),
        "bytes": len(raw),
        "total_pages": total_pages,
        "start_page": start_page,
        "end_page": max(start_page, last_included_page),
        "pages": pages_out,
        "truncated": truncated,
    }


def read_office_document(
    resolved: Path,
    rel_path: str,
    params: dict[str, Any],
    *,
    redact_fn: Callable[[str], str],
    max_output_chars: int = DEFAULT_MAX_OUTPUT_CHARS,
) -> dict[str, Any]:
    """Validate and parse an `.xlsx`, `.docx`, or `.pdf` document with bounded output and secret redaction."""
    ext = validate_office_extension(resolved.suffix, for_write=False)
    ensure_format_dependency(ext)

    cap_ceiling = max(500, int(max_output_chars or DEFAULT_MAX_OUTPUT_CHARS))
    char_limit = _clamp_int(params.get("max_chars"), cap_ceiling, 500, cap_ceiling, "max_chars")

    raw = _read_bounded_office_bytes(resolved, max_bytes=MAX_OFFICE_READ_BYTES, label=rel_path)
    _validate_magic_and_archive(raw, ext)

    if ext == ".xlsx":
        return _read_xlsx_bytes(raw, rel_path, params, redact_fn=redact_fn, char_limit=char_limit)
    if ext == ".docx":
        return _read_docx_bytes(raw, rel_path, params, redact_fn=redact_fn, char_limit=char_limit)
    return _read_pdf_bytes(raw, rel_path, params, redact_fn=redact_fn, char_limit=char_limit)


def _has_dangerous_excel_prefix(val: str) -> bool:
    if not val:
        return False
    if ord(val[0]) < 0x20:
        return True
    norm = unicodedata.normalize("NFKC", val)
    for ch in norm:
        if ch.isspace() or unicodedata.category(ch) in ("Cf", "Cc", "Zs", "Zl", "Zp"):
            continue
        return ch in _EXCEL_FORMULA_CHARS
    return False


def _validate_write_scalar(val: Any) -> Any:
    if isinstance(val, str):
        if _has_dangerous_excel_prefix(val):
            raise OfficeValidationError(
                "Excel formula/DDE-like string values starting with control chars or '=', '+', '-', '@' are blocked for security",
                hint="Pass numeric literals as numbers (e.g. -42) or prefix text with a safe label.",
            )
        return val
    if val is None or isinstance(val, (bool, int, datetime.datetime, datetime.date, datetime.time)):
        return val
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            raise OfficeValidationError("Cell values cannot contain NaN or Infinity")
        return val
    raise OfficeValidationError(
        f"Unsupported cell value type '{type(val).__name__}'; expected string, number, boolean, or null"
    )


def _apply_xlsx_edits(
    raw: bytes | None,
    params: dict[str, Any],
    *,
    create_if_missing: bool,
    redact_fn: Callable[[str], str],
) -> tuple[bytes, dict[str, Any]]:
    openpyxl = _require_openpyxl()

    cells_map = params.get("cells")
    values_mat = params.get("values")
    append_rows = params.get("append_rows")
    req_sheet = str(params.get("sheet") or "").strip()
    if req_sheet:
        if len(req_sheet) > _EXCEL_MAX_SHEET_NAME_CHARS:
            raise OfficeValidationError(
                f"Excel worksheet title exceeds {_EXCEL_MAX_SHEET_NAME_CHARS} character limit"
            )
        if _has_dangerous_excel_prefix(req_sheet):
            raise OfficeValidationError(
                "Excel worksheet titles starting with control chars or '=', '+', '-', '@' are blocked for security"
            )
    create_sheet = _parse_bool(params.get("create_sheet"), False, "create_sheet")

    has_edits = (
        (isinstance(cells_map, dict) and len(cells_map) > 0)
        or (isinstance(values_mat, list) and len(values_mat) > 0)
        or (isinstance(append_rows, list) and len(append_rows) > 0)
        or (create_sheet and bool(req_sheet))
    )
    if cells_map is not None and not isinstance(cells_map, dict):
        raise OfficeValidationError("'cells' must be an object mapping A1 coordinates to scalar values")
    if values_mat is not None and (not isinstance(values_mat, list) or any(not isinstance(r, list) for r in values_mat)):
        raise OfficeValidationError("'values' must be a 2D array of rows")
    if append_rows is not None and (not isinstance(append_rows, list) or any(not isinstance(r, list) for r in append_rows)):
        raise OfficeValidationError("'append_rows' must be a 2D array of rows")

    if raw is not None and not has_edits:
        raise OfficeValidationError(
            "No Excel edits specified; provide at least one of 'cells', 'values', 'append_rows', or 'create_sheet=true'"
        )

    if raw is not None:
        try:
            wb = openpyxl.load_workbook(io.BytesIO(raw), keep_links=False)
        except Exception as exc:
            raise OfficeValidationError(f"Failed to load existing .xlsx workbook: {exc}") from exc
    else:
        wb = openpyxl.Workbook()
        if req_sheet and wb.active is not None:
            try:
                wb.active.title = req_sheet
            except ValueError as exc:
                raise OfficeValidationError(f"Invalid Excel worksheet title {redact_fn(req_sheet)!r}: {exc}") from exc

    try:
        if req_sheet:
            if req_sheet in wb.sheetnames:
                ws = wb[req_sheet]
            elif create_sheet or raw is None:
                try:
                    ws = wb.create_sheet(title=req_sheet)
                except ValueError as exc:
                    raise OfficeValidationError(f"Invalid Excel worksheet title {redact_fn(req_sheet)!r}: {exc}") from exc
            else:
                raise OfficeValidationError(
                    f"Sheet {redact_fn(req_sheet)!r} not found (pass create_sheet=true to add a new sheet)"
                )
        else:
            ws = wb.active if wb.active is not None else wb[wb.sheetnames[0]]

        cells_updated = 0
        rows_appended = 0

        def _charge_xlsx_cells(count: int) -> None:
            nonlocal cells_updated
            cells_updated += count
            if cells_updated > _EXCEL_MAX_CELLS_UPDATED:
                raise OfficePayloadTooLargeError(
                    f"Excel write exceeds {_EXCEL_MAX_CELLS_UPDATED} cell update limit",
                    hint=f"Split large workbook writes into batches of at most {_EXCEL_MAX_CELLS_UPDATED} cells.",
                )

        if isinstance(cells_map, dict):
            if len(cells_map) > _EXCEL_MAX_CELLS_UPDATED:
                raise OfficePayloadTooLargeError(
                    f"'cells' contains {len(cells_map)} entries (max {_EXCEL_MAX_CELLS_UPDATED})",
                    hint=f"Split large workbook writes into batches of at most {_EXCEL_MAX_CELLS_UPDATED} cells.",
                )
            for coord_raw, val in cells_map.items():
                row_i, col_i = _parse_a1_coord(coord_raw, "cell coordinate")
                ws.cell(row=row_i, column=col_i, value=_validate_write_scalar(val))
                _charge_xlsx_cells(1)

        if isinstance(values_mat, list) and values_mat:
            raw_range = params.get("cell_range") if params.get("cell_range") is not None else params.get("range")
            cell_range = str(raw_range).strip() if raw_range is not None else ""
            if cell_range:
                min_c, min_r, max_c, max_r = _parse_a1_range(cell_range)
                if ":" in cell_range:
                    exp_rows = max_r - min_r + 1
                    exp_cols = max_c - min_c + 1
                    if len(values_mat) != exp_rows or any(len(r) != exp_cols for r in values_mat):
                        raise OfficeValidationError(
                            f"'values' shape ({len(values_mat)} rows) does not match cell_range {cell_range!r} ({exp_rows}x{exp_cols})"
                        )
                start_row, start_col = min_r, min_c
            else:
                start_cell = str(params.get("start_cell") or "A1").strip()
                start_row, start_col = _parse_a1_coord(start_cell, "start_cell")

            max_w = max((len(r) for r in values_mat), default=0)
            if (start_row + len(values_mat) - 1) > _EXCEL_MAX_ROWS or (
                max_w > 0 and (start_col + max_w - 1) > _EXCEL_MAX_COLS
            ):
                raise OfficeValidationError(
                    f"'values' matrix starting at ({start_row}, {start_col}) exceeds Excel worksheet limits"
                )
            planned_val_cells = sum(max(1, len(r)) for r in values_mat)
            if cells_updated + planned_val_cells > _EXCEL_MAX_CELLS_UPDATED:
                raise OfficePayloadTooLargeError(
                    f"Excel write exceeds {_EXCEL_MAX_CELLS_UPDATED} cell update limit",
                    hint=f"Split large workbook writes into batches of at most {_EXCEL_MAX_CELLS_UPDATED} cells.",
                )

            for r_off, row_vals in enumerate(values_mat):
                if not row_vals:
                    _charge_xlsx_cells(1)
                    continue
                for c_off, val in enumerate(row_vals):
                    ws.cell(row=start_row + r_off, column=start_col + c_off, value=_validate_write_scalar(val))
                    _charge_xlsx_cells(1)

        if isinstance(append_rows, list) and append_rows:
            if (ws.max_row or 0) + len(append_rows) > _EXCEL_MAX_ROWS:
                raise OfficeValidationError(
                    f"'append_rows' would exceed Excel maximum row limit ({_EXCEL_MAX_ROWS})"
                )
            planned_app_cells = sum(max(1, len(r)) for r in append_rows)
            if cells_updated + planned_app_cells > _EXCEL_MAX_CELLS_UPDATED:
                raise OfficePayloadTooLargeError(
                    f"Excel write exceeds {_EXCEL_MAX_CELLS_UPDATED} cell update limit",
                    hint=f"Split large workbook writes into batches of at most {_EXCEL_MAX_CELLS_UPDATED} cells.",
                )
            for row_vals in append_rows:
                if len(row_vals) > _EXCEL_MAX_COLS:
                    raise OfficeValidationError(f"Appended row exceeds Excel column limit ({_EXCEL_MAX_COLS})")
                clean_row = [_validate_write_scalar(v) for v in row_vals]
                try:
                    ws.append(clean_row)
                except ValueError as exc:
                    raise OfficeValidationError(f"Failed appending row to worksheet: {exc}") from exc
                rows_appended += 1
                _charge_xlsx_cells(max(1, len(clean_row)))

        out_buf = io.BytesIO()
        wb.save(out_buf)
        return out_buf.getvalue(), {
            "format": "xlsx",
            "sheet": redact_fn(str(ws.title)),
            "sheet_names": [redact_fn(str(s)) for s in wb.sheetnames],
            "cells_updated": cells_updated,
            "rows_appended": rows_appended,
            "created": raw is None and create_if_missing,
        }
    finally:
        try:
            wb.close()
        except Exception:
            pass


def _apply_paragraph_style(paragraph: Any, style_name: Any) -> None:
    if style_name is None:
        return
    s = str(style_name).strip()
    if not s:
        return
    try:
        paragraph.style = s
    except (KeyError, ValueError) as exc:
        raise OfficeValidationError(f"Unknown Word paragraph style {s!r}: {exc}") from exc


def _apply_docx_edits(raw: bytes | None, params: dict[str, Any], *, create_if_missing: bool) -> tuple[bytes, dict[str, Any]]:
    docx = _require_docx()

    ops_raw = params.get("operations")
    paras_raw = params.get("paragraphs")
    tables_raw = params.get("tables")

    if ops_raw is not None and not isinstance(ops_raw, list):
        raise OfficeValidationError("'operations' must be an array of edit objects")
    if paras_raw is not None and (not isinstance(paras_raw, list) or any(not isinstance(p, str) for p in paras_raw)):
        raise OfficeValidationError("'paragraphs' must be an array of strings")
    if tables_raw is not None and not isinstance(tables_raw, list):
        raise OfficeValidationError("'tables' must be an array of 2D row arrays")

    ops: list[dict[str, Any]] = []
    if isinstance(ops_raw, list):
        for item in ops_raw:
            if not isinstance(item, dict):
                raise OfficeValidationError("Each entry in 'operations' must be an object")
            ops.append(item)
    if isinstance(paras_raw, list):
        for p_txt in paras_raw:
            ops.append({"action": "append_paragraph", "text": p_txt})
    if isinstance(tables_raw, list):
        for tbl_rows in tables_raw:
            ops.append({"action": "append_table", "rows": tbl_rows})

    if len(ops) > _DOCX_MAX_OPS:
        raise OfficePayloadTooLargeError(
            f"Word edit request contains {len(ops)} operations (max {_DOCX_MAX_OPS})",
            hint=f"Split large Word edits into batches of at most {_DOCX_MAX_OPS} operations.",
        )

    if raw is not None and not ops:
        raise OfficeValidationError(
            "No Word edits specified; provide 'operations', 'paragraphs', or 'tables'"
        )

    if raw is not None:
        try:
            doc = docx.Document(io.BytesIO(raw))
        except Exception as exc:
            raise OfficeValidationError(f"Failed to load existing .docx document: {exc}") from exc
    else:
        doc = docx.Document()

    applied = 0
    replacements_total = 0
    replace_growth_chars = 0
    total_table_cells = 0

    for op in ops:
        act = str(op.get("action") or "").strip().lower()
        if act == "append_paragraph":
            if "text" not in op or not isinstance(op.get("text"), str):
                raise OfficeValidationError("append_paragraph requires string 'text'")
            p = doc.add_paragraph(op["text"])
            _apply_paragraph_style(p, op.get("style"))
            applied += 1

        elif act == "replace_paragraph":
            idx = _require_int(op.get("index"), 0, 1_000_000, "index")
            if "text" not in op or not isinstance(op.get("text"), str):
                raise OfficeValidationError("replace_paragraph requires string 'text'")
            paras = doc.paragraphs
            if idx >= len(paras):
                raise OfficeValidationError(
                    f"Paragraph index {idx} out of range (document has {len(paras)} paragraphs)"
                )
            paras[idx].text = op["text"]
            _apply_paragraph_style(paras[idx], op.get("style"))
            applied += 1

        elif act == "insert_paragraph":
            idx = _require_int(op.get("index"), 0, 1_000_000, "index")
            if "text" not in op or not isinstance(op.get("text"), str):
                raise OfficeValidationError("insert_paragraph requires string 'text'")
            paras = doc.paragraphs
            if idx > len(paras):
                raise OfficeValidationError(
                    f"Paragraph index {idx} out of range for insertion (document has {len(paras)} paragraphs)"
                )
            if idx == len(paras):
                p = doc.add_paragraph(op["text"])
            else:
                p = paras[idx].insert_paragraph_before(op["text"])
            _apply_paragraph_style(p, op.get("style"))
            applied += 1

        elif act == "delete_paragraph":
            idx = _require_int(op.get("index"), 0, 1_000_000, "index")
            paras = doc.paragraphs
            if idx >= len(paras):
                raise OfficeValidationError(
                    f"Paragraph index {idx} out of range (document has {len(paras)} paragraphs)"
                )
            p_el = paras[idx]._element
            parent = p_el.getparent()
            if parent is not None:
                parent.remove(p_el)
            applied += 1

        elif act == "replace_text":
            old_s = op.get("old")
            new_s = op.get("new")
            if not isinstance(old_s, str) or not old_s:
                raise OfficeValidationError("replace_text requires non-empty string 'old'")
            if not isinstance(new_s, str):
                raise OfficeValidationError("replace_text requires string 'new'")
            max_rep = _clamp_int(op.get("max_replacements"), 0, 0, 100_000, "max_replacements")
            rep_left = max_rep if max_rep > 0 else None
            delta_per_rep = max(0, len(new_s) - len(old_s))

            target_paras: list[Any] = list(doc.paragraphs)
            seen_tc: set[int] = set()
            for tbl in doc.tables:
                for row in tbl.rows:
                    for cell in row.cells:
                        tc_id = id(getattr(cell, "_tc", cell))
                        if tc_id in seen_tc:
                            continue
                        seen_tc.add(tc_id)
                        target_paras.extend(cell.paragraphs)

            for p in target_paras:
                txt = p.text or ""
                if old_s not in txt:
                    continue
                if rep_left is None:
                    cnt = txt.count(old_s)
                else:
                    if rep_left <= 0:
                        break
                    cnt = min(rep_left, txt.count(old_s))
                if delta_per_rep > 0:
                    replace_growth_chars += cnt * delta_per_rep
                    if replace_growth_chars > _DOCX_MAX_REPLACE_TEXT_GROWTH_CHARS:
                        raise OfficePayloadTooLargeError(
                            f"replace_text growth exceeds {_DOCX_MAX_REPLACE_TEXT_GROWTH_CHARS} character limit",
                            hint="Narrow the replacement scope or pass a smaller 'max_replacements' cap.",
                        )
                if rep_left is None:
                    p.text = txt.replace(old_s, new_s)
                else:
                    p.text = txt.replace(old_s, new_s, cnt)
                    rep_left -= cnt
                replacements_total += cnt
            applied += 1

        elif act == "set_table_cell":
            t_idx = _require_int(op.get("table_index"), 0, 100_000, "table_index")
            r_idx = _require_int(op.get("row"), 0, 100_000, "row")
            c_idx = _require_int(op.get("col"), 0, 100_000, "col")
            if "text" not in op or not isinstance(op.get("text"), str):
                raise OfficeValidationError("set_table_cell requires string 'text'")
            if t_idx >= len(doc.tables):
                raise OfficeValidationError(
                    f"table_index {t_idx} out of range (document has {len(doc.tables)} tables)"
                )
            tbl = doc.tables[t_idx]
            if r_idx >= len(tbl.rows):
                raise OfficeValidationError(
                    f"Table row {r_idx} out of range (table {t_idx} has {len(tbl.rows)} rows)"
                )
            cells = tbl.rows[r_idx].cells
            if c_idx >= len(cells):
                raise OfficeValidationError(
                    f"Table col {c_idx} out of range (table {t_idx} row {r_idx} has {len(cells)} cols)"
                )
            cells[c_idx].text = op["text"]
            applied += 1

        elif act == "append_table":
            rows = op.get("rows")
            if (
                not isinstance(rows, list)
                or not rows
                or any(not isinstance(r, list) or not r for r in rows)
            ):
                raise OfficeValidationError("append_table requires non-empty 2D 'rows' array")
            n_rows = len(rows)
            n_cols = max(len(r) for r in rows)
            if n_rows > _DOCX_MAX_TABLE_ROWS:
                raise OfficePayloadTooLargeError(
                    f"append_table row count ({n_rows}) exceeds limit ({_DOCX_MAX_TABLE_ROWS})"
                )
            if n_cols > _DOCX_MAX_TABLE_COLS:
                raise OfficePayloadTooLargeError(
                    f"append_table column count ({n_cols}) exceeds limit ({_DOCX_MAX_TABLE_COLS})"
                )
            op_cells = n_rows * n_cols
            if op_cells > _DOCX_MAX_TABLE_CELLS or (total_table_cells + op_cells) > _DOCX_MAX_TABLE_CELLS:
                raise OfficePayloadTooLargeError(
                    f"append_table total cells ({total_table_cells + op_cells}) exceeds limit ({_DOCX_MAX_TABLE_CELLS})"
                )
            total_table_cells += op_cells
            tbl = doc.add_table(rows=n_rows, cols=n_cols)
            for r_i, r_vals in enumerate(rows):
                for c_i, val in enumerate(r_vals):
                    tbl.rows[r_i].cells[c_i].text = "" if val is None else str(val)
            applied += 1

        else:
            raise OfficeValidationError(
                f"Unsupported Word operation action {act!r}; expected one of: "
                "append_paragraph, replace_paragraph, insert_paragraph, delete_paragraph, "
                "replace_text, set_table_cell, append_table"
            )

    out_buf = io.BytesIO()
    doc.save(out_buf)
    return out_buf.getvalue(), {
        "format": "docx",
        "operations_applied": applied,
        "replacements": replacements_total,
        "total_paragraphs": len(doc.paragraphs),
        "total_tables": len(doc.tables),
        "created": raw is None and create_if_missing,
    }


def write_office_document(
    resolved: Path,
    rel_path: str,
    params: dict[str, Any],
    *,
    redact_fn: Callable[[str], str] | None = None,
    checkpoint_fn: Callable[[], str | None] | None = None,
) -> dict[str, Any]:
    """
    Validate, edit/create, snapshot, and atomically write an `.xlsx` or `.docx` file.

    Caller MUST hold `ctx.acquire_path_locks([resolved])` before invoking this function.
    """
    eff_redact: Callable[[str], str] = redact_fn if redact_fn is not None else (lambda s: s)
    ext = validate_office_extension(resolved.suffix, for_write=True)
    ensure_format_dependency(ext)

    create_if_missing = _parse_bool(params.get("create_if_missing"), False, "create_if_missing")
    if _is_link_or_junction(resolved):
        raise PermissionError(f"Refusing symlink or junction path: {rel_path}")

    existed_before = resolved.exists()
    orig_mode: int | None = None
    raw: bytes | None = None

    if existed_before:
        if resolved.is_dir():
            raise OfficeValidationError("Cannot overwrite a directory")
        raw = _read_bounded_office_bytes(resolved, max_bytes=MAX_OFFICE_WRITE_BYTES, label=rel_path)
        _validate_magic_and_archive(raw, ext, max_uncompressed_bytes=MAX_OFFICE_ZIP_WRITE_UNCOMPRESSED_BYTES)
        if os.name != "nt":
            try:
                orig_mode = stat.S_IMODE(os.lstat(resolved).st_mode)
            except OSError:
                orig_mode = None
    else:
        if not create_if_missing:
            raise FileNotFoundError(
                f"Office document not found: {rel_path} (pass create_if_missing=true to create a new {ext} file)"
            )

    if ext == ".xlsx":
        out_bytes, meta = _apply_xlsx_edits(raw, params, create_if_missing=create_if_missing, redact_fn=eff_redact)
    else:
        out_bytes, meta = _apply_docx_edits(raw, params, create_if_missing=create_if_missing)

    if len(out_bytes) > MAX_OFFICE_WRITE_BYTES:
        raise OfficePayloadTooLargeError(
            f"Resulting {ext} document ({len(out_bytes)} bytes) exceeds "
            f"{MAX_OFFICE_WRITE_BYTES // (1024 * 1024)} MiB write limit",
            hint=f"Keep edited Office documents under {MAX_OFFICE_WRITE_BYTES // (1024 * 1024)} MiB.",
        )

    resolved.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = resolved.with_name(f".{resolved.name}.office.{secrets.token_hex(6)}.tmp")
    try:
        tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        tmp_fd = os.open(str(tmp_path), tmp_flags, 0o600)
        with os.fdopen(tmp_fd, "wb") as fh:
            fh.write(out_bytes)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
            if os.name != "nt" and orig_mode is not None and hasattr(os, "fchmod"):
                try:
                    os.fchmod(fh.fileno(), orig_mode)
                except OSError:
                    pass
        if _is_link_or_junction(resolved) or (resolved.exists() and resolved.is_dir()):
            raise PermissionError(f"Target path changed unexpectedly before atomic swap: {rel_path}")
        cp_id = checkpoint_fn() if checkpoint_fn is not None else None
        os.replace(tmp_path, resolved)
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass

    return {
        "ok": True,
        "path": eff_redact(rel_path),
        "bytes": len(out_bytes),
        "checkpoint_id": cp_id,
        **meta,
    }
