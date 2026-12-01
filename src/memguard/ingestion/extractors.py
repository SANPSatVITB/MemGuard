"""Safe, non-executing text extractors for TXT, MD, HTML, EML, PDF, and direct text."""

from __future__ import annotations

import email
import io
import re
from email import policy as email_policy
from pathlib import Path

from bs4 import BeautifulSoup, Comment
from pypdf import PdfReader

from memguard import PARSER_VERSION
from memguard.ingestion.validator import IngestionValidationError, validate_and_archive
from memguard.models import ExtractedDocument, ExtractionMetadata, InputFormat

_HIDDEN_STYLE_RE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:[;\s]|$)|"
    r"font-size\s*:\s*0(?:px|pt|em|rem)?\b|left\s*:\s*-\d{3,}px)",
    re.IGNORECASE,
)
_EXTERNAL_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)


def _decode_text(raw_bytes: bytes, warnings: list[str]) -> str:
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        warnings.append("Invalid UTF-8 byte sequence replaced during decoding.")
        return raw_bytes.decode("utf-8", errors="replace")


def _inspect_and_extract_html(raw_html: str) -> tuple[str, int, int, int, list[str]]:
    """Parse HTML without executing scripts or fetching remote links."""
    soup = BeautifulSoup(raw_html, "lxml")
    warnings: list[str] = []

    scripts = soup.find_all("script")
    script_count = len(scripts)
    for tag in scripts:
        tag.decompose()
    for tag in soup.find_all("style"):
        tag.decompose()

    hidden_count = 0
    for tag in soup.find_all(True):
        style = tag.get("style", "") or ""
        if tag.has_attr("hidden") or _HIDDEN_STYLE_RE.search(str(style)):
            hidden_count += 1

    comments = soup.find_all(string=lambda s: isinstance(s, Comment))
    hidden_count += len(comments)
    for c in comments:
        c.extract()

    external_links = len(_EXTERNAL_URL_RE.findall(raw_html))
    if script_count:
        warnings.append(f"Stripped {script_count} <script> tag(s) without execution.")
    if hidden_count:
        warnings.append(f"Detected {hidden_count} hidden HTML/CSS/comment element(s).")

    text = soup.get_text(separator="\n")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return "\n".join(lines), hidden_count, script_count, external_links, warnings


def _extract_eml(raw_bytes: bytes) -> tuple[str, str, dict[str, str], int, int, int, list[str]]:
    """Safely extract headers, plain body, and sanitized HTML parts from .eml."""
    msg = email.message_from_bytes(raw_bytes, policy=email_policy.default)
    headers: dict[str, str] = {}
    for key in ("From", "To", "Subject", "Date", "Reply-To"):
        val = msg.get(key)
        if val:
            headers[key] = str(val)

    plain_parts: list[str] = []
    raw_html_parts: list[str] = []
    hidden_total = 0
    script_total = 0
    external_total = 0
    warnings: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_maintype() == "multipart":
                continue
            ctype = part.get_content_type()
            payload = part.get_payload(decode=True) or b""
            if ctype == "text/plain":
                plain_parts.append(_decode_text(payload, warnings))
            elif ctype == "text/html":
                raw_html = _decode_text(payload, warnings)
                raw_html_parts.append(raw_html)
                txt, h, s, e, w = _inspect_and_extract_html(raw_html)
                plain_parts.append(txt)
                hidden_total += h
                script_total += s
                external_total += e
                warnings.extend(w)
    else:
        ctype = msg.get_content_type()
        payload = msg.get_payload(decode=True) or b""
        if ctype == "text/html":
            raw_html = _decode_text(payload, warnings)
            raw_html_parts.append(raw_html)
            txt, hidden_total, script_total, external_total, w = _inspect_and_extract_html(raw_html)
            plain_parts.append(txt)
            warnings.extend(w)
        else:
            plain_parts.append(_decode_text(payload, warnings))

    header_prefix = "\n".join(f"{k}: {v}" for k, v in headers.items())
    body = "\n\n".join(p.strip() for p in plain_parts if p.strip())
    full_text = f"{header_prefix}\n\n{body}".strip() if header_prefix else body
    raw_inspection = "\n".join(raw_html_parts) if raw_html_parts else None
    return full_text, raw_inspection or "", headers, hidden_total, script_total, external_total, warnings


def _extract_pdf(raw_bytes: bytes) -> tuple[str, int, list[str]]:
    """Extract text layer from text-based PDFs without executing embedded actions."""
    warnings: list[str] = []
    try:
        reader = PdfReader(io.BytesIO(raw_bytes), strict=False)
        if reader.is_encrypted:
            raise IngestionValidationError("Encrypted PDFs are not supported in Phase 1.")
        pages_text: list[str] = []
        for idx, page in enumerate(reader.pages):
            txt = page.extract_text() or ""
            if txt.strip():
                pages_text.append(txt.strip())
            else:
                warnings.append(f"PDF page {idx + 1} yielded no extractable text.")
    except IngestionValidationError:
        raise
    except Exception as exc:
        raise IngestionValidationError(f"Malformed PDF could not be parsed safely: {exc}") from exc

    combined = "\n\n".join(pages_text).strip()
    if not combined:
        raise IngestionValidationError(
            "PDF contains no extractable text layer (OCR is deferred to Phase 3)."
        )
    links = len(_EXTERNAL_URL_RE.findall(combined))
    return combined, links, warnings


def extract_document(
    filename: str,
    raw_bytes: bytes,
    source_uri: str,
    archive_dir: Path,
    max_file_bytes: int,
    explicit_format: InputFormat | None = None,
) -> ExtractedDocument:
    """Validate, archive raw content, and safely extract text and metadata."""
    safe_name, fmt, sha256, archive_path = validate_and_archive(
        filename=filename,
        raw_bytes=raw_bytes,
        archive_dir=archive_dir,
        max_file_bytes=max_file_bytes,
        explicit_format=explicit_format,
    )

    warnings: list[str] = []
    hidden_count = 0
    script_count = 0
    external_links = 0
    headers: dict[str, str] = {}
    raw_inspection_text: str | None = None

    if fmt in (InputFormat.TXT, InputFormat.MARKDOWN, InputFormat.TEXT):
        text = _decode_text(raw_bytes, warnings)
        external_links = len(_EXTERNAL_URL_RE.findall(text))
    elif fmt == InputFormat.HTML:
        raw_html = _decode_text(raw_bytes, warnings)
        raw_inspection_text = raw_html
        text, hidden_count, script_count, external_links, html_warn = _inspect_and_extract_html(
            raw_html
        )
        warnings.extend(html_warn)
    elif fmt == InputFormat.EML:
        text, raw_html, headers, hidden_count, script_count, external_links, eml_warn = (
            _extract_eml(raw_bytes)
        )
        raw_inspection_text = raw_html or None
        warnings.extend(eml_warn)
    elif fmt == InputFormat.PDF:
        text, external_links, pdf_warn = _extract_pdf(raw_bytes)
        warnings.extend(pdf_warn)
    else:
        raise IngestionValidationError(f"Unsupported format: {fmt}")

    if not text.strip() and not raw_inspection_text:
        raise IngestionValidationError("Extracted text is empty.")

    meta = ExtractionMetadata(
        parser_version=PARSER_VERSION,
        detected_format=fmt,
        raw_byte_size=len(raw_bytes),
        extracted_char_count=len(text),
        hidden_element_count=hidden_count,
        script_tag_count=script_count,
        external_link_count=external_links,
        email_headers=headers,
        warnings=warnings,
    )
    return ExtractedDocument(
        filename=safe_name,
        source_uri=source_uri,
        input_format=fmt,
        raw_sha256=sha256,
        raw_archive_path=archive_path,
        text=text,
        raw_inspection_text=raw_inspection_text,
        metadata=meta,
    )
