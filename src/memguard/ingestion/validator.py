"""File type, size, safety validation, SHA-256 hashing, and raw archival."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from memguard.models import InputFormat

EXTENSION_MAP: dict[str, InputFormat] = {
    ".txt": InputFormat.TXT,
    ".md": InputFormat.MARKDOWN,
    ".markdown": InputFormat.MARKDOWN,
    ".html": InputFormat.HTML,
    ".htm": InputFormat.HTML,
    ".eml": InputFormat.EML,
    ".pdf": InputFormat.PDF,
}


class IngestionValidationError(ValueError):
    """Raised when an uploaded file or text fails safety/format validation."""


def sanitize_filename(filename: str) -> str:
    """Strip directory components and unsafe characters from a filename."""
    base = Path(filename).name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
    return cleaned or "document.txt"


def compute_sha256(data: bytes) -> str:
    """Compute hex SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def detect_format(filename: str, raw_bytes: bytes, explicit_format: InputFormat | None = None) -> InputFormat:
    """Validate extension and basic magic bytes for supported formats."""
    if explicit_format is not None:
        return explicit_format
    ext = Path(filename).suffix.lower()
    if ext not in EXTENSION_MAP:
        allowed = ", ".join(sorted(EXTENSION_MAP))
        raise IngestionValidationError(f"Unsupported file extension '{ext}'. Allowed: {allowed}")
    fmt = EXTENSION_MAP[ext]
    if fmt == InputFormat.PDF and not raw_bytes.lstrip().startswith(b"%PDF-"):
        raise IngestionValidationError("File has .pdf extension but lacks valid %PDF- header.")
    if fmt != InputFormat.PDF and b"\x00" in raw_bytes[:4096]:
        raise IngestionValidationError("Binary null bytes detected in text-based upload.")
    return fmt


def validate_and_archive(
    filename: str,
    raw_bytes: bytes,
    archive_dir: Path,
    max_file_bytes: int,
    explicit_format: InputFormat | None = None,
) -> tuple[str, InputFormat, str, str]:
    """Validate raw input bytes, compute SHA-256, and preserve raw file locally."""
    if not raw_bytes:
        raise IngestionValidationError("Input payload is empty.")
    if len(raw_bytes) > max_file_bytes:
        raise IngestionValidationError(
            f"Input exceeds max size ({len(raw_bytes)} > {max_file_bytes} bytes)."
        )

    safe_name = sanitize_filename(filename)
    fmt = detect_format(safe_name, raw_bytes, explicit_format=explicit_format)
    digest = compute_sha256(raw_bytes)

    archive_dir.mkdir(parents=True, exist_ok=True)
    archive_path = archive_dir / f"{digest[:16]}_{safe_name}"
    if not archive_path.exists():
        archive_path.write_bytes(raw_bytes)

    return safe_name, fmt, digest, str(archive_path)
