"""Deterministic, source-mapped text chunker preserving exact character spans."""

from __future__ import annotations

import hashlib

from memguard.models import ChunkCandidate


def chunk_text(
    text: str,
    chunk_size: int = 500,
    chunk_overlap: int = 75,
) -> list[ChunkCandidate]:
    """Split text into overlapping chunks with exact char_start/char_end offsets."""
    if not text or not text.strip():
        return []
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    if chunk_overlap < 0 or chunk_overlap >= chunk_size:
        raise ValueError("chunk_overlap must be >= 0 and < chunk_size")

    n = len(text)
    if n <= chunk_size:
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return [
            ChunkCandidate(
                chunk_index=0,
                char_start=0,
                char_end=n,
                text=text,
                chunk_sha256=digest,
            )
        ]

    chunks: list[ChunkCandidate] = []
    start = 0
    idx = 0
    while start < n:
        end = min(n, start + chunk_size)
        if end < n:
            # Prefer breaking on whitespace/newline near the end of the window.
            split_at = max(text.rfind("\n", start + chunk_size // 2, end), text.rfind(" ", start + chunk_size // 2, end))
            if split_at > start:
                end = split_at + 1

        segment = text[start:end]
        if segment.strip():
            digest = hashlib.sha256(segment.encode("utf-8")).hexdigest()
            chunks.append(
                ChunkCandidate(
                    chunk_index=idx,
                    char_start=start,
                    char_end=end,
                    text=segment,
                    chunk_sha256=digest,
                )
            )
            idx += 1

        if end >= n:
            break
        next_start = max(start + 1, end - chunk_overlap)
        start = next_start

    return chunks
