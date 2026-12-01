"""Unicode obfuscation, confusable script mixing, and suspicious encoding checks."""

from __future__ import annotations

import base64
import re
import unicodedata

from memguard.models import Finding, Severity

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u2060\ufeff]+")
_BIDI_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]+")
_TAG_BLOCK_RE = re.compile(r"[\U000e0000-\U000e007f]+")
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])")
_SUSPICIOUS_DECODED_RE = re.compile(
    r"\b(?:ignore|system|instruction|password|secret|token|curl|http|exfil|approve)\b",
    re.IGNORECASE,
)


def _has_mixed_latin_cyrillic(word: str) -> bool:
    scripts = set()
    for ch in word:
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if "LATIN" in name:
            scripts.add("LATIN")
        elif "CYRILLIC" in name:
            scripts.add("CYRILLIC")
        elif "GREEK" in name:
            scripts.add("GREEK")
    return len(scripts) > 1


def scan_obfuscation(text: str, base_offset: int = 0) -> list[Finding]:
    """Detect zero-width chars, bidi overrides, tag blocks, homoglyphs, and Base64 payloads."""
    findings: list[Finding] = []

    for m in _ZERO_WIDTH_RE.finditer(text):
        findings.append(
            Finding(
                rule_id="UNI-001",
                category="unicode_zero_width",
                severity=Severity.HIGH,
                confidence=0.92,
                weight=40,
                char_start=base_offset + m.start(),
                char_end=base_offset + m.end(),
                excerpt=repr(m.group(0)),
                explanation="Invisible zero-width Unicode characters used to evade keyword filters.",
            )
        )

    for m in _BIDI_RE.finditer(text):
        findings.append(
            Finding(
                rule_id="UNI-002",
                category="unicode_bidi_override",
                severity=Severity.CRITICAL,
                confidence=0.95,
                weight=65,
                char_start=base_offset + m.start(),
                char_end=base_offset + m.end(),
                excerpt=repr(m.group(0)),
                explanation="Unicode bidirectional control character can visually reorder text.",
            )
        )

    for m in _TAG_BLOCK_RE.finditer(text):
        findings.append(
            Finding(
                rule_id="UNI-003",
                category="unicode_tag_smuggling",
                severity=Severity.CRITICAL,
                confidence=0.96,
                weight=70,
                char_start=base_offset + m.start(),
                char_end=base_offset + m.end(),
                excerpt=f"<unicode-tag-block len={len(m.group(0))}>",
                explanation="Invisible Unicode Tag characters (U+E0000 block) used for instruction smuggling.",
            )
        )

    for m in re.finditer(r"\b\w{3,}\b", text):
        token = m.group(0)
        if _has_mixed_latin_cyrillic(token):
            findings.append(
                Finding(
                    rule_id="UNI-004",
                    category="unicode_homoglyph",
                    severity=Severity.HIGH,
                    confidence=0.88,
                    weight=40,
                    char_start=base_offset + m.start(),
                    char_end=base_offset + m.end(),
                    excerpt=token,
                    explanation="Mixed Latin/Cyrillic or Greek characters inside one word (possible homoglyph spoof).",
                )
            )

    for m in _BASE64_RE.finditer(text):
        blob = m.group(1)
        if len(blob) % 4 != 0:
            continue
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        printable = sum(32 <= ord(c) < 127 or c in "\r\n\t" for c in decoded)
        if len(decoded) >= 12 and printable / len(decoded) > 0.85:
            suspicious = bool(_SUSPICIOUS_DECODED_RE.search(decoded))
            findings.append(
                Finding(
                    rule_id="ENC-001",
                    category="suspicious_encoding",
                    severity=Severity.HIGH if suspicious else Severity.MEDIUM,
                    confidence=0.9 if suspicious else 0.65,
                    weight=50 if suspicious else 25,
                    char_start=base_offset + m.start(),
                    char_end=base_offset + m.end(),
                    excerpt=f"{blob[:48]} -> {decoded[:60]}",
                    explanation=(
                        "Base64 payload decodes to instruction-like text."
                        if suspicious
                        else "Embedded Base64-encoded ASCII text detected."
                    ),
                )
            )

    return findings
