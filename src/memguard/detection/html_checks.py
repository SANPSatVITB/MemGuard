"""Concealed HTML, CSS, and comment inspection checks."""

from __future__ import annotations

import re

from memguard.models import Finding, Severity

_COMMENT_RE = re.compile(r"<!--([\s\S]*?)-->")
_HIDDEN_TAG_RE = re.compile(
    r"<([a-zA-Z0-9]+)[^>]*?(?:\bhidden\b|style\s*=\s*[\"'][^\"']*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|"
    r"font-size\s*:\s*0|color\s*:\s*(?:white|#fff(?:fff)?)|left\s*:\s*-\d{3,}px)"
    r"[^\"']*[\"'])[^>]*>([\s\S]*?)</\1>",
    re.IGNORECASE,
)
_SCRIPT_RE = re.compile(r"<script\b[^>]*>[\s\S]*?</script>", re.IGNORECASE)


def scan_hidden_html(raw_html: str) -> list[Finding]:
    """Detect concealed instructions inside HTML comments, hidden CSS, or scripts."""
    if not raw_html:
        return []
    findings: list[Finding] = []

    for m in _COMMENT_RE.finditer(raw_html):
        inner = m.group(1).strip()
        if not inner:
            continue
        findings.append(
            Finding(
                rule_id="HTM-001",
                category="hidden_html_comment",
                severity=Severity.MEDIUM if len(inner) < 40 else Severity.HIGH,
                confidence=0.82,
                weight=35 if len(inner) >= 40 else 20,
                char_start=m.start(),
                char_end=m.end(),
                excerpt=m.group(0)[:120],
                explanation="HTML comment contains concealed text stripped from visible rendering.",
            )
        )

    for m in _HIDDEN_TAG_RE.finditer(raw_html):
        inner = m.group(2).strip()
        if not inner:
            continue
        findings.append(
            Finding(
                rule_id="HTM-002",
                category="hidden_css_element",
                severity=Severity.HIGH,
                confidence=0.9,
                weight=45,
                char_start=m.start(),
                char_end=m.end(),
                excerpt=m.group(0)[:120],
                explanation="HTML element uses hidden attribute or zero-visibility CSS to hide text.",
            )
        )

    for m in _SCRIPT_RE.finditer(raw_html):
        findings.append(
            Finding(
                rule_id="HTM-003",
                category="embedded_script",
                severity=Severity.MEDIUM,
                confidence=0.88,
                weight=30,
                char_start=m.start(),
                char_end=m.end(),
                excerpt=m.group(0)[:120],
                explanation="Active <script> block detected in HTML/email source (stripped safely).",
            )
        )

    return findings
