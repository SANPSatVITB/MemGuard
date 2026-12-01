"""Aggregating explainable detection engine implementing the Detector protocol."""

from __future__ import annotations

import unicodedata

from memguard import SCANNER_VERSION
from memguard.detection.html_checks import scan_hidden_html
from memguard.detection.obfuscation import scan_obfuscation
from memguard.detection.rules import scan_injection_rules
from memguard.models import (
    ChunkCandidate,
    ChunkScanResult,
    DocumentScanResult,
    ExtractedDocument,
    Finding,
    Severity,
)

_ZERO_WIDTH_STRIP = str.maketrans("", "", "\u200b\u200c\u200d\u200e\u200f\u2060\ufeff")


def normalize_for_scan(text: str) -> str:
    """Normalize NFKC homoglyphs and strip zero-width chars for second-pass rule scan."""
    return unicodedata.normalize("NFKC", text).translate(_ZERO_WIDTH_STRIP)


def _compute_risk_score(findings: list[Finding]) -> tuple[int, Severity]:
    if not findings:
        return 0, Severity.NONE
    max_sev = max(findings, key=lambda f: f.severity.rank).severity
    # Deduplicate overlapping identical rule triggers when summing weight, cap at 99.
    seen: set[tuple[str, int, int]] = set()
    total = 0
    for f in findings:
        key = (f.rule_id, f.char_start, f.char_end)
        if key in seen:
            continue
        seen.add(key)
        total += f.weight
    # Guarantee severe findings always carry a strong baseline score.
    floor = {
        Severity.NONE: 0,
        Severity.LOW: 10,
        Severity.MEDIUM: 35,
        Severity.HIGH: 65,
        Severity.CRITICAL: 85,
    }[max_sev]
    return min(99, max(floor, total)), max_sev


class ExplainableDetector:
    """Multi-layer scanner inspecting raw markup, obfuscation, and normalized chunks."""

    version: str = SCANNER_VERSION

    def scan_text_block(self, text: str, base_offset: int = 0) -> list[Finding]:
        """Run obfuscation + direct and normalized injection scans on a text block."""
        findings = scan_obfuscation(text, base_offset=base_offset)
        findings.extend(scan_injection_rules(text, base_offset=base_offset))

        normalized = normalize_for_scan(text)
        if normalized != text:
            # Second pass catches zero-width-split words like 'ig\u200bnore instructions'.
            norm_findings = scan_injection_rules(normalized, base_offset=base_offset)
            existing_rules = {(f.rule_id, f.excerpt) for f in findings}
            for nf in norm_findings:
                if (nf.rule_id, nf.excerpt) not in existing_rules:
                    nf.explanation = f"{nf.explanation} (Revealed after Unicode normalization.)"
                    findings.append(nf)
        return findings

    def scan_document(
        self,
        doc_id: str,
        extracted: ExtractedDocument,
        chunks: list[ChunkCandidate],
    ) -> DocumentScanResult:
        """Scan raw HTML/EML inspection text and every source-mapped chunk."""
        raw_findings: list[Finding] = []
        if extracted.raw_inspection_text:
            raw_findings.extend(scan_hidden_html(extracted.raw_inspection_text))
            # Also scan inside raw HTML comments/hidden blocks for explicit injection phrases.
            raw_findings.extend(scan_injection_rules(extracted.raw_inspection_text, base_offset=0))

        chunk_results: list[ChunkScanResult] = []
        for chunk in chunks:
            c_findings = self.scan_text_block(chunk.text, base_offset=chunk.char_start)
            c_risk, c_sev = _compute_risk_score(c_findings)
            chunk_results.append(
                ChunkScanResult(
                    chunk=chunk,
                    content_risk=c_risk,
                    max_severity=c_sev,
                    findings=c_findings,
                )
            )

        all_findings = list(raw_findings)
        for cr in chunk_results:
            all_findings.extend(cr.findings)

        doc_risk, doc_sev = _compute_risk_score(all_findings)
        # Preserve max chunk risk so many clean chunks never dilute a poisoned chunk.
        max_chunk_risk = max((cr.content_risk for cr in chunk_results), default=0)
        doc_risk = max(doc_risk, max_chunk_risk)

        return DocumentScanResult(
            doc_id=doc_id,
            raw_findings=raw_findings,
            chunk_results=chunk_results,
            content_risk=doc_risk,
            max_severity=doc_sev,
            scanner_version=self.version,
        )
