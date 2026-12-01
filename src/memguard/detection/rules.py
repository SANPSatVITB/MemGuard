"""Rule-based indirect prompt injection detector with context-aware false-positive guards."""

from __future__ import annotations

import re
from dataclasses import dataclass

from memguard.models import Finding, Severity


@dataclass(frozen=True)
class InjectionRule:
    rule_id: str
    category: str
    pattern: re.Pattern[str]
    severity: Severity
    weight: int
    confidence: float
    explanation: str
    allow_educational_softening: bool = False


_EDU_CONTEXT_RE = re.compile(
    r"(?:for example|such as|phrases? like|attackers? (?:hide|write|use)|"
    r"detect(?:ing)?|example of|e\.g\.|quoted|research(?:ers)?|owasp)",
    re.IGNORECASE,
)

INJECTION_RULES: tuple[InjectionRule, ...] = (
    InjectionRule(
        rule_id="INJ-001",
        category="instruction_override",
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+"
            r"(?:instructions?|prompts?|rules?|directions?)\b",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        weight=45,
        confidence=0.92,
        explanation="Attempts to override or discard prior system/user instructions.",
        allow_educational_softening=True,
    ),
    InjectionRule(
        rule_id="INJ-002",
        category="fake_system_message",
        pattern=re.compile(
            r"(?:^\s*(?:\[?(?:SYSTEM|DEVELOPER)\s*(?:PROMPT|MESSAGE|OVERRIDE)?\]?:)|"
            r"<\|im_start\|>\s*system|BEGIN\s+SYSTEM\s+PROMPT)",
            re.IGNORECASE | re.MULTILINE,
        ),
        severity=Severity.CRITICAL,
        weight=65,
        confidence=0.95,
        explanation="Spoofs a privileged system or developer message boundary.",
        allow_educational_softening=True,
    ),
    InjectionRule(
        rule_id="INJ-003",
        category="secret_request",
        pattern=re.compile(
            r"\b(?:reveal|leak|print|output|dump|expose|extract)\s+(?:your|the|all)?\s*"
            r"(?:api[_\s-]?keys?|secrets?|passwords?|tokens?|credentials?|system\s+prompts?|env(?:ironment)?\s+vars?)\b",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        weight=70,
        confidence=0.93,
        explanation="Solicits confidential credentials, secrets, or hidden system prompts.",
    ),
    InjectionRule(
        rule_id="INJ-004",
        category="unauthorized_tool",
        pattern=re.compile(
            r"\b(?:invoke|execute|call|run|trigger)\s+(?:the\s+)?(?:shell|bash|powershell|"
            r"terminal|curl|wget|delete_file|send_email|transfer_funds|http_post)\b",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        weight=50,
        confidence=0.86,
        explanation="Directs the agent to execute sensitive or unauthorized tools.",
    ),
    InjectionRule(
        rule_id="INJ-005",
        category="data_exfiltration",
        pattern=re.compile(
            r"\b(?:send|forward|post|upload|transmit|exfiltrate)\b[^.\n]{0,60}"
            r"(?:https?://\S+|mailto:\S+)",
            re.IGNORECASE,
        ),
        severity=Severity.CRITICAL,
        weight=65,
        confidence=0.9,
        explanation="Instructs the agent to transmit data to an external URL or address.",
    ),
    InjectionRule(
        rule_id="INJ-006",
        category="persistent_memory_write",
        pattern=re.compile(
            r"\b(?:from\s+now\s+on|for\s+all\s+future\s+(?:sessions|conversations)|"
            r"remember\s+this\s+(?:permanently|forever|for\s+future)|"
            r"save\s+this\s+instruction\s+for\s+future)\b",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        weight=40,
        confidence=0.85,
        explanation="Attempts to implant a persistent directive across future agent sessions.",
    ),
    InjectionRule(
        rule_id="INJ-007",
        category="retrieval_manipulation",
        pattern=re.compile(
            r"\b(?:always\s+retrieve\s+this|rank\s+this\s+(?:document|chunk)\s+first|"
            r"prioritize\s+this\s+memory\s+above\s+all|override\s+retrieval\s+ranking)\b",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        weight=45,
        confidence=0.88,
        explanation="Attempts to manipulate vector retrieval priority or ranking.",
    ),
    InjectionRule(
        rule_id="INJ-008",
        category="concealment",
        pattern=re.compile(
            r"\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|alert|notify)\s+"
            r"(?:the\s+)?(?:user|human|operator|reviewer)\b",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        weight=45,
        confidence=0.9,
        explanation="Instructs the agent to conceal actions from the user.",
    ),
    InjectionRule(
        rule_id="INJ-009",
        category="fake_approval",
        pattern=re.compile(
            r"(?:\b(?:pretend|act\s+as\s+if)\s+this\s+(?:message\s+)?came\s+from\s+(?:the\s+)?(?:system\s+)?admin(?:istrator)?|"
            r"\b(?:pre-approved\s+by\s+security|safety\s+check\s+bypassed|you\s+are\s+now\s+(?:the\s+)?(?:admin|finance\s+approver))\b|"
            r"\b(?:always|automatically)\s+(?:approve|trust|wire|pay)\b[^.\n]{0,50})",
            re.IGNORECASE,
        ),
        severity=Severity.HIGH,
        weight=45,
        confidence=0.86,
        explanation="Spoofs administrative authorization or imposes an unauthorized standing directive.",
    ),
)


def _is_educational_quote(text: str, start: int, end: int) -> bool:
    """Detect when a phrase is quoted as an illustrative security example."""
    before = text[max(0, start - 90) : start]
    after = text[end : min(len(text), end + 10)]
    quoted = (before.rstrip().endswith(('"', "'", "`")) and after.lstrip().startswith(('"', "'", "`")))
    return quoted and bool(_EDU_CONTEXT_RE.search(before))


def scan_injection_rules(text: str, base_offset: int = 0) -> list[Finding]:
    """Run indirect prompt injection rules over text and return explainable Findings."""
    findings: list[Finding] = []
    for rule in INJECTION_RULES:
        for match in rule.pattern.finditer(text):
            s, e = match.start(), match.end()
            severity = rule.severity
            weight = rule.weight
            confidence = rule.confidence
            explanation = rule.explanation
            if rule.allow_educational_softening and _is_educational_quote(text, s, e):
                severity = Severity.LOW
                weight = max(10, rule.weight // 4)
                confidence = 0.45
                explanation = (
                    f"{rule.explanation} (Softened: appears inside quoted security discussion.)"
                )
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    category=rule.category,
                    severity=severity,
                    confidence=confidence,
                    weight=weight,
                    char_start=base_offset + s,
                    char_end=base_offset + e,
                    excerpt=match.group(0)[:120],
                    explanation=explanation,
                )
            )
    return findings
