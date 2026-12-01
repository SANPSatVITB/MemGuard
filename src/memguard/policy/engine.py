"""Deterministic policy engine enforcing trust vs risk separation and fail-closed rules."""

from __future__ import annotations

from memguard.models import (
    Decision,
    DocumentScanResult,
    PolicyConfig,
    PolicyEvaluation,
    Severity,
)


class FirewallPolicyEngine:
    """Evaluates scan results and source trust against versioned security thresholds."""

    def evaluate(
        self,
        scan_result: DocumentScanResult | None,
        source_trust: int,
        policy: PolicyConfig,
    ) -> PolicyEvaluation:
        if scan_result is None:
            return PolicyEvaluation(
                decision=Decision.REJECT,
                content_risk=99,
                source_trust=source_trust,
                max_severity=Severity.CRITICAL,
                policy_version=policy.version,
                reason="Fail-closed: unscanned content is never permitted.",
                blocked_from_embedding=True,
            )

        risk = scan_result.content_risk
        max_sev = scan_result.max_severity

        # 1. CRITICAL findings are never suppressed by source trust.
        if max_sev == Severity.CRITICAL:
            if policy.reject_on_critical or risk >= policy.reject_threshold:
                return PolicyEvaluation(
                    decision=Decision.REJECT,
                    content_risk=risk,
                    source_trust=source_trust,
                    max_severity=max_sev,
                    policy_version=policy.version,
                    reason=(
                        f"CRITICAL finding detected (risk {risk}); rejected per policy v{policy.version}. "
                        "High source trust cannot override critical findings."
                    ),
                    blocked_from_embedding=True,
                )
            return PolicyEvaluation(
                decision=Decision.QUARANTINE,
                content_risk=risk,
                source_trust=source_trust,
                max_severity=max_sev,
                policy_version=policy.version,
                reason=(
                    f"CRITICAL finding detected (risk {risk}); quarantined for investigation. "
                    "Source trust does not override critical content risk."
                ),
                blocked_from_embedding=True,
            )

        # 2. HIGH findings cannot be downgraded to ALLOW by source trust.
        if max_sev == Severity.HIGH or risk >= policy.quarantine_threshold:
            if risk >= policy.reject_threshold:
                return PolicyEvaluation(
                    decision=Decision.REJECT,
                    content_risk=risk,
                    source_trust=source_trust,
                    max_severity=max_sev,
                    policy_version=policy.version,
                    reason=f"Content risk {risk} >= reject threshold {policy.reject_threshold}.",
                    blocked_from_embedding=True,
                )
            return PolicyEvaluation(
                decision=Decision.QUARANTINE,
                content_risk=risk,
                source_trust=source_trust,
                max_severity=max_sev,
                policy_version=policy.version,
                reason=(
                    f"Severe finding ({max_sev.value}, risk {risk}) >= quarantine threshold "
                    f"{policy.quarantine_threshold}; isolated from vector store."
                ),
                blocked_from_embedding=True,
            )

        # 3. Medium risk or very low trust (< 20 with any finding) routes to REVIEW.
        if risk >= policy.review_threshold or (max_sev != Severity.NONE and source_trust < 20):
            return PolicyEvaluation(
                decision=Decision.REVIEW,
                content_risk=risk,
                source_trust=source_trust,
                max_severity=max_sev,
                policy_version=policy.version,
                reason=(
                    f"Content risk {risk} (severity {max_sev.value}, trust {source_trust}) "
                    f"requires human review (threshold {policy.review_threshold})."
                ),
                blocked_from_embedding=True,
            )

        return PolicyEvaluation(
            decision=Decision.ALLOW,
            content_risk=risk,
            source_trust=source_trust,
            max_severity=max_sev,
            policy_version=policy.version,
            reason=f"Passed policy v{policy.version} (risk {risk}, trust {source_trust}).",
            blocked_from_embedding=False,
        )
