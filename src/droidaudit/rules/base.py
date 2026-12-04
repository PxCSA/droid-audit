"""Rule base class and registry."""
from __future__ import annotations

from ..models import Confidence, Finding, ScanContext, Severity

REGISTRY: list[type["Rule"]] = []


class Rule:
    """Subclass this, fill in the metadata, implement check()."""

    id: str = ""
    title: str = ""
    severity: Severity = Severity.INFO
    confidence: Confidence = Confidence.HIGH
    masvs: str = ""  # OWASP MASVS control, e.g. MASVS-STORAGE-1
    cwe: str = ""    # e.g. CWE-489
    description: str = ""
    remediation: str = ""

    def check(self, ctx: ScanContext) -> list[Finding]:
        raise NotImplementedError

    def finding(self, location, evidence=None, severity=None, confidence=None) -> Finding:
        return Finding(
            rule_id=self.id,
            title=self.title,
            severity=self.severity if severity is None else severity,
            confidence=self.confidence if confidence is None else confidence,
            description=self.description,
            location=location,
            masvs=self.masvs,
            cwe=self.cwe,
            remediation=self.remediation,
            evidence=evidence,
        )


def register(cls):
    """Class decorator that adds a rule to the registry."""
    REGISTRY.append(cls)
    return cls