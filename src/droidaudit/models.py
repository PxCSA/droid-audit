"""Core data models: severity, confidence, findings and scan context."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value) -> "Severity":
        return cls[str(value).upper()]


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    description: str
    location: str
    masvs: str
    cwe: str
    remediation: str
    evidence: str | None = None

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.name,
            "confidence": self.confidence.value,
            "description": self.description,
            "location": self.location,
            "masvs": self.masvs,
            "cwe": self.cwe,
            "remediation": self.remediation,
            "evidence": self.evidence,
        }


@dataclass
class ScanContext:
    """Everything a rule may inspect. Grows as we add decompiled code later."""
    apk: object
    info: object
    manifest: object