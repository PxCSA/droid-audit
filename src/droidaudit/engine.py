"""Runs rules against a scan context."""
from __future__ import annotations

from .models import Finding, ScanContext, Severity
from .rules import all_rules


def run_rules(ctx: ScanContext, rules=None):
    """Run rules, isolating failures. Returns (findings, errors)."""
    findings: list[Finding] = []
    errors: list[tuple[str, str]] = []
    for rule in rules if rules is not None else all_rules():
        try:
            findings.extend(rule.check(ctx))
        except Exception as exc:
            errors.append((rule.id or type(rule).__name__, str(exc)))
    findings.sort(key=lambda f: (-int(f.severity), f.rule_id, f.location))
    return findings, errors


def exceeds_threshold(findings, threshold: Severity | None) -> bool:
    if threshold is None:
        return False
    return any(f.severity >= threshold for f in findings)