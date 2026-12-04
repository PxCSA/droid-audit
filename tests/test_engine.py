from lxml import etree

from droidaudit.engine import exceeds_threshold, run_rules
from droidaudit.manifest import parse_manifest_root
from droidaudit.models import ScanContext, Severity
from droidaudit.rules import all_rules
from droidaudit.rules.base import Rule
from droidaudit.rules.manifest_rules import DebuggableRule


def make_ctx(app_attrs=""):
    xml = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="p">'
        f"<application {app_attrs}/></manifest>"
    )
    manifest = parse_manifest_root(etree.fromstring(xml.encode()))
    return ScanContext(apk=None, info=None, manifest=manifest)


class Boom(Rule):
    id = "TEST-BOOM"

    def check(self, ctx):
        raise RuntimeError("boom")


def test_severity_order_and_parse():
    assert Severity.CRITICAL > Severity.HIGH > Severity.MEDIUM > Severity.LOW > Severity.INFO
    assert Severity.parse("high") == Severity.HIGH


def test_debuggable_true_creates_finding():
    findings, errors = run_rules(make_ctx('android:debuggable="true"'))
    assert errors == []
    assert [f.rule_id for f in findings] == ["MANIFEST-001"]
    assert findings[0].severity == Severity.HIGH
    assert findings[0].cwe == "CWE-489"


def test_debuggable_false_or_unset_is_clean():
    assert run_rules(make_ctx('android:debuggable="false"'))[0] == []
    assert run_rules(make_ctx(""))[0] == []


def test_every_rule_has_standards_metadata():
    rules = all_rules()
    assert rules
    for r in rules:
        assert r.id and r.title and r.description and r.remediation, r.id
        assert r.masvs.startswith("MASVS-"), r.id
        assert r.cwe.startswith("CWE-"), r.id


def test_rule_ids_are_unique():
    ids = [r.id for r in all_rules()]
    assert len(ids) == len(set(ids))


def test_threshold():
    findings, _ = run_rules(make_ctx('android:debuggable="true"'))
    assert exceeds_threshold(findings, Severity.HIGH) is True
    assert exceeds_threshold(findings, Severity.CRITICAL) is False
    assert exceeds_threshold(findings, None) is False


def test_failing_rule_is_isolated():
    findings, errors = run_rules(
        make_ctx('android:debuggable="true"'), rules=[Boom(), DebuggableRule()]
    )
    assert len(findings) == 1
    assert errors and errors[0][0] == "TEST-BOOM"