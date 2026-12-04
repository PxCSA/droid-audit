"""Manifest-based rules."""
from ..models import Confidence, Severity
from .base import Rule, register


@register
class DebuggableRule(Rule):
    id = "MANIFEST-001"
    title = "Application is debuggable"
    severity = Severity.HIGH
    confidence = Confidence.HIGH
    masvs = "MASVS-RESILIENCE-4"
    cwe = "CWE-489"
    description = (
        "android:debuggable is true, so anyone with the APK or device access can "
        "attach a debugger, read memory, and run code in the app's context."
    )
    remediation = (
        "Remove android:debuggable from the manifest or set it to false in release "
        "builds. Gradle release builds are non-debuggable by default."
    )

    def check(self, ctx):
        if ctx.manifest.debuggable is True:
            return [
                self.finding(
                    location="AndroidManifest.xml > <application>",
                    evidence='android:debuggable="true"',
                )
            ]
        return []