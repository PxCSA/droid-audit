# Progress Log

## Project
droid-audit: APK static scanner, MASVS/CWE mapping, CI-friendly CLI.
Stack: Python 3.10+, Androguard, Click, pytest. OS: Windows.
Layout: src/droidaudit/ (cli.py, apk_loader.py, manifest.py, models.py, engine.py, rules/), tests/, docs/, samples/

## Done
- Day 1: repo skeleton, pyproject, CLI stub, test, README, .gitignore
- Day 2: APK loader with validation, basic info CLI output, loader tests
- Day 3: manifest parser (flags, components, exported logic, intent filters, permissions)
- Day 4: rule engine (Severity, Confidence, Finding, Rule base + registry, engine, --fail-on exit codes), first rule MANIFEST-001 debuggable

## Next
- Day 5: manifest rules: allowBackup, cleartext traffic, low minSdk, exported components without permission

## Notes
- Test only on own APKs or InsecureBankv2 / DIVA
- Test APKs live in samples/ (git-ignored)
- Exit codes: 0 = ok, 1 = findings at/above --fail-on, 2 = invalid input
- Every rule needs: id, title, severity, masvs, cwe, description, remediation (enforced by a test)
- TODO before v1.0: verify every MASVS ID against mas.owasp.org
- Add a rule = new class in src/droidaudit/rules/ with @register; modules are auto-imported
- Paste long files in small pieces (terminal truncates), or use VS Code
