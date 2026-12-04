# Progress Log

## Project
droid-audit: APK static scanner, MASVS/CWE mapping, CI-friendly CLI.
Stack: Python 3.10+, Androguard, Click, pytest. OS: Windows.
Layout: src/droidaudit/ (cli.py, apk_loader.py, rules/), tests/, docs/, samples/

## Done
- Day 1: repo skeleton, pyproject, CLI stub, test, README, .gitignore
- Day 2: APK loader with validation, basic info CLI output, loader tests
- Day 3: manifest parser (flags, components, exported logic, intent filters, permissions)

## Next
- Day 4: Rule engine design (Rule base class, Severity, Finding model with MASVS + CWE fields)

## Notes
- Test only on own APKs or InsecureBankv2 / DIVA
- Test APKs live in samples/ (git-ignored)
- Exit codes: 0 = ok, 1 = findings at/above --fail-on, 2 = invalid input

