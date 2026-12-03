# Droid Audit

Droid Audit is a Python project for building static auditing tools for Android
applications. The project is currently at its initial scaffold: audit rules
and APK analysis are not implemented yet.

## Requirements

- Python 3.9 or newer

## Install for development

```shell
python -m pip install -e ".[test]"
```

## CLI

The initial command-line interface provides help and version information:

```shell
droidaudit --help
droidaudit --version
```

## Run tests

```shell
python -m pytest
```
