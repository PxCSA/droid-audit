import sys
from collections import Counter

import click

from . import __version__
from .apk_loader import InvalidAPKError, load_apk
from .manifest import parse_manifest


def _fmt(value):
    return "not set" if value is None else str(value).lower()


@click.command()
@click.argument("apk", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--fail-on",
    type=click.Choice(["critical", "high", "medium", "low"], case_sensitive=False),
    default=None,
    help="Exit with code 1 if any finding at or above this severity is found.",
)
@click.version_option(__version__)
def main(apk, fail_on):
    """Scan an Android APK for security weaknesses."""
    try:
        apk_obj, info = load_apk(apk)
        manifest = parse_manifest(apk_obj)
    except InvalidAPKError as exc:
        click.echo(f"Error: {exc}", err=True)
        sys.exit(2)
    except Exception as exc:
        click.echo(f"Error: could not read manifest: {exc}", err=True)
        sys.exit(2)

    click.echo(f"droid-audit {__version__}")
    click.echo("-" * 50)
    click.echo(f"File         : {info.path}")
    click.echo(f"SHA-256      : {info.sha256}")
    click.echo(f"App name     : {info.app_name}")
    click.echo(f"Package      : {info.package}")
    click.echo(f"Version      : {info.version_name} (code {info.version_code})")
    click.echo(f"Min SDK      : {info.min_sdk}")
    click.echo(f"Target SDK   : {info.target_sdk}")
    click.echo(f"Permissions  : {len(info.permissions)}")
    click.echo("-" * 50)
    click.echo("Manifest")
    click.echo(f"  debuggable        : {_fmt(manifest.debuggable)}")
    click.echo(f"  allowBackup       : {_fmt(manifest.allow_backup)}")
    click.echo(f"  cleartext traffic : {_fmt(manifest.uses_cleartext_traffic)}")
    click.echo(f"  network sec config: {manifest.network_security_config or 'none'}")
    counts = Counter(c.kind for c in manifest.components)
    summary = ", ".join(f"{n} {k}" for k, n in sorted(counts.items())) or "none"
    click.echo(f"  components        : {summary}")
    exported = manifest.exported_components()
    click.echo(f"  exported          : {len(exported)}")
    for c in exported:
        note = " (implicit)" if c.exported_implicitly else ""
        guard = f" [permission: {c.permission}]" if c.permission else ""
        click.echo(f"    - {c.kind}: {c.name}{note}{guard}")
    click.echo("-" * 50)
    click.echo("Rule scanning is coming in the next days.")


if __name__ == "__main__":
    main()