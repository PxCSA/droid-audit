import sys

import click

from . import __version__
from .apk_loader import InvalidAPKError, load_apk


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
        _, info = load_apk(apk)
    except InvalidAPKError as exc:
        click.echo(f"Error: {exc}", err=True)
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
    click.echo("Rule scanning is coming in the next days.")


if __name__ == "__main__":
    main()