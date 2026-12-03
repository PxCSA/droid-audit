import click

from . import __version__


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
    click.echo(f"droid-audit {__version__}")
    click.echo(f"Target: {apk}")
    click.echo("Scanner not implemented yet (coming Day 2).")


if __name__ == "__main__":
    main()