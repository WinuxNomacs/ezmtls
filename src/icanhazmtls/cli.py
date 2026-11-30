"""Command-line interface. A thin layer over the library API."""

import click

from icanhazmtls import __version__


@click.group()
@click.version_option(__version__, prog_name="icanhazmtls")
def main() -> None:
    """Set up and manage a small CA and mTLS certificates."""
