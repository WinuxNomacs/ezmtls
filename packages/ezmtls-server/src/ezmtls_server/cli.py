"""Command-line interface of ezmtls-server. A thin layer over the library API."""

from pathlib import Path

import click

from ezmtls._cli import SectionedGroup, address, with_key_passphrase
from ezmtls_server import __version__


class _MainGroup(SectionedGroup):
    sections = (("Testing", ("echo",)),)


_FILE = click.Path(exists=True, dir_okay=False, path_type=Path)


@click.group(
    cls=_MainGroup,
    epilog="""\b
Example (files from an ezcerts CA folder):
  ezmtls-server echo --cert ca/issued/web/fullchain.pem --key ca/issued/web/key.pem \\
      --ca ca/public/ca.crt --crl ca/public/crl-bundle.pem


Run 'ezmtls-server COMMAND --help' for a command's options.
Docs: https://winuxnomacs.github.io/ezmtls/""",
)
@click.version_option(__version__, prog_name="ezmtls-server")
def main() -> None:
    """Receive mTLS connections directly in Python.

    Meant for a trusted network or behind a firewall, when nothing such as nginx can sit in front.
    """


@main.command()
@click.option(
    "--listen", default="127.0.0.1:9443", show_default=True, help="Address and port to listen on."
)
@click.option("--cert", required=True, type=_FILE, help="Server certificate chain (fullchain.pem).")
@click.option(
    "--key",
    type=_FILE,
    help="Its private key, unless --cert holds it. If encrypted, the passphrase comes from"
    " EZMTLS_KEY_PASSPHRASE or is prompted for.",
)
@click.option("--ca", required=True, type=_FILE, help="CA certificate that issues the clients.")
@click.option("--crl", type=_FILE, help="CRL bundle; reloaded when it changes.")
@click.option(
    "--idle-timeout",
    default=60.0,
    show_default=True,
    type=click.FloatRange(1),
    help="Close a connection after this many seconds without data.",
)
def echo(
    listen: str, cert: Path, key: Path | None, ca: Path, crl: Path | None, idle_timeout: float
) -> None:
    """Raw TCP mTLS echo server for testing non-HTTP clients.

    Sends the verified client identity as one JSON line, then echoes each line back.
    """
    import logging

    from ezmtls._net import bind
    from ezmtls_server.echo import echo_server

    logging.basicConfig(level="INFO", format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    host, port = address(listen, "--listen")
    sock = bind(host, port)  # a port in use fails before any passphrase prompt
    try:
        server = with_key_passphrase(
            lambda passphrase: echo_server(
                cert, key, ca=ca, crl=crl, key_passphrase=passphrase, idle_timeout=idle_timeout
            ),
            f"Passphrase for {key or cert}",
        )
        click.echo(f"echo server on {host}:{sock.getsockname()[1]}; Ctrl+C to stop", err=True)
        server.run(sock=sock)
    finally:
        sock.close()
