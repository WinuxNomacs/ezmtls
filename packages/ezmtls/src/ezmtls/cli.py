"""Command-line interface of ezmtls (the client side). A thin layer over the library API."""

from pathlib import Path

import click

from ezmtls import __version__
from ezmtls._cli import SectionedGroup, with_key_passphrase


class _MainGroup(SectionedGroup):
    sections = (("Clients", ("connect",)),)


@click.group(
    cls=_MainGroup,
    epilog="""\b
Example:
  ezmtls connect https://api.internal:8443/ --cert alice.pem --ca ca.crt


Run 'ezmtls COMMAND --help' for a command's options.
Docs: https://winuxnomacs.github.io/ezmtls/""",
)
@click.version_option(__version__, prog_name="ezmtls")
def main() -> None:
    """Make mTLS connections with a client certificate.

    Certificates come from your CA (ezcerts or another). A key that needs a passphrase takes it from
    EZMTLS_KEY_PASSPHRASE when set, otherwise it is prompted for.
    """


@main.command(short_help="Test a TLS endpoint with a client certificate.")
@click.argument("target")
@click.option(
    "--cert",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Client certificate: the file from `ezcerts export`, a fullchain.pem (with --key) or a"
    " .p12.",
)
@click.option(
    "--key", type=click.Path(exists=True, dir_okay=False, path_type=Path), help="Private key file."
)
@click.option(
    "--ca",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="The CA certificate to trust (with ezcerts: public/ca.crt in the CA folder).",
)
@click.option("--server-name", help="Name to verify the server against (default: the target host).")
@click.option(
    "--timeout",
    default=10.0,
    show_default=True,
    type=click.FloatRange(0.1),
    help="Seconds to wait for the connection, the handshake and the response.",
)
@click.option(
    "--max-body",
    default=2048,
    show_default=True,
    type=click.IntRange(0),
    help="Bytes of the response to print (0: none).",
)
def connect(
    target: str,
    cert: Path,
    key: Path | None,
    ca: Path,
    server_name: str | None,
    timeout: float,
    max_body: int,
) -> None:
    """Connect to TARGET (https://host:port/path or host:port) with a client certificate.

    Shows the server certificate, TLS version and cipher, and for https:// the response. Exits with
    status 1 and the reason if the connection, the handshake or the server's check of the client
    certificate fails. A key that needs a passphrase takes it from EZMTLS_KEY_PASSPHRASE when set,
    otherwise it is prompted for.
    """
    from ezmtls.probe import probe
    from ezmtls.tls import client_context

    ctx = with_key_passphrase(
        lambda passphrase: client_context(cert, key, ca=ca, key_passphrase=passphrase),
        f"Passphrase for {key or cert}",
    )
    result = probe(target, ctx, server_name=server_name, timeout=timeout)
    server = result.server
    click.echo(f"Connected to {result.host}:{result.port} ({result.address})")
    click.echo(f"  TLS:     {result.tls_version}, {result.cipher}")
    click.echo(f"  server:  {server.subject} (serial {server.serial:x})")
    click.echo(f"  names:   {', '.join(server.sans)}")
    click.echo(f"  expires: {server.not_after:%Y-%m-%d %H:%M} UTC")
    if result.http_status is not None:
        click.echo(f"  HTTP:    {result.http_status}")
    elif not result.data:
        click.echo("  data:    none received (connection open; client certificate accepted)")
    if result.data and max_body:
        click.echo("")
        click.echo(result.data[:max_body].decode("utf-8", errors="replace"))
        if len(result.data) > max_body:
            click.echo(f"... ({len(result.data) - max_body} more bytes)")
