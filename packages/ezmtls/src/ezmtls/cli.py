"""Command-line interface of ezmtls (the client side). A thin layer over the library API."""

import dataclasses
from pathlib import Path

import click

from ezmtls import __version__
from ezmtls._cli import KEY_ENV, Group, SectionedGroup, passphrase, with_key_passphrase
from ezmtls.est import (
    Enrollment,
    ESTClient,
    _dropped_on_refusal,  # pyright: ignore[reportPrivateUsage]
    _pending_key,  # pyright: ignore[reportPrivateUsage]
)

TOKEN_ENV = "EZMTLS_EST_TOKEN"  # noqa: S105 (a variable name)


class _MainGroup(SectionedGroup):
    sections = (
        ("Clients", ("connect", "crl")),
        ("Certificates from a CA (EST)", ("est",)),
    )


@click.group(
    cls=_MainGroup,
    epilog="""\b
Example:
  ezmtls est enroll https://ca.internal:8443 device-7 --ca ca.crt --out device.pem
  ezmtls connect https://api.internal:8443/ --cert device.pem --ca ca.crt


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
@click.option(
    "--crl",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="CRL bundle: refuse a revoked server (`ezmtls crl fetch` keeps one fresh).",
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
    crl: Path | None,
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
        lambda passphrase: client_context(cert, key, ca=ca, crl=crl, key_passphrase=passphrase),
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


# ----- EST ---------------------------------------------------------------------------------------

_CA_OPTION = click.option(
    "--ca",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="The CA certificate to trust (with ezcerts: public/ca.crt).",
)


@main.group(cls=Group)
def est() -> None:
    """Get and renew certificates from an EST server (RFC 7030), such as ezcerts serve."""


def _report(enrolled: Enrollment, written: list[Path]) -> None:
    cert = enrolled.certificate
    click.echo(f"certificate {cert.subject.rfc4514_string()} (serial {cert.serial_number:x})")
    click.echo(f"  expires: {cert.not_valid_after_utc:%Y-%m-%d %H:%M} UTC")
    click.echo(f"  files:   {', '.join(str(p) for p in written)}")


@est.command("cacerts")
@click.argument("url")
@_CA_OPTION
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path), help="Write here (PEM).")
def est_cacerts(url: str, ca: Path, out: Path | None) -> None:
    """Show the CA certificates the server at URL (https://host[:port]) publishes."""
    from ezmtls._files import atomic_write
    from ezmtls._x509 import cert_pem

    pem = b"".join(cert_pem(c) for c in ESTClient(url, ca=ca).cacerts())
    if out is None:
        click.echo(pem.decode(), nl=False)
    else:
        atomic_write(out, pem)
        click.echo(f"wrote {out}")


@est.command("enroll")
@click.argument("url")
@click.argument("name")
@_CA_OPTION
@click.option(
    "--out",
    required=True,
    type=click.Path(dir_okay=False, path_type=Path),
    help="Certificate file; with no --key-out it holds the key too (owner-only).",
)
@click.option(
    "--key-out", type=click.Path(dir_okay=False, path_type=Path), help="Write the key here."
)
@click.option(
    "--server-key", is_flag=True, help="Let the CA make the key (for devices that cannot)."
)
@click.option("--encrypt-key", is_flag=True, help=f"Encrypt the key (passphrase: {KEY_ENV}).")
def est_enroll(
    url: str,
    name: str,
    ca: Path,
    out: Path,
    key_out: Path | None,
    server_key: bool,
    encrypt_key: bool,
) -> None:
    """Get a first certificate for NAME from the server at URL with a one-time token.

    The token (from `ezcerts token create NAME`) is read from EZMTLS_EST_TOKEN, or prompted for.
    The key is made here and never leaves this machine, unless --server-key.
    """
    for path in (out, key_out):
        if path is not None and path.exists():
            raise click.ClickException(f"{path} exists; renew with `ezmtls est renew` instead")
    secret = (
        passphrase(KEY_ENV, "Passphrase for the new key", confirm=True) if encrypt_key else None
    )
    token = passphrase(TOKEN_ENV, f"Enrollment token for {name}")
    client = ESTClient(url, ca=ca)
    if server_key:
        enrolled = client.serverkeygen(name, token)
    else:
        # The key waits in a .pending file until saved: run again after a lost answer, and the
        # CA answers with the certificate it already issued for it (the token is used up).
        target = key_out or out
        pending = target.with_name(target.name + ".pending")
        key = _pending_key(pending, secret, None)
        with _dropped_on_refusal(pending):
            enrolled = client.enroll(name, token, key=key)
        enrolled = dataclasses.replace(enrolled, pending_key=pending)
    enrolled.save(out, key_out, key_passphrase=secret)
    _report(enrolled, [out, *([key_out] if key_out else [])])


@est.command("renew")
@click.argument("url")
@click.option(
    "--cert",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="The current certificate (with its key, or with --key).",
)
@click.option(
    "--key", type=click.Path(exists=True, dir_okay=False, path_type=Path), help="Its key file."
)
@_CA_OPTION
@click.option(
    "--same-key", is_flag=True, help="Keep the key (keys in hardware; the server must allow it)."
)
@click.option(
    "--if-due",
    is_flag=True,
    help="Only when less than a third of the certificate's lifetime is left (a daily cron job).",
)
def est_renew(
    url: str, cert: Path, key: Path | None, ca: Path, same_key: bool, if_due: bool
) -> None:
    """Renew the certificate in --cert with the server at URL, replacing the files.

    A new key is made unless --same-key; an encrypted key stays encrypted with the same passphrase
    (from EZMTLS_KEY_PASSPHRASE, or prompted for). With one file holding key and certificate, it is
    replaced in a single step.
    """
    client = ESTClient(url, ca=ca)
    used: list[str | None] = []

    def renew(secret: str | None) -> Enrollment:
        result = client.reenroll(cert, key, key_passphrase=secret, same_key=same_key)
        used.append(secret)
        return result

    if if_due:
        from ezmtls.renew import Renewer

        when = Renewer(client, cert, key)
        if not when.due():
            click.echo(f"not due: renewal starts {when.renew_at():%Y-%m-%d %H:%M} UTC")
            return
    renewed = with_key_passphrase(renew, f"Passphrase for {key or cert}")
    renewed.save(cert, key, key_passphrase=used[-1])
    _report(renewed, [cert, *([key] if key else [])])


@est.command("keep")
@click.argument("url")
@click.option(
    "--cert",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="The certificate to keep renewed (with its key, or with --key).",
)
@click.option(
    "--key", type=click.Path(exists=True, dir_okay=False, path_type=Path), help="Its key file."
)
@_CA_OPTION
@click.option(
    "--same-key", is_flag=True, help="Keep the key (keys in hardware; the server must allow it)."
)
@click.option(
    "--interval",
    default=3600.0,
    show_default=True,
    type=click.FloatRange(1),
    help="Seconds between checks (after a failure: 5 minutes, or this if shorter).",
)
def est_keep(
    url: str, cert: Path, key: Path | None, ca: Path, same_key: bool, interval: float
) -> None:
    """Keep renewing the certificate in --cert with the server at URL, until stopped.

    For a service (systemd, a container): it renews once a third of the lifetime is left, logs
    each step, retries failures, and stops on SIGTERM, Ctrl+C or Ctrl+Break.
    """
    import logging
    import signal
    import sys

    from ezmtls.est import _load_key  # pyright: ignore[reportPrivateUsage]
    from ezmtls.renew import Renewer

    logging.basicConfig(level="INFO", format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    def unlock(secret: str | None) -> str | None:
        _load_key(key or cert, secret)  # fails now, not at the first renewal
        return secret

    secret = with_key_passphrase(unlock, f"Passphrase for {key or cert}")
    renewer = Renewer(
        ESTClient(url, ca=ca), cert, key, key_passphrase=secret, same_key=same_key,
        check_every=interval, retry_every=min(300.0, interval),
    )  # fmt: skip

    def stop(sig: int, frame: object) -> None:
        click.echo(f"stopping (signal {sig})", err=True)
        renewer.stop()

    handled = [signal.SIGINT, signal.SIGTERM]
    if sys.platform == "win32":
        handled.append(signal.SIGBREAK)  # Windows: Ctrl+Break
    for sig in handled:
        signal.signal(sig, stop)
    click.echo(
        f"keeping {cert} renewed; renewal starts {renewer.renew_at():%Y-%m-%d %H:%M} UTC", err=True
    )
    renewer.run()


# ----- CRLs --------------------------------------------------------------------------------------


@main.group(cls=Group)
def crl() -> None:
    """Keep the CA's CRLs on this machine, to refuse revoked servers."""


@crl.command("fetch")
@click.argument("url")
@_CA_OPTION
@click.option(
    "--out",
    required=True,
    type=click.Path(dir_okay=False, path_type=Path),
    help="The cached CRL bundle (use it with --crl, or CRLCache in Python).",
)
@click.option(
    "--if-due", is_flag=True, help="Only when half the cached CRLs' lifetime has passed (cron)."
)
def crl_fetch(url: str, ca: Path, out: Path, if_due: bool) -> None:
    """Fetch the CRLs from the CA service at URL (https://host[:port]) into --out.

    They must be signed by the CA in --ca and not older than the cached ones; otherwise the cache
    is kept and the command fails.
    """
    from ezmtls.crl import CRLCache

    cache = CRLCache(url, ca=ca, path=out)
    if if_due and not cache.due():
        click.echo(f"{out} is fresh until {cache.next_update():%Y-%m-%d %H:%M} UTC; not due")
        return
    cache.refresh()
    click.echo(f"wrote {out} (next update {cache.next_update():%Y-%m-%d %H:%M} UTC)")
