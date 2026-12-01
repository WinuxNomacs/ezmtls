"""Command-line interface. A thin layer over the library API."""

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal, cast

import click

from ezmtls import __version__
from ezmtls._files import atomic_write
from ezmtls.ca import (
    DEFAULT_CA_DAYS,
    DEFAULT_CLIENT_DAYS,
    DEFAULT_CRL_DAYS,
    DEFAULT_ROOT_CRL_DAYS,
    DEFAULT_ROOT_DAYS,
    DEFAULT_SERVER_DAYS,
    MIN_CA_PASSPHRASE,
    CertificateAuthority,
    IssuedCertificate,
    RevocationReason,
)
from ezmtls.errors import EzmtlsError, PassphraseRequiredError

HOME_ENV = "EZMTLS_HOME"
ROOT_ENV = "EZMTLS_ROOT_PASSPHRASE"
CA_ENV = "EZMTLS_CA_PASSPHRASE"
KEY_ENV = "EZMTLS_KEY_PASSPHRASE"
EXPORT_ENV = "EZMTLS_EXPORT_PASSPHRASE"

REASONS = (
    "unspecified",
    "key_compromise",
    "affiliation_changed",
    "superseded",
    "cessation_of_operation",
    "privilege_withdrawn",
)


class _Group(click.Group):
    """Turns the library's errors into a one-line message and exit code 1."""

    def invoke(self, ctx: click.Context) -> Any:
        try:
            return super().invoke(ctx)
        except EzmtlsError as exc:
            raise click.ClickException(str(exc)) from exc
        except OSError as exc:
            # A file that cannot be read or written: say which and why, not a traceback.
            where = f"{exc.filename}: " if exc.filename else ""
            raise click.ClickException(f"{where}{exc.strerror or exc}") from exc


# Top-level help lists the commands in the order they are used, under these headings.
SECTIONS = (
    ("Run the CA", ("init", "issue", "sign-csr", "list", "renew", "revoke", "crl", "export")),
    ("Clients", ("connect",)),
    ("CA service", ("token", "serve", "echo")),
    ("Server side", ("nginx",)),
)


class _MainGroup(_Group):
    def format_commands(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        column = max(len(n) for n in self.commands)
        width = formatter.width - 6 - column
        listed: set[str] = set()
        for title, names in SECTIONS:
            rows = [(n.ljust(column), self.commands[n].get_short_help_str(width)) for n in names]
            listed.update(names)
            with formatter.section(title):
                formatter.write_dl(rows)
        if missing := set(self.commands) - listed:
            raise RuntimeError(f"commands missing from SECTIONS: {sorted(missing)}")


def _passphrase(env: str, prompt: str, *, confirm: bool = False) -> str:
    value = os.environ.get(env)
    if value:
        return value
    answer: str = click.prompt(
        f"{prompt} (or set {env})", hide_input=True, confirmation_prompt=confirm
    )
    return answer


def _new_ca_passphrase(env: str, label: str) -> str:
    """Ask for a new root or CA passphrase, refusing a short one straight away."""
    value = _passphrase(
        env, f"New {label} passphrase (at least {MIN_CA_PASSPHRASE} characters)", confirm=True
    )
    if len(value) < MIN_CA_PASSPHRASE:
        raise click.UsageError(
            f"the {label} passphrase must be at least {MIN_CA_PASSPHRASE} characters"
        )
    return value


def _home(ctx: click.Context) -> Path:
    home = cast(Path | None, ctx.find_root().params.get("home"))
    if home is None:
        raise click.UsageError(f"give the CA folder with --home or the {HOME_ENV} variable")
    return home


def _open(ctx: click.Context, *, unlock: bool) -> CertificateAuthority:
    home = _home(ctx)
    passphrase = _passphrase(CA_ENV, "CA passphrase") if unlock else None
    ca = CertificateAuthority.open(home, ca_passphrase=passphrase)
    ctx.call_on_close(ca.close)
    if ca.inventory_rebuilt:
        click.echo(
            "warning: the inventory was missing or unreadable; rebuilt it from the files on disk",
            err=True,
        )
    return ca


def _changeable_by_others_than_root(path: Path) -> bool:
    """Whether a user other than root could replace `path` or its folder (following a symlink).
    Only checked on POSIX, when `path` exists here (the units may be generated elsewhere)."""
    if os.name != "posix" or not path.exists():
        return False
    real = path.resolve()
    stats = [p.stat() for p in (real, real.parent)]
    return any(s.st_uid != 0 or s.st_mode & 0o022 for s in stats)


def _with_key_passphrase[T](load: Callable[[str | None], T], prompt: str) -> T:
    """Load a key with EZMTLS_KEY_PASSPHRASE when set, prompting when the key needs one.

    The variable means "the passphrase for keys that need one": a key that turns out not to be
    encrypted is loaded without it instead of failing.
    """
    from_env = os.environ.get(KEY_ENV) or None
    try:
        return load(from_env)
    except PassphraseRequiredError:
        return load(_passphrase(KEY_ENV, prompt))
    except EzmtlsError as exc:
        if from_env is None:
            raise
        try:
            return load(None)  # an unencrypted key, refused only because a passphrase was given
        except PassphraseRequiredError:
            raise exc from None  # it is encrypted: the passphrase was simply wrong


def _key_passphrase(encrypt: bool) -> str | None:
    return (
        _passphrase(KEY_ENV, "Passphrase for the new private key", confirm=True)
        if encrypt
        else None
    )


def _status(cert: IssuedCertificate) -> str:
    if cert.revoked:
        return "revoked"
    if cert.expired():
        return "expired"
    return "valid" if cert.current else "superseded"


def _report(cert: IssuedCertificate) -> None:
    click.echo(f"{cert.profile.value} certificate {cert.name!r} (serial {cert.serial:x})")
    click.echo(f"  names:   {', '.join(cert.sans)}")
    click.echo(f"  expires: {cert.not_after:%Y-%m-%d %H:%M} UTC")
    click.echo(f"  files:   {cert.folder}")


@click.group(
    cls=_MainGroup,
    epilog="""\b
Example:
  export EZMTLS_HOME=~/my-ca
  ezmtls init "My Project"
  ezmtls issue server web --san localhost --san 127.0.0.1
  ezmtls issue client alice
  ezmtls export alice --out alice.pem


Run 'ezmtls COMMAND --help' for a command's options.
Docs: https://winuxnomacs.github.io/ezmtls/""",
)
@click.version_option(__version__, prog_name="ezmtls")
@click.option(
    "--home",
    envvar=HOME_ENV,
    type=click.Path(file_okay=False, path_type=Path),
    help=f"The CA folder (or set {HOME_ENV}).",
)
def main(home: Path | None) -> None:
    """Set up and manage a small CA and mTLS certificates.

    Passphrases are read from EZMTLS_ROOT_PASSPHRASE, EZMTLS_CA_PASSPHRASE,
    EZMTLS_KEY_PASSPHRASE and EZMTLS_EXPORT_PASSPHRASE when set, otherwise prompted for.
    """


@main.command()
@click.argument("name")
@click.option("--org", help="Organization name in the CA certificates.")
@click.option("--permit-dns", multiple=True, help="Only issue for this domain and its subdomains.")
@click.option("--permit-ip", multiple=True, help="Only issue for IPs in this range (CIDR).")
@click.option(
    "--root-days",
    default=DEFAULT_ROOT_DAYS,
    show_default=True,
    type=click.IntRange(1),
    help="Lifetime of the root certificate.",
)
@click.option(
    "--ca-days",
    default=DEFAULT_CA_DAYS,
    show_default=True,
    type=click.IntRange(1),
    help="Lifetime of the intermediate (issuing) CA certificate.",
)
@click.option(
    "--crl-days",
    default=DEFAULT_CRL_DAYS,
    show_default=True,
    type=click.IntRange(1),
    help="How long the first CRL is valid; publish a new one before then.",
)
@click.option(
    "--crl-url",
    help="Base URL where the CRLs are published (e.g. http://ca.internal, the CA service);"
    " certificates then name it. Fixed for the life of the CA.",
)
@click.pass_context
def init(
    ctx: click.Context,
    name: str,
    org: str | None,
    permit_dns: tuple[str, ...],
    permit_ip: tuple[str, ...],
    root_days: int,
    ca_days: int,
    crl_days: int,
    crl_url: str | None,
) -> None:
    """Create a new CA (root and intermediate) in the CA folder."""
    home = _home(ctx)
    root_pass = _new_ca_passphrase(ROOT_ENV, "root")
    ca_pass = _new_ca_passphrase(CA_ENV, "CA")
    if root_pass == ca_pass:
        click.echo("warning: the root and CA passphrases are the same", err=True)
    with CertificateAuthority.init(
        home,
        name,
        root_passphrase=root_pass,
        ca_passphrase=ca_pass,
        organization=org,
        permitted_dns=permit_dns,
        permitted_ips=permit_ip,
        root_days=root_days,
        ca_days=ca_days,
        crl_days=crl_days,
        crl_url=crl_url,
    ) as ca:
        click.echo(f"Created CA {name!r} in {ca.home}")
        click.echo(f"  trust anchor (give to clients and servers): {ca.root_cert_path}")
        click.echo(f"  CRL bundle (nginx ssl_crl): {ca.crl_bundle_path}")
        click.echo(f"  publish a fresh CRL at least every {crl_days} days: ezmtls crl")


@main.group(cls=_Group)
def issue() -> None:
    """Issue a server or client certificate."""


@issue.command("server")
@click.argument("name")
@click.option("--san", "sans", multiple=True, required=True, help="DNS name or IP (repeatable).")
@click.option("--days", default=DEFAULT_SERVER_DAYS, show_default=True, type=click.IntRange(1))
@click.option("--encrypt-key", is_flag=True, help="Encrypt the private key with a passphrase.")
@click.pass_context
def issue_server(
    ctx: click.Context, name: str, sans: tuple[str, ...], days: int, encrypt_key: bool
) -> None:
    """Issue a certificate for a TLS server."""
    ca = _open(ctx, unlock=True)
    _report(ca.issue_server(name, sans, days=days, key_passphrase=_key_passphrase(encrypt_key)))


@issue.command("admin")
@click.argument("name")
@click.option("--days", default=DEFAULT_CLIENT_DAYS, show_default=True, type=click.IntRange(1))
@click.option("--encrypt-key", is_flag=True, help="Encrypt the private key with a passphrase.")
@click.pass_context
def issue_admin(ctx: click.Context, name: str, days: int, encrypt_key: bool) -> None:
    """Issue an admin client certificate for the CA service's loopback admin API."""
    ca = _open(ctx, unlock=True)
    _report(ca.issue_admin(name, days=days, key_passphrase=_key_passphrase(encrypt_key)))


@issue.command("client")
@click.argument("name")
@click.option("--san", "sans", multiple=True, help="Extra DNS name or IP (repeatable).")
@click.option("--days", default=DEFAULT_CLIENT_DAYS, show_default=True, type=click.IntRange(1))
@click.option("--encrypt-key", is_flag=True, help="Encrypt the private key with a passphrase.")
@click.pass_context
def issue_client(
    ctx: click.Context, name: str, sans: tuple[str, ...], days: int, encrypt_key: bool
) -> None:
    """Issue a certificate for a TLS client."""
    ca = _open(ctx, unlock=True)
    _report(
        ca.issue_client(name, sans=sans, days=days, key_passphrase=_key_passphrase(encrypt_key))
    )


@main.command(
    "sign-csr", short_help="Issue a certificate for a CSR (the key stays with its owner)."
)
@click.argument("name")
@click.argument("csr_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--profile", type=click.Choice(["server", "client"]), required=True)
@click.option("--days", type=click.IntRange(1), help="Default: 90 for servers, 30 for clients.")
@click.option("--replace", is_flag=True, help="Supersede an existing certificate of this name.")
@click.option(
    "--revoke-old", is_flag=True, help="With --replace: revoke the superseded certificate."
)
@click.pass_context
def sign_csr(
    ctx: click.Context,
    name: str,
    csr_file: Path,
    profile: str,
    days: int | None,
    replace: bool,
    revoke_old: bool,
) -> None:
    """Issue a certificate for a key the requester keeps (from a PEM CSR)."""
    ca = _open(ctx, unlock=True)
    issued = ca.sign_csr(
        name, csr_file.read_bytes(), profile, days=days, replace=replace, revoke_old=revoke_old
    )
    _report(issued)


@main.command("list")
@click.option("--all", "show_all", is_flag=True, help="Include superseded certificates.")
@click.pass_context
def list_(ctx: click.Context, show_all: bool) -> None:
    """List issued certificates."""
    ca = _open(ctx, unlock=False)
    certs = ca.list(include_superseded=show_all)
    if not certs:
        click.echo("No certificates issued yet.")
        return
    rows = [
        (
            c.name,
            c.profile.value,
            f"{c.serial:x}"[:12],
            f"{c.not_after:%Y-%m-%d}",
            _status(c),
            ", ".join(c.sans),
        )
        for c in certs
    ]
    headers = ("NAME", "PROFILE", "SERIAL", "EXPIRES", "STATUS", "NAMES")
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]
    for row in (headers, *rows):
        click.echo("  ".join(cell.ljust(w) for cell, w in zip(row, widths, strict=True)).rstrip())


@main.command()
@click.argument("name")
@click.option("--days", type=click.IntRange(1), help="Default: the same lifetime as before.")
@click.option("--revoke-old", is_flag=True, help="Revoke the certificate being replaced.")
@click.option("--encrypt-key", is_flag=True, help="Encrypt the new private key with a passphrase.")
@click.pass_context
def renew(
    ctx: click.Context, name: str, days: int | None, revoke_old: bool, encrypt_key: bool
) -> None:
    """Replace a certificate with a new key and the same names."""
    ca = _open(ctx, unlock=True)
    issued = ca.renew(
        name, days=days, revoke_old=revoke_old, key_passphrase=_key_passphrase(encrypt_key)
    )
    _report(issued)


@main.command()
@click.argument("name")
@click.option(
    "--reason",
    type=click.Choice(REASONS),
    default="unspecified",
    show_default=True,
    help="Reason recorded in the CRL.",
)
@click.option("--serial", help="Revoke an older certificate of this name (hex serial).")
@click.pass_context
def revoke(ctx: click.Context, name: str, reason: str, serial: str | None) -> None:
    """Revoke a certificate and publish the updated CRL."""
    try:
        serial_number = int(serial, 16) if serial else None
    except ValueError as exc:
        raise click.BadParameter(f"not a hex serial: {serial}", param_hint="--serial") from exc
    ca = _open(ctx, unlock=True)
    cert = ca.revoke(name, reason=cast(RevocationReason, reason), serial=serial_number)
    click.echo(f"Revoked {cert.name!r} (serial {cert.serial:x}); CRL bundle: {ca.crl_bundle_path}")


@main.command()
@click.option(
    "--days",
    default=DEFAULT_CRL_DAYS,
    show_default=True,
    type=click.IntRange(1),
    help="How long the intermediate CRL is valid.",
)
@click.option(
    "--with-root", is_flag=True, help="Also refresh the root CRL (needs the root passphrase)."
)
@click.option(
    "--root-days",
    default=DEFAULT_ROOT_CRL_DAYS,
    show_default=True,
    type=click.IntRange(1),
    help="With --with-root: how long the root CRL is valid.",
)
@click.pass_context
def crl(ctx: click.Context, days: int, with_root: bool, root_days: int) -> None:
    """Publish fresh CRLs. Run this on a schedule: servers reject clients once a CRL expires."""
    ca = _open(ctx, unlock=True)
    root_pass = _passphrase(ROOT_ENV, "Root passphrase") if with_root else None
    ca.crl(days=days, root_passphrase=root_pass, root_days=root_days)
    ca_next, root_next = ca.crl_expiry()
    click.echo(f"CRL bundle: {ca.crl_bundle_path}")
    click.echo(f"  intermediate CRL valid until {ca_next:%Y-%m-%d %H:%M} UTC")
    click.echo(f"  root CRL valid until {root_next:%Y-%m-%d %H:%M} UTC")


@main.command(short_help="Write key, certificate and intermediate to one file.")
@click.argument("name")
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["pem", "pkcs12"]),
    default="pem",
    show_default=True,
    help="pem: one text file; pkcs12: a .p12 for browsers, Windows and Java.",
)
@click.option(
    "--out",
    required=True,
    type=click.Path(dir_okay=False, path_type=Path),
    help="File to write (owner-only permissions).",
)
@click.option("--encrypt", is_flag=True, help="Protect the exported file with a passphrase.")
@click.option("--force", is_flag=True, help="Overwrite --out if it exists.")
@click.pass_context
def export(ctx: click.Context, name: str, fmt: str, out: Path, encrypt: bool, force: bool) -> None:
    """Write key, certificate and intermediate to one file (PEM or PKCS#12)."""
    if out.exists() and not force:
        raise click.UsageError(f"{out} exists; pass --force to overwrite it")
    ca = _open(ctx, unlock=False)
    export_pass = (
        _passphrase(EXPORT_ENV, "Passphrase for the exported file", confirm=True)
        if encrypt
        else None
    )
    fmt_lit = cast(Literal["pem", "pkcs12"], fmt)
    data = _with_key_passphrase(
        lambda key_pass: ca.export(
            name, fmt_lit, key_passphrase=key_pass, export_passphrase=export_pass
        ),
        f"Passphrase of the stored key of {name!r}",
    )
    atomic_write(out, data, private=True)
    click.echo(f"Wrote {out}")


@main.command(short_help="Test a TLS endpoint with a client certificate.")
@click.argument("target")
@click.option(
    "--cert",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Client certificate: the file from `export`, a fullchain.pem (with --key) or a .p12.",
)
@click.option(
    "--key", type=click.Path(exists=True, dir_okay=False, path_type=Path), help="Private key file."
)
@click.option(
    "--ca",
    required=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="The CA certificate to trust (the CA's root/ca.crt).",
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

    ctx = _with_key_passphrase(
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


@main.group(cls=_Group)
def token() -> None:
    """One-time enrollment tokens for the CA service."""


@token.command("create")
@click.argument("name")
@click.option("--profile", type=click.Choice(["server", "client"]), required=True)
@click.option("--san", "sans", multiple=True, help="DNS name or IP the certificate will carry.")
@click.option("--days", type=click.IntRange(1), help="Certificate lifetime (default 90 / 30).")
@click.option(
    "--valid-hours",
    default=24.0,
    show_default=True,
    type=click.FloatRange(min=0.01),
    help="How long the token can be used.",
)
@click.pass_context
def token_create(
    ctx: click.Context,
    name: str,
    profile: str,
    sans: tuple[str, ...],
    days: int | None,
    valid_hours: float,
) -> None:
    """Create a single-use token with which NAME can enroll through the service.

    The certificate's names are fixed here. The token is printed once and not stored.
    """
    ca = _open(ctx, unlock=False)
    value = ca.create_token(name, profile, sans=sans, days=days, valid_hours=valid_hours)
    click.echo(value)
    click.echo(
        f"single use, valid for {valid_hours:g} hours: POST a CSR to /enroll with"
        f" 'Authorization: Bearer <token>'",
        err=True,
    )


def _address(value: str, what: str) -> tuple[str, int]:
    """An IP address and a port (0-65535), checked before anything else happens."""
    import ipaddress

    host, sep, port = value.rpartition(":")
    host = host.removeprefix("[").removesuffix("]")
    valid = sep and port.isascii() and port.isdigit() and 0 <= int(port) <= 65535
    try:
        ipaddress.ip_address(host)
    except ValueError:
        valid = False
    if not valid:
        raise click.BadParameter(
            f"use HOST:PORT with an IP address and a port 0-65535, not {value!r}", param_hint=what
        )
    return host, int(port)


def _read_secret_file(path: Path) -> str:
    value = path.read_text(encoding="utf-8").strip()
    if not value:
        raise click.UsageError(f"{path} is empty")
    return value


def _service_passphrase(passphrase_file: Path | None) -> str:
    if passphrase_file is not None:
        return _read_secret_file(passphrase_file)
    return _passphrase(CA_ENV, "CA passphrase")


@main.command()
@click.option("--listen", default="127.0.0.1:8080", show_default=True, help="Public listener.")
@click.option(
    "--tls-cert",
    help="Serve mTLS directly with this server certificate (development; default: plain HTTP"
    " behind nginx, client identity from its headers).",
)
@click.option(
    "--trusted-proxy",
    "trusted_proxies",
    multiple=True,
    help="Address or CIDR of the proxy whose identity headers are believed (default: loopback).",
)
@click.option("--admin-listen", help="Admin API listener, loopback only (e.g. 127.0.0.1:8443).")
@click.option("--admin-cert", help="Server certificate for the admin listener.")
@click.option(
    "--renew-window-days",
    default=10.0,
    show_default=True,
    type=click.FloatRange(0),
    help="Clients may renew through /renew this many days before their certificate expires.",
)
@click.option("--revoke-on-renew", is_flag=True, help="Revoke a certificate when it is renewed.")
@click.option(
    "--crl-days",
    default=30,
    show_default=True,
    type=click.IntRange(2),
    help="Lifetime of each CRL the service publishes (renewed after a third of it).",
)
@click.option(
    "--ca-passphrase-file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help=f"Read the CA passphrase from this file (else {CA_ENV}, else a prompt).",
)
@click.option(
    "--proxy-secret-file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="Proxy mode: believe identity headers only with the secret in this file, which nginx"
    " sends (`ezmtls nginx` generates it). Without it, any local process can pose as nginx.",
)
@click.option(
    "--log-level",
    default="info",
    show_default=True,
    type=click.Choice(["debug", "info", "warning", "error"]),
    help="Lowest level of log messages printed.",
)
@click.pass_context
def serve(
    ctx: click.Context,
    listen: str,
    tls_cert: str | None,
    trusted_proxies: tuple[str, ...],
    admin_listen: str | None,
    admin_cert: str | None,
    renew_window_days: float,
    revoke_on_renew: bool,
    crl_days: int,
    ca_passphrase_file: Path | None,
    proxy_secret_file: Path | None,
    log_level: str,
) -> None:
    """Run the CA service (needs: pip install "ezmtls[server]").

    Serves the CA certificates and CRLs, enrollment with tokens, renewal for clients holding a
    current certificate, and /whoami. Keeps the CRL fresh by itself.
    """
    import asyncio
    import logging

    try:
        from ezmtls.service.core import ServiceConfig
        from ezmtls.service.runner import ServiceRunner
    except ImportError as exc:
        raise click.ClickException(
            f"the CA service needs extra packages: pip install 'ezmtls[server]' ({exc.name})"
        ) from exc
    logging.basicConfig(
        level=log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    if (admin_listen is None) != (admin_cert is None):
        raise click.UsageError("--admin-listen and --admin-cert go together")
    public = _address(listen, "--listen")  # before asking for the passphrase
    admin = _address(admin_listen, "--admin-listen") if admin_listen else None
    config = ServiceConfig(
        home=_home(ctx),
        ca_passphrase=_service_passphrase(ca_passphrase_file),
        renew_window_days=renew_window_days,
        revoke_on_renew=revoke_on_renew,
        crl_days=crl_days,
        trusted_proxies=trusted_proxies or ServiceConfig.trusted_proxies,
        proxy_secret=_read_secret_file(proxy_secret_file) if proxy_secret_file else None,
    )
    runner = ServiceRunner(
        config,
        public=public,
        public_tls_cert=tls_cert,
        admin=admin,
        admin_cert=admin_cert,
    )
    code = asyncio.run(runner.run())
    if runner.ca_work_abandoned:
        # A CA operation is stuck on its thread, which Python cannot stop and would wait for at
        # exit. Every write is atomic and SQLite rolls back an unfinished transaction: exit now.
        logging.getLogger(__name__).critical("exiting without waiting for the stuck CA operation")
        os._exit(code or 1)
    ctx.exit(code)


@main.command()
@click.option(
    "--listen", default="127.0.0.1:9443", show_default=True, help="Address and port to listen on."
)
@click.option("--cert", "cert_name", required=True, help="Server certificate name in the CA.")
@click.option(
    "--idle-timeout",
    default=60.0,
    show_default=True,
    type=click.FloatRange(1),
    help="Close a connection after this many seconds without data.",
)
@click.pass_context
def echo(ctx: click.Context, listen: str, cert_name: str, idle_timeout: float) -> None:
    """Raw TCP mTLS echo server for testing non-HTTP clients.

    Sends the verified client identity as one JSON line, then echoes each line back.
    """
    import asyncio
    import logging

    from ezmtls.service._net import bind
    from ezmtls.service.echo import EchoServer

    logging.basicConfig(level="INFO", format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    host, port = _address(listen, "--listen")
    server = EchoServer(_home(ctx), cert_name, idle_timeout=idle_timeout)
    sock = bind(host, port)
    click.echo(f"echo server on {host}:{sock.getsockname()[1]}; Ctrl+C to stop", err=True)
    try:
        asyncio.run(server.serve(host, port, sock=sock))
    except KeyboardInterrupt:
        pass
    finally:
        sock.close()


@main.command(short_help="Generate nginx, compose and systemd files for this CA.")
@click.option(
    "--out",
    required=True,
    type=click.Path(file_okay=False, path_type=Path),
    help="Folder to write into (created if missing).",
)
@click.option("--app-cert", required=True, help="Server certificate nginx presents for your app.")
@click.option("--app-name", required=True, help="Host name of your app (nginx server_name).")
@click.option(
    "--app-upstream",
    required=True,
    help="Where nginx forwards requests, e.g. http://127.0.0.1:8000 (in compose, an app on the"
    " host is http://host.docker.internal:8000).",
)
@click.option("--app-port", default=443, show_default=True, type=click.IntRange(1, 65535))
@click.option("--ca-service-cert", help="Server certificate for the CA service's own server block.")
@click.option("--ca-name", help="Host name of the CA service (nginx server_name).")
@click.option("--ca-port", default=8443, show_default=True, type=click.IntRange(1, 65535))
@click.option(
    "--service-listen",
    default="127.0.0.1:8080",
    show_default=True,
    help="Host installs: where `ezmtls serve` listens.",
)
@click.option(
    "--host-app-port", type=click.IntRange(0, 65535), help="compose: host port for the app."
)
@click.option(
    "--host-ca-port", type=click.IntRange(0, 65535), help="compose: host port for the CA."
)
@click.option(
    "--publish-all", is_flag=True, help="compose: publish on all interfaces, not 127.0.0.1."
)
@click.option(
    "--subnet",
    default="10.89.0.0/29",
    show_default=True,
    help="compose: network subnet (nginx gets a fixed address in it).",
)
@click.option(
    "--watch-interval",
    default=30,
    show_default=True,
    type=click.IntRange(1, 3600),
    help="compose: seconds between checks for a new CRL or certificate.",
)
@click.option(
    "--wheel",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="compose: install the CA service image from this wheel (default: ezmtls from PyPI,"
    " this version).",
)
@click.option(
    "--executable",
    default="/usr/local/bin/ezmtls",
    show_default=True,
    help="systemd: absolute path of the ezmtls command; it and its environment must be writable"
    " only by root.",
)
@click.option("--no-compose", is_flag=True, help="Do not write the compose project.")
@click.option("--no-systemd", is_flag=True, help="Do not write the systemd units.")
@click.option("--force", is_flag=True, help="Overwrite existing files in --out.")
@click.pass_context
def nginx(
    ctx: click.Context,
    out: Path,
    app_cert: str,
    app_name: str,
    app_upstream: str,
    app_port: int,
    ca_service_cert: str | None,
    ca_name: str | None,
    ca_port: int,
    service_listen: str,
    host_app_port: int | None,
    host_ca_port: int | None,
    publish_all: bool,
    subnet: str,
    watch_interval: int,
    wheel: Path | None,
    executable: str,
    no_compose: bool,
    no_systemd: bool,
    force: bool,
) -> None:
    """Generate nginx server blocks, a compose project and systemd units for this CA.

    nginx requires a valid, unrevoked client certificate for your app and forwards the verified
    identity to it; an optional second server block fronts the CA service.
    """
    import shutil

    from ezmtls.deploy import Deployment, write_deployment

    _address(service_listen, "--service-listen")
    wheel_target = None
    if wheel is not None:
        if no_compose or not ca_service_cert:
            raise click.UsageError(
                "--wheel is only used by the compose project's CA service image: drop it, or add"
                " --ca-service-cert (and leave out --no-compose)"
            )
        wheel_target = out / "compose" / "ca-service" / wheel.name
        if wheel_target.exists() and not force:
            raise click.ClickException(f"{wheel_target} exists; pass --force to overwrite it")
    deployment = Deployment(
        app_cert=app_cert,
        app_server_name=app_name,
        app_upstream=app_upstream,
        app_port=app_port,
        ca_service_cert=ca_service_cert,
        ca_server_name=ca_name,
        ca_port=ca_port,
        service_listen=service_listen,
        host_app_port=host_app_port,
        host_ca_port=host_ca_port,
        publish_all=publish_all,
        subnet=subnet,
        watch_interval=watch_interval,
        wheel=wheel.name if wheel else None,
        executable=executable.replace("\\", "/"),
    )
    ca = _open(ctx, unlock=False)
    written = write_deployment(
        ca, deployment, out, compose=not no_compose, systemd=not no_systemd, force=force
    )
    if wheel is not None and wheel_target is not None:
        shutil.copyfile(wheel, wheel_target)
        written.append(wheel_target)
    for path in written:
        click.echo(f"wrote {path}")
    if not no_systemd and _changeable_by_others_than_root(Path(executable)):
        click.echo(
            f"warning: users other than root can change {executable}, and the systemd unit runs it"
            " with the CA key: install ezmtls where only root can write (see --executable)",
            err=True,
        )
    click.echo(
        "proxy secrets (new on every run): nginx sends them so the upstreams know a request came"
        f" through nginx. Your app checks {out / 'nginx-host' / 'secrets' / 'app_proxy_secret'}"
        " (the compose copy is in compose/secrets/); on a host install copy nginx-host/secrets/*"
        " to /etc/ezmtls/ (mode 0600, root)."
    )
    if not no_compose and ca_service_cert:
        click.echo(
            f"next: put the CA passphrase in {out / 'compose' / 'secrets' / 'ca_passphrase'}"
            " (readable only by you), then: docker compose up -d --build   (in the compose folder)"
        )
