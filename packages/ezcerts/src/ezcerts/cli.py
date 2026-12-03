"""Command-line interface of ezcerts. A thin layer over the library API."""

import os
from pathlib import Path
from typing import Literal, cast

import click

from ezcerts import __version__
from ezcerts.ca import (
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
from ezmtls._cli import KEY_ENV, Group, SectionedGroup, address, with_key_passphrase
from ezmtls._cli import passphrase as _passphrase
from ezmtls._files import atomic_write

HOME_ENV = "EZCERTS_HOME"
ROOT_ENV = "EZCERTS_ROOT_PASSPHRASE"
CA_ENV = "EZCERTS_CA_PASSPHRASE"
EXPORT_ENV = "EZCERTS_EXPORT_PASSPHRASE"

REASONS = (
    "unspecified",
    "key_compromise",
    "affiliation_changed",
    "superseded",
    "cessation_of_operation",
    "privilege_withdrawn",
)


# Top-level help lists the commands in the order they are used, under these headings.
SECTIONS = (
    ("Run the CA", ("init", "issue", "sign-csr", "list", "renew", "revoke", "crl", "export")),
    ("CA service", ("token", "serve")),
    ("Server side", ("nginx",)),
)


class _MainGroup(SectionedGroup):
    sections = SECTIONS


_Group = Group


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
  export EZCERTS_HOME=~/my-ca
  ezcerts init "My Project"
  ezcerts issue server web --san localhost --san 127.0.0.1
  ezcerts issue client alice
  ezcerts export alice --out alice.pem


Run 'ezcerts COMMAND --help' for a command's options.
Docs: https://winuxnomacs.github.io/ezmtls/""",
)
@click.version_option(__version__, prog_name="ezcerts")
@click.option(
    "--home",
    envvar=HOME_ENV,
    type=click.Path(file_okay=False, path_type=Path),
    help=f"The CA folder (or set {HOME_ENV}).",
)
def main(home: Path | None) -> None:
    """Set up and manage a small CA and mTLS certificates.

    Passphrases are read from EZCERTS_ROOT_PASSPHRASE, EZCERTS_CA_PASSPHRASE,
    EZMTLS_KEY_PASSPHRASE and EZCERTS_EXPORT_PASSPHRASE when set, otherwise prompted for.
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
        click.echo(f"  publish a fresh CRL at least every {crl_days} days: ezcerts crl")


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
    data = with_key_passphrase(
        lambda key_pass: ca.export(
            name, fmt_lit, key_passphrase=key_pass, export_passphrase=export_pass
        ),
        f"Passphrase of the stored key of {name!r}",
    )
    atomic_write(out, data, private=True)
    click.echo(f"Wrote {out}")
    stored = ca.get(name).key_path
    if export_pass is None and stored.is_file() and b"ENCRYPTED" in stored.read_bytes():
        click.echo(
            f"warning: the stored key of {name!r} is encrypted, but {out} holds it unencrypted"
            " (use --encrypt to protect the exported file)",
            err=True,
        )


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


def _read_secret_file(path: Path) -> str:
    if os.name == "posix" and path.stat().st_mode & 0o077:
        click.echo(f"warning: {path} is readable by others: chmod 600 {path}", err=True)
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
    " behind nginx, client identity from its headers). An encrypted key's passphrase comes from"
    " EZMTLS_KEY_PASSPHRASE, or is prompted for.",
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
    "--allow-same-key-renewal",
    is_flag=True,
    help="Let clients renew with their current key (keys kept in hardware; RFC 7030 renewal)."
    " By default a renewal must bring a new key.",
)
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
    " sends (`ezcerts nginx` generates it). Without it, any local process can pose as nginx.",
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
    allow_same_key_renewal: bool,
    crl_days: int,
    ca_passphrase_file: Path | None,
    proxy_secret_file: Path | None,
    log_level: str,
) -> None:
    """Run the CA service (needs: pip install "ezcerts[server]").

    Serves the CA certificates and CRLs, enrollment with tokens, renewal for clients holding a
    current certificate, and /whoami. Keeps the CRL fresh by itself.
    """
    import asyncio
    import logging

    try:
        from ezcerts.service.core import ServiceConfig
        from ezcerts.service.runner import ServiceRunner
    except ImportError as exc:
        raise click.ClickException(
            f"the CA service needs extra packages: pip install 'ezcerts[server]' ({exc.name})"
        ) from exc
    logging.basicConfig(
        level=log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    if (admin_listen is None) != (admin_cert is None):
        raise click.UsageError("--admin-listen and --admin-cert go together")
    public = address(listen, "--listen")  # before asking for the passphrase
    admin = address(admin_listen, "--admin-listen") if admin_listen else None
    config = ServiceConfig(
        home=_home(ctx),
        ca_passphrase=_service_passphrase(ca_passphrase_file),
        renew_window_days=renew_window_days,
        revoke_on_renew=revoke_on_renew,
        allow_same_key_renewal=allow_same_key_renewal,
        crl_days=crl_days,
        trusted_proxies=trusted_proxies or ServiceConfig.trusted_proxies,
        proxy_secret=_read_secret_file(proxy_secret_file) if proxy_secret_file else None,
    )
    encrypted = [
        name
        for name in (tls_cert, admin_cert)
        if name is not None
        and (key_file := config.home / "issued" / name / "key.pem").is_file()
        and b"ENCRYPTED" in key_file.read_bytes()
    ]
    key_passphrase = (
        _passphrase(KEY_ENV, f"Passphrase for the key of {', '.join(encrypted)}")
        if encrypted
        else None
    )
    runner = ServiceRunner(
        config,
        public=public,
        public_tls_cert=tls_cert,
        admin=admin,
        admin_cert=admin_cert,
        tls_key_passphrase=key_passphrase,
    )
    code = asyncio.run(runner.run())
    if runner.ca_work_abandoned:
        # A CA operation is stuck on its thread, which Python cannot stop and would wait for at
        # exit. Every write is atomic and SQLite rolls back an unfinished transaction: exit now.
        logging.getLogger(__name__).critical("exiting without waiting for the stuck CA operation")
        os._exit(code or 1)
    ctx.exit(code)


@main.command(short_help="Generate nginx, compose and systemd files for this CA.")
@click.option(
    "--out",
    required=True,
    type=click.Path(file_okay=False, path_type=Path),
    help="Folder to write into (created if missing).",
)
@click.option("--app-cert", help="Server certificate nginx presents for your app.")
@click.option("--app-name", help="Host name of your app (nginx server_name).")
@click.option(
    "--app-upstream",
    help="Where nginx forwards requests, e.g. http://127.0.0.1:8000 (in compose, an app on the"
    " host is http://host.docker.internal:8000).",
)
@click.option("--app-port", default=443, show_default=True, type=click.IntRange(1, 65535))
@click.option("--ca-service-cert", help="Server certificate for the CA service's own server block.")
@click.option("--ca-name", help="Host name of the CA service (nginx server_name).")
@click.option("--ca-port", default=8443, show_default=True, type=click.IntRange(1, 65535))
@click.option(
    "--ca-min-tls",
    type=click.Choice(["1.3", "1.2"]),
    default="1.3",
    show_default=True,
    help="Lowest TLS version for the CA service's server block (1.2 for EST devices that lack"
    " 1.3, such as libest-based ones); your app's block stays TLS 1.3.",
)
@click.option(
    "--service-listen",
    default="127.0.0.1:8080",
    show_default=True,
    help="Host installs: where `ezcerts serve` listens.",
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
    "wheels",
    multiple=True,
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    help="compose: install the CA service image from these wheels (repeat; e.g. unreleased ezmtls"
    " and ezcerts). Default: ezcerts from PyPI, this version.",
)
@click.option(
    "--executable",
    default="/usr/local/bin/ezcerts",
    show_default=True,
    help="systemd: absolute path of the ezcerts command; it and its environment must be writable"
    " only by root.",
)
@click.option(
    "--no-host", is_flag=True, help="Do not write the files for nginx installed on the host."
)
@click.option("--no-compose", is_flag=True, help="Do not write the compose project.")
@click.option("--no-systemd", is_flag=True, help="Do not write the systemd units.")
@click.option("--force", is_flag=True, help="Overwrite existing files in --out.")
@click.pass_context
def nginx(
    ctx: click.Context,
    out: Path,
    app_cert: str | None,
    app_name: str | None,
    app_upstream: str | None,
    app_port: int,
    ca_service_cert: str | None,
    ca_name: str | None,
    ca_port: int,
    ca_min_tls: str,
    service_listen: str,
    host_app_port: int | None,
    host_ca_port: int | None,
    publish_all: bool,
    subnet: str,
    watch_interval: int,
    wheels: tuple[Path, ...],
    executable: str,
    no_host: bool,
    no_compose: bool,
    no_systemd: bool,
    force: bool,
) -> None:
    """Generate nginx server blocks, a compose project and systemd units for this CA.

    nginx requires a valid, unrevoked client certificate for your app and forwards the verified
    identity to it; a second server block fronts the CA service. Give the --app options, the --ca
    ones (--ca-service-cert and --ca-name), or both.
    """
    import shutil

    from ezcerts.deploy import Deployment, write_deployment

    address(service_listen, "--service-listen")
    if wheels and (no_compose or not ca_service_cert):
        raise click.UsageError(
            "--wheel is only used by the compose project's CA service image: drop it, or add"
            " --ca-service-cert (and leave out --no-compose)"
        )
    wheel_targets = [out / "compose" / "ca-service" / w.name for w in wheels]
    for target in wheel_targets:
        if target.exists() and not force:
            raise click.ClickException(f"{target} exists; pass --force to overwrite it")
    deployment = Deployment(
        app_cert=app_cert,
        app_server_name=app_name,
        app_upstream=app_upstream,
        app_port=app_port,
        ca_service_cert=ca_service_cert,
        ca_server_name=ca_name,
        ca_port=ca_port,
        ca_min_tls="1.2" if ca_min_tls == "1.2" else "1.3",
        service_listen=service_listen,
        host_app_port=host_app_port,
        host_ca_port=host_ca_port,
        publish_all=publish_all,
        subnet=subnet,
        watch_interval=watch_interval,
        wheels=tuple(w.name for w in wheels),
        executable=executable.replace("\\", "/"),
    )
    ca = _open(ctx, unlock=False)
    written = write_deployment(
        ca,
        deployment,
        out,
        host=not no_host,
        compose=not no_compose,
        systemd=not no_systemd,
        force=force,
    )
    for wheel, target in zip(wheels, wheel_targets, strict=True):
        shutil.copyfile(wheel, target)
        written.append(target)
    for path in written:
        click.echo(f"wrote {path}")
    if not no_systemd and _changeable_by_others_than_root(Path(executable)):
        click.echo(
            f"warning: users other than root can change {executable}, and the systemd unit runs it"
            " with the CA key: install ezcerts where only root can write (see --executable)",
            err=True,
        )
    secrets = out / ("compose" if no_host else "nginx-host") / "secrets"
    click.echo(
        "proxy secrets (new on every run): nginx sends them so the upstreams know a request came"
        " through nginx."
    )
    if app_cert:
        click.echo(f"your app checks {secrets / 'app_proxy_secret'}")
    if not no_host:
        click.echo("on a host install copy nginx-host/secrets/* to /etc/ezcerts/ (mode 0600, root)")
    if not no_compose and ca_service_cert:
        click.echo(
            f"next: put the CA passphrase in {out / 'compose' / 'secrets' / 'ca_passphrase'}"
            " (readable only by you), then: docker compose up -d --build   (in the compose folder)"
        )
