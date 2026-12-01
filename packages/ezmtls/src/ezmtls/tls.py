"""Ready-made mTLS contexts for clients and servers, and reading who the peer is.

Everything here uses the standard library `ssl` module, so the contexts work with httpx
(`verify=ctx`), aiohttp (`ssl=ctx`), asyncio streams (`ssl=ctx`) and anything else that accepts an
`ssl.SSLContext`. For requests, see `ezmtls.requests_adapter`.
"""

import contextlib
import datetime as dt
import hashlib
import hmac
import ipaddress
import os
import secrets
import ssl
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Literal
from urllib.parse import unquote

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509 import verification

from ezmtls import _x509
from ezmtls.errors import (
    BadPassphraseError,
    EzmtlsError,
    PassphraseRequiredError,
    PeerNotVerifiedError,
    UntrustedProxyError,
)

__all__ = [
    "CLIENT_CERT_HEADER",
    "CLIENT_VERIFY_HEADER",
    "DEFAULT_TRUSTED_PROXIES",
    "PROXY_SECRET_HEADER",
    "PeerIdentity",
    "PeerRole",
    "ReloadableServerContext",
    "client_context",
    "peer_identity",
    "peer_identity_from_headers",
    "server_context",
]

StrPath = str | os.PathLike[str]
Passphrase = str | bytes

#: Headers the generated nginx config sets for the application behind it.
CLIENT_VERIFY_HEADER = "X-SSL-Client-Verify"  # nginx $ssl_client_verify: "SUCCESS" when verified
CLIENT_CERT_HEADER = "X-SSL-Client-Cert"  # nginx $ssl_client_escaped_cert: URL-encoded PEM

#: Proxies whose forwarded identity headers are believed when none are given.
DEFAULT_TRUSTED_PROXIES = ("127.0.0.1/32", "::1/128")
#: Header in which nginx proves it is the proxy (the generated deployment sets it).
PROXY_SECRET_HEADER = "X-Ezmtls-Proxy-Secret"  # noqa: S105 (a header name)

_PKCS12_SUFFIXES = {".p12", ".pfx"}
_CLIENT_URN = _x509.CLIENT_URN_PREFIX
_ADMIN_URN = _x509.ADMIN_URN_PREFIX

PeerRole = Literal["client", "admin"]
"""The kind of ezmtls certificate a peer presented."""
_ROLES: tuple[tuple[str, PeerRole], ...] = ((_CLIENT_URN, "client"), (_ADMIN_URN, "admin"))


# ----- contexts ----------------------------------------------------------------------------------


def client_context(
    cert: StrPath,
    key: StrPath | None = None,
    *,
    ca: StrPath,
    crl: StrPath | None = None,
    key_passphrase: Passphrase | None = None,
    minimum_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3,
) -> ssl.SSLContext:
    """An SSL context that presents a client certificate and trusts only `ca`.

    `cert` may be:
    - the single file written by `ezmtls export` (private key, certificate and intermediate),
    - a certificate chain (`fullchain.pem`) with its private key in `key`,
    - a PKCS#12 file (`.p12` / `.pfx`), unlocked with `key_passphrase`.

    Server hostnames are checked; only certificates issued under `ca` are accepted. With `crl`
    (the CA's `crl-bundle.pem`; `ezmtls.crl.CRLCache` keeps one fresh), a revoked server is
    refused; an expired CRL makes every handshake fail.
    """
    ctx = _trusting(ssl.Purpose.SERVER_AUTH, ca)
    ctx.minimum_version = minimum_version
    if crl is not None:
        _load_crl(ctx, crl)
    _load_identity(ctx, cert, key, key_passphrase)
    return ctx


def server_context(
    cert: StrPath,
    key: StrPath | None = None,
    *,
    ca: StrPath,
    crl: StrPath | None = None,
    key_passphrase: Passphrase | None = None,
    require_client_cert: bool = True,
    minimum_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3,
) -> ssl.SSLContext:
    """An SSL context for a server that requires client certificates issued under `ca`.

    With `crl` (the CA's `crl-bundle.pem`), revocation is checked for every certificate in the
    client's chain, as nginx does with `ssl_crl`. An expired CRL makes every handshake fail, so keep
    it fresh.

    Session tickets are off: a resumed session skips certificate and CRL checks, so a client
    revoked after its first handshake could otherwise keep resuming for the ticket's lifetime.
    For the same reason TLS 1.3 is the minimum when client certificates are required: TLS 1.2 also
    resumes through a server session cache that Python's ssl module cannot turn off (nginx can).
    """
    if require_client_cert and minimum_version < ssl.TLSVersion.TLSv1_3:
        raise EzmtlsError(
            "a server that requires client certificates needs TLS 1.3: TLS 1.2 session resumption"
            " would let a revoked client back in (put nginx in front for TLS 1.2 clients)"
        )
    ctx = _trusting(ssl.Purpose.CLIENT_AUTH, ca)
    ctx.minimum_version = minimum_version
    ctx.num_tickets = 0  # TLS 1.3
    ctx.options |= ssl.OP_NO_TICKET  # TLS 1.2, when the minimum version is lowered
    ctx.verify_mode = ssl.CERT_REQUIRED if require_client_cert else ssl.CERT_OPTIONAL
    if crl is not None:
        _load_crl(ctx, crl)
    _load_identity(ctx, cert, key, key_passphrase)
    return ctx


def _load_crl(ctx: ssl.SSLContext, crl: StrPath) -> None:
    """Check revocation for every certificate of the peer's chain against the CRLs in `crl`."""
    try:
        ctx.load_verify_locations(cafile=os.fspath(crl))
    except (ssl.SSLError, OSError) as exc:
        raise EzmtlsError(
            f"{crl} holds no usable CRL: {getattr(exc, 'reason', None) or exc}"
        ) from exc
    ctx.verify_flags |= ssl.VERIFY_CRL_CHECK_CHAIN


def _trusting(purpose: ssl.Purpose, ca: StrPath) -> ssl.SSLContext:
    """A default context trusting only the certificates in `ca` (a clear error if none load)."""
    try:
        return ssl.create_default_context(purpose, cafile=os.fspath(ca))
    except (ssl.SSLError, OSError) as exc:
        detail = getattr(exc, "reason", None) or getattr(exc, "strerror", None) or exc
        raise EzmtlsError(f"{ca} holds no usable CA certificate ({detail})") from exc


class ReloadableServerContext:
    """A server context whose certificate and CRL can be reloaded while the server keeps running.

    Hand `context` to the server once. After a new CRL is published (or the certificate renewed),
    call `reload()`: new handshakes use the fresh files; open connections are not affected. This
    works by switching each new connection to the latest context in the TLS server-name callback,
    which runs for every handshake, with or without SNI.
    """

    def __init__(
        self,
        cert: StrPath,
        key: StrPath | None = None,
        *,
        ca: StrPath,
        crl: StrPath | None = None,
        key_passphrase: Passphrase | None = None,
        require_client_cert: bool = True,
        minimum_version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3,
    ) -> None:
        self._build_args = (
            cert,
            key,
            ca,
            crl,
            key_passphrase,
            require_client_cert,
            minimum_version,
        )
        self.context = self._build()
        self._current = self.context
        self.context.sni_callback = self._select

    def _build(self) -> ssl.SSLContext:
        cert, key, ca, crl, passphrase, require, minimum = self._build_args
        return server_context(
            cert,
            key,
            ca=ca,
            crl=crl,
            key_passphrase=passphrase,
            require_client_cert=require,
            minimum_version=minimum,
        )

    def reload(self) -> None:
        """Load the files again. If that fails, the previous context stays in use and the error
        is raised."""
        self._current = self._build()

    def _select(self, conn: ssl.SSLObject, server_name: str | None, ctx: ssl.SSLContext) -> None:
        conn.context = self._current


def _load_identity(
    ctx: ssl.SSLContext, cert: StrPath, key: StrPath | None, passphrase: Passphrase | None
) -> None:
    cert_path = Path(cert)
    for path in (cert_path, *([Path(key)] if key is not None else [])):
        if not path.is_file():
            raise EzmtlsError(f"{path} does not exist or is not a file")
    if cert_path.suffix.lower() in _PKCS12_SUFFIXES:
        if key is not None:
            raise EzmtlsError("a PKCS#12 file holds its own key: do not pass `key`")
        _load_pkcs12(ctx, cert_path, passphrase)
        return
    key_path = Path(key) if key is not None else cert_path
    # Read the key with cryptography first: ssl's errors do not say what went wrong.
    _x509.load_key(_key_block(key_path), passphrase, f"private key in {key_path}")
    password = _x509.to_passphrase(passphrase)
    try:
        ctx.load_cert_chain(cert_path, key_path, password=password)
    except ssl.SSLError as exc:
        raise EzmtlsError(f"{cert_path} and {key_path} do not form a usable pair: {exc}") from exc


def _key_block(path: Path) -> bytes:
    data = path.read_bytes()
    for begin in (b"-----BEGIN ENCRYPTED PRIVATE KEY-----", b"-----BEGIN PRIVATE KEY-----"):
        start = data.find(begin)
        if start != -1:
            end_marker = begin.replace(b"BEGIN", b"END")
            end = data.find(end_marker, start)
            if end != -1:
                return data[start : end + len(end_marker)] + b"\n"
    if b"PRIVATE KEY-----" in data:
        return data  # another PEM key type: let cryptography parse it
    raise EzmtlsError(f"no private key found in {path}: pass the key file with `key`")


def _load_pkcs12(ctx: ssl.SSLContext, path: Path, passphrase: Passphrase | None) -> None:
    password = _x509.to_passphrase(passphrase)
    try:
        key, cert, extra = pkcs12.load_key_and_certificates(path.read_bytes(), password)
    except ValueError as exc:
        if password is None:
            raise PassphraseRequiredError(f"{path} could not be opened: {exc}") from exc
        raise BadPassphraseError(f"wrong passphrase for {path}, or not a PKCS#12 file") from exc
    if key is None or cert is None:
        raise EzmtlsError(f"{path} does not contain both a private key and a certificate")
    # ssl only loads files. The key is written re-encrypted under a random one-time password to a
    # private temporary file, so it is never on disk in the clear, and the file is removed at once.
    one_time = secrets.token_urlsafe(32).encode()
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(one_time),
    )
    pem += cert.public_bytes(serialization.Encoding.PEM)
    pem += b"".join(c.public_bytes(serialization.Encoding.PEM) for c in extra)
    fd, tmp = tempfile.mkstemp(prefix="ezmtls-", suffix=".pem")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        ctx.load_cert_chain(tmp, password=one_time)
    finally:
        with contextlib.suppress(FileNotFoundError):
            Path(tmp).unlink()


# ----- peer identity -----------------------------------------------------------------------------


@dataclass(frozen=True)
class PeerIdentity:
    """Who is on the other end, from their verified certificate."""

    name: str | None
    """The ezmtls client (or admin) name from the certificate's URI SAN, if it has one."""
    role: PeerRole | None
    """"client" or "admin" for ezmtls certificates, else None."""
    subject: str
    serial: int
    sans: tuple[str, ...]
    not_after: dt.datetime
    fingerprint_sha256: str

    @classmethod
    def from_certificate(cls, cert: x509.Certificate) -> "PeerIdentity":
        sans = tuple(_x509.san_to_str(s) for s in _x509.sans_of(cert))
        name: str | None = None
        role: PeerRole | None = None
        found: list[tuple[str, PeerRole]] = [
            (san.removeprefix(prefix), kind)
            for san in sans
            for prefix, kind in _ROLES
            if san.startswith(prefix)
        ]
        if len(found) > 1:
            # ezmtls never issues these; one could only come from a CSR copied by an older version.
            raise PeerNotVerifiedError("the certificate carries more than one ezmtls identity")
        if found:
            name, role = found[0]
        return cls(
            name=name,
            role=role,
            subject=cert.subject.rfc4514_string(),
            serial=cert.serial_number,
            sans=sans,
            not_after=cert.not_valid_after_utc,
            fingerprint_sha256=hashlib.sha256(
                cert.public_bytes(serialization.Encoding.DER)
            ).hexdigest(),
        )


def peer_identity(conn: ssl.SSLSocket | ssl.SSLObject) -> PeerIdentity:
    """The verified peer of a TLS connection made with `server_context` (or `client_context`)."""
    der = conn.getpeercert(binary_form=True)
    if not der:
        raise PeerNotVerifiedError("the peer did not present a certificate")
    if conn.context.verify_mode == ssl.CERT_NONE:
        raise PeerNotVerifiedError("the connection does not verify peer certificates")
    return PeerIdentity.from_certificate(x509.load_der_x509_certificate(der))


def peer_identity_from_headers(
    headers: Mapping[str, str],
    peer_address: str,
    *,
    trusted_proxies: Iterable[str] = DEFAULT_TRUSTED_PROXIES,
    ca: StrPath | None = None,
    proxy_secret: str | None = None,
) -> PeerIdentity:
    """The client identity forwarded by nginx in front of this application.

    The headers are only believed when the connection comes from a trusted proxy address
    (loopback by default): anyone reaching the application directly could forge them. On a shared
    host every local process connects from loopback, so pass `proxy_secret` too (the secret
    `ezmtls nginx` generated for your app): the request must then carry it in
    `X-Ezmtls-Proxy-Secret`, which only nginx sets. With `ca` (the CA's
    `intermediate/chain.pem`), the forwarded certificate must also chain to that CA (revocation
    is left to nginx).
    """
    try:
        address = ipaddress.ip_address(peer_address)
        networks = [ipaddress.ip_network(n, strict=False) for n in trusted_proxies]
    except ValueError as exc:
        raise UntrustedProxyError(f"cannot check peer address {peer_address!r}: {exc}") from exc
    if not any(address.version == n.version and address in n for n in networks):
        raise UntrustedProxyError(
            f"identity headers from {peer_address} ignored: not a trusted proxy"
        )
    lowered = {k.lower(): v for k, v in headers.items()}
    if proxy_secret is not None:
        sent = lowered.get(PROXY_SECRET_HEADER.lower(), "")
        if not hmac.compare_digest(sent.encode(), proxy_secret.encode()):
            raise UntrustedProxyError(
                "identity headers ignored: the request did not carry the proxy secret"
            )
    verified = lowered.get(CLIENT_VERIFY_HEADER.lower(), "")
    if verified != "SUCCESS":
        detail = verified or "header missing"
        raise PeerNotVerifiedError(f"the proxy did not verify a client certificate ({detail})")
    escaped = lowered.get(CLIENT_CERT_HEADER.lower())
    if not escaped:
        raise PeerNotVerifiedError(f"{CLIENT_CERT_HEADER} header missing")
    try:
        cert = x509.load_pem_x509_certificate(unquote(escaped).encode())
    except ValueError as exc:
        raise PeerNotVerifiedError(f"{CLIENT_CERT_HEADER} is not a PEM certificate") from exc
    if ca is not None:
        _verify_chain(cert, Path(ca))
    return PeerIdentity.from_certificate(cert)


def _verify_chain(cert: x509.Certificate, ca: Path) -> None:
    # nginx forwards only the leaf, so `ca` should hold the intermediate too (the CA's
    # intermediate/chain.pem); every certificate in it is offered as a possible issuer.
    try:
        anchors = x509.load_pem_x509_certificates(ca.read_bytes())
    except OSError as exc:
        raise EzmtlsError(f"cannot read {ca}: {exc.strerror or exc}") from exc
    except ValueError as exc:
        raise EzmtlsError(f"{ca} holds no CA certificate (PEM)") from exc
    store = verification.Store(anchors)
    verifier = verification.PolicyBuilder().store(store).build_client_verifier()
    try:
        verifier.verify(cert, anchors)
    except verification.VerificationError as exc:
        raise PeerNotVerifiedError(
            f"the forwarded certificate is not issued by this CA: {exc}"
        ) from exc
