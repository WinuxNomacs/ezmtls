"""Shared test helpers: certificate loading, chain verification and in-memory TLS handshakes."""

import datetime as dt
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.x509 import verification

from ezcerts import CertificateAuthority, IssuedCertificate
from ezmtls import tls
from ezmtls.errors import PeerNotVerifiedError

ROOT_PASS = "root passphrase for tests"
CA_PASS = "ca passphrase for tests"


def load_cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def verify_server(
    ca: CertificateAuthority,
    issued: IssuedCertificate,
    hostname: str,
    at: dt.datetime | None = None,
) -> None:
    builder = verification.PolicyBuilder().store(verification.Store([ca.root_cert]))
    if at is not None:
        builder = builder.time(at)
    verifier = builder.build_server_verifier(x509.DNSName(hostname))
    verifier.verify(load_cert(issued.cert_path), [ca.ca_cert])


def verify_client(
    ca: CertificateAuthority, issued: IssuedCertificate, at: dt.datetime | None = None
) -> list[x509.GeneralName]:
    builder = verification.PolicyBuilder().store(verification.Store([ca.root_cert]))
    if at is not None:
        builder = builder.time(at)
    verified = builder.build_client_verifier().verify(load_cert(issued.cert_path), [ca.ca_cert])
    return list(verified.subjects or [])


def server_context(
    ca: CertificateAuthority, server: IssuedCertificate, *, check_crl: bool = True
) -> ssl.SSLContext:
    """The public helper, configured like nginx with ssl_verify_client on and ssl_crl set."""
    return tls.server_context(
        server.fullchain_path,
        server.key_path,
        ca=ca.root_cert_path,
        crl=ca.crl_bundle_path if check_crl else None,
    )


def client_context(
    trust_root: Path, client: IssuedCertificate | None, *, key_password: str | None = None
) -> ssl.SSLContext:
    """The public helper; with no client certificate, a plain context trusting `trust_root`."""
    if client is None:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=trust_root)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        return ctx
    return tls.client_context(
        client.fullchain_path, client.key_path, ca=trust_root, key_passphrase=key_password
    )


class HandshakeResult:
    def __init__(
        self,
        server_error: Exception | None,
        client_error: Exception | None,
        server_side: ssl.SSLObject | None = None,
    ) -> None:
        self.server_error = server_error
        self.client_error = client_error
        self.server_identity: tls.PeerIdentity | None = None
        self.server_identity_error: Exception | None = None
        if server_side is not None and self.ok:
            try:
                self.server_identity = tls.peer_identity(server_side)
            except PeerNotVerifiedError as exc:
                self.server_identity_error = exc

    @property
    def ok(self) -> bool:
        return self.server_error is None and self.client_error is None


def handshake(
    server_ctx: ssl.SSLContext, client_ctx: ssl.SSLContext, hostname: str = "localhost"
) -> HandshakeResult:
    """Run a full TLS handshake between two contexts through memory buffers (no sockets).

    After the handshake one application-data round trip is made, because in TLS 1.3 the client
    only learns that the server rejected its certificate when it next reads.
    """
    c_in, c_out, s_in, s_out = (ssl.MemoryBIO() for _ in range(4))
    client = client_ctx.wrap_bio(c_in, c_out, server_hostname=hostname)
    server = server_ctx.wrap_bio(s_in, s_out, server_side=True)
    errors: dict[str, Exception | None] = {"server": None, "client": None}
    done = {"server": False, "client": False}

    def step(name: str, obj: ssl.SSLObject) -> None:
        if done[name] or errors[name] is not None:
            return
        try:
            obj.do_handshake()
            done[name] = True
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError as exc:
            errors[name] = exc

    def pump() -> None:
        if c_out.pending:
            s_in.write(c_out.read())
        if s_out.pending:
            c_in.write(s_out.read())

    for _ in range(20):
        step("client", client)
        pump()
        step("server", server)
        pump()
        if all(done.values()) or any(errors.values()):
            break

    if errors["server"] is None and errors["client"] is None and all(done.values()):
        # Round trip, so a late rejection (TLS 1.3 alert after client Finished) surfaces.
        try:
            client.write(b"ping")
            pump()
            assert server.read(4) == b"ping"
            server.write(b"pong")
            pump()
            assert client.read(4) == b"pong"
        except ssl.SSLError as exc:
            errors["client"] = exc
    elif errors["server"] is not None and errors["client"] is None:
        pump()
        try:
            client.read(4)
        except ssl.SSLError as exc:
            errors["client"] = exc
    return HandshakeResult(errors["server"], errors["client"], server)
