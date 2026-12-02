"""An EST (RFC 7030) client: get a certificate from a CA service (ezcerts or any EST server).

```python
from ezmtls.est import ESTClient

est = ESTClient("https://ca.internal:8443", ca="ca.crt")
enrolled = est.enroll("device-7", token)  # makes a P-256 key here; it never leaves this machine
enrolled.save("device.pem")               # key, certificate and intermediate in one private file

renewed = est.reenroll("device.pem")      # later: a new key and certificate, same names
renewed.save("device.pem")
```

Only the CA you give is trusted (TLS 1.3, server name checked). Errors raise ESTError with the
server's reason. Uses the standard library only (http.client).
"""

import base64
import binascii
import contextlib
import dataclasses
import http.client
import json
import os
import ssl
from collections.abc import Generator, Sequence
from pathlib import Path
from typing import cast
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.types import CertificateIssuerPrivateKeyTypes
from cryptography.hazmat.primitives.serialization import Encoding, load_der_private_key, pkcs7
from cryptography.x509.oid import NameOID

from ezmtls import _x509
from ezmtls._files import atomic_write, atomic_write_all, read_bytes
from ezmtls.errors import ESTError, EzmtlsError
from ezmtls.tls import client_context

__all__ = ["ESTClient", "Enrollment"]

_StrPath = str | os.PathLike[str]
_Passphrase = str | bytes


@dataclasses.dataclass(frozen=True)
class Enrollment:
    """A certificate from the CA, its private key, and the intermediates linking it to the root."""

    certificate: x509.Certificate
    key: CertificateIssuerPrivateKeyTypes
    chain: tuple[x509.Certificate, ...] = ()
    pending_key: Path | None = dataclasses.field(default=None, repr=False, compare=False)
    """The file holding the new key until it is saved (see `ESTClient.reenroll`); `save()`
    deletes it."""

    def save(
        self,
        cert_path: _StrPath,
        key_path: _StrPath | None = None,
        *,
        key_passphrase: _Passphrase | None = None,
    ) -> None:
        """Write the key and certificates. Without `key_path`: one file (key, certificate,
        intermediates), replaced in a single step, readable by its owner only on POSIX. With it:
        the certificate and intermediates in `cert_path` (fullchain), the key in `key_path`, both
        written before either is replaced: a failed save leaves the old pair as it was."""
        key_pem = _x509.key_to_pem(self.key, key_passphrase)
        certs = b"".join(_x509.cert_pem(c) for c in (self.certificate, *self.chain))
        if key_path is None:
            atomic_write(Path(cert_path), key_pem + certs, private=True)
        else:
            atomic_write_all([(Path(key_path), key_pem, True), (Path(cert_path), certs, False)])
        if self.pending_key is not None:
            self.pending_key.unlink(missing_ok=True)


class ESTClient:
    """EST requests to `url` (`https://host[:port]`), trusting only the CA certificate in `ca`.

    `label` selects a CA on servers hosting several (`/.well-known/est/<label>/`). Each request
    waits at most `timeout` seconds.
    """

    def __init__(
        self, url: str, *, ca: _StrPath, label: str | None = None, timeout: float = 30.0
    ) -> None:
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise ESTError(f"the EST server URL must be https://host[:port], not {url!r}")
        if parts.path.strip("/") or parts.query:
            raise ESTError(f"give the server only (https://host[:port]), not a path: {url!r}")
        if label is not None and (not label or "/" in label):
            raise ESTError(f"not a usable CA label: {label!r}")
        self.host = parts.hostname
        self.port = parts.port or 443
        self.ca = Path(ca)
        self.timeout = timeout
        self._base = "/.well-known/est" + (f"/{label}" if label else "")
        self._anonymous = _trusting(self.ca)

    # ----- reads -----------------------------------------------------------------------------

    def cacerts(self) -> list[x509.Certificate]:
        """The CA certificates the server publishes (its intermediates and root)."""
        return _certs(self._request("GET", "cacerts", self._anonymous))

    def csrattrs(self) -> bytes:
        """The DER CsrAttrs the server asks for (RFC 7030 section 4.5); b"" if it has none."""
        try:
            return _unbase64(self._request("GET", "csrattrs", self._anonymous))
        except ESTError as exc:
            if exc.status in (204, 404):
                return b""
            raise

    # ----- enrollment ------------------------------------------------------------------------

    def enroll(
        self, name: str, token: str, *, key: CertificateIssuerPrivateKeyTypes | None = None
    ) -> Enrollment:
        """A first certificate for `name`, authorized by its one-time `token` (HTTP Basic). The
        key (P-256, made here unless given) never leaves this machine."""
        key = key if key is not None else _x509.generate_key()
        csr = _csr(key, _subject(name))
        intermediates = self._intermediates()
        body = self._request("POST", "simpleenroll", self._anonymous, csr, _basic(name, token))
        return _enrollment(_single(_certs(body)), key, intermediates)

    def serverkeygen(self, name: str, token: str) -> Enrollment:
        """Like `enroll`, but the CA makes the key and sends it back (for devices that cannot make
        keys). The key travels over TLS; prefer `enroll` when the device can make its own."""
        throwaway = _x509.generate_key()  # EST needs a CSR; its key is not used
        intermediates = self._intermediates()
        body, content_type = self._request_typed(
            "POST", "serverkeygen", self._anonymous, _csr(throwaway, _subject(name)),
            _basic(name, token),
        )  # fmt: skip
        key, cert = _server_key_parts(body, content_type)
        return _enrollment(cert, key, intermediates)

    def reenroll(
        self,
        cert: _StrPath,
        key: _StrPath | None = None,
        *,
        key_passphrase: _Passphrase | None = None,
        same_key: bool = False,
    ) -> Enrollment:
        """A new certificate with the same names, authenticated with the current one (`cert`
        and `key`, or one file holding both). A new key is made unless `same_key` (keys that
        cannot change; the server must allow it).

        The new key waits in `<key file>.pending` (owner-only, encrypted with `key_passphrase`)
        until the result is saved: if the answer is lost or the save fails, the next call asks
        again with the same key and an ezcerts CA answers with the certificate it already issued.
        A refusal (4xx) deletes it: nothing was issued for it.
        """
        key_file = Path(key) if key is not None else Path(cert)
        current_key = _load_key(key_file, key_passphrase)
        current = _first_cert(Path(cert))
        pending: Path | None = None
        if same_key:
            new_key = current_key
        else:
            pending = key_file.with_name(key_file.name + ".pending")
            new_key = _pending_key(pending, key_passphrase, current_key)
        ctx = client_context(cert, key, ca=self.ca, key_passphrase=key_passphrase)
        intermediates = self._intermediates()
        with _dropped_on_refusal(pending):
            body = self._request("POST", "simplereenroll", ctx, _csr(new_key, current.subject))
        enrollment = _enrollment(_single(_certs(body)), new_key, intermediates)
        return dataclasses.replace(enrollment, pending_key=pending)

    # ----- plumbing --------------------------------------------------------------------------

    def _intermediates(self) -> list[x509.Certificate]:
        """The CA certificates other than the root, fetched before asking for a certificate: once
        it is issued, a failure here would lose it."""
        return [c for c in self.cacerts() if c.subject != c.issuer]

    def _request(
        self,
        method: str,
        operation: str,
        ctx: ssl.SSLContext,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> bytes:
        return self._request_typed(method, operation, ctx, body, headers)[0]

    def _request_typed(
        self,
        method: str,
        operation: str,
        ctx: ssl.SSLContext,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[bytes, str]:
        sent = dict(headers or {})
        if body is not None:
            sent["Content-Type"] = "application/pkcs10"
            sent["Content-Transfer-Encoding"] = "base64"
        conn = http.client.HTTPSConnection(self.host, self.port, context=ctx, timeout=self.timeout)
        where = f"{self.host}:{self.port}"
        try:
            conn.request(method, f"{self._base}/{operation}", body=body, headers=sent)
            response = conn.getresponse()
            data = response.read()
        except ssl.SSLCertVerificationError as exc:
            raise ESTError(f"the server at {where} is not trusted: {exc.verify_message}") from exc
        except (ssl.SSLError, OSError, http.client.HTTPException) as exc:  # timeouts are OSErrors
            raise ESTError(f"EST {operation} to {where} failed: {exc}") from exc
        finally:
            conn.close()
        if response.status != 200:
            raise ESTError(
                f"EST {operation} refused ({response.status}): {_reason(data)}", response.status
            )
        return data, response.getheader("Content-Type", "")


def _enrollment(
    cert: x509.Certificate,
    key: CertificateIssuerPrivateKeyTypes,
    intermediates: Sequence[x509.Certificate],
) -> Enrollment:
    return Enrollment(cert, key, tuple(c for c in intermediates if c.subject == cert.issuer))


@contextlib.contextmanager
def _dropped_on_refusal(pending: Path | None) -> Generator[None]:
    """Delete the pending key when the server refuses (4xx): nothing was issued for it. After a
    timeout or a 5xx the CA may have issued, so it stays for the next attempt."""
    try:
        yield
    except ESTError as exc:
        if pending is not None and exc.status is not None and 400 <= exc.status < 500:
            pending.unlink(missing_ok=True)
        raise


def _pending_key(
    path: Path,
    passphrase: _Passphrase | None,
    current: CertificateIssuerPrivateKeyTypes | None,
) -> CertificateIssuerPrivateKeyTypes:
    """The key left in `path` by an attempt whose answer never arrived, or a new one written
    there before it is used. A leftover equal to `current` (already saved) is replaced."""
    try:
        key = _x509.load_key(read_bytes(path), passphrase, f"pending key in {path}")
        if isinstance(key, CertificateIssuerPrivateKeyTypes) and (
            current is None or key.public_key() != current.public_key()
        ):
            return key
    except (OSError, ValueError, EzmtlsError):
        pass  # none, unreadable, or for another passphrase: start afresh
    key = _x509.generate_key()
    atomic_write(path, _x509.key_to_pem(key, passphrase), private=True)
    return key


def _trusting(ca: Path) -> ssl.SSLContext:
    """A TLS 1.3 context trusting only `ca`, without a client certificate."""
    try:
        ctx = ssl.create_default_context(cafile=os.fspath(ca))
    except (ssl.SSLError, OSError) as exc:
        raise ESTError(f"{ca} holds no usable CA certificate ({exc})") from exc
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


def _subject(name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])


def _csr(key: CertificateIssuerPrivateKeyTypes, subject: x509.Name) -> bytes:
    der = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .sign(key, hashes.SHA256())
        .public_bytes(Encoding.DER)
    )
    return base64.b64encode(der)


def _basic(name: str, token: str) -> dict[str, str]:
    if ":" in name:
        raise ESTError("a certificate name cannot contain ':' (HTTP Basic)")
    return {"Authorization": "Basic " + base64.b64encode(f"{name}:{token}".encode()).decode()}


def _unbase64(data: bytes) -> bytes:
    try:
        return base64.b64decode(b"".join(data.split()), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ESTError("the server's answer is not base64") from exc


def _certs(data: bytes) -> list[x509.Certificate]:
    try:
        return pkcs7.load_der_pkcs7_certificates(_unbase64(data))
    except ValueError as exc:
        raise ESTError("the server's answer is not a PKCS#7 certificate list") from exc


def _single(certs: Sequence[x509.Certificate]) -> x509.Certificate:
    if len(certs) != 1:
        raise ESTError(f"expected one certificate from the server, got {len(certs)}")
    return certs[0]


def _reason(data: bytes) -> str:
    text = data.decode("utf-8", "replace").strip()
    try:
        parsed = json.loads(text)
    except ValueError:
        return text[:300] or "no reason given"
    error = cast(dict[str, object], parsed).get("error") if isinstance(parsed, dict) else None
    if isinstance(error, str):
        return error
    return text[:300]


def _server_key_parts(
    body: bytes, content_type: str
) -> tuple[CertificateIssuerPrivateKeyTypes, x509.Certificate]:
    """The key and certificate in a serverkeygen multipart/mixed answer."""
    if not content_type.startswith("multipart/mixed") or "boundary=" not in content_type:
        raise ESTError(f"expected multipart/mixed from serverkeygen, got {content_type!r}")
    boundary = content_type.split("boundary=", 1)[1].split(";")[0].strip().strip('"').encode()
    key: CertificateIssuerPrivateKeyTypes | None = None
    cert: x509.Certificate | None = None
    for chunk in body.split(b"--" + boundary)[1:]:
        if chunk.startswith(b"--"):
            break  # the closing boundary
        head, _, payload = chunk.strip(b"\r\n").partition(b"\r\n\r\n")
        kind = b""
        for line in head.split(b"\r\n"):
            name, _, value = line.partition(b":")
            if name.strip().lower() == b"content-type":
                kind = value.strip().lower()
        if kind.startswith(b"application/pkcs8"):
            loaded = load_der_private_key(_unbase64(payload), None)
            if not isinstance(loaded, CertificateIssuerPrivateKeyTypes):
                raise ESTError("the server sent a key type that cannot sign")
            key = loaded
        elif kind.startswith(b"application/pkcs7-mime"):
            cert = _single(_certs(payload))
    if key is None or cert is None:
        raise ESTError("the serverkeygen answer lacks the key or the certificate")
    return key, cert


def _load_key(path: Path, passphrase: _Passphrase | None) -> CertificateIssuerPrivateKeyTypes:
    if not path.is_file():
        raise ESTError(f"{path} does not exist or is not a file")
    data = path.read_bytes()
    start = data.find(b"-----BEGIN")
    while start != -1 and b"PRIVATE KEY-----" not in data[start : data.find(b"\n", start)]:
        start = data.find(b"-----BEGIN", start + 1)
    if start == -1:
        raise ESTError(f"no private key in {path}")
    key = _x509.load_key(data[start:], passphrase, f"private key in {path}")
    if not isinstance(key, CertificateIssuerPrivateKeyTypes):
        raise ESTError(f"the key in {path} cannot sign a request")
    return key


def _first_cert(path: Path) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificates(path.read_bytes())[0]
    except (OSError, ValueError, IndexError) as exc:
        raise ESTError(f"no certificate in {path}") from exc
