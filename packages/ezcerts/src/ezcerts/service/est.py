"""EST (RFC 7030, with RFC 8951's clarifications) encodings for the CA service.

Bodies are base64 of DER both ways: whitespace and line breaks are accepted, and any
Content-Transfer-Encoding header is ignored on input but still sent for older clients. Certificates
go out as a degenerate CMS SignedData ("certs-only"); csrattrs as a DER CsrAttrs; serverkeygen as
multipart/mixed with the PKCS#8 key first and the certificate second.
"""

import base64
import binascii
import secrets
from collections.abc import Sequence

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    pkcs7,
)
from cryptography.x509.oid import AttributeOID

from ezcerts.errors import EzcertsError

#: The operations of /.well-known/est/[<label>/]<operation>. fullcmc is not offered (404).
OPERATIONS = ("cacerts", "simpleenroll", "simplereenroll", "csrattrs", "serverkeygen")

CERTS_ONLY = "application/pkcs7-mime; smime-type=certs-only"
CACERTS = "application/pkcs7-mime"
CSRATTRS = "application/csrattrs"
PKCS8 = "application/pkcs8"


def decode(body: bytes) -> bytes:
    """A base64 body (whitespace and line breaks allowed) as DER."""
    try:
        return base64.b64decode(b"".join(body.split()), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EzcertsError("the EST request body is not base64") from exc


def encode(der: bytes) -> bytes:
    """Base64 in 64-character lines, as RFC 7030's examples show (RFC 8951 accepts either)."""
    text = base64.b64encode(der)
    return b"\r\n".join(text[i : i + 64] for i in range(0, len(text), 64)) + b"\r\n"


def csr_pem(body: bytes) -> bytes:
    """The CSR in an EST request body, as PEM. One carrying a challengePassword is refused: that
    asks for proof-of-possession through the TLS session (tls-unique), which this service cannot
    check (TLS 1.3 has no tls-unique, and behind nginx the service does not see the session)."""
    try:
        csr = x509.load_der_x509_csr(decode(body))
    except ValueError as exc:
        raise EzcertsError("the EST request body is not a DER certificate signing request") from exc
    try:
        csr.attributes.get_attribute_for_oid(AttributeOID.CHALLENGE_PASSWORD)
    except x509.AttributeNotFound:
        return csr.public_bytes(Encoding.PEM)
    raise EzcertsError(
        "this CA cannot check proof-of-possession (challengePassword with tls-unique): TLS 1.3"
        " has no tls-unique; send the CSR without a challengePassword"
    )


def certs_only(certs: Sequence[x509.Certificate]) -> bytes:
    """A base64 certs-only CMS structure holding `certs`."""
    return encode(pkcs7.serialize_certificates(list(certs), Encoding.DER))


# ----- csrattrs --------------------------------------------------------------------------------


def _der(tag: int, content: bytes) -> bytes:
    size = len(content)
    if size < 0x80:
        length = bytes([size])
    else:
        raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + content


def _oid(dotted: str) -> bytes:
    first, second, *rest = (int(part) for part in dotted.split("."))
    body = bytearray()
    for number in (40 * first + second, *rest):
        chunk = [number & 0x7F]
        number >>= 7
        while number:
            chunk.append(0x80 | (number & 0x7F))
            number >>= 7
        body += bytes(reversed(chunk))
    return _der(0x06, bytes(body))


_SEQUENCE, _SET = 0x30, 0x31
_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
_P256 = "1.2.840.10045.3.1.7"
_ECDSA_SHA256 = "1.2.840.10045.4.3.2"


def csr_attributes() -> bytes:
    """What this CA wants in a CSR, as base64 DER CsrAttrs (RFC 7030 section 4.5.2, RFC 8951):
    an EC key on P-256 (an Attribute: ecPublicKey with the curve) signed with ECDSA-SHA256."""
    ec_p256 = _der(_SEQUENCE, _oid(_EC_PUBLIC_KEY) + _der(_SET, _oid(_P256)))
    return encode(_der(_SEQUENCE, ec_p256 + _oid(_ECDSA_SHA256)))


# ----- serverkeygen ----------------------------------------------------------------------------


def server_key_response(key: PrivateKeyTypes, cert: x509.Certificate) -> tuple[bytes, str]:
    """The serverkeygen answer: (body, Content-Type) of a multipart/mixed with the private key
    (unencrypted PKCS#8, protected by TLS only) and then the certificate."""
    boundary = f"est-{secrets.token_hex(12)}"
    key_der = key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
    parts = [(PKCS8, encode(key_der)), (CERTS_ONLY, certs_only([cert]))]
    body = b""
    for content_type, data in parts:
        body += (
            f"--{boundary}\r\nContent-Type: {content_type}\r\n"
            "Content-Transfer-Encoding: base64\r\n\r\n"
        ).encode() + data
    body += f"--{boundary}--\r\n".encode()
    return body, f"multipart/mixed; boundary={boundary}"


def basic_credentials(header: str) -> tuple[str, str] | None:
    """(user, password) from an `Authorization: Basic ...` header, or None."""
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "basic" or not value.strip():
        return None
    try:
        user, sep, password = base64.b64decode(value.strip(), validate=True).decode().partition(":")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return (user, password) if sep and user and password else None
