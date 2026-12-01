"""Low-level X.509 helpers shared with the sibling packages (ezcerts, ezmtls-server).

Private to the ezmtls family: ezcerts imports these, so a change here is a change for it too.
"""

import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes

from ezmtls.errors import BadPassphraseError, EzmtlsError, PassphraseRequiredError

#: The identities ezcerts puts in certificates (URI SANs); the protocol shared by all packages.
CLIENT_URN_PREFIX = "urn:ezmtls:client:"
ADMIN_URN_PREFIX = "urn:ezmtls:admin:"


def now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def generate_key() -> ec.EllipticCurvePrivateKey:
    """A new ECDSA P-256 private key."""
    return ec.generate_private_key(ec.SECP256R1())


def to_passphrase(passphrase: str | bytes | None) -> bytes | None:
    if passphrase is None:
        return None
    data = passphrase.encode() if isinstance(passphrase, str) else passphrase
    return data or None


def key_to_pem(key: PrivateKeyTypes, passphrase: str | bytes | None) -> bytes:
    """PKCS#8 PEM, encrypted when a passphrase is given."""
    password = to_passphrase(passphrase)
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(password)
        if password
        else serialization.NoEncryption()
    )
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption
    )


def load_key(pem: bytes, passphrase: str | bytes | None, what: str) -> PrivateKeyTypes:
    """Load a PEM private key, turning cryptography's errors into ones a user can act on."""
    password = to_passphrase(passphrase)
    try:
        return serialization.load_pem_private_key(pem, password)
    except TypeError as exc:
        # Raised both for "encrypted but no password" and "not encrypted but password given".
        if password is None:
            raise PassphraseRequiredError(
                f"the {what} is encrypted: a passphrase is required"
            ) from exc
        raise EzmtlsError(f"the {what} is not encrypted but a passphrase was given") from exc
    except ValueError as exc:
        if password is None:
            raise EzmtlsError(
                f"the {what} could not be read: it is not a PEM private key, or it is damaged"
            ) from exc
        raise BadPassphraseError(f"wrong passphrase for the {what}") from exc


def san_to_str(name: x509.GeneralName) -> str:
    if isinstance(name, x509.IPAddress):
        return str(name.value)
    if isinstance(name, (x509.DNSName, x509.UniformResourceIdentifier, x509.RFC822Name)):
        return name.value
    return str(name)


def sans_of(cert: x509.Certificate) -> list[x509.GeneralName]:
    try:
        return list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound:
        return []


def cert_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)
