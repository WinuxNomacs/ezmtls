"""Pure X.509 building blocks: keys, CA and leaf certificates, CSR signing, CRLs.

Nothing here touches the file system; `ca.py` decides where things are stored.
"""

import datetime as dt
import ipaddress
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from enum import StrEnum

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.types import (
    CertificateIssuerPrivateKeyTypes,
    CertificatePublicKeyTypes,
    PrivateKeyTypes,
)
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ezmtls.errors import (
    BadPassphraseError,
    EzmtlsError,
    NameNotPermittedError,
    PassphraseRequiredError,
)

# Certificates start a few minutes in the past, so a peer whose clock runs behind accepts them.
CLOCK_SKEW = dt.timedelta(minutes=5)

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class Profile(StrEnum):
    """What a leaf certificate may be used for. Each profile allows exactly one TLS role."""

    SERVER = "server"
    CLIENT = "client"


@dataclass(frozen=True)
class NameConstraints:
    """Names an intermediate CA is allowed to issue for. Empty means no limit of that type."""

    dns: tuple[str, ...] = ()
    ips: tuple[IPNetwork, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.dns or self.ips)


def now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def generate_key() -> ec.EllipticCurvePrivateKey:
    """A new ECDSA P-256 private key."""
    return ec.generate_private_key(ec.SECP256R1())


#: PBKDF2-HMAC-SHA256 rounds for the CA keys (OWASP Password Storage Cheat Sheet, 2026-11-30).
CA_KEY_KDF_ROUNDS = 600_000
#: The root and CA passphrases protect keys that can be attacked offline once copied.
MIN_CA_PASSPHRASE = 16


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


def ca_key_bytes(key: ec.EllipticCurvePrivateKey, passphrase: str | bytes) -> bytes:
    """A CA key as a key-only PKCS#12 file: PBKDF2-HMAC-SHA256 with `CA_KEY_KDF_ROUNDS` rounds and
    AES-256. (PKCS#8 PEM, used for other keys, is fixed at 2048 rounds by cryptography.)"""
    password = to_passphrase(passphrase)
    if not password:
        raise PassphraseRequiredError("a CA key needs a passphrase")
    encryption = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(CA_KEY_KDF_ROUNDS)
        .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
        .hmac_hash(hashes.SHA256())
        .build(password)
    )
    return pkcs12.serialize_key_and_certificates(None, key, None, None, encryption)


def issuer_key(
    data: bytes, passphrase: str | bytes | None, what: str
) -> CertificateIssuerPrivateKeyTypes:
    """A CA key: PKCS#12 (current) or encrypted PEM (CA folders made by earlier versions)."""
    if data.lstrip().startswith(b"-----BEGIN"):
        key = load_key(data, passphrase, what)
    else:
        password = to_passphrase(passphrase)
        if password is None:
            raise PassphraseRequiredError(f"the {what} is encrypted: a passphrase is required")
        try:
            key = pkcs12.load_key_and_certificates(data, password)[0]
        except ValueError as exc:
            # PKCS#12 cannot tell a wrong passphrase from a damaged file.
            raise BadPassphraseError(
                f"wrong passphrase for the {what} (or the file is damaged)"
            ) from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise EzmtlsError(f"the {what} is not an ECDSA key")
    return key


def check_lifetime(days: int) -> None:
    """Refuse a certificate lifetime that would end after year 9999 (or overflow)."""
    try:
        end = now() + dt.timedelta(days=days)
    except OverflowError:
        end = None
    if end is None or end.year > 9998:
        raise EzmtlsError(f"a lifetime of {days} days ends after the year 9999: choose fewer days")


def parse_san(value: str) -> x509.GeneralName:
    """An IP address if it parses as one, else a DNS name (wildcards like *.example.com allowed)."""
    text = value.strip()
    try:
        return x509.IPAddress(ipaddress.ip_address(text))
    except ValueError:
        pass
    if not text or any(c.isspace() for c in text) or "/" in text:
        raise EzmtlsError(f"not a valid DNS name or IP address: {value!r}")
    try:
        return x509.DNSName(text.lower())
    except ValueError as exc:
        if not value.isascii():
            raise EzmtlsError(
                f"{value!r}: write international domain names in their punycode form (xn--...)"
            ) from exc
        raise EzmtlsError(f"not a valid DNS name or IP address: {value!r}") from exc


def san_to_str(name: x509.GeneralName) -> str:
    if isinstance(name, x509.IPAddress):
        return str(name.value)
    if isinstance(name, (x509.DNSName, x509.UniformResourceIdentifier, x509.RFC822Name)):
        return name.value
    return str(name)


def _name(common_name: str, organization: str | None) -> x509.Name:
    attributes: list[x509.NameAttribute[str]] = []
    if organization:
        attributes.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization))
    attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, common_name))
    return x509.Name(attributes)


def _builder(
    subject: x509.Name,
    issuer: x509.Name,
    public_key: CertificatePublicKeyTypes,
    days: int,
    at: dt.datetime,
) -> x509.CertificateBuilder:
    if days < 1:
        raise EzmtlsError("a certificate must be valid for at least 1 day")
    check_lifetime(days)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(at - CLOCK_SKEW)
        .not_valid_after(at + dt.timedelta(days=days))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
    )


def _ca_key_usage() -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=True,
        crl_sign=True,
        encipher_only=False,
        decipher_only=False,
    )


def _leaf_key_usage() -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )


def _aki(issuer_cert: x509.Certificate) -> x509.AuthorityKeyIdentifier:
    ski = issuer_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    return x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski)


def build_root(
    key: ec.EllipticCurvePrivateKey,
    common_name: str,
    organization: str | None,
    days: int,
    at: dt.datetime,
) -> x509.Certificate:
    name = _name(common_name, organization)
    builder = (
        _builder(name, name, key.public_key(), days, at)
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(_ca_key_usage(), critical=True)
    )
    return builder.sign(key, hashes.SHA256())


def build_intermediate(
    key: ec.EllipticCurvePrivateKey,
    common_name: str,
    organization: str | None,
    root_cert: x509.Certificate,
    root_key: CertificateIssuerPrivateKeyTypes,
    constraints: NameConstraints,
    days: int,
    at: dt.datetime,
    *,
    crl_url: str | None = None,
) -> x509.Certificate:
    builder = (
        _builder(_name(common_name, organization), root_cert.subject, key.public_key(), days, at)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_ca_key_usage(), critical=True)
        .add_extension(_aki(root_cert), critical=False)
    )
    if crl_url:
        builder = builder.add_extension(_crl_distribution(crl_url), critical=False)
    if constraints:
        permitted: list[x509.GeneralName] = [x509.DNSName(d.lower()) for d in constraints.dns]
        permitted += [x509.IPAddress(n) for n in constraints.ips]
        builder = builder.add_extension(
            x509.NameConstraints(permitted_subtrees=permitted, excluded_subtrees=None),
            critical=True,
        )
    return builder.sign(root_key, hashes.SHA256())


def name_constraints_of(ca_cert: x509.Certificate) -> NameConstraints:
    try:
        ext = ca_cert.extensions.get_extension_for_class(x509.NameConstraints).value
    except x509.ExtensionNotFound:
        return NameConstraints()
    subtrees = ext.permitted_subtrees or []
    dns = tuple(n.value for n in subtrees if isinstance(n, x509.DNSName))
    ips: list[IPNetwork] = []
    for n in subtrees:
        if isinstance(n, x509.IPAddress) and isinstance(
            n.value, (ipaddress.IPv4Network, ipaddress.IPv6Network)
        ):
            ips.append(n.value)
    return NameConstraints(dns=dns, ips=tuple(ips))


CLIENT_URN_PREFIX = "urn:ezmtls:client:"
ADMIN_URN_PREFIX = "urn:ezmtls:admin:"


def admin_identity(name: str) -> x509.UniformResourceIdentifier:
    """The URI SAN of an admin certificate (accepted only by the service's admin API)."""
    return x509.UniformResourceIdentifier(f"{ADMIN_URN_PREFIX}{name}")


def general_name(value: str) -> x509.GeneralName:
    """Turn a stored SAN string back into a name: URNs/URIs as URIs, else DNS name or IP."""
    if value.startswith("urn:") or "://" in value:
        return x509.UniformResourceIdentifier(value)
    return parse_san(value)


def client_identity(name: str) -> x509.UniformResourceIdentifier:
    """The URI SAN every client certificate carries, so servers have a stable identity to read.

    Verifiers such as pyca/cryptography's require a SAN on client certificates.
    """
    return x509.UniformResourceIdentifier(f"{CLIENT_URN_PREFIX}{name}")


def _dns_permitted(name: str, allowed: str) -> bool:
    name = name.lower().removeprefix("*.")
    allowed = allowed.lower()
    if allowed.startswith("."):
        return name.endswith(allowed)
    return name == allowed or name.endswith("." + allowed)


def check_constraints(sans: Iterable[x509.GeneralName], constraints: NameConstraints) -> None:
    """Refuse names the intermediate CA may not issue for (RFC 5280 permitted subtrees)."""
    for san in sans:
        if isinstance(san, x509.DNSName) and constraints.dns:
            if not any(_dns_permitted(san.value, d) for d in constraints.dns):
                raise NameNotPermittedError(
                    f"{san.value} is outside the permitted DNS names: {', '.join(constraints.dns)}"
                )
        if isinstance(san, x509.IPAddress) and constraints.ips:
            address = san.value
            if not any(
                isinstance(address, (ipaddress.IPv4Address, ipaddress.IPv6Address))
                and address.version == net.version
                and address in net
                for net in constraints.ips
            ):
                allowed = ", ".join(str(n) for n in constraints.ips)
                raise NameNotPermittedError(
                    f"{address} is outside the CA's permitted IP ranges: {allowed}"
                )


def build_leaf(
    public_key: CertificatePublicKeyTypes,
    common_name: str,
    profile: Profile,
    sans: Sequence[x509.GeneralName],
    ca_cert: x509.Certificate,
    ca_key: CertificateIssuerPrivateKeyTypes,
    days: int,
    at: dt.datetime,
    *,
    crl_url: str | None = None,
) -> x509.Certificate:
    if profile is Profile.SERVER and not sans:
        raise EzmtlsError("a server certificate needs at least one DNS name or IP address")
    check_constraints(sans, name_constraints_of(ca_cert))
    usage = (
        ExtendedKeyUsageOID.SERVER_AUTH
        if profile is Profile.SERVER
        else ExtendedKeyUsageOID.CLIENT_AUTH
    )
    builder = (
        _builder(_name(common_name, None), ca_cert.subject, public_key, days, at)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_leaf_key_usage(), critical=True)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .add_extension(_aki(ca_cert), critical=False)
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(list(sans)), critical=False)
    if crl_url:
        builder = builder.add_extension(_crl_distribution(crl_url), critical=False)
    return builder.sign(ca_key, hashes.SHA256())


def _crl_distribution(url: str) -> x509.CRLDistributionPoints:
    point = x509.DistributionPoint(
        full_name=[x509.UniformResourceIdentifier(url)],
        relative_name=None,
        reasons=None,
        crl_issuer=None,
    )
    return x509.CRLDistributionPoints([point])


def check_crl_base_url(url: str) -> str:
    """A base URL for CRL Distribution Points: http(s), host required, no query."""
    from urllib.parse import urlsplit

    parts = urlsplit(url.strip())
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.query or parts.fragment:
        raise EzmtlsError(f"the CRL URL must be http(s)://host[/path], not {url!r}")
    return url.strip().rstrip("/")


def sans_of(cert: x509.Certificate) -> list[x509.GeneralName]:
    try:
        return list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound:
        return []


def load_csr(pem: bytes) -> x509.CertificateSigningRequest:
    try:
        csr = x509.load_pem_x509_csr(pem)
    except ValueError as exc:
        raise EzmtlsError("not a PEM certificate signing request (or it is damaged)") from exc
    if not csr.is_signature_valid:
        raise EzmtlsError("the certificate signing request's signature is invalid")
    check_public_key(csr.public_key())
    return csr


_CURVES = (ec.SECP256R1, ec.SECP384R1, ec.SECP521R1)
MIN_RSA_BITS = 2048


def check_public_key(key: object) -> None:
    """Refuse keys the CA will not certify: only EC P-256/P-384/P-521, RSA of at least 2048 bits,
    Ed25519 and Ed448 (no DSA, small or unusual curves)."""
    if isinstance(key, ec.EllipticCurvePublicKey):
        if not isinstance(key.curve, _CURVES):
            raise EzmtlsError(
                f"the CSR's key uses the {key.curve.name} curve: use P-256, P-384 or P-521"
            )
        return
    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size < MIN_RSA_BITS:
            raise EzmtlsError(
                f"the CSR's RSA key has {key.key_size} bits: at least {MIN_RSA_BITS} are needed"
            )
        return
    if isinstance(key, ed25519.Ed25519PublicKey | ed448.Ed448PublicKey):
        return
    raise EzmtlsError(
        f"the CSR's key type ({type(key).__name__}) is not accepted: use an EC (P-256), RSA or"
        " Ed25519 key"
    )


def csr_sans(csr: x509.CertificateSigningRequest) -> list[x509.GeneralName]:
    try:
        return list(csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound:
        return []


@dataclass(frozen=True)
class Revocation:
    serial: int
    revoked_at: dt.datetime
    reason: x509.ReasonFlags | None


def build_crl(
    ca_cert: x509.Certificate,
    ca_key: CertificateIssuerPrivateKeyTypes,
    revoked: Iterable[Revocation],
    crl_number: int,
    days: int,
    at: dt.datetime,
) -> x509.CertificateRevocationList:
    if days < 1:
        raise EzmtlsError("a CRL must be valid for at least 1 day")
    check_lifetime(days)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(at - CLOCK_SKEW)
        .next_update(at + dt.timedelta(days=days))
        .add_extension(x509.CRLNumber(crl_number), critical=False)
        .add_extension(_aki(ca_cert), critical=False)
    )
    for entry in revoked:
        item = (
            x509.RevokedCertificateBuilder()
            .serial_number(entry.serial)
            .revocation_date(entry.revoked_at)
        )
        if entry.reason is not None and entry.reason is not x509.ReasonFlags.unspecified:
            item = item.add_extension(x509.CRLReason(entry.reason), critical=False)
        builder = builder.add_revoked_certificate(item.build())
    return builder.sign(ca_key, hashes.SHA256())


def next_update(crl: x509.CertificateRevocationList) -> dt.datetime:
    value = crl.next_update_utc
    if value is None:
        raise EzmtlsError("the CRL has no next-update time")
    return value


def cert_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)
