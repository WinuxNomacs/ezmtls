import datetime as dt
import hashlib
from collections.abc import Callable
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
from cryptography.x509 import verification
from cryptography.x509.oid import NameOID
from helpers import load_cert, verify_client, verify_server

from ezcerts import CertificateAuthority, Profile
from ezcerts.errors import InvalidNameError, NameInUseError, UnknownCertificateError
from ezmtls.errors import EzmtlsError, PassphraseRequiredError


def test_a_server_certificate_verifies_for_each_of_its_names(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost", "api.internal"])
    verify_server(ca, server, "localhost")
    verify_server(ca, server, "api.internal")
    with pytest.raises(verification.VerificationError):
        verify_server(ca, server, "elsewhere.internal")


def test_ip_addresses_become_ip_sans(ca: CertificateAuthority):
    server = ca.issue_server("web", ["127.0.0.1", "::1"])
    sans = load_cert(server.cert_path).extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    )
    assert len(sans.value.get_values_for_type(x509.IPAddress)) == 2
    assert server.sans == ("127.0.0.1", "::1")


def test_a_client_certificate_carries_its_identity_uri(ca: CertificateAuthority):
    client = ca.issue_client("alice")
    subjects = verify_client(ca, client)
    assert x509.UniformResourceIdentifier("urn:ezmtls:client:alice") in subjects


def test_a_server_certificate_is_rejected_as_a_client(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost"])
    with pytest.raises(verification.VerificationError):
        verify_client(ca, server)


def test_a_client_certificate_is_rejected_as_a_server(ca: CertificateAuthority):
    client = ca.issue_client("alice", sans=["alice.internal"])
    with pytest.raises(verification.VerificationError):
        verify_server(ca, client, "alice.internal")


def test_default_lifetimes_are_short_and_any_duration_is_accepted(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost"])
    client = ca.issue_client("alice")
    long_lived = ca.issue_client("robot", days=1000)  # within the intermediate's 5 years
    assert (server.not_after - server.not_before).days == 90
    assert (client.not_after - client.not_before).days == 30
    assert (long_lived.not_after - long_lived.not_before).days == 1000


def test_an_expired_certificate_no_longer_verifies(ca: CertificateAuthority):
    client = ca.issue_client("alice", days=1)
    verify_client(ca, client)
    with pytest.raises(verification.VerificationError):
        verify_client(ca, client, at=client.not_after + dt.timedelta(seconds=1))


def test_a_name_can_only_be_issued_once(ca: CertificateAuthority):
    ca.issue_client("alice")
    with pytest.raises(NameInUseError):
        ca.issue_server("alice", ["localhost"])


@pytest.mark.parametrize("name", ["../escape", "", ".", "..", "a/b", "a\\b", "-dash", "x" * 65])
def test_unsafe_certificate_names_are_refused_before_touching_disk(
    ca: CertificateAuthority, name: str
):
    with pytest.raises(InvalidNameError):
        ca.issue_client(name)
    assert not (ca.home.parent / "escape").exists()
    assert not (ca.home / "issued").exists()


def test_a_server_certificate_needs_at_least_one_name(ca: CertificateAuthority):
    with pytest.raises(EzmtlsError, match="at least one"):
        ca.issue_server("web", [])


def test_a_leaf_key_can_be_stored_encrypted(ca: CertificateAuthority):
    client = ca.issue_client("alice", key_passphrase="leaf secret")
    with pytest.raises(TypeError):
        serialization.load_pem_private_key(client.key_path.read_bytes(), None)
    serialization.load_pem_private_key(client.key_path.read_bytes(), b"leaf secret")


def test_fullchain_is_the_certificate_followed_by_the_intermediate(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost"])
    certs = x509.load_pem_x509_certificates(server.fullchain_path.read_bytes())
    assert [c.subject for c in certs] == [load_cert(server.cert_path).subject, ca.ca_cert.subject]


def _csr(sans: list[str]) -> tuple[ec.EllipticCurvePrivateKey, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "requester")])
    )
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False
        )
    csr = builder.sign(key, hashes.SHA256())
    return key, csr.public_bytes(serialization.Encoding.PEM)


def test_signing_a_csr_leaves_the_private_key_with_the_requester(ca: CertificateAuthority):
    key, csr = _csr(["svc.internal"])
    issued = ca.sign_csr("svc", csr, Profile.SERVER)
    assert load_cert(issued.cert_path).public_key() == key.public_key()
    assert not issued.key_path.exists()
    verify_server(ca, issued, "svc.internal")
    with pytest.raises(EzmtlsError, match="CSR"):
        ca.export("svc")


def test_a_client_csr_without_sans_still_gets_the_identity_uri(ca: CertificateAuthority):
    _, csr = _csr([])
    issued = ca.sign_csr("device-7", csr, "client")
    assert "urn:ezmtls:client:device-7" in issued.sans


def _csr_with(names: list[x509.GeneralName]) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "requester")])
    )
    builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


@pytest.mark.parametrize(
    "name",
    [
        x509.UniformResourceIdentifier("urn:ezmtls:admin:evil"),
        x509.UniformResourceIdentifier("urn:ezmtls:client:alice"),
        x509.UniformResourceIdentifier("https://example.com/"),
        x509.RFC822Name("ceo@example.com"),
        x509.DirectoryName(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Admin")])),
        x509.OtherName(x509.ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"), b"\x0c\x05admin"),
    ],
    ids=["admin-urn", "other-client-urn", "uri", "email", "directory-name", "other-name"],
)
@pytest.mark.parametrize("profile", ["client", "server"])
def test_a_csr_asking_for_names_other_than_dns_names_and_ips_is_refused(
    ca: CertificateAuthority, name: x509.GeneralName, profile: str
):
    # The requester's own identity URN listed after it must not make it acceptable either.
    csr = _csr_with(
        [
            name,
            x509.DNSName("dev.internal"),
            x509.UniformResourceIdentifier("urn:ezmtls:client:device-1"),
        ]
    )
    with pytest.raises(EzmtlsError, match="only DNS names and IP addresses"):
        ca.sign_csr("device-1", csr, profile)
    assert all(c.name != "device-1" for c in ca.list())


def test_a_client_csr_may_list_its_own_identity_which_always_comes_first(
    ca: CertificateAuthority,
):
    csr = _csr_with(
        [
            x509.DNSName("dev.internal"),
            x509.UniformResourceIdentifier("urn:ezmtls:client:device-1"),
        ]
    )
    issued = ca.sign_csr("device-1", csr, "client")
    assert issued.sans == ("urn:ezmtls:client:device-1", "dev.internal")


def test_a_certificate_with_two_ezmtls_identities_is_not_accepted_as_anyone(
    ca: CertificateAuthority,
):
    from ezcerts import _x509
    from ezmtls.errors import PeerNotVerifiedError
    from ezmtls.tls import PeerIdentity

    key = ec.generate_private_key(ec.SECP256R1())
    cert = _x509.build_leaf(
        key.public_key(),
        "device-1",
        Profile.CLIENT,
        [_x509.admin_identity("evil"), _x509.client_identity("device-1")],
        ca.ca_cert,
        ca._signing_key(),  # pyright: ignore[reportPrivateUsage]
        30,
        _x509.now(),
    )
    with pytest.raises(PeerNotVerifiedError, match="more than one ezmtls identity"):
        PeerIdentity.from_certificate(cert)


def _csr_for(key: Any) -> bytes:
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "requester")])
    )
    builder = builder.add_extension(
        x509.SubjectAlternativeName([x509.DNSName("dev.internal")]), critical=False
    )
    algorithm = None if isinstance(key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return builder.sign(key, algorithm).public_bytes(serialization.Encoding.PEM)


_WEAK_KEYS = {
    "rsa-1024": lambda: rsa.generate_private_key(65537, 1024),  # noqa: S505 (must be refused)
    "dsa-2048": lambda: dsa.generate_private_key(2048),
    "ec-secp192r1": lambda: ec.generate_private_key(ec.SECP192R1()),
    "ec-secp256k1": lambda: ec.generate_private_key(ec.SECP256K1()),
}
_GOOD_KEYS = {
    "ec-p256": lambda: ec.generate_private_key(ec.SECP256R1()),
    "ec-p384": lambda: ec.generate_private_key(ec.SECP384R1()),
    "rsa-2048": lambda: rsa.generate_private_key(65537, 2048),
    "ed25519": lambda: ed25519.Ed25519PrivateKey.generate(),
}


@pytest.mark.parametrize("make_key", _WEAK_KEYS.values(), ids=_WEAK_KEYS.keys())
def test_csrs_with_weak_or_unusual_keys_are_refused_on_every_path(
    ca: CertificateAuthority, make_key: Callable[[], Any]
):
    csr = _csr_for(make_key())
    with pytest.raises(EzmtlsError, match="key"):
        ca.sign_csr("dev", csr, "server")
    token = ca.create_token("dev", "server", sans=["dev.internal"])
    with pytest.raises(EzmtlsError, match="key"):
        ca.enroll(token, csr)
    current = ca.issue_client("renewing", days=5)
    der = load_cert(current.cert_path).public_bytes(serialization.Encoding.DER)
    with pytest.raises(EzmtlsError, match="key"):
        ca.renew_with_csr(
            current.serial,
            csr,
            fingerprint_sha256=hashlib.sha256(der).hexdigest(),
            window_days=10,
        )


@pytest.mark.parametrize("make_key", _GOOD_KEYS.values(), ids=_GOOD_KEYS.keys())
def test_csrs_with_strong_keys_are_signed(ca: CertificateAuthority, make_key: Callable[[], Any]):
    key = make_key()
    issued = ca.sign_csr("dev", _csr_for(key), "server")
    assert load_cert(issued.cert_path).public_key() == key.public_key()


def test_a_tampered_csr_is_refused(ca: CertificateAuthority):
    _, csr = _csr(["svc.internal"])
    with pytest.raises(EzmtlsError):
        ca.sign_csr("svc", csr.replace(b"MI", b"MA", 1), Profile.SERVER)


def test_renewing_gives_a_new_key_and_keeps_names_and_lifetime(ca: CertificateAuthority):
    old = ca.issue_server("web", ["localhost", "10.0.0.5"], days=45)
    old_key = old.key_path.read_bytes()
    new = ca.renew("web")
    assert new.serial != old.serial
    assert new.sans == old.sans
    assert (new.not_after - new.not_before).days == 45
    assert new.key_path.read_bytes() != old_key
    # The old certificate is archived and still valid, so deployments can switch over.
    archived = load_cert(new.folder / "archive" / f"{old.serial:x}.pem")
    assert archived.serial_number == old.serial
    history = [c for c in ca.list(include_superseded=True) if c.name == "web"]
    assert [(c.serial, c.current, c.revoked) for c in history] == [
        (old.serial, False, False),
        (new.serial, True, False),
    ]


def test_renewing_with_revoke_old_revokes_the_previous_certificate(ca: CertificateAuthority):
    old = ca.issue_client("alice")
    ca.renew("alice", revoke_old=True)
    crl = x509.load_pem_x509_crl(ca.ca_crl_path.read_bytes())
    entry = crl.get_revoked_certificate_by_serial_number(old.serial)
    assert entry is not None
    reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
    assert reason is x509.ReasonFlags.superseded


def test_a_csr_issued_certificate_is_renewed_by_signing_a_new_csr(ca: CertificateAuthority):
    _, csr = _csr(["svc.internal"])
    first = ca.sign_csr("svc", csr, Profile.SERVER)
    with pytest.raises(EzmtlsError, match="CSR"):
        ca.renew("svc")
    with pytest.raises(NameInUseError):
        ca.sign_csr("svc", csr, Profile.SERVER)
    _, csr2 = _csr(["svc.internal"])
    second = ca.sign_csr("svc", csr2, Profile.SERVER, replace=True)
    assert second.serial != first.serial and second.current


def test_renewing_an_unknown_name_fails_clearly(ca: CertificateAuthority):
    with pytest.raises(UnknownCertificateError):
        ca.renew("nobody")


def test_revoking_needs_the_ca_passphrase(ca: CertificateAuthority):
    ca.issue_client("alice")
    with CertificateAuthority.open(ca.home) as readonly, pytest.raises(PassphraseRequiredError):
        readonly.revoke("alice")
    assert not ca.get("alice").revoked


@pytest.mark.parametrize("bad", ["", "two words", "a/b", "éxample.com", "10.0.0.0/8"])
def test_values_that_are_neither_dns_names_nor_ips_are_refused(ca: CertificateAuthority, bad: str):
    with pytest.raises(EzmtlsError, match="not a valid DNS name or IP|punycode"):
        ca.issue_server("web", [bad])
    assert ca.list() == []


def test_a_lifetime_under_one_day_is_refused(ca: CertificateAuthority):
    with pytest.raises(EzmtlsError, match="at least 1 day"):
        ca.issue_client("alice", days=0)


def test_an_older_certificate_can_be_revoked_by_serial(ca: CertificateAuthority):
    old = ca.issue_client("alice")
    new = ca.renew("alice")
    ca.revoke("alice", serial=old.serial, reason="key_compromise")
    states = {c.serial: c.revoked for c in ca.list(include_superseded=True)}
    assert states == {old.serial: True, new.serial: False}


def test_a_serial_belonging_to_another_name_is_refused(ca: CertificateAuthority):
    bob = ca.issue_client("bob")
    ca.issue_client("alice")
    with pytest.raises(UnknownCertificateError):
        ca.revoke("alice", serial=bob.serial)
    assert not ca.get("bob").revoked


def test_an_unknown_revocation_reason_is_refused(ca: CertificateAuthority):
    ca.issue_client("alice")
    with pytest.raises(EzmtlsError, match="revocation reason"):
        ca.revoke("alice", reason="bored")  # type: ignore[arg-type]
    assert not ca.get("alice").revoked


def test_replacing_a_csr_certificate_must_keep_its_profile(ca: CertificateAuthority):
    _, csr = _csr(["svc.internal"])
    ca.sign_csr("svc", csr, Profile.SERVER)
    with pytest.raises(EzmtlsError, match="server certificate, not client"):
        ca.sign_csr("svc", csr, Profile.CLIENT, replace=True)


def test_a_csr_with_a_forged_signature_is_refused(ca: CertificateAuthority):
    _, csr_pem = _csr(["svc.internal"])
    csr = x509.load_pem_x509_csr(csr_pem)
    der = bytearray(csr.public_bytes(serialization.Encoding.DER))
    der[-3] ^= 0x01  # corrupt the signature, keep the structure parseable
    forged = x509.load_der_x509_csr(bytes(der)).public_bytes(serialization.Encoding.PEM)
    with pytest.raises(EzmtlsError, match="signature is invalid"):
        ca.sign_csr("svc", forged, Profile.SERVER)


def test_exporting_with_a_passphrase_for_an_unencrypted_key_says_so(ca: CertificateAuthority):
    ca.issue_client("alice")
    with pytest.raises(EzmtlsError, match="not encrypted"):
        ca.export("alice", key_passphrase="unneeded")


def test_exporting_an_encrypted_key_with_the_wrong_passphrase_fails_clearly(
    ca: CertificateAuthority,
):
    from ezmtls.errors import BadPassphraseError

    ca.issue_client("alice", key_passphrase="right")
    with pytest.raises(BadPassphraseError):
        ca.export("alice", key_passphrase="wrong")


@pytest.mark.parametrize("name", ["web.", "web..", "nul", "CON", "com1", "lpt9.pem", "aux.txt"])
def test_names_windows_cannot_store_as_their_own_folder_are_refused(
    ca: CertificateAuthority, name: str
):
    from ezcerts.errors import InvalidNameError

    with pytest.raises(InvalidNameError):
        ca.issue_client(name)


def test_a_name_differing_from_an_existing_one_only_in_case_is_refused(ca: CertificateAuthority):
    from ezcerts.errors import NameInUseError

    bob = ca.issue_client("bob")
    with pytest.raises(NameInUseError, match="only in case"):
        ca.issue_client("Bob")
    assert load_cert(ca.get("bob").cert_path).serial_number == bob.serial  # files untouched


@pytest.mark.parametrize("reason", ["remove_from_crl", "certificate_hold", "made_up"])
def test_only_the_documented_revocation_reasons_are_accepted(ca: CertificateAuthority, reason: str):
    ca.issue_client("alice")
    with pytest.raises(EzmtlsError, match="revocation reason"):
        ca.revoke("alice", reason=reason)  # type: ignore[arg-type]
    assert not ca.get("alice").revoked


def test_an_unknown_profile_string_is_an_ezmtls_error(ca: CertificateAuthority):
    with pytest.raises(EzmtlsError, match="profile"):
        ca.sign_csr("x", _csr(["a.example"])[1], "admin")
    with pytest.raises(EzmtlsError, match="profile"):
        ca.create_token("y", "bogus")


def _client_long(ca: CertificateAuthority) -> object:
    return ca.issue_client("big", days=10**7)


def _server_overflow(ca: CertificateAuthority) -> object:
    return ca.issue_server("big", ["a.example"], days=999_999_999)


def _crl_long(ca: CertificateAuthority) -> object:
    return ca.crl(days=10**7)


def _renew_long(ca: CertificateAuthority) -> object:
    return ca.renew("alice", days=10**7)


@pytest.mark.parametrize(
    "call",
    [_client_long, _server_overflow, _crl_long, _renew_long],
    ids=["client", "server-overflow", "crl", "renew"],
)
def test_a_lifetime_ending_after_9999_is_a_clear_error(
    ca: CertificateAuthority, call: Callable[[CertificateAuthority], object]
):
    ca.issue_client("alice")
    with pytest.raises(EzmtlsError, match="9999"):
        call(ca)


def test_a_single_string_for_sans_is_refused_not_split_into_letters(ca: CertificateAuthority):
    with pytest.raises(EzmtlsError, match="list"):
        ca.issue_server("web", "a.example")  # type: ignore[arg-type]
    with pytest.raises(EzmtlsError, match="list"):
        ca.issue_client("alice", sans="a.example")  # type: ignore[arg-type]
    with pytest.raises(EzmtlsError, match="list"):
        ca.create_token("dev", "server", sans="a.example")  # type: ignore[arg-type]


def test_messages_do_not_carry_the_crypto_library_s_internals(ca: CertificateAuthority):
    with pytest.raises(EzmtlsError) as csr_error:
        ca.sign_csr("x", b"-----BEGIN CERTIFICATE REQUEST-----\nbroken", "client")
    with pytest.raises(EzmtlsError) as idn_error:
        ca.issue_server("y", ["b\u00fccher.example"])
    for error in (csr_error, idn_error):
        assert "cryptography.io" not in str(error.value)
        assert "A-label string" not in str(error.value)
    assert "punycode" in str(idn_error.value)
