"""Enrollment tokens, renewal from a CSR under the renewal policy, and admin certificates."""

import datetime as dt
import hashlib
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from helpers import CA_PASS, ROOT_PASS, load_cert, verify_client, verify_server

from ezcerts import CertificateAuthority, IssuedCertificate, Profile
from ezcerts.errors import (
    NameInUseError,
    NameNotPermittedError,
    RenewalRefusedError,
    TokenRejectedError,
)
from ezmtls import tls
from ezmtls._files import atomic_write
from ezmtls.errors import EzmtlsError


def _renew(ca: CertificateAuthority, cert: IssuedCertificate, csr: bytes, **kwargs: Any) -> Any:
    """Renew as the service does: with the fingerprint of the certificate the client presented."""
    der = load_cert(cert.cert_path).public_bytes(serialization.Encoding.DER)
    return ca.renew_with_csr(
        cert.serial, csr, fingerprint_sha256=hashlib.sha256(der).hexdigest(), **kwargs
    )


def _csr(sans: list[str] | None = None, key: ec.EllipticCurvePrivateKey | None = None) -> bytes:
    key = key or ec.generate_private_key(ec.SECP256R1())
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "anything")])
    )
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False
        )
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


# ----- tokens and enrollment ---------------------------------------------------------------------


def test_a_token_enrolls_a_client_once(ca: CertificateAuthority):
    token = ca.create_token("device-1", "client")
    issued = ca.enroll(token, _csr())
    assert issued.name == "device-1" and issued.profile is Profile.CLIENT
    assert not issued.key_path.exists()  # the device keeps its key
    assert x509.UniformResourceIdentifier("urn:ezmtls:client:device-1") in verify_client(ca, issued)
    with pytest.raises(TokenRejectedError):
        ca.enroll(token, _csr())


def test_a_server_token_fixes_the_names_whatever_the_csr_asks_for(ca: CertificateAuthority):
    token = ca.create_token("api", Profile.SERVER, sans=["api.internal"])
    issued = ca.enroll(token, _csr(["bank.example.com", "api.internal"]))
    assert issued.sans == ("api.internal",)
    verify_server(ca, issued, "api.internal")


def test_a_server_token_needs_names(ca: CertificateAuthority):
    with pytest.raises(EzmtlsError, match="at least one"):
        ca.create_token("api", "server")


def test_an_expired_token_is_refused(ca: CertificateAuthority):
    token = ca.create_token("device-1", "client", valid_hours=1)
    with sqlite3.connect(ca.inventory_path) as conn:
        conn.execute("UPDATE tokens SET expires_at = '2000-01-01T00:00:00+00:00'")
    conn.close()
    with pytest.raises(TokenRejectedError):
        ca.enroll(token, _csr())
    assert ca.list() == []


def test_an_unknown_or_mangled_token_is_refused(ca: CertificateAuthority):
    token = ca.create_token("device-1", "client")
    with pytest.raises(TokenRejectedError):
        ca.enroll(token[:-1] + ("A" if token[-1] != "A" else "B"), _csr())
    with pytest.raises(TokenRejectedError):
        ca.enroll("ezm_made-up", _csr())


def test_only_a_hash_of_the_token_is_stored(ca: CertificateAuthority):
    token = ca.create_token("device-1", "client")
    assert token.encode() not in ca.inventory_path.read_bytes()


def test_tokens_cannot_be_created_for_names_in_use(ca: CertificateAuthority):
    ca.issue_client("alice")
    with pytest.raises(NameInUseError):
        ca.create_token("alice", "client")
    ca.create_token("bob", "client")
    with pytest.raises(NameInUseError, match="unused enrollment token"):
        ca.create_token("bob", "client")


def test_tokens_respect_name_constraints(tmp_path: Path):
    with CertificateAuthority.init(
        tmp_path / "ca",
        "T",
        root_passphrase=ROOT_PASS,
        ca_passphrase=CA_PASS,
        permitted_dns=["internal"],
    ) as ca:
        with pytest.raises(NameNotPermittedError):
            ca.create_token("web", "server", sans=["example.com"])


def test_a_bad_csr_does_not_use_up_the_token(ca: CertificateAuthority):
    token = ca.create_token("device-1", "client")
    with pytest.raises(EzmtlsError):
        ca.enroll(token, b"not a csr")
    assert ca.enroll(token, _csr()).name == "device-1"


def test_an_old_inventory_is_upgraded_in_place_to_hold_tokens(ca: CertificateAuthority):
    ca.issue_client("alice")
    ca.close()
    with sqlite3.connect(ca.inventory_path) as conn:
        conn.execute("DROP TABLE tokens")
        conn.execute("UPDATE meta SET value = '1' WHERE key = 'schema'")
    conn.close()
    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as reopened:
        assert not reopened.inventory_rebuilt
        assert [c.name for c in reopened.list()] == ["alice"]
        reopened.create_token("bob", "client")


# ----- renewal with a CSR ------------------------------------------------------------------------


def _shorten_lifetime(ca: CertificateAuthority, serial: int, days_left: float) -> None:
    """Pretend the certificate expires sooner (only the inventory's record changes)."""
    when = dt.datetime.now(dt.UTC) + dt.timedelta(days=days_left)
    with sqlite3.connect(ca.inventory_path) as conn:
        conn.execute(
            "UPDATE certificates SET not_after = ? WHERE serial = ?",
            (when.isoformat(), f"{serial:x}"),
        )
    conn.close()


def test_renewal_inside_the_window_gives_a_new_certificate_for_the_new_key(
    ca: CertificateAuthority,
):
    old = ca.issue_client("alice", days=10)
    new_key = ec.generate_private_key(ec.SECP256R1())
    renewed = _renew(ca, old, _csr(key=new_key), window_days=15)
    assert renewed.serial != old.serial
    assert renewed.sans == old.sans
    assert load_cert(renewed.cert_path).public_key() == new_key.public_key()
    assert not renewed.key_path.exists()  # the CA no longer holds the key
    assert not ca.get("alice").revoked


def test_renewal_before_the_window_opens_is_refused(ca: CertificateAuthority):
    old = ca.issue_client("alice", days=30)
    with pytest.raises(RenewalRefusedError, match="renewal opens"):
        _renew(ca, old, _csr(), window_days=7)


def test_renewal_with_the_same_key_is_refused(ca: CertificateAuthority):
    key = ec.generate_private_key(ec.SECP256R1())
    first = ca.sign_csr("svc", _csr(key=key), Profile.CLIENT, days=5)
    with pytest.raises(RenewalRefusedError, match="new key"):
        _renew(ca, first, _csr(key=key), window_days=10)


def test_a_revoked_replaced_or_expired_certificate_cannot_renew(ca: CertificateAuthority):
    revoked = ca.issue_client("revoked", days=5)
    ca.revoke("revoked")
    with pytest.raises(RenewalRefusedError, match="revoked"):
        _renew(ca, revoked, _csr(), window_days=10)

    replaced = ca.issue_client("replaced", days=5)
    _renew(ca, replaced, _csr(), window_days=10)
    with pytest.raises(RenewalRefusedError, match="replaced"):
        _renew(ca, replaced, _csr(), window_days=10)

    expired = ca.issue_client("expired", days=5)
    _shorten_lifetime(ca, expired.serial, -1)
    with pytest.raises(RenewalRefusedError, match="expired"):
        _renew(ca, expired, _csr(), window_days=10)


def test_renewal_with_revoke_old_revokes_the_previous_certificate(ca: CertificateAuthority):
    old = ca.issue_client("alice", days=5)
    _renew(ca, old, _csr(), window_days=10, revoke_old=True)
    crl = x509.load_pem_x509_crl(ca.ca_crl_path.read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(old.serial) is not None


# ----- admin certificates ------------------------------------------------------------------------


def test_admin_certificates_carry_the_admin_identity(ca: CertificateAuthority):
    admin = ca.issue_admin("ops")
    identity = tls.PeerIdentity.from_certificate(load_cert(admin.cert_path))
    assert (identity.name, identity.role) == ("ops", "admin")
    assert "urn:ezmtls:client:ops" not in admin.sans


def test_admin_certificates_cannot_renew_through_the_service(ca: CertificateAuthority):
    admin = ca.issue_admin("ops", days=5)
    with pytest.raises(RenewalRefusedError, match="admin"):
        _renew(ca, admin, _csr(), window_days=10)


def test_the_cli_renewal_of_an_admin_certificate_keeps_it_an_admin(ca: CertificateAuthority):
    ca.issue_admin("ops")
    renewed = ca.renew("ops")
    identity = tls.PeerIdentity.from_certificate(load_cert(renewed.cert_path))
    assert identity.role == "admin"
    assert renewed.sans == ("urn:ezmtls:admin:ops",)


def test_a_failed_enrollment_gives_the_token_back_for_a_retry(
    ca: CertificateAuthority, monkeypatch: pytest.MonkeyPatch
):
    from ezcerts import ca as ca_module

    token = ca.create_token("device-1", "client")
    real = atomic_write  # what ezcerts.ca calls (imported from ezmtls._files)

    def disk_full(path: Path, data: bytes, *, private: bool = False) -> None:
        if path.name == "cert.pem":
            raise OSError(28, "No space left on device")
        real(path, data, private=private)

    monkeypatch.setattr(ca_module, "atomic_write", disk_full)
    with pytest.raises(OSError):
        ca.enroll(token, _csr())
    monkeypatch.setattr(ca_module, "atomic_write", real)
    issued = ca.enroll(token, _csr())  # the same token works once the write can succeed
    assert issued.name == "device-1"
    with pytest.raises(TokenRejectedError):
        ca.enroll(token, _csr())  # and is then used up


@pytest.mark.parametrize(
    "kwargs",
    [{"days": 10**9}, {"days": 3_000_000}, {"valid_hours": float("inf")}, {"valid_hours": 1e20}],
    ids=["days-overflow", "days-past-9999", "hours-infinite", "hours-huge"],
)
def test_a_token_that_could_never_enroll_is_refused_when_created(
    ca: CertificateAuthority, kwargs: dict[str, float]
):
    with pytest.raises(EzmtlsError):
        ca.create_token("device-1", "client", **kwargs)  # type: ignore[arg-type]


# ----- keys generated by the CA (EST serverkeygen) -----------------------------------------------


def test_a_token_enrolls_with_a_key_the_ca_generates_once(ca: CertificateAuthority):
    token = ca.create_token("sensor-1", "client")
    issued = ca.enroll_with_server_key(token)
    key = serialization.load_pem_private_key(issued.key_path.read_bytes(), None)
    assert load_cert(issued.cert_path).public_key() == key.public_key()
    assert x509.UniformResourceIdentifier("urn:ezmtls:client:sensor-1") in verify_client(ca, issued)
    with pytest.raises(TokenRejectedError):
        ca.enroll_with_server_key(token)


def test_renewal_with_a_key_the_ca_generates_follows_the_renewal_policy(ca: CertificateAuthority):
    old = ca.issue_client("alice", days=10)
    old_cert = load_cert(old.cert_path)  # the files are replaced by the renewal
    fingerprint = hashlib.sha256(old_cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    with pytest.raises(RenewalRefusedError, match="renewal opens"):
        ca.renew_with_server_key(old.serial, fingerprint_sha256=fingerprint, window_days=5)
    with pytest.raises(RenewalRefusedError, match="not the current"):
        ca.renew_with_server_key(old.serial, fingerprint_sha256="00" * 32, window_days=15)
    renewed = ca.renew_with_server_key(old.serial, fingerprint_sha256=fingerprint, window_days=15)
    key = serialization.load_pem_private_key(renewed.key_path.read_bytes(), None)
    assert load_cert(renewed.cert_path).public_key() == key.public_key()
    assert load_cert(renewed.cert_path).public_key() != old_cert.public_key()
    assert renewed.sans == old.sans


def test_a_token_presented_for_another_name_is_rejected_and_stays_usable(ca: CertificateAuthority):
    token = ca.create_token("device-1", "client")
    with pytest.raises(TokenRejectedError, match="not for this name"):
        ca.enroll(token, _csr(), name="device-2")
    assert ca.enroll(token, _csr(), name="device-1").name == "device-1"


def test_renewal_with_the_same_key_is_allowed_when_the_ca_is_told_to(ca: CertificateAuthority):
    key = ec.generate_private_key(ec.SECP256R1())
    token = ca.create_token("tpm-device", "client", days=5)  # key in hardware: it cannot change
    old = ca.enroll(token, _csr(key=key))
    renewed = _renew(ca, old, _csr(key=key), window_days=15, allow_same_key=True)
    assert renewed.serial != old.serial
    assert load_cert(renewed.cert_path).public_key() == key.public_key()
