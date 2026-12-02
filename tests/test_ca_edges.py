"""CA edge cases from the review's remaining lows (R2-11, R3-20, R3-22, R3-23, R4-12)."""

import datetime as dt
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from helpers import CA_PASS

from ezcerts import CertificateAuthority
from ezcerts._inventory import Inventory
from ezcerts.errors import EzcertsError


def test_a_certificate_never_outlives_the_intermediate_that_signed_it(ca: CertificateAuthority):
    long = ca.issue_client("long", days=100_000)  # far past the intermediate's 5 years
    assert long.not_after <= ca.ca_cert.not_valid_after_utc


@pytest.mark.parametrize("days", [0, -1])
def test_zero_or_negative_days_are_refused_not_replaced_by_a_default(
    ca: CertificateAuthority, days: int
):
    ca.issue_client("alice")
    with pytest.raises(EzcertsError, match="at least 1 day"):
        ca.renew("alice", days=days)
    with pytest.raises(EzcertsError, match="at least 1 day"):
        ca.create_token("bob", "client", days=days)


def test_fractional_days_are_refused(ca: CertificateAuthority):
    with pytest.raises(EzcertsError, match="whole number of days"):
        ca.issue_client("alice", days=1.5)  # type: ignore[arg-type]


def test_expired_with_a_naive_datetime_says_what_is_wrong(ca: CertificateAuthority):
    alice = ca.issue_client("alice")
    with pytest.raises(ValueError, match="timezone"):
        alice.expired(dt.datetime(2030, 1, 1))  # noqa: DTZ001 (the point of the test)
    assert alice.expired(dt.datetime(2100, 1, 1, tzinfo=dt.UTC))


def test_a_renewal_interrupted_before_the_inventory_is_recorded_on_the_next_open(
    ca: CertificateAuthority, monkeypatch: pytest.MonkeyPatch
):
    ca.issue_client("alice")
    real_add = Inventory.add

    def crash(self: Inventory, **kwargs: object) -> None:
        raise OSError("power cut")

    monkeypatch.setattr(Inventory, "add", crash)
    with pytest.raises(OSError):
        ca.renew("alice")
    monkeypatch.setattr(Inventory, "add", real_add)
    on_disk = x509.load_pem_x509_certificate(
        (ca.home / "issued" / "alice" / "cert.pem").read_bytes()
    )
    home: Path = ca.home
    ca.close()
    with CertificateAuthority.open(home, ca_passphrase=CA_PASS) as reopened:
        assert reopened.get("alice").serial == on_disk.serial_number  # known now
        reopened.revoke("alice")  # and so it can be revoked
        assert reopened.get("alice").revoked


def test_revoking_keeps_the_crl_lifetime_already_in_use(ca: CertificateAuthority):
    ca.crl(days=7)
    ca.issue_client("alice")
    ca.revoke("alice")
    crl = x509.load_pem_x509_crl(ca.ca_crl_path.read_bytes())
    assert crl.next_update_utc is not None
    lifetime = crl.next_update_utc - crl.last_update_utc
    assert dt.timedelta(days=6, hours=23) < lifetime < dt.timedelta(days=7, hours=1)


def test_opening_while_another_process_records_a_certificate_does_not_record_it_twice(
    ca: CertificateAuthority,
):
    # Final review before 1.0 (C6): open() saw the files of an operation still in progress as a
    # stray, then recorded it again once the lock was free (an IntegrityError: open failed).
    import threading
    import time

    files_written = threading.Event()
    recorded: list[int] = []

    def other_process_issues() -> None:  # its own CA object: SQLite is bound to its thread
        with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as other:
            real_add = other._inventory.add  # pyright: ignore[reportPrivateUsage]

            def slow_add(**fields: object) -> None:
                files_written.set()  # the certificate is on disk, not yet in the inventory
                time.sleep(1.0)
                real_add(**fields)  # pyright: ignore[reportArgumentType]

            other._inventory.add = slow_add  # type: ignore[method-assign]  # pyright: ignore[reportPrivateUsage, reportAttributeAccessIssue]
            recorded.append(other.issue_client("bob").serial)

    worker = threading.Thread(target=other_process_issues)
    worker.start()
    try:
        assert files_written.wait(10)
        with CertificateAuthority.open(ca.home) as opened:
            serial = opened.get("bob").serial
    finally:
        worker.join(30)
    assert recorded == [serial]


# ----- final review before 1.0 (C1): a lost answer can be asked for again ----------------------


def _csr_for(key: object, name: str = "x") -> bytes:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .sign(key, hashes.SHA256())  # type: ignore[arg-type]  # pyright: ignore[reportArgumentType]
        .public_bytes(serialization.Encoding.PEM)
    )


def _fingerprint(ca: CertificateAuthority, name: str) -> str:
    import hashlib

    from cryptography.hazmat.primitives.serialization import Encoding

    cert = x509.load_pem_x509_certificate(ca.get(name).cert_path.read_bytes())
    return hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()


@pytest.mark.parametrize("revoke_old", [False, True])
def test_a_renewal_asked_again_with_the_same_key_gets_the_certificate_already_issued(
    ca: CertificateAuthority, revoke_old: bool
):
    from cryptography.hazmat.primitives.asymmetric import ec

    old = ca.issue_client("device-1", days=3)
    fingerprint = _fingerprint(ca, "device-1")
    csr = _csr_for(ec.generate_private_key(ec.SECP256R1()))
    options: dict[str, Any] = {
        "fingerprint_sha256": fingerprint,
        "window_days": 10,
        "revoke_old": revoke_old,
    }
    first = ca.renew_with_csr(old.serial, csr, **options)  # the answer is lost on the way
    again = ca.renew_with_csr(old.serial, csr, **options)
    assert again.serial == first.serial
    assert ca.get("device-1").serial == first.serial  # nothing new was issued


def test_a_renewal_asked_again_with_another_key_is_still_refused(ca: CertificateAuthority):
    from cryptography.hazmat.primitives.asymmetric import ec

    from ezcerts.errors import RenewalRefusedError

    old = ca.issue_client("device-1", days=3)
    options: dict[str, Any] = {
        "fingerprint_sha256": _fingerprint(ca, "device-1"),
        "window_days": 10,
    }
    ca.renew_with_csr(old.serial, _csr_for(ec.generate_private_key(ec.SECP256R1())), **options)
    with pytest.raises(RenewalRefusedError, match="already been replaced"):
        ca.renew_with_csr(old.serial, _csr_for(ec.generate_private_key(ec.SECP256R1())), **options)
    with pytest.raises(RenewalRefusedError, match="not the current certificate|already"):
        ca.renew_with_csr(
            old.serial,
            _csr_for(ec.generate_private_key(ec.SECP256R1())),
            fingerprint_sha256="00" * 32,
            window_days=10,
        )


def test_a_renewal_of_a_certificate_revoked_for_another_reason_is_refused_even_with_the_key(
    ca: CertificateAuthority,
):
    from cryptography.hazmat.primitives.asymmetric import ec

    from ezcerts.errors import RenewalRefusedError

    old = ca.issue_client("device-1", days=3)
    csr = _csr_for(ec.generate_private_key(ec.SECP256R1()))
    options: dict[str, Any] = {
        "fingerprint_sha256": _fingerprint(ca, "device-1"),
        "window_days": 10,
    }
    ca.renew_with_csr(old.serial, csr, **options)
    ca.revoke("device-1")  # the successor is revoked: the device lost its access
    with pytest.raises(RenewalRefusedError):
        ca.renew_with_csr(old.serial, csr, **options)


def test_an_enrollment_asked_again_with_the_same_token_and_key_gets_the_same_certificate(
    ca: CertificateAuthority,
):
    from cryptography.hazmat.primitives.asymmetric import ec

    from ezcerts.errors import TokenRejectedError

    token = ca.create_token("device-1", "client")
    csr = _csr_for(ec.generate_private_key(ec.SECP256R1()))
    first = ca.enroll(token, csr)  # the answer is lost on the way
    assert ca.enroll(token, csr).serial == first.serial
    assert ca.enroll(token, csr, name="device-1").serial == first.serial
    with pytest.raises(TokenRejectedError):  # someone else with the token: another key
        ca.enroll(token, _csr_for(ec.generate_private_key(ec.SECP256R1())))
    with pytest.raises(TokenRejectedError):
        ca.enroll(token, csr, name="device-2")
