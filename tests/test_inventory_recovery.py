from pathlib import Path

from cryptography import x509
from helpers import CA_PASS

from icanhazmtls import CertificateAuthority


def _corrupt(path: Path) -> None:
    path.write_bytes(b"this is not an sqlite database" * 100)


def test_an_unreadable_inventory_is_set_aside_and_rebuilt_from_disk(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost"])
    ca.issue_client("alice")
    ca.close()
    _corrupt(ca.inventory_path)

    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as reopened:
        assert reopened.inventory_rebuilt
        assert reopened.recovered_inventory is not None
        assert reopened.recovered_inventory.is_file()
        names = {c.name: c for c in reopened.list()}
        assert sorted(names) == ["alice", "web"]
        assert names["web"].serial == server.serial
        assert names["web"].sans == ("localhost",)


def test_rebuilding_keeps_revocations_so_nothing_is_silently_unrevoked(ca: CertificateAuthority):
    client = ca.issue_client("alice")
    ca.revoke("alice", reason="key_compromise")
    ca.close()
    _corrupt(ca.inventory_path)

    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as reopened:
        assert reopened.get("alice").revoked
        reopened.crl()  # a CRL published after recovery must still list the revocation
        crl = x509.load_pem_x509_crl(reopened.ca_crl_path.read_bytes())
        assert crl.get_revoked_certificate_by_serial_number(client.serial) is not None


def test_rebuilding_keeps_superseded_certificates_and_crl_numbering(ca: CertificateAuthority):
    old = ca.issue_client("alice")
    new = ca.renew("alice")
    number_before = _crl_number(ca)
    ca.close()
    _corrupt(ca.inventory_path)

    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as reopened:
        history = [(c.serial, c.current) for c in reopened.list(include_superseded=True)]
        assert sorted(history) == sorted([(old.serial, False), (new.serial, True)])
        reopened.crl()
        assert _crl_number(reopened) > number_before


def test_a_deleted_inventory_is_rebuilt_with_its_revocations(ca: CertificateAuthority):
    """Starting from an empty inventory would drop revocations from the next CRL."""
    ca.issue_client("alice")
    ca.revoke("alice")
    ca.close()
    ca.inventory_path.unlink()
    with CertificateAuthority.open(ca.home) as reopened:
        assert reopened.inventory_rebuilt
        assert reopened.recovered_inventory is None
        assert [(c.name, c.revoked) for c in reopened.list()] == [("alice", True)]


def _crl_number(ca: CertificateAuthority) -> int:
    crl = x509.load_pem_x509_crl(ca.ca_crl_path.read_bytes())
    return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number


def test_an_inventory_from_a_newer_version_is_refused_and_left_untouched(ca: CertificateAuthority):
    import sqlite3

    import pytest

    from icanhazmtls.errors import IcanhazError

    ca.issue_client("alice")
    ca.close()
    with sqlite3.connect(ca.inventory_path) as conn:
        conn.execute("UPDATE meta SET value = '99' WHERE key = 'schema'")
    conn.close()
    before = ca.inventory_path.read_bytes()
    with pytest.raises(IcanhazError, match="upgrade icanhazmtls"):
        CertificateAuthority.open(ca.home)
    assert ca.inventory_path.read_bytes() == before
    assert not list(ca.home.glob("inventory.sqlite3.corrupt-*"))
