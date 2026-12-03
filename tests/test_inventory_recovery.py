import sqlite3
import sys
from pathlib import Path

import pytest
from cryptography import x509
from helpers import CA_PASS

from ezcerts import CertificateAuthority
from ezcerts._inventory import Inventory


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

    from ezmtls.errors import EzmtlsError

    ca.issue_client("alice")
    ca.close()
    with sqlite3.connect(ca.inventory_path) as conn:
        conn.execute("UPDATE meta SET value = '99' WHERE key = 'schema'")
    conn.close()
    before = ca.inventory_path.read_bytes()
    with pytest.raises(EzmtlsError, match="upgrade ezcerts"):
        CertificateAuthority.open(ca.home)
    assert ca.inventory_path.read_bytes() == before
    assert not list(ca.home.glob("inventory.sqlite3.corrupt-*"))


def test_an_older_crl_restored_in_one_place_does_not_unrevoke_anything(ca: CertificateAuthority):
    victim = ca.issue_client("victim")
    before = ca.ca_crl_path.read_bytes()  # a genuine CRL from before the revocation
    ca.revoke("victim")
    number = _crl_number(ca)
    ca.close()
    ca.ca_crl_path.write_bytes(before)  # someone with write access restores it...
    ca.inventory_path.unlink()  # ...and deletes the inventory to force a rebuild

    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as reopened:
        assert reopened.inventory_rebuilt
        assert reopened.get("victim").revoked  # the public/ copies still list it
        reopened.crl()
        crl = x509.load_pem_x509_crl(reopened.ca_crl_path.read_bytes())
        assert crl.get_revoked_certificate_by_serial_number(victim.serial) is not None
        assert _crl_number(reopened) > number  # numbering never goes backwards


def test_a_crl_or_certificate_not_signed_by_the_intermediate_is_ignored_on_rebuild(
    ca: CertificateAuthority, tmp_path: Path
):
    import datetime as dt

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import Encoding
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    alice = ca.issue_client("alice")
    ca.revoke("alice")
    impostor_key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.UTC)
    # Same issuer name as the intermediate, different key: a forged empty CRL...
    forged_crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca.ca_cert.subject)
        .last_update(now)
        .next_update(now + dt.timedelta(days=30))
        .add_extension(x509.CRLNumber(10**6), critical=False)
        .sign(impostor_key, hashes.SHA256())
    )
    # ...and a certificate that claims to come from the intermediate.
    forged_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "evil")]))
        .issuer_name(ca.ca_cert.subject)
        .public_key(impostor_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(impostor_key, hashes.SHA256())
    )
    ca.close()
    pem = forged_crl.public_bytes(Encoding.PEM)
    for path in (ca.ca_crl_path, ca.public_dir / "crl.pem"):
        path.write_bytes(pem)
    (ca.home / "issued" / "evil").mkdir()
    (ca.home / "issued" / "evil" / "cert.pem").write_bytes(forged_cert.public_bytes(Encoding.PEM))
    ca.inventory_path.unlink()

    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as reopened:
        assert [c.name for c in reopened.list()] == ["alice"]  # no "evil"
        assert reopened.get("alice").revoked  # from the genuine bundle copies
        reopened.crl()
        crl = x509.load_pem_x509_crl(reopened.ca_crl_path.read_bytes())
        assert crl.get_revoked_certificate_by_serial_number(alice.serial) is not None
        assert _crl_number(reopened) < 10**6  # the forged number was not adopted


def test_a_failed_commit_rolls_back_so_later_writes_still_work(
    ca: CertificateAuthority, monkeypatch: pytest.MonkeyPatch
):
    import sqlite3

    from ezcerts import _inventory
    from ezmtls.errors import EzmtlsError

    ca.close()
    monkeypatch.setattr(_inventory, "BUSY_TIMEOUT", 0.3)
    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as busy:
        reader = sqlite3.connect(busy.inventory_path, timeout=0.3, isolation_level=None)
        reader.execute("BEGIN")
        reader.execute("SELECT * FROM certificates").fetchall()  # a shared lock, as a backup holds
        with pytest.raises(EzmtlsError, match="locked"):
            busy.issue_client("first")
        reader.execute("COMMIT")
        reader.close()
        busy.issue_client("second")  # the inventory is not stuck in a transaction
        assert "second" in [c.name for c in busy.list()]


def test_a_locked_inventory_is_reported_not_moved_aside(
    ca: CertificateAuthority, monkeypatch: pytest.MonkeyPatch
):
    import sqlite3

    from ezcerts import _inventory
    from ezmtls.errors import EzmtlsError

    ca.close()
    monkeypatch.setattr(_inventory, "BUSY_TIMEOUT", 0.3)
    holder = sqlite3.connect(ca.inventory_path, isolation_level=None)
    holder.execute("BEGIN EXCLUSIVE")
    try:
        with pytest.raises(EzmtlsError, match="locked"):
            CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS)
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    assert not list(ca.home.glob("inventory.sqlite3.corrupt-*"))


def test_a_read_only_inventory_is_reported_not_moved_aside(ca: CertificateAuthority):
    import stat

    from ezmtls.errors import EzmtlsError

    ca.issue_client("alice")
    ca.close()
    ca.inventory_path.chmod(stat.S_IREAD)
    try:
        with pytest.raises(EzmtlsError, match="read-only|readonly|write"):
            CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS)
    finally:
        ca.inventory_path.chmod(stat.S_IREAD | stat.S_IWRITE)
    assert not list(ca.home.glob("inventory.sqlite3.corrupt-*"))
    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as reopened:
        assert [c.name for c in reopened.list()] == ["alice"]


def _crl_lists(ca: CertificateAuthority, serial: int) -> bool:
    crl = x509.load_pem_x509_crl(ca.ca_crl_path.read_bytes())
    return crl.get_revoked_certificate_by_serial_number(serial) is not None


def test_an_unreadable_certificate_file_is_skipped_and_the_rest_rebuilt_in_one_go(
    ca: CertificateAuthority,
):
    alice = ca.issue_client("alice")
    ca.revoke("alice")
    ca.issue_client("bob")
    zed = ca.issue_client("zed")
    ca.revoke("zed")
    ca.close()
    (ca.home / "issued" / "bob" / "cert.pem").write_text("damaged")
    ca.inventory_path.unlink()

    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as reopened:
        assert reopened.inventory_rebuilt
        assert {(c.name, c.revoked) for c in reopened.list()} == {("alice", True), ("zed", True)}
        reopened.crl()
        assert _crl_lists(reopened, alice.serial) and _crl_lists(reopened, zed.serial)
    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as again:
        assert not again.inventory_rebuilt  # the rebuild finished: nothing left half done


@pytest.mark.parametrize("damage", ["zero-bytes", "no-tables", "rebuild-never-finished"])
def test_an_inventory_without_its_completion_mark_is_rebuilt(ca: CertificateAuthority, damage: str):
    import sqlite3

    alice = ca.issue_client("alice")
    ca.revoke("alice")
    ca.close()
    if damage == "zero-bytes":
        ca.inventory_path.write_bytes(b"")
    elif damage == "no-tables":
        ca.inventory_path.unlink()
        sqlite3.connect(ca.inventory_path).close()  # a valid, empty SQLite file
    else:
        with sqlite3.connect(ca.inventory_path) as conn:
            conn.execute("DELETE FROM certificates")
            conn.execute("DELETE FROM meta WHERE key = 'complete'")
        conn.close()

    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as reopened:
        assert reopened.inventory_rebuilt
        assert reopened.get("alice").revoked
        reopened.crl()
        assert _crl_lists(reopened, alice.serial)


def test_a_new_crl_keeps_revocations_the_inventory_has_lost(ca: CertificateAuthority):
    import sqlite3

    alice = ca.issue_client("alice")
    ca.revoke("alice")
    ca.close()
    with sqlite3.connect(ca.inventory_path) as conn:
        conn.execute("UPDATE certificates SET revoked_at = NULL, reason = NULL")
    conn.close()
    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as reopened:
        reopened.crl()
        assert _crl_lists(reopened, alice.serial)  # revocation is never undone by a CRL


def test_reopening_a_deleted_inventory_fails_and_keeps_the_current_connection(tmp_path: Path):
    path = tmp_path / "inventory.sqlite3"
    inventory, _ = Inventory.open(path)
    try:
        inventory.mark_complete()
        # Windows refuses to delete or rename the open file, so look for it where it is not.
        inventory.path = missing = tmp_path / "missing.sqlite3"
        with pytest.raises(sqlite3.OperationalError):
            inventory.reopen()
        assert not missing.exists()  # never recreated empty
        assert inventory.is_complete()  # the previous connection still answers
    finally:
        inventory.close()


def test_reopening_sees_what_another_connection_wrote_in_any_folder_name(tmp_path: Path):
    folder = tmp_path / "a b#c%d"  # the URI form must escape these
    folder.mkdir()
    path = folder / "inventory.sqlite3"
    inventory, _ = Inventory.open(path)
    other, _ = Inventory.open(path)
    try:
        other.mark_complete()
        inventory.reopen()
        assert inventory.is_complete()
    finally:
        inventory.close()
        other.close()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows network shares")
def test_reopening_works_when_the_ca_folder_is_on_a_network_share(tmp_path: Path):
    # This machine's administrative share (C$). SQLite refuses a server name in a URI.
    share = Path("//127.0.0.1/" + tmp_path.as_posix().replace(":", "$", 1))
    if not share.exists():
        pytest.skip("Windows: this account cannot use the administrative share")
    inventory, _ = Inventory.open(share / "inventory.sqlite3")
    try:
        inventory.mark_complete()
        inventory.reopen()
        assert inventory.is_complete()
    finally:
        inventory.close()
