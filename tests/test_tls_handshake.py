"""Real TLS 1.3 handshakes between stdlib ssl contexts, in memory (no sockets or listeners).

The server context mirrors nginx with `ssl_verify_client on` and `ssl_crl <crl-bundle.pem>`:
client certificate required, CRLs checked for every CA in the chain.
"""

import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from helpers import CA_PASS, ROOT_PASS, client_context, handshake, server_context

from ezcerts import CertificateAuthority, _x509


def test_a_client_with_a_valid_certificate_completes_the_handshake(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost"])
    client = ca.issue_client("alice")
    result = handshake(server_context(ca, server), client_context(ca.root_cert_path, client))
    assert result.ok, (result.server_error, result.client_error)


def test_a_revoked_client_certificate_is_rejected(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost"])
    client = ca.issue_client("alice")
    ca.revoke("alice", reason="key_compromise")
    result = handshake(server_context(ca, server), client_context(ca.root_cert_path, client))
    assert result.server_error is not None
    assert "revoked" in str(result.server_error)
    assert result.client_error is not None


def test_revoking_one_client_leaves_the_others_working(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost"])
    ca.issue_client("alice")
    bob = ca.issue_client("bob")
    ca.revoke("alice")
    result = handshake(server_context(ca, server), client_context(ca.root_cert_path, bob))
    assert result.ok, (result.server_error, result.client_error)


def test_a_client_certificate_from_another_ca_is_rejected(
    ca: CertificateAuthority, other_ca: CertificateAuthority
):
    server = ca.issue_server("web", ["localhost"])
    stranger = other_ca.issue_client("mallory")
    result = handshake(server_context(ca, server), client_context(ca.root_cert_path, stranger))
    assert result.server_error is not None
    assert result.client_error is not None


def test_a_client_without_a_certificate_is_rejected(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost"])
    result = handshake(server_context(ca, server), client_context(ca.root_cert_path, None))
    assert result.server_error is not None
    assert result.client_error is not None


def test_the_client_rejects_a_server_not_named_in_its_certificate(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost"])
    client = ca.issue_client("alice")
    result = handshake(
        server_context(ca, server), client_context(ca.root_cert_path, client), "other.internal"
    )
    assert result.client_error is not None
    assert "hostname" in str(result.client_error).lower() or "match" in str(result.client_error)


def test_a_server_using_a_client_certificate_is_rejected_by_the_client(ca: CertificateAuthority):
    impostor = ca.issue_client("impostor", sans=["localhost"])
    client = ca.issue_client("alice")
    result = handshake(server_context(ca, impostor), client_context(ca.root_cert_path, client))
    assert result.client_error is not None


def test_an_expired_crl_makes_the_server_reject_even_good_clients(ca: CertificateAuthority):
    """Why `crl` must run on a schedule: a stale CRL fails closed."""
    server = ca.issue_server("web", ["localhost"])
    client = ca.issue_client("alice")
    long_ago = _x509.now() - dt.timedelta(days=40)
    ca_key = _x509.issuer_key(ca.ca_key_path.read_bytes(), CA_PASS, "CA key")
    stale = _x509.build_crl(ca.ca_cert, ca_key, [], 999, days=1, at=long_ago)
    ca.crl_bundle_path.write_bytes(stale.public_bytes(Encoding.PEM) + ca.root_crl_path.read_bytes())
    result = handshake(server_context(ca, server), client_context(ca.root_cert_path, client))
    assert result.server_error is not None
    assert "expired" in str(result.server_error).lower()
    # Publishing a fresh CRL fixes it.
    ca.crl()
    result = handshake(server_context(ca, server), client_context(ca.root_cert_path, client))
    assert result.ok, (result.server_error, result.client_error)


def test_a_client_key_stored_encrypted_still_works_with_its_passphrase(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost"])
    client = ca.issue_client("alice", key_passphrase="leaf secret")
    ctx = client_context(ca.root_cert_path, client, key_password="leaf secret")
    assert handshake(server_context(ca, server), ctx).ok


def test_revocations_appear_in_the_crl_with_their_reason(ca: CertificateAuthority):
    client = ca.issue_client("alice")
    ca.revoke("alice", reason="key_compromise")
    crl = x509.load_pem_x509_crl(ca.ca_crl_path.read_bytes())
    entry = crl.get_revoked_certificate_by_serial_number(client.serial)
    assert entry is not None
    reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
    assert reason is x509.ReasonFlags.key_compromise


def test_clients_of_a_name_constrained_ca_still_connect(tmp_path: Path):
    """The client identity URI is not limited by DNS/IP constraints, so mTLS keeps working."""
    with CertificateAuthority.init(
        tmp_path / "ca",
        "T",
        root_passphrase=ROOT_PASS,
        ca_passphrase=CA_PASS,
        permitted_dns=["localhost"],
        permitted_ips=["127.0.0.0/8"],
    ) as ca:
        server = ca.issue_server("web", ["localhost", "127.0.0.1"])
        client = ca.issue_client("alice")
        result = handshake(server_context(ca, server), client_context(ca.root_cert_path, client))
        assert result.ok, (result.server_error, result.client_error)
