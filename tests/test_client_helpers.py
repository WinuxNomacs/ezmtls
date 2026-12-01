"""client_context, server_context and peer_identity, through in-memory handshakes."""

import datetime as dt
import ssl
import tempfile
from pathlib import Path
from urllib.parse import quote

import pytest
from cryptography.hazmat.primitives import serialization
from helpers import CA_PASS, client_context, handshake, load_cert, server_context

from ezcerts import CertificateAuthority, _x509
from ezmtls import tls
from ezmtls.errors import (
    BadPassphraseError,
    EzmtlsError,
    PassphraseRequiredError,
    PeerNotVerifiedError,
    UntrustedProxyError,
)

# ----- client_context inputs ---------------------------------------------------------------------


def test_the_single_exported_pem_file_is_enough_for_a_client(
    ca: CertificateAuthority, tmp_path: Path
):
    server = ca.issue_server("web", ["localhost"])
    ca.issue_client("alice")
    bundle = tmp_path / "alice.pem"
    bundle.write_bytes(ca.export("alice"))
    ctx = tls.client_context(bundle, ca=ca.root_cert_path)
    result = handshake(server_context(ca, server), ctx)
    assert result.ok, (result.server_error, result.client_error)
    assert result.server_identity is not None and result.server_identity.name == "alice"


def test_an_encrypted_exported_pem_needs_its_passphrase(ca: CertificateAuthority, tmp_path: Path):
    server = ca.issue_server("web", ["localhost"])
    ca.issue_client("alice")
    bundle = tmp_path / "alice.pem"
    bundle.write_bytes(ca.export("alice", export_passphrase="bundle pass"))
    with pytest.raises(PassphraseRequiredError):
        tls.client_context(bundle, ca=ca.root_cert_path)
    with pytest.raises(BadPassphraseError):
        tls.client_context(bundle, ca=ca.root_cert_path, key_passphrase="wrong")
    ctx = tls.client_context(bundle, ca=ca.root_cert_path, key_passphrase="bundle pass")
    assert handshake(server_context(ca, server), ctx).ok


def test_a_pkcs12_file_works_and_leaves_no_temporary_file(
    ca: CertificateAuthority, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    server = ca.issue_server("web", ["localhost"])
    ca.issue_client("alice")
    p12 = tmp_path / "alice.p12"
    p12.write_bytes(ca.export("alice", "pkcs12", export_passphrase="p12 pass"))
    scratch = tmp_path / "tmpdir"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))

    ctx = tls.client_context(p12, ca=ca.root_cert_path, key_passphrase="p12 pass")
    assert handshake(server_context(ca, server), ctx).ok
    with pytest.raises(BadPassphraseError):
        tls.client_context(p12, ca=ca.root_cert_path, key_passphrase="wrong")
    assert list(scratch.iterdir()) == []


def test_the_pkcs12_key_is_never_written_unencrypted(
    ca: CertificateAuthority, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    ca.issue_client("alice")
    p12 = tmp_path / "alice.p12"
    p12.write_bytes(ca.export("alice", "pkcs12", export_passphrase="p12 pass"))
    written: list[bytes] = []
    real_load = ssl.SSLContext.load_cert_chain

    def spy(self: ssl.SSLContext, certfile: str, *args: object, **kwargs: object) -> None:
        written.append(Path(certfile).read_bytes())
        real_load(self, certfile, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", spy)
    tls.client_context(p12, ca=ca.root_cert_path, key_passphrase="p12 pass")
    assert len(written) == 1
    assert b"BEGIN ENCRYPTED PRIVATE KEY" in written[0]
    assert b"BEGIN PRIVATE KEY" not in written[0]


def test_a_pkcs12_file_with_a_separate_key_is_refused(ca: CertificateAuthority, tmp_path: Path):
    client = ca.issue_client("alice")
    p12 = tmp_path / "alice.p12"
    p12.write_bytes(ca.export("alice", "pkcs12"))
    with pytest.raises(EzmtlsError, match="holds its own key"):
        tls.client_context(p12, client.key_path, ca=ca.root_cert_path)


def test_a_certificate_without_its_key_is_refused_clearly(ca: CertificateAuthority):
    client = ca.issue_client("alice")
    with pytest.raises(EzmtlsError, match="no private key"):
        tls.client_context(client.fullchain_path, ca=ca.root_cert_path)


def test_an_encrypted_key_without_or_with_a_wrong_passphrase_is_refused(ca: CertificateAuthority):
    client = ca.issue_client("alice", key_passphrase="leaf")
    with pytest.raises(PassphraseRequiredError):
        tls.client_context(client.fullchain_path, client.key_path, ca=ca.root_cert_path)
    with pytest.raises(BadPassphraseError):
        tls.client_context(
            client.fullchain_path, client.key_path, ca=ca.root_cert_path, key_passphrase="nope"
        )


def test_a_key_that_does_not_match_the_certificate_is_refused(ca: CertificateAuthority):
    alice = ca.issue_client("alice")
    bob = ca.issue_client("bob")
    with pytest.raises(EzmtlsError, match="usable pair"):
        tls.client_context(alice.fullchain_path, bob.key_path, ca=ca.root_cert_path)


def test_the_client_trusts_only_the_given_ca(
    ca: CertificateAuthority, other_ca: CertificateAuthority
):
    impostor = other_ca.issue_server("web", ["localhost"])
    client = ca.issue_client("alice")
    result = handshake(
        server_context(other_ca, impostor), client_context(ca.root_cert_path, client)
    )
    assert isinstance(result.client_error, ssl.SSLCertVerificationError)


def test_tls_1_3_is_the_default_minimum(ca: CertificateAuthority):
    client = ca.issue_client("alice")
    ctx = tls.client_context(client.fullchain_path, client.key_path, ca=ca.root_cert_path)
    assert ctx.minimum_version is ssl.TLSVersion.TLSv1_3
    assert ctx.check_hostname and ctx.verify_mode is ssl.CERT_REQUIRED


# ----- server_context ----------------------------------------------------------------------------


def test_an_expired_client_certificate_is_rejected_by_the_server(
    ca: CertificateAuthority, tmp_path: Path
):
    server = ca.issue_server("web", ["localhost"])
    key = _x509.generate_key()
    ca_key = _x509.issuer_key(ca.ca_key_path.read_bytes(), CA_PASS, "CA key")
    long_ago = _x509.now() - dt.timedelta(days=60)
    cert = _x509.build_leaf(
        key.public_key(),
        "old",
        _x509.Profile.CLIENT,
        [_x509.client_identity("old")],
        ca.ca_cert,
        ca_key,
        30,
        long_ago,
    )
    pem = tmp_path / "old.pem"
    pem.write_bytes(_x509.key_to_pem(key, None) + _x509.cert_pem(cert) + _x509.cert_pem(ca.ca_cert))
    result = handshake(server_context(ca, server), tls.client_context(pem, ca=ca.root_cert_path))
    assert result.server_error is not None
    assert "expired" in str(result.server_error)


def test_client_certificates_can_be_optional(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost"])
    ctx = tls.server_context(
        server.fullchain_path, server.key_path, ca=ca.root_cert_path, require_client_cert=False
    )
    result = handshake(ctx, client_context(ca.root_cert_path, None))
    assert result.ok
    assert result.server_identity_error is not None


# ----- peer_identity -----------------------------------------------------------------------------


def test_peer_identity_reports_the_verified_client(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost"])
    alice = ca.issue_client("alice", sans=["alice.internal"])
    result = handshake(server_context(ca, server), client_context(ca.root_cert_path, alice))
    identity = result.server_identity
    assert identity is not None
    assert (identity.name, identity.role, identity.serial) == ("alice", "client", alice.serial)
    assert identity.sans == ("urn:ezmtls:client:alice", "alice.internal")
    assert identity.subject == "CN=alice"


def _headers(cert_pem: bytes, verify: str = "SUCCESS") -> dict[str, str]:
    return {"x-ssl-client-verify": verify, "X-SSL-Client-Cert": quote(cert_pem.decode())}


def test_forwarded_headers_from_a_trusted_proxy_give_the_identity(ca: CertificateAuthority):
    alice = ca.issue_client("alice")
    for proxy in ["127.0.0.1", "::1"]:
        identity = tls.peer_identity_from_headers(_headers(alice.cert_path.read_bytes()), proxy)
        assert identity.name == "alice"
        assert identity.serial == alice.serial


def test_forwarded_headers_from_an_untrusted_address_are_refused(ca: CertificateAuthority):
    alice = ca.issue_client("alice")
    with pytest.raises(UntrustedProxyError):
        tls.peer_identity_from_headers(_headers(alice.cert_path.read_bytes()), "203.0.113.9")
    identity = tls.peer_identity_from_headers(
        _headers(alice.cert_path.read_bytes()), "10.1.2.3", trusted_proxies=["10.0.0.0/8"]
    )
    assert identity.name == "alice"


@pytest.mark.parametrize("verify", ["FAILED:certificate revoked", "NONE", ""])
def test_headers_saying_the_proxy_did_not_verify_are_refused(ca: CertificateAuthority, verify: str):
    alice = ca.issue_client("alice")
    with pytest.raises(PeerNotVerifiedError):
        tls.peer_identity_from_headers(_headers(alice.cert_path.read_bytes(), verify), "127.0.0.1")


def test_missing_or_garbled_certificate_headers_are_refused():
    with pytest.raises(PeerNotVerifiedError, match="missing"):
        tls.peer_identity_from_headers({"X-SSL-Client-Verify": "SUCCESS"}, "127.0.0.1")
    with pytest.raises(PeerNotVerifiedError, match="not a PEM"):
        tls.peer_identity_from_headers(
            {"X-SSL-Client-Verify": "SUCCESS", "X-SSL-Client-Cert": "garbage"}, "127.0.0.1"
        )


def test_a_forwarded_certificate_from_another_ca_is_refused_when_the_ca_is_given(
    ca: CertificateAuthority, other_ca: CertificateAuthority
):
    chain = ca.home / "intermediate" / "chain.pem"
    alice = ca.issue_client("alice")
    mallory = other_ca.issue_client("mallory")
    ok = tls.peer_identity_from_headers(
        _headers(alice.cert_path.read_bytes()), "127.0.0.1", ca=chain
    )
    assert ok.name == "alice"
    with pytest.raises(PeerNotVerifiedError, match="not issued by this CA"):
        tls.peer_identity_from_headers(
            _headers(mallory.cert_path.read_bytes()), "127.0.0.1", ca=chain
        )


def test_the_fingerprint_is_the_sha256_of_the_certificate(ca: CertificateAuthority):
    import hashlib

    alice = ca.issue_client("alice")
    identity = tls.peer_identity_from_headers(_headers(alice.cert_path.read_bytes()), "127.0.0.1")
    der = load_cert(alice.cert_path).public_bytes(serialization.Encoding.DER)
    assert identity.fingerprint_sha256 == hashlib.sha256(der).hexdigest()


# ----- ReloadableServerContext -------------------------------------------------------------------


def test_a_reloaded_server_context_applies_a_new_crl_without_a_restart(ca: CertificateAuthority):
    server = ca.issue_server("web", ["127.0.0.1"])
    alice = ca.issue_client("alice")
    reloadable = tls.ReloadableServerContext(
        server.fullchain_path, server.key_path, ca=ca.root_cert_path, crl=ca.crl_bundle_path
    )
    client = client_context(ca.root_cert_path, alice)
    assert handshake(reloadable.context, client, "127.0.0.1").ok  # no SNI for an IP address
    ca.revoke("alice")
    assert handshake(reloadable.context, client, "127.0.0.1").ok  # old CRL still loaded
    reloadable.reload()
    result = handshake(reloadable.context, client, "127.0.0.1")
    assert result.server_error is not None and "revoked" in str(result.server_error)


def test_a_failed_reload_keeps_the_previous_context(ca: CertificateAuthority, tmp_path: Path):
    server = ca.issue_server("web", ["localhost"])
    alice = ca.issue_client("alice")
    crl = tmp_path / "crl.pem"
    crl.write_bytes(ca.crl_bundle_path.read_bytes())
    reloadable = tls.ReloadableServerContext(
        server.fullchain_path, server.key_path, ca=ca.root_cert_path, crl=crl
    )
    crl.write_text("not a crl")
    with pytest.raises(EzmtlsError, match="no usable CRL"):
        reloadable.reload()
    assert handshake(reloadable.context, client_context(ca.root_cert_path, alice)).ok


def test_missing_files_given_to_the_tls_helpers_are_named(ca: CertificateAuthority, tmp_path: Path):
    alice = ca.issue_client("alice")
    missing = tmp_path / "nope.pem"
    with pytest.raises(EzmtlsError, match="nope.pem"):
        tls.client_context(missing, ca=ca.root_cert_path)
    with pytest.raises(EzmtlsError, match="nope.pem"):
        tls.client_context(alice.fullchain_path, missing, ca=ca.root_cert_path)
    headers = {
        "X-SSL-Client-Verify": "SUCCESS",
        "X-SSL-Client-Cert": quote(alice.cert_path.read_text()),
    }
    with pytest.raises(EzmtlsError, match="nope.pem"):
        tls.peer_identity_from_headers(headers, "127.0.0.1", ca=missing)
    with pytest.raises(EzmtlsError, match="no CA certificate"):
        tls.peer_identity_from_headers(headers, "127.0.0.1", ca=alice.key_path)


def test_a_client_with_the_crl_refuses_a_revoked_server(ca: CertificateAuthority):
    web = ca.issue_server("web", ["localhost"])
    alice = ca.issue_client("alice")
    ca.revoke("web", reason="key_compromise")
    without = handshake(server_context(ca, web), client_context(ca.root_cert_path, alice))
    assert without.client_error is None  # no CRL: the client cannot know
    checking = tls.client_context(
        alice.fullchain_path, alice.key_path, ca=ca.root_cert_path, crl=ca.crl_bundle_path
    )
    result = handshake(server_context(ca, web), checking)
    assert isinstance(result.client_error, ssl.SSLCertVerificationError)
    assert "revoked" in result.client_error.verify_message
