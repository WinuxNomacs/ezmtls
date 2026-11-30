"""Cross-check with the OpenSSL command line, which nginx's verification is built on.

Dev-only: skipped (with the reason shown by `pytest -rs`) when openssl is not installed.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

from icanhazmtls import CertificateAuthority, IssuedCertificate

OPENSSL = shutil.which("openssl")
pytestmark = pytest.mark.skipif(OPENSSL is None, reason="openssl command not found")


def _verify(ca: CertificateAuthority, issued: IssuedCertificate, purpose: str) -> str:
    assert OPENSSL is not None
    args: list[str | Path] = [
        OPENSSL,
        "verify",
        "-crl_check_all",
        "-purpose",
        purpose,
        "-CAfile",
        ca.root_cert_path,
        "-untrusted",
        ca.ca_cert_path,
        "-CRLfile",
        ca.crl_bundle_path,
        issued.cert_path,
    ]
    result = subprocess.run(args, capture_output=True, text=True, check=False)  # noqa: S603
    return result.stdout + result.stderr


def test_openssl_accepts_issued_certificates_with_full_crl_checking(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost"])
    client = ca.issue_client("alice")
    assert ": OK" in _verify(ca, server, "sslserver")
    assert ": OK" in _verify(ca, client, "sslclient")


def test_openssl_sees_a_revoked_certificate_as_revoked(ca: CertificateAuthority):
    client = ca.issue_client("alice")
    ca.revoke("alice")
    assert "certificate revoked" in _verify(ca, client, "sslclient")


def test_openssl_refuses_each_certificate_for_the_other_role(ca: CertificateAuthority):
    server = ca.issue_server("web", ["localhost"])
    client = ca.issue_client("alice")
    assert ": OK" not in _verify(ca, server, "sslclient")
    assert ": OK" not in _verify(ca, client, "sslserver")


def test_openssl_accepts_distribution_points_with_our_crls(tmp_path: Path):
    """CRLs without an issuing-distribution-point extension cover certificates that name a URL."""
    from helpers import CA_PASS, ROOT_PASS

    with CertificateAuthority.init(
        tmp_path / "ca",
        "T",
        root_passphrase=ROOT_PASS,
        ca_passphrase=CA_PASS,
        crl_url="http://ca.internal",
    ) as ca:
        good = ca.issue_client("alice")
        bad = ca.issue_client("bob")
        ca.revoke("bob")
        assert ": OK" in _verify(ca, good, "sslclient")
        assert "certificate revoked" in _verify(ca, bad, "sslclient")
