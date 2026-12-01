from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from helpers import CA_PASS, ROOT_PASS

from ezmtls import CertificateAuthority
from ezmtls.errors import (
    BadPassphraseError,
    CAExistsError,
    CANotFoundError,
    EzmtlsError,
    NameNotPermittedError,
    PassphraseRequiredError,
)


def test_init_creates_a_root_and_an_intermediate_signed_by_it(ca: CertificateAuthority):
    assert ca.root_cert.issuer == ca.root_cert.subject
    assert ca.ca_cert.issuer == ca.root_cert.subject
    ca.ca_cert.verify_directly_issued_by(ca.root_cert)
    constraints = ca.ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert constraints.ca and constraints.path_length == 0


def test_the_ca_home_ignores_itself_in_git(ca: CertificateAuthority):
    assert (ca.home / ".gitignore").read_text().splitlines()[-1] == "*"


@pytest.mark.parametrize("key", ["root/ca.key", "intermediate/ca.key"])
def test_ca_keys_are_stored_encrypted(ca: CertificateAuthority, key: str):
    data = (ca.home / key).read_bytes()
    with pytest.raises(ValueError):
        pkcs12.load_key_and_certificates(data, None)


def test_root_and_ca_passphrases_are_independent(ca: CertificateAuthority):
    root = ca.root_key_path.read_bytes()
    with pytest.raises(ValueError):
        pkcs12.load_key_and_certificates(root, CA_PASS.encode())
    assert pkcs12.load_key_and_certificates(root, ROOT_PASS.encode())[0] is not None


def test_init_refuses_a_folder_that_is_not_empty(tmp_path: Path):
    (tmp_path / "ca").mkdir()
    (tmp_path / "ca" / "notes.txt").write_text("mine")
    with pytest.raises(CAExistsError):
        CertificateAuthority.init(
            tmp_path / "ca", "T", root_passphrase=ROOT_PASS, ca_passphrase=CA_PASS
        )
    assert [p.name for p in (tmp_path / "ca").iterdir()] == ["notes.txt"]


def test_init_requires_both_passphrases(tmp_path: Path):
    with pytest.raises(PassphraseRequiredError):
        CertificateAuthority.init(tmp_path / "ca", "T", root_passphrase="", ca_passphrase=CA_PASS)
    assert not (tmp_path / "ca").exists()


def test_open_refuses_a_folder_that_is_not_a_ca(tmp_path: Path):
    with pytest.raises(CANotFoundError):
        CertificateAuthority.open(tmp_path)


def test_open_with_a_wrong_ca_passphrase_fails_clearly(ca: CertificateAuthority):
    with pytest.raises(BadPassphraseError):
        CertificateAuthority.open(ca.home, ca_passphrase="not it")


def test_a_ca_opened_without_passphrase_can_list_but_not_issue(ca: CertificateAuthority):
    ca.issue_client("alice")
    with CertificateAuthority.open(ca.home) as readonly:
        assert [c.name for c in readonly.list()] == ["alice"]
        with pytest.raises(PassphraseRequiredError):
            readonly.issue_client("bob")


def test_init_writes_crls_for_both_cas_and_bundles_them_nearest_first(ca: CertificateAuthority):
    bundle = ca.crl_bundle_path.read_bytes()
    assert bundle == ca.ca_crl_path.read_bytes() + ca.root_crl_path.read_bytes()
    crls = [x509.load_pem_x509_crl(part) for part in _split_pem(bundle)]
    assert [c.issuer for c in crls] == [ca.ca_cert.subject, ca.root_cert.subject]
    assert crls[0].is_signature_valid(ca.ca_cert.public_key())  # type: ignore[arg-type]
    assert crls[1].is_signature_valid(ca.root_cert.public_key())  # type: ignore[arg-type]


def test_crl_numbers_grow_with_each_publication(ca: CertificateAuthority):
    first = _crl_number(ca.ca_crl_path)
    ca.crl()
    assert _crl_number(ca.ca_crl_path) == first + 1


def test_root_crl_is_refreshed_only_with_the_root_passphrase(ca: CertificateAuthority):
    before = ca.root_crl_path.read_bytes()
    ca.crl()
    assert ca.root_crl_path.read_bytes() == before
    ca.crl(root_passphrase=ROOT_PASS)
    assert _crl_number(ca.root_crl_path) == 2
    with pytest.raises(BadPassphraseError):
        ca.crl(root_passphrase="wrong")


def test_name_constraints_limit_what_the_ca_can_issue(tmp_path: Path):
    with CertificateAuthority.init(
        tmp_path / "ca",
        "T",
        root_passphrase=ROOT_PASS,
        ca_passphrase=CA_PASS,
        permitted_dns=["example.com"],
        permitted_ips=["10.0.0.0/8"],
    ) as ca:
        ca.issue_server("ok", ["api.example.com", "example.com", "*.example.com", "10.1.2.3"])
        for bad in ["example.org", "badexample.com", "192.168.1.1"]:
            with pytest.raises(NameNotPermittedError):
                ca.issue_server(f"bad-{bad.replace('*', 'x')}", [bad])
        assert [c.name for c in ca.list()] == ["ok"]


def test_an_invalid_permitted_ip_range_is_refused(tmp_path: Path):
    with pytest.raises(EzmtlsError, match="permitted IP range"):
        CertificateAuthority.init(
            tmp_path / "ca",
            "T",
            root_passphrase=ROOT_PASS,
            ca_passphrase=CA_PASS,
            permitted_ips=["10.0.0.1/8"],
        )


def _split_pem(data: bytes) -> list[bytes]:
    end = b"-----END X509 CRL-----\n"
    return [chunk + end for chunk in data.split(end) if chunk.strip()]


def _crl_number(path: Path) -> int:
    crl = x509.load_pem_x509_crl(path.read_bytes())
    return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number


def test_a_crl_url_makes_certificates_name_where_their_crl_is(tmp_path: Path):
    with CertificateAuthority.init(
        tmp_path / "ca",
        "T",
        root_passphrase=ROOT_PASS,
        ca_passphrase=CA_PASS,
        crl_url="http://ca.internal/pki/",
    ) as ca:
        leaf = x509.load_pem_x509_certificate(ca.issue_client("alice").cert_path.read_bytes())
        for cert, expected in [
            (leaf, "http://ca.internal/pki/crl.pem"),
            (ca.ca_cert, "http://ca.internal/pki/root-crl.pem"),
        ]:
            points = cert.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
            urls: list[str] = []
            for point in points:
                names: list[x509.GeneralName] = list(point.full_name or [])
                urls += [n.value for n in names if isinstance(n, x509.UniformResourceIdentifier)]
            assert urls == [expected]
    with CertificateAuthority.open(tmp_path / "ca") as reopened:
        assert reopened.crl_base_url == "http://ca.internal/pki"


def test_without_a_crl_url_certificates_carry_no_distribution_point(ca: CertificateAuthority):
    leaf = x509.load_pem_x509_certificate(ca.issue_client("alice").cert_path.read_bytes())
    with pytest.raises(x509.ExtensionNotFound):
        leaf.extensions.get_extension_for_class(x509.CRLDistributionPoints)


@pytest.mark.parametrize("url", ["ftp://ca.internal", "ca.internal", "http://ca.internal/?x=1"])
def test_an_unusable_crl_url_is_refused(tmp_path: Path, url: str):
    with pytest.raises(EzmtlsError, match="CRL URL"):
        CertificateAuthority.init(
            tmp_path / "ca", "T", root_passphrase=ROOT_PASS, ca_passphrase=CA_PASS, crl_url=url
        )
    assert not (tmp_path / "ca").exists()


def test_the_public_folder_mirrors_the_trust_anchor_chain_and_crls(ca: CertificateAuthority):
    public = ca.public_dir
    assert (public / "ca.crt").read_bytes() == ca.root_cert_path.read_bytes()
    assert (public / "chain.pem").read_bytes() == (
        ca.home / "intermediate" / "chain.pem"
    ).read_bytes()
    ca.issue_client("alice")
    ca.revoke("alice")
    for name, source in [
        ("crl.pem", ca.ca_crl_path),
        ("root-crl.pem", ca.root_crl_path),
        ("crl-bundle.pem", ca.crl_bundle_path),
    ]:
        assert (public / name).read_bytes() == source.read_bytes()
    assert not any(p.name.endswith(".key") for p in public.iterdir())


def _pbkdf2_iterations(der: bytes) -> int:
    """The iteration count after the PBKDF2 OID and its salt, in a DER structure."""
    at = der.index(bytes.fromhex("06092a864886f70d01050c"))  # OID 1.2.840.113549.1.5.12 (PBKDF2)
    salt = der.index(b"\x04", at + 11)
    count = salt + 2 + der[salt + 1]
    assert der[count] == 0x02  # INTEGER
    return int.from_bytes(der[count + 2 : count + 2 + der[count + 1]], "big")


def test_ca_keys_are_stored_with_600000_pbkdf2_sha256_rounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from ezmtls import _x509

    monkeypatch.setattr(_x509, "CA_KEY_KDF_ROUNDS", 600_000)  # the real default (see conftest)
    ca = CertificateAuthority.init(
        tmp_path / "ca", "Kdf", root_passphrase=ROOT_PASS, ca_passphrase=CA_PASS
    )
    ca.close()
    for path in (ca.root_key_path, ca.ca_key_path):
        der = path.read_bytes()
        assert not der.startswith(b"-----")  # PKCS#12, not a PEM file
        assert _pbkdf2_iterations(der) == 600_000
        assert bytes.fromhex("06082a864886f70d0209") in der  # HMAC-SHA256 as the PRF
    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as reopened:
        reopened.issue_client("alice")


@pytest.mark.parametrize("which", ["root", "ca"])
def test_short_root_and_ca_passphrases_are_refused(tmp_path: Path, which: str):
    short = "fifteen chars.."
    root, ca_pass = (short, CA_PASS) if which == "root" else (ROOT_PASS, short)
    with pytest.raises(EzmtlsError, match="at least 16 characters"):
        CertificateAuthority.init(
            tmp_path / "ca", "Short", root_passphrase=root, ca_passphrase=ca_pass
        )
    assert not (tmp_path / "ca" / "root").exists()


def test_a_ca_key_saved_as_encrypted_pem_by_an_earlier_version_still_opens(tmp_path: Path):
    ca = CertificateAuthority.init(
        tmp_path / "ca", "Old", root_passphrase=ROOT_PASS, ca_passphrase=CA_PASS
    )
    key = ca._signing_key()  # pyright: ignore[reportPrivateUsage]
    ca.close()
    ca.ca_key_path.write_bytes(
        key.private_bytes(  # type: ignore[union-attr]
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(CA_PASS.encode()),
        )
    )
    with CertificateAuthority.open(ca.home, ca_passphrase=CA_PASS) as reopened:
        reopened.issue_client("alice")
    with pytest.raises(EzmtlsError, match="wrong passphrase"):
        CertificateAuthority.open(ca.home, ca_passphrase="not the passphrase at all")


@pytest.mark.parametrize(
    ("kwargs", "words"),
    [
        ({"name": ""}, "name"),
        ({"name": "   "}, "name"),
        ({"name": "N" * 60}, "48 characters"),
        ({"permitted_dns": ["*.example.com"]}, "wildcard"),
        ({"permitted_dns": [""]}, "empty"),
        ({"permitted_dns": ["b\u00fccher.de"]}, "A-label"),
        ({"root_days": 10**7}, "9999"),
    ],
    ids=["empty-name", "blank-name", "long-name", "wildcard", "empty-dns", "idn", "root-days"],
)
def test_init_refuses_bad_values_before_creating_anything(
    tmp_path: Path, kwargs: dict[str, object], words: str
):
    values: dict[str, object] = {"name": "Test", **kwargs}
    name = str(values.pop("name"))
    with pytest.raises(EzmtlsError, match=words):
        CertificateAuthority.init(
            tmp_path / "ca",
            name,
            root_passphrase=ROOT_PASS,
            ca_passphrase=CA_PASS,
            **values,  # type: ignore[arg-type]
        )
    assert not (tmp_path / "ca" / "root").exists()
