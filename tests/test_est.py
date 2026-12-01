"""EST (RFC 7030) on the real CA service, direct mTLS on 127.0.0.1."""

import base64
import ssl
from collections.abc import Iterator

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID
from service_harness import RunningService, make_runner

from ezcerts import CertificateAuthority, IssuedCertificate
from ezmtls import tls

EST = "/.well-known/est"


@pytest.fixture
def service(ca: CertificateAuthority) -> Iterator[RunningService]:
    ca.issue_server("ca-service", ["127.0.0.1"])
    with RunningService(make_runner(ca, public_tls_cert="ca-service")) as running:
        yield running


def _http(
    ca: CertificateAuthority, service: RunningService, who: IssuedCertificate | None = None
) -> httpx.Client:
    if who is None:
        ctx = ssl.create_default_context(cafile=ca.root_cert_path)
    else:
        ctx = tls.client_context(who.fullchain_path, who.key_path, ca=ca.root_cert_path)
    return httpx.Client(base_url=service.public_url, verify=ctx, timeout=10)


def _csr(key: ec.EllipticCurvePrivateKey, challenge: str | None = None) -> bytes:
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "device")])
    )
    if challenge is not None:
        builder = builder.add_attribute(
            x509.oid.AttributeOID.CHALLENGE_PASSWORD, challenge.encode()
        )
    der = builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    text = base64.b64encode(der)
    return b"\n".join(
        text[i : i + 76] for i in range(0, len(text), 76)
    )  # line breaks, as clients do


def _basic(user: str, password: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


def _certs(response: httpx.Response) -> list[x509.Certificate]:
    assert response.status_code == 200, response.text
    return pkcs7.load_der_pkcs7_certificates(base64.b64decode(b"".join(response.content.split())))


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


# ----- reads -------------------------------------------------------------------------------------


@pytest.mark.parametrize("prefix", [EST, f"{EST}/main"])
def test_cacerts_gives_the_intermediate_and_root_without_authentication(
    ca: CertificateAuthority, service: RunningService, prefix: str
):
    with _http(ca, service) as http:
        response = http.get(f"{prefix}/cacerts")
    assert response.headers["content-type"].startswith("application/pkcs7-mime")
    assert response.headers["content-transfer-encoding"] == "base64"
    assert {c.subject for c in _certs(response)} == {ca.ca_cert.subject, ca.root_cert.subject}


def test_csrattrs_asks_for_a_p256_key_signed_with_sha256(
    ca: CertificateAuthority, service: RunningService
):
    with _http(ca, service) as http:
        response = http.get(f"{EST}/csrattrs")
    assert response.headers["content-type"] == "application/csrattrs"
    # SEQUENCE { SEQUENCE { id-ecPublicKey, SET { prime256v1 } }, ecdsa-with-SHA256 }
    expected = bytes.fromhex(
        "3021" "3015" "06072a8648ce3d0201" "310a" "06082a8648ce3d030107" "06082a8648ce3d040302"
    )  # fmt: skip
    assert base64.b64decode(b"".join(response.content.split())) == expected


def test_unknown_operations_labels_named_like_operations_and_wrong_methods_are_refused(
    ca: CertificateAuthority, service: RunningService
):
    with _http(ca, service) as http:
        assert http.post(f"{EST}/fullcmc", content=b"x").status_code == 404
        assert http.get(f"{EST}/simpleenroll/cacerts").status_code == 404
        assert http.get(f"{EST}/simpleenroll").status_code == 405


# ----- enrollment --------------------------------------------------------------------------------


def test_simpleenroll_issues_for_the_csr_key_with_the_name_and_token(
    ca: CertificateAuthority, service: RunningService
):
    token = ca.create_token("device-1", "client")
    key = _key()
    with _http(ca, service) as http:
        response = http.post(
            f"{EST}/simpleenroll",
            content=_csr(key),
            headers={
                **_basic("device-1", token),
                "Content-Type": "application/pkcs10",
                "Content-Transfer-Encoding": "base64",
            },  # fmt: skip
        )
    assert response.headers["content-type"] == "application/pkcs7-mime; smime-type=certs-only"
    [cert] = _certs(response)
    assert cert.public_key() == key.public_key()
    assert (
        x509.UniformResourceIdentifier("urn:ezmtls:client:device-1")
        in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    )  # noqa: E501


def test_simpleenroll_without_credentials_asks_for_basic_authentication(
    ca: CertificateAuthority, service: RunningService
):
    with _http(ca, service) as http:
        response = http.post(f"{EST}/simpleenroll", content=_csr(_key()))
    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Basic")


def test_a_token_sent_with_another_name_is_refused_and_still_works_for_its_own(
    ca: CertificateAuthority, service: RunningService
):
    token = ca.create_token("device-1", "client")
    with _http(ca, service) as http:
        wrong = http.post(f"{EST}/simpleenroll", content=_csr(_key()), headers=_basic("x", token))
        assert wrong.status_code == 401 and "www-authenticate" in wrong.headers
        right = http.post(
            f"{EST}/simpleenroll", content=_csr(_key()), headers=_basic("device-1", token)
        )
        assert right.status_code == 200


def test_a_csr_asking_for_proof_of_possession_is_refused_with_the_reason(
    ca: CertificateAuthority, service: RunningService
):
    token = ca.create_token("device-1", "client")
    with _http(ca, service) as http:
        response = http.post(
            f"{EST}/simpleenroll",
            content=_csr(_key(), challenge="dGxzLXVuaXF1ZQ=="),
            headers=_basic("device-1", token),
        )
    assert response.status_code == 400
    assert "tls-unique" in response.json()["error"]


def test_a_body_that_is_not_base64_is_a_400(ca: CertificateAuthority, service: RunningService):
    token = ca.create_token("device-1", "client")
    with _http(ca, service) as http:
        response = http.post(
            f"{EST}/simpleenroll", content=b"-not base64-", headers=_basic("device-1", token)
        )
    assert response.status_code == 400


def test_simplereenroll_renews_the_presented_certificate_for_a_new_key(
    ca: CertificateAuthority, service: RunningService
):
    alice = ca.issue_client("alice", days=5)  # inside the default 10-day window
    key = _key()
    with _http(ca, service, alice) as http:
        response = http.post(f"{EST}/simplereenroll", content=_csr(key))
    [cert] = _certs(response)
    assert cert.public_key() == key.public_key()
    assert cert.serial_number != alice.serial
    with _http(ca, service) as http:  # no client certificate
        assert http.post(f"{EST}/simplereenroll", content=_csr(_key())).status_code == 401


def _multipart(response: httpx.Response) -> list[tuple[str, bytes]]:
    """(Content-Type, decoded body) of each part of a multipart/mixed response."""
    content_type = response.headers["content-type"]
    assert content_type.startswith("multipart/mixed; boundary=")
    boundary = content_type.split("boundary=", 1)[1].encode()
    parts: list[tuple[str, bytes]] = []
    for chunk in response.content.split(b"--" + boundary)[1:-1]:
        head, _, body = chunk.strip(b"\r\n").partition(b"\r\n\r\n")
        headers = dict(line.split(b": ", 1) for line in head.split(b"\r\n"))
        assert headers[b"Content-Transfer-Encoding"] == b"base64"
        parts.append((headers[b"Content-Type"].decode(), base64.b64decode(b"".join(body.split()))))
    return parts


def _server_key_parts(response: httpx.Response) -> tuple[PrivateKeyTypes, x509.Certificate]:
    assert response.status_code == 200, response.text
    (key_type, key_der), (cert_type, certs_der) = _multipart(response)
    assert key_type == "application/pkcs8"
    assert cert_type == "application/pkcs7-mime; smime-type=certs-only"
    [cert] = pkcs7.load_der_pkcs7_certificates(certs_der)
    return serialization.load_der_private_key(key_der, None), cert


def test_serverkeygen_with_a_token_returns_a_new_key_and_its_certificate(
    ca: CertificateAuthority, service: RunningService
):
    token = ca.create_token("sensor-1", "client")
    with _http(ca, service) as http:
        response = http.post(
            f"{EST}/serverkeygen", content=_csr(_key()), headers=_basic("sensor-1", token)
        )
    key, cert = _server_key_parts(response)
    assert cert.public_key() == key.public_key()


def test_serverkeygen_with_a_certificate_gives_it_a_new_key(
    ca: CertificateAuthority, service: RunningService
):
    alice = ca.issue_client("alice", days=5)
    with _http(ca, service, alice) as http:
        response = http.post(f"{EST}/serverkeygen", content=_csr(_key()))
    key, cert = _server_key_parts(response)
    assert cert.public_key() == key.public_key()
    assert cert.serial_number != alice.serial


@pytest.mark.parametrize("allowed", [False, True])
def test_simplereenroll_with_the_same_key_follows_the_service_setting(
    ca: CertificateAuthority, allowed: bool
):
    ca.issue_server("ca-service", ["127.0.0.1"])
    key = _key()
    token = ca.create_token("tpm-device", "client", days=5)
    device = ca.enroll(token, _csr_pem(key))
    runner = make_runner(ca, public_tls_cert="ca-service", allow_same_key_renewal=allowed)
    with RunningService(runner) as service, _http(ca, service, None) as anonymous:
        assert anonymous.get(f"{EST}/cacerts").status_code == 200
        ctx = tls.client_context(
            device.fullchain_path, _write_key(device, key), ca=ca.root_cert_path
        )
        with httpx.Client(base_url=service.public_url, verify=ctx, timeout=10) as http:
            response = http.post(f"{EST}/simplereenroll", content=_csr(key))
    assert response.status_code == (200 if allowed else 403), response.text


def _csr_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    der = base64.b64decode(b"".join(_csr(key).split()))
    return x509.load_der_x509_csr(der).public_bytes(serialization.Encoding.PEM)


def _write_key(device: IssuedCertificate, key: ec.EllipticCurvePrivateKey) -> str:
    path = device.folder / "device-key.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(path)
