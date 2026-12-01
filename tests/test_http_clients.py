"""The client context with real HTTP libraries, against a loopback server (127.0.0.1 only)."""

import asyncio
import json
import ssl
from collections.abc import Iterator
from typing import Any

import aiohttp
import httpx
import pytest
import requests
from servers import IdentityServer

from ezcerts import CertificateAuthority, IssuedCertificate
from ezmtls import tls
from ezmtls.requests_adapter import MTLSAdapter


def _server_ctx(ca: CertificateAuthority) -> ssl.SSLContext:
    server = ca.issue_server("web", ["127.0.0.1", "localhost"])
    return tls.server_context(
        server.fullchain_path, server.key_path, ca=ca.root_cert_path, crl=ca.crl_bundle_path
    )


def _client_ctx(ca: CertificateAuthority, client: IssuedCertificate) -> ssl.SSLContext:
    return tls.client_context(client.fullchain_path, client.key_path, ca=ca.root_cert_path)


@pytest.fixture
def server(ca: CertificateAuthority) -> Iterator[IdentityServer]:
    with IdentityServer(_server_ctx(ca)) as running:
        yield running


def test_httpx_sends_the_client_certificate(ca: CertificateAuthority, server: IdentityServer):
    ctx = _client_ctx(ca, ca.issue_client("alice"))
    with httpx.Client(verify=ctx) as client:
        response = client.post(server.url, content=b"hello")
    assert response.status_code == 200
    body: dict[str, Any] = response.json()
    assert (body["name"], body["method"], body["body_bytes"]) == ("alice", "POST", 5)


def test_aiohttp_sends_the_client_certificate(ca: CertificateAuthority, server: IdentityServer):
    ctx = _client_ctx(ca, ca.issue_client("alice"))

    async def fetch() -> dict[str, Any]:
        async with aiohttp.ClientSession() as session, session.get(server.url, ssl=ctx) as resp:
            assert resp.status == 200
            return await resp.json()

    assert asyncio.run(fetch())["name"] == "alice"


def test_requests_sends_the_client_certificate_through_the_adapter(
    ca: CertificateAuthority, server: IdentityServer
):
    ctx = _client_ctx(ca, ca.issue_client("alice"))
    with requests.Session() as session:
        session.mount("https://", MTLSAdapter(ctx))
        response = session.get(server.url, timeout=10)
    assert response.status_code == 200
    assert response.json()["name"] == "alice"


def test_asyncio_streams_send_the_client_certificate(
    ca: CertificateAuthority, server: IdentityServer
):
    ctx = _client_ctx(ca, ca.issue_client("alice"))

    async def fetch() -> bytes:
        reader, writer = await asyncio.open_connection("127.0.0.1", server.port, ssl=ctx)
        writer.write(b"GET /raw HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        await writer.drain()
        data = await reader.read()
        writer.close()
        await writer.wait_closed()
        return data

    head, _, body = asyncio.run(fetch()).partition(b"\r\n\r\n")
    assert head.startswith(b"HTTP/1.1 200")
    assert json.loads(body)["path"] == "/raw"


def test_a_revoked_client_is_turned_away(ca: CertificateAuthority):
    alice = ca.issue_client("alice")
    ca.revoke("alice")
    server_ctx = _server_ctx(ca)  # loads the CRL bundle that lists alice
    with IdentityServer(server_ctx) as server, httpx.Client(verify=_client_ctx(ca, alice)) as c:
        with pytest.raises(httpx.TransportError):
            c.get(server.url)
        assert any("revoked" in str(e) for e in server.errors)


def test_the_requests_adapter_does_not_fall_back_to_public_cas(
    ca: CertificateAuthority, other_ca: CertificateAuthority
):
    """requests normally loads certifi's CA bundle; through the adapter only our CA is trusted."""
    alice = ca.issue_client("alice")
    with IdentityServer(_server_ctx(other_ca)) as impostor, requests.Session() as session:
        session.mount("https://", MTLSAdapter(_client_ctx(ca, alice)))
        with pytest.raises(requests.exceptions.SSLError):
            session.get(impostor.url, timeout=10)
        with pytest.raises(requests.exceptions.SSLError):
            session.get(impostor.url, timeout=10, verify=True)


def test_neither_verify_nor_requests_ca_bundle_widens_the_adapters_trust(
    ca: CertificateAuthority, other_ca: CertificateAuthority, monkeypatch: pytest.MonkeyPatch
):
    alice = ca.issue_client("alice")
    ctx = _client_ctx(ca, alice)
    with IdentityServer(_server_ctx(other_ca)) as impostor:
        with requests.Session() as session:
            session.mount("https://", MTLSAdapter(ctx))
            with pytest.raises(requests.exceptions.SSLError):
                session.get(impostor.url, timeout=10, verify=str(other_ca.root_cert_path))
            with pytest.raises(requests.exceptions.SSLError):
                session.get(impostor.url, timeout=10, verify=False)
        monkeypatch.setenv("REQUESTS_CA_BUNDLE", str(other_ca.root_cert_path))
        with requests.Session() as session:
            session.mount("https://", MTLSAdapter(ctx))
            with pytest.raises(requests.exceptions.SSLError):
                session.get(impostor.url, timeout=10)
    assert ctx.cert_store_stats()["x509_ca"] == 1


def test_the_adapter_refuses_a_cert_argument_instead_of_switching_identity(
    ca: CertificateAuthority, server: IdentityServer
):
    alice, bob = ca.issue_client("alice"), ca.issue_client("bob")
    with requests.Session() as session:
        session.mount("https://", MTLSAdapter(_client_ctx(ca, alice)))
        with pytest.raises(ValueError, match="client certificate comes from the SSL context"):
            session.get(server.url, timeout=10, cert=(str(bob.fullchain_path), str(bob.key_path)))
        assert session.get(server.url, timeout=10).json()["name"] == "alice"


def test_a_client_without_a_certificate_is_turned_away(
    ca: CertificateAuthority, server: IdentityServer
):
    plain = ssl.create_default_context(cafile=ca.root_cert_path)
    with httpx.Client(verify=plain) as client, pytest.raises(httpx.TransportError):
        client.get(server.url)


def test_a_slow_failing_client_does_not_block_others(
    ca: CertificateAuthority, server: IdentityServer
):
    import socket

    stalled = socket.create_connection(("127.0.0.1", server.port))  # never sends a ClientHello
    try:
        ctx = _client_ctx(ca, ca.issue_client("alice"))
        with httpx.Client(verify=ctx, timeout=5) as client:
            assert client.get(server.url).json()["name"] == "alice"
    finally:
        stalled.close()


def test_requests_never_adds_public_cas_to_the_context(
    ca: CertificateAuthority, server: IdentityServer
):
    """Without the adapter's guard, requests loads certifi's ~150 public CAs into our context."""
    ctx = _client_ctx(ca, ca.issue_client("alice"))
    assert ctx.cert_store_stats()["x509_ca"] == 1
    with requests.Session() as session:
        session.mount("https://", MTLSAdapter(ctx))
        assert session.get(server.url, timeout=10).status_code == 200
        assert session.get(server.url, timeout=10, verify=True).status_code == 200
    assert ctx.cert_store_stats()["x509_ca"] == 1
