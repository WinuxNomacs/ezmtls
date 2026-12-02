"""ezmtls-server's HTTPSServer on 127.0.0.1: handlers, and each answer from its failure list made to
happen (see upcoming-changes.md, "Unattended failure list (ezmtls-server)")."""

import asyncio
import logging
import shutil
import socket
import ssl
import threading
import time
from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from ezserver_harness import running, wait_for

from ezcerts import CertificateAuthority, IssuedCertificate
from ezmtls import tls
from ezmtls.errors import EzmtlsError
from ezmtls_server import HTTPSServer, Request, Response
from ezmtls_server.errors import HTTPError


@pytest.fixture
def web(ca: CertificateAuthority, tmp_path: Path) -> dict[str, Path]:
    issued = ca.issue_server("web", ["127.0.0.1"])
    files = {
        "cert": tmp_path / "fullchain.pem",
        "key": tmp_path / "key.pem",
        "ca": tmp_path / "ca.crt",
        "crl": tmp_path / "crl-bundle.pem",
    }
    shutil.copyfile(issued.fullchain_path, files["cert"])
    shutil.copyfile(issued.key_path, files["key"])
    shutil.copyfile(ca.root_cert_path, files["ca"])
    shutil.copyfile(ca.crl_bundle_path, files["crl"])
    return files


@pytest.fixture
def alice(ca: CertificateAuthority) -> IssuedCertificate:
    return ca.issue_client("alice")


def _server(web: dict[str, Path], **options: Any) -> HTTPSServer:
    server = HTTPSServer(web["cert"], web["key"], ca=web["ca"], crl=web["crl"], **options)

    @server.get("/hello")
    def hello(req: Request) -> str:
        return f"hello {req.peer.name}"

    return server


def _ctx(ca: CertificateAuthority, who: IssuedCertificate) -> ssl.SSLContext:
    return tls.client_context(who.fullchain_path, who.key_path, ca=ca.root_cert_path)


def _http(ca: CertificateAuthority, who: IssuedCertificate, port: int) -> httpx.Client:
    return httpx.Client(base_url=f"https://127.0.0.1:{port}", verify=_ctx(ca, who), timeout=10)


@contextmanager
def _raw(ca: CertificateAuthority, who: IssuedCertificate, port: int) -> Generator[ssl.SSLSocket]:
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    with _ctx(ca, who).wrap_socket(sock, server_hostname="127.0.0.1") as conn:
        yield conn


def _response(conn: ssl.SSLSocket) -> bytes:
    """Everything the server sends until it closes the connection."""
    data = b""
    try:
        while chunk := conn.recv(65536):
            data += chunk
    except (ssl.SSLError, ConnectionError):
        pass
    return data


def _status(raw: bytes) -> int:
    return int(raw.split(b" ", 2)[1]) if raw.startswith(b"HTTP/1.1 ") else 0


# ----- handlers ------------------------------------------------------------------------------


def test_plain_and_async_handlers_answer_with_the_verified_client(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    server = _server(web)

    @server.post("/items/{name}")
    async def store(req: Request) -> dict[str, Any]:
        return {"who": req.peer.name, "name": req.params["name"], "size": len(req.body),
                "tag": req.query.get("tag"), "type": req.headers.get("content-type")}  # fmt: skip

    with running(server) as run, _http(ca, alice, run.port) as http:
        hello = http.get("/hello")
        assert (hello.status_code, hello.text) == (200, "hello alice")
        assert hello.headers["content-type"].startswith("text/plain")
        stored = http.post("/items/a%20b?tag=x", content=b"12345", headers={"Content-Type": "x/y"})
        assert stored.json() == {
            "who": "alice",
            "name": "a b",
            "size": 5,
            "tag": "x",
            "type": "x/y",
        }


def test_return_values_become_responses(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    server = _server(web)
    server.get("/bytes")(lambda req: b"\x00\x01")
    server.get("/none")(lambda req: None)
    server.get("/list")(lambda req: [1, 2])
    server.get("/custom")(
        lambda req: Response(201, "made", headers={"X-Thing": "1"}, content_type="text/x")
    )
    with running(server) as run, _http(ca, alice, run.port) as http:
        raw = http.get("/bytes")
        assert raw.content == b"\x00\x01"
        assert raw.headers["content-type"] == "application/octet-stream"
        assert http.get("/none").status_code == 204
        assert http.get("/list").json() == [1, 2]
        custom = http.get("/custom")
        assert (custom.status_code, custom.text, custom.headers["x-thing"]) == (201, "made", "1")
        assert custom.headers["content-type"] == "text/x"


def test_a_kept_alive_connection_serves_several_requests(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    peers: set[tuple[str, int]] = set()
    server = _server(web)

    @server.get("/where")
    def where(req: Request) -> str:
        peers.add(req.remote)
        return "ok"

    with running(server) as run, _http(ca, alice, run.port) as http:
        for _ in range(3):
            assert http.get("/where").status_code == 200
    assert len(peers) == 1  # one connection


def test_unknown_paths_get_404_and_wrong_methods_405_with_allow(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    with running(_server(web)) as run, _http(ca, alice, run.port) as http:
        assert http.get("/nowhere").status_code == 404
        wrong = http.delete("/hello")
        assert (wrong.status_code, wrong.headers["allow"]) == (405, "GET, HEAD")


def test_a_handler_can_answer_with_an_http_error_and_bad_json_is_a_400(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    server = _server(web)

    @server.post("/json")
    def parse(req: Request) -> Any:
        data = req.json()
        if data.get("forbidden"):
            raise HTTPError(403, "not you")
        return data

    with running(server) as run, _http(ca, alice, run.port) as http:
        assert http.post("/json", content=b"{nope").status_code == 400
        refused = http.post("/json", json={"forbidden": True})
        assert (refused.status_code, refused.json()) == (403, {"error": "not you"})
        assert http.post("/json", json={"a": 1}).json() == {"a": 1}


def test_a_handler_error_is_a_logged_500_and_the_server_keeps_serving(
    ca: CertificateAuthority,
    web: dict[str, Path],
    alice: IssuedCertificate,
    caplog: pytest.LogCaptureFixture,
):
    server = _server(web)

    @server.get("/broken")
    def broken(req: Request) -> str:
        raise RuntimeError("a bug in the handler")

    with running(server) as run, _http(ca, alice, run.port) as http:
        failed = http.get("/broken")
        assert (failed.status_code, failed.json()) == (500, {"error": "internal error"})
        assert http.get("/hello").status_code == 200
    errors = [r for r in caplog.records if r.levelno == logging.ERROR and r.exc_info]
    assert errors and "a bug in the handler" in str(errors[0].exc_info[1])  # type: ignore[index]


@pytest.mark.parametrize("kind", ["async", "plain"])
def test_a_handler_over_its_time_gets_a_503(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate, kind: str
):
    server = _server(web, handler_timeout=0.3)
    release = threading.Event()

    async def slow_async(req: Request) -> str:
        await asyncio.sleep(30)
        return "late"

    def slow_plain(req: Request) -> str:
        release.wait(10)
        return "late"

    server.get("/slow")(slow_async if kind == "async" else slow_plain)
    with running(server) as run, _http(ca, alice, run.port) as http:
        start = time.monotonic()
        assert http.get("/slow").status_code == 503
        assert time.monotonic() - start < 3
        release.set()


def test_registration_mistakes_are_refused(web: dict[str, Path]):
    empty = HTTPSServer(web["cert"], web["key"], ca=web["ca"])
    with pytest.raises(EzmtlsError, match="no handlers"):
        asyncio.run(empty.serve("127.0.0.1:0"))
    server = _server(web)
    with pytest.raises(ValueError, match="already has a handler"):
        server.get("/hello")(lambda req: "again")
    with pytest.raises(ValueError, match="starts with '/'"):
        server.get("hello")
    with pytest.raises(ValueError, match="twice"):
        server.get("/{a}/{a}")


def test_a_client_without_a_certificate_gets_no_answer(
    ca: CertificateAuthority, web: dict[str, Path]
):
    plain = ssl.create_default_context(cafile=ca.root_cert_path)
    with running(_server(web)) as run:
        with pytest.raises((httpx.ConnectError, httpx.ReadError, httpx.RemoteProtocolError)):
            httpx.get(f"https://127.0.0.1:{run.port}/hello", verify=plain, timeout=5)


# ----- clients that misbehave ------------------------------------------------------------------


def test_a_declared_body_over_the_limit_gets_413_without_being_read(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    server = _server(web, max_body=1000)
    server.post("/up")(lambda req: "stored")
    with running(server) as run, _raw(ca, alice, run.port) as conn:
        conn.sendall(b"POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n")
        assert _status(_response(conn)) == 413  # answered before the body was sent


def test_a_chunked_body_over_the_limit_gets_413(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    server = _server(web, max_body=1000)
    server.post("/up")(lambda req: "stored")
    with running(server) as run, _http(ca, alice, run.port) as http:
        chunks = (b"x" * 600 for _ in range(4))  # no length known: sent chunked
        assert http.post("/up", content=chunks).status_code == 413


def test_a_head_over_the_limit_gets_431(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    with running(_server(web, max_header_bytes=2048)) as run, _raw(ca, alice, run.port) as conn:
        conn.sendall(b"GET /hello HTTP/1.1\r\nHost: x\r\nX-Big: " + b"a" * 5000 + b"\r\n\r\n")
        assert _status(_response(conn)) == 431


@pytest.mark.parametrize(
    ("head", "status"),
    [
        (
            b"POST /hello HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            400,
        ),  # fmt: skip
        (
            b"POST /hello HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabc",
            400,
        ),
        (b"POST /hello HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip\r\n\r\n", 501),
        (b"NOT HTTP AT ALL\r\n\r\n", 400),
    ],
    ids=["length-and-chunked", "two-lengths", "gzip-coding", "garbage"],
)
def test_ambiguous_or_malformed_requests_are_refused(
    ca: CertificateAuthority,
    web: dict[str, Path],
    alice: IssuedCertificate,
    head: bytes,
    status: int,
):
    with running(_server(web)) as run, _raw(ca, alice, run.port) as conn:
        conn.sendall(head)
        assert _status(_response(conn)) == status


def test_a_head_dripped_too_slowly_gets_408(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    with running(_server(web, head_timeout=0.6)) as run, _raw(ca, alice, run.port) as conn:
        start = time.monotonic()
        reply = b""
        conn.settimeout(0.1)
        for byte in b"GET /hello HTTP/1.1\r\nHost: x\r\nX-Slow: yes\r\n" * 3:  # never ends the head
            conn.sendall(bytes([byte]))
            try:
                reply = conn.recv(65536)  # read as it arrives: a later send would reset it away
            except TimeoutError:
                continue
            break
        assert _status(reply) == 408
        assert time.monotonic() - start < 4


def test_an_idle_kept_alive_connection_is_closed_quietly(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    with running(_server(web, head_timeout=0.5)) as run, _raw(ca, alice, run.port) as conn:
        conn.sendall(b"GET /hello HTTP/1.1\r\nHost: x\r\n\r\n")
        first = b""
        while not first.endswith(b"hello alice"):  # the answer may arrive in several records
            chunk = conn.recv(65536)
            assert chunk, first
            first += chunk
        assert _status(first) == 200
        start = time.monotonic()
        assert _response(conn) == b""  # nothing more: closed after the head deadline
        assert time.monotonic() - start < 3


def test_a_body_too_slow_gets_408(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    server = _server(web, body_timeout=0.5)
    server.post("/up")(lambda req: "stored")
    with running(server) as run, _raw(ca, alice, run.port) as conn:
        conn.sendall(b"POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nonly part")
        assert _status(_response(conn)) == 408


def test_expect_100_continue_is_answered_before_the_body(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    server = _server(web)
    server.post("/up")(lambda req: req.body)
    with running(server) as run, _raw(ca, alice, run.port) as conn:
        conn.sendall(
            b"POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nExpect: 100-continue\r\n\r\n"
        )
        assert conn.recv(65536).startswith(b"HTTP/1.1 100 ")
        conn.sendall(b"data")
        reply = conn.recv(65536)
        assert _status(reply) == 200 and reply.endswith(b"data")


def test_stop_lets_a_request_in_progress_finish(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    started = threading.Event()
    server = _server(web, stop_timeout=5)

    @server.get("/slow")
    def slow(req: Request) -> str:
        started.set()
        time.sleep(0.5)
        return "finished"

    with running(server) as run, _http(ca, alice, run.port) as http:
        result: list[httpx.Response] = []
        caller = threading.Thread(target=lambda: result.append(http.get("/slow")))
        caller.start()
        assert started.wait(5)
        assert run.stop() < 5
        caller.join(10)
        assert result and result[0].text == "finished"


def test_the_server_logs_one_line_per_request(
    ca: CertificateAuthority,
    web: dict[str, Path],
    alice: IssuedCertificate,
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level(logging.INFO, logger="ezmtls_server")
    with running(_server(web)) as run, _http(ca, alice, run.port) as http:
        http.get("/hello")
    assert wait_for(
        lambda: any("alice GET /hello -> 200" in r.getMessage() for r in caplog.records)
    )


# ----- final review before 1.0 (C3, S1, C5) --------------------------------------------------


def test_head_requests_are_answered_with_the_get_headers_and_no_body(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    with running(_server(web)) as run, _http(ca, alice, run.port) as http:
        head = http.head("/hello")
        assert (head.status_code, head.content) == (200, b"")
        assert head.headers["content-length"] == str(len("hello alice"))
        assert http.head("/nowhere").status_code == 404
        assert http.get("/hello").text == "hello alice"  # the connection is still usable
        wrong = http.delete("/hello")
        assert wrong.headers["allow"] == "GET, HEAD"


def test_a_204_or_304_with_a_body_is_answered_without_the_body(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate
):
    server = _server(web)
    server.get("/empty")(lambda req: Response(204, "ignored"))
    server.get("/cached")(lambda req: Response(304, {"ignored": True}))
    with running(server) as run, _http(ca, alice, run.port) as http:
        assert (http.get("/empty").status_code, http.get("/empty").content) == (204, b"")
        assert (http.get("/cached").status_code, http.get("/cached").content) == (304, b"")
        assert http.get("/hello").status_code == 200


@pytest.mark.parametrize(
    "target",
    ["/files/%252F..%252Fsecret", "/files/%2e%2e", "/files/a%2Fb", "/files/a%5Cb", "/files/a%00"],
    ids=["double-encoded", "dot-dot", "encoded-slash", "backslash", "nul"],
)
def test_path_parameters_are_decoded_once_and_traversal_segments_are_refused(
    ca: CertificateAuthority, web: dict[str, Path], alice: IssuedCertificate, target: str
):
    seen: list[str] = []
    server = _server(web)

    @server.get("/files/{name}")
    def files(req: Request) -> str:
        seen.append(req.params["name"])
        return "ok"

    with running(server) as run, _raw(ca, alice, run.port) as conn:
        conn.sendall(f"GET {target} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode())
        answer = _response(conn)
    assert seen in ([], ["%2F..%2Fsecret"]), seen
    if not seen:
        assert _status(answer) == 400


def test_a_handler_result_that_cannot_be_sent_is_a_logged_500(
    ca: CertificateAuthority,
    web: dict[str, Path],
    alice: IssuedCertificate,
    caplog: pytest.LogCaptureFixture,
):
    import datetime as dt

    server = _server(web)
    server.get("/when")(lambda req: {"at": dt.datetime.now()})
    server.get("/bad-header")(lambda req: Response(200, "x", headers={"X-Bad": "a\r\nb"}))
    server.get("/bad-status")(lambda req: Response(99, "x"))
    with caplog.at_level(logging.INFO, "ezmtls_server"):
        with running(server) as run, _http(ca, alice, run.port) as http:
            for path in ("/when", "/bad-header", "/bad-status"):
                answer = http.get(path)
                assert (answer.status_code, answer.json()) == (500, {"error": "internal error"})
            assert http.get("/hello").status_code == 200
    assert "-> 200" not in caplog.text.split("/when")[1].splitlines()[0]
