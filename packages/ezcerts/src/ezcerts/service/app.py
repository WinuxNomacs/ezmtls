"""HTTP endpoints of the CA service (Starlette apps).

Public app (behind nginx, or serving mTLS itself in development):
    GET  /ca.crt  /chain.pem  /crl.pem  /root-crl.pem  /crl-bundle.pem   CA certs and CRLs
    GET  /health                                          CRL freshness; 503 when failing
    POST /enroll      Authorization: Bearer <token>, body: PEM CSR -> PEM certificate + chain
    POST /renew       client certificate required, body: PEM CSR   -> PEM certificate + chain
    GET|POST /whoami  client certificate required -> JSON: the identity that reached the app
    /.well-known/est/[<label>/]<operation>                EST (RFC 7030), see `est.py`:
        GET  cacerts, csrattrs                            no authentication
        POST simpleenroll    Authorization: Basic <name>:<token>, body: base64 DER CSR
        POST simplereenroll  client certificate required, body: base64 DER CSR
        POST serverkeygen    either of the above; the CA generates the key

Admin app (loopback only, admin client certificate required):
    GET  /admin/certificates[?all=1]
    POST /admin/certificates              {"name", "profile", "sans", "days", "csr"?}
    POST /admin/certificates/{name}/revoke {"reason"?, "serial"?}
    POST /admin/certificates/{name}/renew  {"days"?, "revoke_old"?}
    POST /admin/tokens                    {"name", "profile", "sans"?, "days"?, "valid_hours"?}
    POST /admin/crl
"""

import asyncio
import ipaddress
import json
import logging
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

from cryptography import x509
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.middleware import Middleware
from starlette.requests import ClientDisconnect, Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ezcerts.ca import IssuedCertificate, Profile, RevocationReason, parse_profile
from ezcerts.errors import (
    CABusyError,
    CAExistsError,
    CAStorageError,
    InvalidNameError,
    NameInUseError,
    NameNotPermittedError,
    RenewalRefusedError,
    TokenRejectedError,
    UnknownCertificateError,
)
from ezcerts.service import est
from ezcerts.service.core import CAService
from ezmtls import _x509
from ezmtls._files import read_bytes
from ezmtls.errors import (
    BadPassphraseError,
    EzmtlsError,
    PassphraseRequiredError,
    PeerNotVerifiedError,
    UntrustedProxyError,
)
from ezmtls.tls import PeerIdentity, peer_identity_from_headers

log = logging.getLogger(__name__)

#: Key under which the runner's protocol puts the verified client certificate (DER) in scope state.
PEER_CERT_STATE = "ezcerts.peer_cert_der"

PEM = "application/x-pem-file"

IdentitySource = Callable[[Request], PeerIdentity]


# ----- identity sources --------------------------------------------------------------------------


def identity_from_tls(request: Request) -> PeerIdentity:
    """The client certificate verified by this server's own TLS listener."""
    der = cast(bytes | None, request.scope.get("state", {}).get(PEER_CERT_STATE))
    if not der:
        raise PeerNotVerifiedError("a client certificate is required")
    return PeerIdentity.from_certificate(x509.load_der_x509_certificate(der))


def identity_from_proxy(
    trusted_proxies: tuple[str, ...], chain: Path, proxy_secret: str | None = None
) -> IdentitySource:
    """The client certificate verified by nginx in front, read from its forwarded headers.

    The forwarded certificate must also chain to this CA (`chain`: the intermediate and root), so
    a forged header cannot carry a certificate this CA never issued. With `proxy_secret`, only
    requests carrying it (set by nginx) are believed, so other local processes cannot pose as nginx.
    """

    def source(request: Request) -> PeerIdentity:
        peer = request.client.host if request.client else ""
        return peer_identity_from_headers(
            request.headers,
            peer,
            trusted_proxies=trusted_proxies,
            ca=chain,
            proxy_secret=proxy_secret,
        )

    return source


# ----- errors ------------------------------------------------------------------------------------

_STATUS: list[tuple[type[Exception], int]] = [
    (CABusyError, 503),
    (PeerNotVerifiedError, 401),
    (TokenRejectedError, 401),
    (UntrustedProxyError, 403),
    (RenewalRefusedError, 403),
    (UnknownCertificateError, 404),
    (NameInUseError, 409),
    (CAExistsError, 409),
    (CAStorageError, 500),
    (PassphraseRequiredError, 500),
    (BadPassphraseError, 500),
    (InvalidNameError, 400),
    (NameNotPermittedError, 400),
    (EzmtlsError, 400),
]


async def _ezmtls_error(request: Request, exc: Exception) -> Response:
    status = next(code for kind, code in _STATUS if isinstance(exc, kind))
    if status == 503:
        return JSONResponse({"error": str(exc)}, status, headers={"Retry-After": "30"})
    if status >= 500:
        log.error("%s %s failed: %s", request.method, request.url.path, exc)
        return JSONResponse({"error": "the CA service is misconfigured"}, status)
    return JSONResponse({"error": str(exc)}, status)


async def _http_error(request: Request, exc: Exception) -> Response:
    http = cast(HTTPException, exc)
    return JSONResponse({"error": http.detail}, http.status_code, headers=http.headers)


_HANDLERS: dict[Any, Any] = {EzmtlsError: _ezmtls_error, HTTPException: _http_error}


class CatchAllMiddleware:
    """Answer every request: an unexpected error becomes a logged JSON 500, not a dropped
    connection (Starlette's own handler re-raises, and uvicorn then closes the connection)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        started = False

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, tracking_send)
        except ClientDisconnect:
            # The client went away mid-request: nobody to answer, nothing unexpected.
            log.debug("client left during %s %s", scope.get("method"), scope.get("path"))
        except Exception:
            log.exception(
                "unexpected error answering %s %s", scope.get("method"), scope.get("path")
            )
            if started:
                raise
            response = JSONResponse({"error": "internal error"}, 500)
            await response(scope, receive, send)


_MIDDLEWARE = [Middleware(CatchAllMiddleware)]


# ----- request helpers ---------------------------------------------------------------------------


async def _body(request: Request, service: CAService) -> bytes:
    """The request body, refused when too large (413) or too slow to arrive (408)."""
    limit = service.config.max_body_bytes
    declared = request.headers.get("content-length")
    if declared is not None:
        if not declared.isdigit():
            raise HTTPException(400, "invalid Content-Length")
        if int(declared) > limit:
            raise HTTPException(413, f"request body over {limit} bytes")
    chunks: list[bytes] = []
    size = 0
    try:
        async with asyncio.timeout(service.config.body_timeout):
            async for chunk in request.stream():
                size += len(chunk)
                if size > limit:
                    raise HTTPException(413, f"request body over {limit} bytes")
                chunks.append(chunk)
    except TimeoutError:
        raise HTTPException(408, "request body not received in time") from None
    return b"".join(chunks)


async def _json(request: Request, service: CAService) -> dict[str, Any]:
    raw = await _body(request, service)
    try:
        data = json.loads(raw or b"{}")
    except ValueError:
        raise HTTPException(400, "body is not JSON") from None
    if not isinstance(data, dict):
        raise HTTPException(400, "body must be a JSON object")
    return cast(dict[str, Any], data)


def _cert_response(issued: IssuedCertificate, status: int = 201) -> Response:
    return Response(
        issued.fullchain_path.read_bytes(),
        status,
        media_type=PEM,
        headers={"X-Certificate-Serial": f"{issued.serial:x}", "X-Certificate-Name": issued.name},
    )


def _identity_json(identity: PeerIdentity) -> dict[str, Any]:
    return {
        "name": identity.name,
        "role": identity.role,
        "subject": identity.subject,
        "serial": f"{identity.serial:x}",
        "sans": list(identity.sans),
        "not_after": identity.not_after.isoformat(),
        "fingerprint_sha256": identity.fingerprint_sha256,
    }


def _issued_json(issued: IssuedCertificate) -> dict[str, Any]:
    return {
        "name": issued.name,
        "serial": f"{issued.serial:x}",
        "profile": issued.profile.value,
        "sans": list(issued.sans),
        "not_before": issued.not_before.isoformat(),
        "not_after": issued.not_after.isoformat(),
        "current": issued.current,
        "revoked": issued.revoked,
    }


# ----- public app --------------------------------------------------------------------------------


def create_public_app(service: CAService, identity: IdentitySource) -> Starlette:
    def file_route(path: Callable[[], Path]) -> Callable[[Request], Any]:
        async def endpoint(request: Request) -> Response:
            data = await asyncio.to_thread(read_bytes, path())
            return Response(data, media_type=PEM, headers={"Cache-Control": "no-cache"})

        return endpoint

    async def health(request: Request) -> Response:
        status, body = service.health()
        return JSONResponse(body, status)

    async def enroll(request: Request) -> Response:
        auth = request.headers.get("authorization", "")
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise HTTPException(401, "send the enrollment token as: Authorization: Bearer <token>")
        csr = await _body(request, service)
        issued = await service.call(service.ca.enroll, token.strip(), csr)
        log.info("enrolled %s certificate %r", issued.profile.value, issued.name)
        return _cert_response(issued)

    async def renew(request: Request) -> Response:
        who = identity(request)
        csr = await _body(request, service)
        issued = await service.call(
            service.ca.renew_with_csr,
            who.serial,
            csr,
            fingerprint_sha256=who.fingerprint_sha256,
            window_days=service.config.renew_window_days,
            revoke_old=service.config.revoke_on_renew,
            allow_same_key=service.config.allow_same_key_renewal,
        )
        log.info("renewed certificate %r (serial %x -> %x)", issued.name, who.serial, issued.serial)
        return _cert_response(issued)

    async def whoami(request: Request) -> Response:
        who = identity(request)
        body = await _body(request, service)
        return JSONResponse(
            {
                **_identity_json(who),
                "method": request.method,
                "path": request.url.path,
                "body_bytes": len(body),
            }
        )

    async def est_operation(request: Request) -> Response:
        op = cast(str, request.path_params["op"])
        label = cast(str | None, request.path_params.get("label"))
        if op not in est.OPERATIONS or label in est.OPERATIONS:
            raise HTTPException(404, f"no EST operation {op!r} here")
        reads = op in ("cacerts", "csrattrs")
        if reads != (request.method == "GET"):
            raise HTTPException(405, f"EST {op} takes {'GET' if reads else 'POST'}")
        base64_body = {"Content-Transfer-Encoding": "base64"}
        if op == "cacerts":
            certs = est.certs_only([ca.ca_cert, ca.root_cert])
            return Response(certs, media_type=est.CACERTS, headers=base64_body)
        if op == "csrattrs":
            return Response(est.csr_attributes(), media_type=est.CSRATTRS, headers=base64_body)
        csr = est.csr_pem(await _body(request, service))
        credentials = est.basic_credentials(request.headers.get("authorization", ""))
        challenge = {"WWW-Authenticate": 'Basic realm="ezcerts enrollment"'}
        try:
            if op == "simpleenroll":
                if credentials is None:
                    raise HTTPException(
                        401, "send the name and enrollment token as HTTP Basic credentials",
                        headers=challenge,
                    )  # fmt: skip
                user, token = credentials
                issued = await service.call(service.ca.enroll, token, csr, name=user)
            elif op == "simplereenroll":
                who = identity(request)
                issued = await service.call(
                    service.ca.renew_with_csr, who.serial, csr,
                    fingerprint_sha256=who.fingerprint_sha256,
                    window_days=service.config.renew_window_days,
                    revoke_old=service.config.revoke_on_renew,
                    allow_same_key=service.config.allow_same_key_renewal,
                )  # fmt: skip
            elif credentials is not None:  # serverkeygen, first enrollment
                user, token = credentials
                issued = await service.call(service.ca.enroll_with_server_key, token, name=user)
            else:  # serverkeygen, a new key for a current certificate
                who = identity(request)
                issued = await service.call(
                    service.ca.renew_with_server_key, who.serial,
                    fingerprint_sha256=who.fingerprint_sha256,
                    window_days=service.config.renew_window_days,
                    revoke_old=service.config.revoke_on_renew,
                )  # fmt: skip
        except TokenRejectedError as exc:
            raise HTTPException(401, str(exc), headers=challenge) from exc
        cert = x509.load_pem_x509_certificate(await asyncio.to_thread(read_bytes, issued.cert_path))
        log.info("EST %s: %s certificate %r", op, issued.profile.value, issued.name)
        if op != "serverkeygen":
            return Response(est.certs_only([cert]), media_type=est.CERTS_ONLY, headers=base64_body)
        key = _x509.load_key(await asyncio.to_thread(read_bytes, issued.key_path), None, "new key")
        body, content_type = est.server_key_response(key, cert)
        return Response(body, media_type=content_type)

    ca = service.ca
    routes = [
        Route("/ca.crt", file_route(lambda: ca.root_cert_path)),
        Route("/chain.pem", file_route(lambda: ca.home / "intermediate" / "chain.pem")),
        Route("/crl.pem", file_route(lambda: ca.ca_crl_path)),
        Route("/crl-bundle.pem", file_route(lambda: ca.crl_bundle_path)),
        Route("/root-crl.pem", file_route(lambda: ca.root_crl_path)),
        Route("/health", health),
        Route("/enroll", enroll, methods=["POST"]),
        Route("/renew", renew, methods=["POST"]),
        Route("/whoami", whoami, methods=["GET", "POST"]),
        Route("/.well-known/est/{op}", est_operation, methods=["GET", "POST"]),
        Route("/.well-known/est/{label}/{op}", est_operation, methods=["GET", "POST"]),
    ]
    return Starlette(routes=routes, exception_handlers=_HANDLERS, middleware=_MIDDLEWARE)


# ----- admin app ---------------------------------------------------------------------------------


def create_admin_app(service: CAService) -> Starlette:
    def require_admin(request: Request) -> PeerIdentity:
        peer = request.client.host if request.client else ""
        try:
            loopback = ipaddress.ip_address(peer).is_loopback
        except ValueError:
            loopback = False
        if not loopback:
            raise HTTPException(403, "the admin API only answers on loopback")
        who = identity_from_tls(request)
        if who.role != "admin":
            raise HTTPException(403, "an admin certificate is required")
        return who

    async def list_certificates(request: Request) -> Response:
        require_admin(request)
        include_all = request.query_params.get("all") in {"1", "true", "yes"}
        certs = await service.call(service.ca.list, include_superseded=include_all)
        return JSONResponse([_issued_json(c) for c in certs])

    async def issue(request: Request) -> Response:
        who = require_admin(request)
        data = await _json(request, service)
        name = _field(data, "name", str)
        profile = parse_profile(_field(data, "profile", str))
        sans = _field(data, "sans", list, default=[])
        days = _field(data, "days", int, default=None)
        csr = _field(data, "csr", str, default=None)
        ca = service.ca
        if csr is not None:
            issued = await service.call(ca.sign_csr, name, csr.encode(), profile, days=days)
            body: dict[str, Any] = {}
        else:
            if profile is Profile.SERVER:
                issued = await service.call(
                    ca.issue_server, name, [str(s) for s in sans], days=days or 90
                )
            else:
                issued = await service.call(
                    ca.issue_client, name, sans=[str(s) for s in sans], days=days or 30
                )
            body = {"private_key": issued.key_path.read_text()}
        log.info("admin %s issued %s certificate %r", who.name, profile.value, name)
        body.update(_issued_json(issued), certificate=issued.fullchain_path.read_text())
        return JSONResponse(body, 201)

    async def revoke(request: Request) -> Response:
        who = require_admin(request)
        data = await _json(request, service)
        reason = cast(RevocationReason, _field(data, "reason", str, default="unspecified"))
        serial_hex = _field(data, "serial", str, default=None)
        try:
            serial = int(serial_hex, 16) if serial_hex else None
        except ValueError:
            raise HTTPException(400, "serial must be hexadecimal") from None
        name = request.path_params["name"]
        issued = await service.call(service.ca.revoke, name, reason=reason, serial=serial)
        log.info("admin %s revoked %r (serial %x)", who.name, name, issued.serial)
        return JSONResponse(_issued_json(issued))

    async def renew(request: Request) -> Response:
        who = require_admin(request)
        data = await _json(request, service)
        name = request.path_params["name"]
        issued = await service.call(
            service.ca.renew,
            name,
            days=_field(data, "days", int, default=None),
            revoke_old=bool(_field(data, "revoke_old", bool, default=False)),
        )
        log.info("admin %s renewed %r", who.name, name)
        body = _issued_json(issued)
        body.update(
            certificate=issued.fullchain_path.read_text(), private_key=issued.key_path.read_text()
        )
        return JSONResponse(body)

    async def create_token(request: Request) -> Response:
        who = require_admin(request)
        data = await _json(request, service)
        name = _field(data, "name", str)
        token = await service.call(
            service.ca.create_token,
            name,
            _field(data, "profile", str),
            sans=[str(s) for s in _field(data, "sans", list, default=[])],
            days=_field(data, "days", int, default=None),
            valid_hours=float(_field(data, "valid_hours", (int, float), default=24)),
        )
        log.info("admin %s created an enrollment token for %r", who.name, name)
        return JSONResponse({"name": name, "token": token}, 201)

    async def publish_crl(request: Request) -> Response:
        require_admin(request)
        await service.publish_crl()
        status, body = service.health()
        return JSONResponse(body, status)

    routes = [
        Route("/admin/certificates", list_certificates, methods=["GET"]),
        Route("/admin/certificates", issue, methods=["POST"]),
        Route("/admin/certificates/{name}/revoke", revoke, methods=["POST"]),
        Route("/admin/certificates/{name}/renew", renew, methods=["POST"]),
        Route("/admin/tokens", create_token, methods=["POST"]),
        Route("/admin/crl", publish_crl, methods=["POST"]),
    ]
    return Starlette(routes=routes, exception_handlers=_HANDLERS, middleware=_MIDDLEWARE)


_MISSING = object()


def _field(data: dict[str, Any], key: str, kind: Any, default: Any = _MISSING) -> Any:
    value = data.get(key, _MISSING)
    if value is _MISSING or value is None:
        if default is _MISSING:
            raise HTTPException(400, f"missing field {key!r}")
        return default
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise HTTPException(400, f"field {key!r} has the wrong type")
    return value
