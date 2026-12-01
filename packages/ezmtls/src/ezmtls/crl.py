"""Keep a CA's CRLs fresh on a client, so it can refuse a revoked server.

```python
from ezmtls.crl import CRLCache

crls = CRLCache("https://ca.internal:8443", ca="ca.crt", path="crl-bundle.pem")
crls.refresh_if_due()                         # call it now and then (each start, hourly...)
ctx = crls.context("device.pem")              # client_context(..., crl=...) with the fresh CRLs
```

What it accepts (each failure keeps the cached copy):
- only CRLs signed by your CA: the root's by `ca`, the intermediate's by an intermediate that the
  root signed (fetched from the service's /chain.pem);
- never an older CRL than the one cached (a replayed old CRL would un-revoke a server).

When the cached CRLs have expired (the CA service unreachable for too long), `context()` follows
`on_stale`: "fail" (default) refuses to make a context; "allow" logs a warning and makes one
without the revocation check.
"""

import datetime as dt
import http.client
import logging
import os
import ssl
from collections.abc import Sequence
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.types import CertificateIssuerPublicKeyTypes
from cryptography.hazmat.primitives.serialization import Encoding

from ezmtls import _x509
from ezmtls._files import atomic_write
from ezmtls.errors import EzmtlsError
from ezmtls.tls import client_context

__all__ = ["CRLCache", "CRLError"]

log = logging.getLogger(__name__)

_StrPath = str | os.PathLike[str]
_Passphrase = str | bytes
_MARKER = b"-----BEGIN X509 CRL-----"


class CRLError(EzmtlsError):
    """The CRLs could not be fetched or are not acceptable, or the cached ones have expired."""


class CRLCache:
    """The CRL bundle of the CA service at `url` (`https://host[:port]`), cached in `path`.

    Fetched over TLS trusting only `ca` (the root certificate), and checked before it replaces the
    cache. `refresh_if_due()` fetches once half of the cached CRLs' lifetime has passed (or when
    there is no usable cache).
    """

    def __init__(
        self,
        url: str,
        *,
        ca: _StrPath,
        path: _StrPath,
        on_stale: Literal["fail", "allow"] = "fail",
        timeout: float = 30.0,
    ) -> None:
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname or parts.path.strip("/"):
            raise CRLError(f"the CA service URL must be https://host[:port], not {url!r}")
        if on_stale not in ("fail", "allow"):
            raise ValueError(f'on_stale must be "fail" or "allow", not {on_stale!r}')
        self.host = parts.hostname
        self.port = parts.port or 443
        self.ca = Path(ca)
        self.path = Path(path)
        self.on_stale = on_stale
        self.timeout = timeout
        self._root = _load_root(self.ca)

    # ----- state -----------------------------------------------------------------------------

    def cached(self) -> list[x509.CertificateRevocationList]:
        """The CRLs in the cache file (an empty list when there is none or it does not parse)."""
        try:
            return _parse(self.path.read_bytes())
        except (OSError, CRLError):
            return []

    def next_update(self) -> dt.datetime | None:
        """When the earliest cached CRL expires (None without a cache)."""
        times = [c.next_update_utc for c in self.cached() if c.next_update_utc is not None]
        return min(times) if times else None

    def stale(self) -> bool:
        """True when there is no cache or a cached CRL has expired."""
        next_update = self.next_update()
        return next_update is None or next_update <= _x509.now()

    # ----- refreshing ------------------------------------------------------------------------

    def refresh(self) -> None:
        """Fetch the CRLs now and replace the cache if they pass the checks (CRLError if not)."""
        crls_pem = self._get("/crl-bundle.pem")
        chain = x509.load_pem_x509_certificates(self._get("/chain.pem"))
        fresh = _parse(crls_pem)
        _check_signatures(fresh, self._root, chain)
        _check_not_older(fresh, self.cached())
        atomic_write(self.path, b"".join(c.public_bytes(Encoding.PEM) for c in fresh))
        log.info("fetched fresh CRLs from %s:%d (next update %s)", self.host, self.port,
                 self.next_update())  # fmt: skip

    def refresh_if_due(self) -> bool:
        """Refresh when half of the cached CRLs' lifetime has passed or there is no usable cache.
        A failure is logged and keeps the cache; returns whether the cache was refreshed."""
        if not self.due():
            return False
        try:
            self.refresh()
        except CRLError as exc:
            log.warning("could not refresh the CRLs (keeping the cached ones): %s", exc)
            return False
        return True

    def due(self) -> bool:
        """Whether half of the cached CRLs' lifetime has passed (or there is no usable cache)."""
        crls = self.cached()
        if not crls or self.stale():
            return True
        now = _x509.now()
        for crl in crls:
            if crl.next_update_utc is None:
                return True
            half = crl.last_update_utc + (crl.next_update_utc - crl.last_update_utc) / 2
            if now >= half:
                return True
        return False

    # ----- using -----------------------------------------------------------------------------

    def context(
        self,
        cert: _StrPath,
        key: _StrPath | None = None,
        *,
        key_passphrase: _Passphrase | None = None,
    ) -> ssl.SSLContext:
        """A client context (as `ezmtls.tls.client_context`) that refuses revoked servers. With
        stale CRLs: CRLError ("fail"), or a context without the check and a warning ("allow")."""
        if not self.stale():
            return client_context(
                cert, key, ca=self.ca, crl=self.path, key_passphrase=key_passphrase
            )
        if self.on_stale == "fail":
            raise CRLError(
                f"the cached CRLs in {self.path} are missing or expired and could not be refreshed"
                f" from {self.host}:{self.port}; a revoked server could not be told apart"
            )
        log.warning(
            "the cached CRLs in %s are missing or expired: connecting WITHOUT checking revocation",
            self.path,
        )
        return client_context(cert, key, ca=self.ca, key_passphrase=key_passphrase)

    def _get(self, path: str) -> bytes:
        ctx = ssl.create_default_context(cafile=os.fspath(self.ca))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        conn = http.client.HTTPSConnection(self.host, self.port, context=ctx, timeout=self.timeout)
        try:
            conn.request("GET", path)
            response = conn.getresponse()
            data = response.read()
        except (ssl.SSLError, OSError, http.client.HTTPException) as exc:
            raise CRLError(f"fetching {path} from {self.host}:{self.port} failed: {exc}") from exc
        finally:
            conn.close()
        if response.status != 200:
            raise CRLError(f"fetching {path} from {self.host}:{self.port}: HTTP {response.status}")
        return data


def _load_root(ca: Path) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificates(ca.read_bytes())[0]
    except (OSError, ValueError, IndexError) as exc:
        raise CRLError(f"{ca} holds no usable CA certificate") from exc


def _parse(data: bytes) -> list[x509.CertificateRevocationList]:
    blocks = [_MARKER + b for b in data.split(_MARKER)[1:]]
    if not blocks:
        raise CRLError("no CRL in the answer")
    try:
        return [x509.load_pem_x509_crl(block) for block in blocks]
    except ValueError as exc:
        raise CRLError(f"a CRL does not parse: {exc}") from exc


def _check_signatures(
    crls: Sequence[x509.CertificateRevocationList],
    root: x509.Certificate,
    chain: Sequence[x509.Certificate],
) -> None:
    """Each CRL must be signed by the root or by an intermediate the root signed."""
    issuers = [root]
    for cert in chain:
        if cert.subject == root.subject:
            continue
        try:
            cert.verify_directly_issued_by(root)
        except (ValueError, TypeError, InvalidSignature):
            continue  # not ours: never trusted to sign CRLs
        issuers.append(cert)
    for crl in crls:
        signer = next((c for c in issuers if c.subject == crl.issuer), None)
        if signer is None:
            raise CRLError(f"a CRL from {crl.issuer.rfc4514_string()}, which is not this CA")
        public_key = signer.public_key()
        signs = isinstance(public_key, CertificateIssuerPublicKeyTypes)
        if not signs or not crl.is_signature_valid(public_key):
            raise CRLError(f"the CRL of {crl.issuer.rfc4514_string()} has a bad signature")


def _number(crl: x509.CertificateRevocationList) -> int | None:
    try:
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        return None


def _check_not_older(
    fresh: Sequence[x509.CertificateRevocationList],
    cached: Sequence[x509.CertificateRevocationList],
) -> None:
    """Refuse a CRL older than the cached one of the same issuer (a replay would un-revoke)."""
    for old in cached:
        new = next((c for c in fresh if c.issuer == old.issuer), None)
        if new is None:
            raise CRLError(f"the answer lacks the CRL of {old.issuer.rfc4514_string()}")
        old_number, new_number = _number(old), _number(new)
        if old_number is not None and new_number is not None:
            if new_number < old_number:
                raise CRLError(
                    f"the CRL of {new.issuer.rfc4514_string()} is older than the cached one"
                )
        elif new.last_update_utc < old.last_update_utc:
            raise CRLError(f"the CRL of {new.issuer.rfc4514_string()} is older than the cached one")
