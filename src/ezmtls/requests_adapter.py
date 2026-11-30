"""mTLS for the requests library, which cannot take an `ssl.SSLContext` directly.

Importing this module imports requests; ezmtls itself does not depend on it::

    import requests
    from ezmtls.requests_adapter import MTLSAdapter
    from ezmtls.tls import client_context

    session = requests.Session()
    session.mount("https://", MTLSAdapter(client_context("alice.pem", ca="ca.crt")))
    session.get("https://api.internal/")
"""

import ssl
from typing import Any

from requests import PreparedRequest
from requests.adapters import HTTPAdapter

__all__ = ["MTLSAdapter"]


class MTLSAdapter(HTTPAdapter):
    """An HTTPAdapter whose connections use the given SSL context for every request.

    The context decides everything: trust (only its CAs; requests' certifi bundle, `verify=` and
    `REQUESTS_CA_BUNDLE` are ignored, and `verify=False` cannot turn verification off) and the
    client certificate (`cert=` is refused rather than silently ignored).
    """

    def __init__(self, ssl_context: ssl.SSLContext, **kwargs: Any) -> None:
        self._ssl_context = ssl_context
        super().__init__(**kwargs)

    def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
        kwargs["ssl_context"] = self._ssl_context
        super().init_poolmanager(*args, **kwargs)

    def proxy_manager_for(self, proxy: str, **proxy_kwargs: Any) -> Any:
        proxy_kwargs["ssl_context"] = self._ssl_context
        return super().proxy_manager_for(proxy, **proxy_kwargs)

    def build_connection_pool_key_attributes(
        self,
        request: PreparedRequest,
        verify: bool | str,
        cert: str | tuple[str, str] | None = None,
    ) -> tuple[Any, Any]:
        # requests turns `verify` and `cert` into urllib3 pool settings (ca_certs, cert_file, ...),
        # which urllib3 then loads into the shared context: another CA would become trusted for
        # every later request. Hand urllib3 only the request's address and "verify".
        if cert is not None:
            raise ValueError(
                "MTLSAdapter: the client certificate comes from the SSL context; do not pass `cert`"
            )
        host_params, _ = super().build_connection_pool_key_attributes(request, True, None)
        return host_params, {"ssl_context": self._ssl_context}

    def cert_verify(self, conn: Any, url: str, verify: bool | str, cert: Any) -> None:
        # requests would load certifi's public CAs into the connection here; keep our context's
        # trust store as the only one. Verification itself stays on (the context requires it).
        return None
