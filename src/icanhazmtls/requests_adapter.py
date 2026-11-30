"""mTLS for the requests library, which cannot take an `ssl.SSLContext` directly.

Importing this module imports requests; icanhazmtls itself does not depend on it::

    import requests
    from icanhazmtls.requests_adapter import MTLSAdapter
    from icanhazmtls.tls import client_context

    session = requests.Session()
    session.mount("https://", MTLSAdapter(client_context("alice.pem", ca="ca.crt")))
    session.get("https://api.internal/")
"""

import ssl
from typing import Any

from requests.adapters import HTTPAdapter

__all__ = ["MTLSAdapter"]


class MTLSAdapter(HTTPAdapter):
    """An HTTPAdapter whose connections use the given SSL context for every request.

    The context's trust store is used as is: requests' own CA bundle (certifi) and its `verify`
    and `cert` arguments do not apply to connections made through this adapter.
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

    def cert_verify(self, conn: Any, url: str, verify: bool | str, cert: Any) -> None:
        # requests would load certifi's public CAs into the connection here; keep our context's
        # trust store as the only one. Verification itself stays on (the context requires it).
        return None
