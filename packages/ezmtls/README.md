# ezmtls

Said "easy mTLS". Mutual TLS for your Python application, client side: an `ssl.SSLContext` with your
client certificate for any HTTP library, the verified identity of whoever connected to your server, and
a command to test any mTLS endpoint.

**Documentation: https://winuxnomacs.github.io/ezmtls/**

```
pip install ezmtls
```

```python
import httpx

from ezmtls.tls import client_context

ctx = client_context("alice.pem", ca="ca.crt")  # or ("fullchain.pem", "key.pem", ca=...), or a .p12
with httpx.Client(verify=ctx) as client:
    client.get("https://api.internal:8443/")
```

- **Clients:** httpx, aiohttp, asyncio and requests (`ezmtls.requests_adapter.MTLSAdapter`). The context
  trusts only your CA, checks the server's name and requires TLS 1.3.
- **Servers:** `server_context` requires client certificates from your CA (with CRL checks), and
  `peer_identity` / `peer_identity_from_headers` tell you who connected, directly or behind nginx.
- **Getting certificates:** an EST (RFC 7030) client, `ezmtls.est.ESTClient` and `ezmtls est enroll |
  renew | cacerts`, gets and renews certificates from the CA service with the key made on the device;
  `ezmtls.renew.Renewer` and `ezmtls est keep` renew automatically before expiry.
- **Revoked servers:** `ezmtls.crl.CRLCache` keeps the CA's CRLs fresh on the client (signature and
  rollback checked) and refuses revoked servers; `on_stale` chooses what happens if they expire.
- **Testing:** `ezmtls connect https://host:port/ --cert alice.pem --ca ca.crt` shows the TLS session,
  the server certificate and the response, or says plainly why it failed.

Its companions:
- [ezcerts](https://pypi.org/project/ezcerts/) runs the CA that issues the certificates;
- [ezmtls-server](https://pypi.org/project/ezmtls-server/) receives mTLS connections directly in Python.

Python 3.12 or later, on Linux, macOS and Windows. MIT licence.
