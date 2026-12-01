# Clients

A client needs two files from the CA: its own certificate bundle and the CA certificate it trusts.
Either the CA's operator exports the bundle, or the client gets it from the CA service itself, with its
key made on the client.

```
ezcerts export alice --out alice.pem      # on the CA host: key + certificate + intermediate
cp ~/my-ca/root/ca.crt ca.crt            # the trust anchor
```

## Get a certificate from the CA service (EST)

The device makes its own key; only a one-time token travels, created on the CA host with
`ezcerts token create device-7 --profile client`.

```
export EZMTLS_EST_TOKEN=ezm_...           # or be prompted
ezmtls est enroll https://ca.internal:8443 device-7 --ca ca.crt --out device.pem
ezmtls est renew https://ca.internal:8443 --cert device.pem --ca ca.crt   # later, in its window
```

`enroll` writes one owner-only file (key, certificate, intermediate); `--key-out` writes the key
separately, `--encrypt-key` encrypts it (passphrase from `EZMTLS_KEY_PASSPHRASE`), `--server-key` lets
the CA make the key for devices that cannot. `renew` makes a new key and replaces the files (a single
file in one step); an encrypted key stays encrypted. `--same-key` keeps the key, for keys in hardware,
when the CA service allows it.

From Python:

```python
from ezmtls.est import ESTClient

est = ESTClient("https://ca.internal:8443", ca="ca.crt")
est.enroll("device-7", token).save("device.pem")
est.reenroll("device.pem").save("device.pem")
```

It speaks standard EST (RFC 7030), so it also works with other EST servers.

## Check an endpoint from the command line

```
ezmtls connect https://api.internal:8443/ --cert alice.pem --ca ca.crt
ezmtls connect db.internal:5432 --cert alice.pem --ca ca.crt      # any TLS service
```

It prints the server's certificate, the TLS version and cipher, and the HTTP response. If anything fails
(the server's certificate, or the server refusing yours) it says which and exits with status 1.

## In Python

```python
from ezmtls.tls import client_context

ctx = client_context("alice.pem", ca="ca.crt")  # or ("fullchain.pem", "key.pem", ca=...), or a .p12
```

| Library | How to use the context |
|---|---|
| httpx | `httpx.Client(verify=ctx)` |
| aiohttp | `session.get(url, ssl=ctx)` |
| asyncio | `asyncio.open_connection(host, port, ssl=ctx)` |
| requests | `session.mount("https://", MTLSAdapter(ctx))` with `from ezmtls.requests_adapter import MTLSAdapter` |

With requests, the context decides everything on that session: requests' own trust settings (`verify=`,
`REQUESTS_CA_BUNDLE`, the certifi bundle) are ignored, `verify=False` cannot turn verification off, and
`cert=` is refused rather than silently ignored.

The context trusts only your CA (not the public CAs), checks the server's name, and requires TLS 1.3 (pass
`minimum_version=` to change it). Encrypted keys take `key_passphrase=`.

A `.p12` file works too. Python's `ssl` module can only load keys from files, so the key is briefly
written to a private temporary file, re-encrypted with a random one-time password (never in the clear),
and deleted at once.

## Refusing revoked servers (CRLs)

Servers check clients against the CA's CRLs; clients can check servers too. Keep a fresh copy of the
CRLs on the client and give it to the context:

```python
from ezmtls.crl import CRLCache

crls = CRLCache("https://ca.internal:8443", ca="ca.crt", path="crl-bundle.pem")
crls.refresh_if_due()  # at start, and now and then (hourly is plenty)
ctx = crls.context("device.pem")  # refuses a server whose certificate was revoked
```

- A fetched CRL replaces the cache only if your CA signed it and it is not older than the cached one (a
  replayed old CRL would un-revoke a server). Otherwise the cache is kept and a warning is logged.
- `refresh_if_due()` fetches once half the CRLs' lifetime has passed (30-day CRLs: every 15 days at
  the most), and never raises: a CA service that is down does not stop the client while the cache
  is valid.
- **When the cached CRLs expire** (the CA service down for too long), `on_stale` decides:
  `"fail"` (the default) refuses to make a context; `"allow"` makes one without the revocation check
  and logs a warning every time. Choose availability or certainty for your case.
- Without the cache: `client_context(..., crl="crl-bundle.pem")` takes any CRL file; an expired one makes
  every handshake fail.

From the command line (a cron job, for example):

```
ezmtls crl fetch https://ca.internal:8443 --ca ca.crt --out crl-bundle.pem --if-due
ezmtls connect https://api.internal:8443/ --cert device.pem --ca ca.crt --crl crl-bundle.pem
```

## Checking clients in a Python server

```python
from ezmtls.tls import peer_identity, server_context

ctx = server_context("fullchain.pem", "key.pem", ca="ca.crt", crl="crl-bundle.pem")
# ... after the TLS handshake on a connection made with ctx:
who = peer_identity(ssl_socket)  # who.name == "alice", who.serial, who.subject, ...
```

The server context requires a client certificate from your CA and checks it against the CRLs.

Behind nginx, `peer_identity_from_headers` reads the identity nginx forwards (`X-SSL-Client-Verify`,
`X-SSL-Client-Cert`):

```python
from ezmtls.tls import peer_identity_from_headers

proxy_secret = open("/etc/ezcerts/app_proxy_secret").read().strip()  # from `ezcerts nginx`
who = peer_identity_from_headers(
    request.headers, peer_address, proxy_secret=proxy_secret, ca="chain.pem"
)
```

It only believes those headers from trusted proxy addresses (loopback by default), because anyone
reaching the application directly could forge them. On a shared host every local process connects from
loopback, so also pass `proxy_secret`: only nginx sends it. `ca` (the CA's `intermediate/chain.pem`)
additionally requires the forwarded certificate to be issued by your CA. See
[nginx in front of your app](nginx.md).

## Testing non-HTTP clients

`ezmtls-server echo` (package ezmtls-server, see [Receiving mTLS directly](server.md)) is a raw TCP
mTLS server: it sends the verified client identity as one JSON line, then echoes each line back.

```
ezmtls-server echo --cert ~/my-ca/issued/web/fullchain.pem --key ~/my-ca/issued/web/key.pem \
    --ca ~/my-ca/public/ca.crt --crl ~/my-ca/public/crl-bundle.pem --listen 127.0.0.1:9443
```
