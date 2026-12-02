# The CA service

`ezcerts serve` publishes the CA certificates and CRLs over HTTP, keeps the CRL fresh, enrolls new devices
with one-time tokens, renews certificates for clients that hold a current one, and shows the client
identity that reached it on `/whoami`. It needs the optional extra: `pip install "ezcerts[server]"`.

```
export EZCERTS_HOME=~/my-ca
export EZCERTS_CA_PASSPHRASE=...           # or --ca-passphrase-file; the root key is never needed
ezcerts serve                              # plain HTTP on 127.0.0.1:8080, behind nginx
```

In production it runs behind nginx, which handles TLS and checks client certificates, and forwards the
verified client to the service (`X-SSL-Client-Verify`, `X-SSL-Client-Cert`). The service only believes
those headers from trusted proxy addresses (`--trusted-proxy`, loopback by default), when they carry the
proxy secret nginx sends (`--proxy-secret-file`), and when the forwarded certificate was issued by this
CA. Without a proxy secret any local process could pose as nginx, and the service warns at start.
[`ezcerts nginx`](nginx.md) generates that setup, secret included.

For development the service can do mTLS itself:

```
ezcerts issue server ca-service --san 127.0.0.1 --san localhost
ezcerts serve --listen 127.0.0.1:8443 --tls-cert ca-service
```

## Endpoints

| Endpoint | Who | What |
|---|---|---|
| `GET /ca.crt`, `/chain.pem` | anyone | The root certificate; the intermediate and root. |
| `GET /crl.pem`, `/root-crl.pem`, `/crl-bundle.pem` | anyone | Each CRL; both, nearest first (nginx `ssl_crl`). |
| `GET /health` | anyone | CRL freshness. 503 when either CRL expires within a day; "degraded" while publishing fails, or within 30 days of the root CRL's expiry (renew it with `ezcerts crl --with-root`, where the root key is). Errors appear only by kind (such as `OSError`); the details are in the service log. |
| `POST /enroll` | holder of a token | Body: a PEM CSR; header `Authorization: Bearer <token>`. Returns the certificate and intermediate (PEM). The token is single use, but the same token with a CSR for the same key, while unexpired, gets the same certificate again (for a lost answer). |
| `POST /renew` | client certificate | Body: a PEM CSR with a **new** key (the same key only with `--allow-same-key-renewal`). Allowed within `--renew-window-days` (10) of expiry. Same names and lifetime. Asked again by the replaced certificate with a CSR for the new certificate's key (the answer was lost), it answers with that certificate. |
| `GET/POST /whoami` | client certificate | JSON describing the client identity that reached the application. |

## Enrolling a new device

```
# On the CA host: a single-use token, valid 24 hours; the certificate's names are fixed here.
ezcerts token create device-7 --profile client
# On the device: make a key and CSR (it never leaves the device), then send the CSR with the token.
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout device.key \
    -subj /CN=device-7 -out device.csr
curl --cacert ca.crt -H "Authorization: Bearer ezm_..." --data-binary @device.csr \
    https://ca.internal/enroll -o device.pem
```

Any tool that makes a PEM CSR works (openssl is only an example). Only a hash of each token is stored.
Tokens are lost if the inventory ever has to be rebuilt (create new ones).

Windows' built-in curl checks revocation online and fails ("the revocation status is unknown") for
certificates that do not say where their CRL is: add `--ssl-no-revoke`, or create the CA with
`--crl-url`.

## EST (RFC 7030)

Devices and tools that speak EST (Enrollment over Secure Transport) can use the service without ezmtls
code: it answers at `/.well-known/est/` (an optional label segment, such as `/.well-known/est/main/`,
is accepted and ignored).

| Operation | Method | Who | What |
|---|---|---|---|
| `cacerts` | GET | anyone | The intermediate and root certificates. |
| `csrattrs` | GET | anyone | What the CA wants in a CSR: an EC P-256 key, signed with ECDSA-SHA256. |
| `simpleenroll` | POST | holder of a token | First certificate. The name and token go as HTTP Basic credentials (user = the name given to `ezcerts token create`, password = the token). |
| `simplereenroll` | POST | client certificate | A new certificate, under the same rules as `/renew`: a new key (rekey), or the same key (RFC 7030 renewal) when the service runs with `--allow-same-key-renewal`. |
| `serverkeygen` | POST | either | The CA generates the key and returns it with the certificate (for devices that cannot make keys). |

```
ezcerts token create device-7 --profile client
estclient enroll -server ca.internal:8443 -explicit ca.crt -user device-7 -pass ezm_... \
    -key device.key -cn device-7 -out device.pem
```

- Bodies are base64 DER, with or without line breaks; certificates come back as a PKCS#7 "certs-only"
  structure, as RFC 7030 and RFC 8951 describe.
- **Proof-of-possession is not checked:** a CSR carrying a `challengePassword` (the TLS `tls-unique`
  value) is refused with an explanation. TLS 1.3 has no `tls-unique`, and behind nginx the service does
  not see the TLS session. Configure devices to leave it out.
- **TLS 1.2 devices** (libest-based clients cannot do TLS 1.3): put nginx in front with
  `ezcerts nginx --ca-min-tls 1.2`. The service's own TLS listener stays TLS 1.3 only: Python cannot
  turn off TLS 1.2 session resumption, which would let a revoked client back in.
- **Keys made by the CA** (`serverkeygen`) are protected in transit by TLS only, and the CA keeps a
  copy with the certificate, as it does for `ezcerts issue client`.
- **Same-key renewal** is off by default: a renewal that keeps its key extends trust in a key that may
  have leaked. Turn it on (`ezcerts serve --allow-same-key-renewal`) for devices whose key lives in
  hardware (a TPM or secure element) and cannot change, or for EST clients that renew this way
  (estclient's plain `reenroll`).
- `fullcmc` is not offered (404). Tested with globalsign/est's `estclient` 1.0.7.

## The admin API

Issue, revoke, list, renew, create tokens and publish CRLs over HTTPS, from processes on the CA host only:

```
ezcerts issue server admin-api --san 127.0.0.1
ezcerts issue admin ops
ezcerts serve --admin-listen 127.0.0.1:8444 --admin-cert admin-api
```

The admin listener refuses to bind anything but loopback, re-checks the peer address on every request,
never goes through nginx, and requires a certificate issued with `issue admin` (`urn:ezmtls:admin:<name>`).
On a shared host any local user can reach the port, so the admin certificate's key is what keeps them out:
keep it private.

| Endpoint | What |
|---|---|
| `GET /admin/certificates[?all=1]` | List certificates. |
| `POST /admin/certificates` | `{"name", "profile", "sans", "days", "csr"?}`: issue (returns the key too unless a CSR is given). |
| `POST /admin/certificates/{name}/revoke` | `{"reason"?, "serial"?}` |
| `POST /admin/certificates/{name}/renew` | `{"days"?, "revoke_old"?}` |
| `POST /admin/tokens` | `{"name", "profile", "sans"?, "days"?, "valid_hours"?}`: returns the token. |
| `POST /admin/crl` | Publish a fresh CRL now. |

## What the service looks after

- **CRLs stay fresh:** it republishes the CRL when a third of its lifetime has passed. Revocations made
  through the service reach its own TLS listeners at once, and those made with the CLI on the same host
  within 5 seconds (new connections). A failure to publish shows in `/health`; it keeps retrying.
- **Its own certificates:** renewing the service's server certificate (for `--tls-cert` or `--admin-cert`)
  with the CLI takes effect within seconds. A listener that cannot reload keeps its previous certificate and
  turns `/health` "degraded" (`listener_errors`).
- **One owner of the CA:** all CA operations run one at a time on a single worker thread; only the
  intermediate key is unlocked.
- **Every request is answered:** oversized bodies get 413, bodies that do not arrive in time 408, a busy
  CA 503 with `Retry-After` (another ezcerts process held the CA folder's lock for over 30 seconds, or the
  CA worker is stuck), CA files that cannot be written (read-only, disk full) a logged 500 with a generic
  message, and unexpected errors a logged 500.
- **Stopping:** Ctrl+C (or SIGTERM, or Ctrl+Break on Windows) stops gracefully, waiting up to 10 seconds
  for open requests. A second Ctrl+C forces the stop: open requests are cancelled, and a CA operation
  still stuck after 10 seconds is abandoned (the process exits; every write is atomic).
- **A stuck CA operation** (a hung disk, a lock never released) does not stall everyone: requests waiting
  over 60 seconds get 503 with `Retry-After`, and `/health` turns "degraded" (`ca_busy`).
- nginx reads `ssl_crl` only when it (re)loads its configuration; the [generated deployment](nginx.md)
  reloads it when a new CRL is published.
