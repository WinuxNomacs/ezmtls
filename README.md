# icanhazmtls

Mutual TLS for your Python application, without the PKI homework.

> **Status: pre-alpha, under construction.** The CA, the client helpers, the CA service and the nginx /
> compose / systemd generation (below) work; the first release is next (see
> [upcoming-changes.md](upcoming-changes.md)). Nothing is on PyPI yet.

## Accessibility is the Foundation of Adoption
You can have the most powerful API and functionality in the world and it will be utterly useless to the masses
if bootstrapping it requires building a bomb that can blow open the bunker it was left in. Certificates and TLS
tend to be a difficult subject for many admins and engineers alike. This project aims to make a trusted,
encrypted, mutually authenticated connection as simple to pick up and wield as a dinner fork. And people will
flock to it. I mean just look at the prevalence of dinner forks!

## Why icanhazmtls
Setting up mTLS in a Python project usually means stitching together openssl commands, a hand-run CA, PEM files
copied around, and `ssl` settings that fail with unhelpful errors. icanhazmtls does the whole loop in one Python
package:

- **Nothing to install outside Python.** No openssl or cfssl binaries, no GnuPG, no Docker, no system
  certificate stores. The CA, certificates, revocation lists and verification all use
  [pyca/cryptography](https://cryptography.io).
- **It ends in an object your code already uses.** `client_context(...)` returns an `ssl.SSLContext` that httpx,
  aiohttp and asyncio take as is (requests gets a one-line adapter), and `server_context(...)` /
  `peer_identity(...)` cover the server side.
- **The whole lifecycle, not just the first certificate.** Create the CA, issue certificates, hand them to
  clients (a single export file, or enrollment with a one-time token so keys never leave the device), renew,
  revoke, and check the result with `/whoami` or `icanhazmtls connect`.
- **Secure by default.** TLS 1.3, strict certificate roles (a server certificate cannot act as a client),
  encrypted CA keys, and trust in your CA only. That last one takes active care: left alone, requests adds over
  a hundred public CAs to the trust store.
- **Errors that say what to fix**, such as "wrong passphrase for the CA key" or "the server rejected the
  connection after the handshake (is the client certificate issued by the CA the server trusts, unexpired and
  unrevoked?)".
- **Revocation that keeps itself working.** The CA service republishes CRLs before they expire, applies them
  without a restart, and reports trouble in `/health`, so a forgotten cron job cannot lock every client out.

### How it compares
Other Python packages named for mTLS solve different problems (as of 2026-11-30, from their PyPI pages):

| Package | What it is for | What it needs |
|---|---|---|
| icanhazmtls | mTLS between your own programs: a CA, Python client/server helpers and a CA service | Python only |
| [mtls](https://pypi.org/project/mtls/) + [mtls-server](https://pypi.org/project/mtls-server/) | Short-lived certificates for *people* (browser second factor), approved through a PGP web of trust | GnuPG, OS/Firefox certificate stores, Docker for the server |
| [mtls-pluggable](https://pypi.org/project/mtls-pluggable/) | "PKI, crypto, and handshake utilities" | Not documented |

If you need short-lived browser certificates for people, mtls and mtls-server are built for that. For an
organisation-wide PKI with ACME and many kinds of clients, [step-ca](https://smallstep.com/docs/step-ca/) is
the established choice. icanhazmtls is for the developer who wants mTLS in a Python project without running
separate infrastructure.

## What it does
From Python code or the `icanhazmtls` command line:

- **Run a small CA:** a root CA and an intermediate CA, both keys encrypted with their own passphrase.
- **Issue certificates:** server certificates (with Subject Alternative Names) and client certificates; list,
  renew, revoke, and publish a certificate revocation list (CRL).
- **Connect as a client:** a ready `ssl.SSLContext` for httpx, aiohttp, requests or plain asyncio TCP
  streams, and `icanhazmtls connect` to test an endpoint.
- **Check clients in Python servers:** a server `ssl.SSLContext` that requires client certificates and
  checks revocation, and `peer_identity` to see who connected.

- **Run the CA as a service:** CA certificates and CRLs over HTTP, automatic CRL refresh, enrollment
  with one-time tokens, renewal for clients holding a current certificate, a `/whoami` endpoint that
  shows the identity reaching your application, and a loopback-only admin API.

- **Configure the server side:** `icanhazmtls nginx` generates nginx server blocks that require client
  certificates and pass the verified identity to your application, a `compose.yaml` running nginx and the CA
  service, and systemd units for hosts without Docker. nginx picks up new CRLs by itself.

Secure defaults (ECDSA P-256 keys, TLS 1.3, strict certificate roles, short-lived certificates) with the
final say left to you, such as how long a certificate lives.

## Quick start: your CA

### Command line
```
export ICANHAZMTLS_HOME=~/my-ca                 # the CA folder (or pass --home)
icanhazmtls init "My Project"                   # prompts for a root and a CA passphrase
icanhazmtls issue server web --san localhost --san 127.0.0.1
icanhazmtls issue client alice
icanhazmtls list
icanhazmtls revoke alice --reason key_compromise
icanhazmtls export alice --format pkcs12 --encrypt --out alice.p12
```

Passphrases are prompted for (hidden), or read from `ICANHAZMTLS_ROOT_PASSPHRASE`,
`ICANHAZMTLS_CA_PASSPHRASE`, `ICANHAZMTLS_KEY_PASSPHRASE` and `ICANHAZMTLS_EXPORT_PASSPHRASE` for scripts.
Run `icanhazmtls <command> --help` for every option.

### Python
```python
from icanhazmtls import CertificateAuthority

ca = CertificateAuthority.init(
    "my-ca", "My Project", root_passphrase=root_pass, ca_passphrase=ca_pass
)
server = ca.issue_server("web", ["localhost", "127.0.0.1"])
client = ca.issue_client("alice")
print(server.fullchain_path, server.key_path, ca.root_cert_path)

# Later:
ca = CertificateAuthority.open("my-ca", ca_passphrase=ca_pass)
ca.revoke("alice", reason="key_compromise")
```

Read passphrases from your environment or a secret manager; never write them into code.

### What is in the CA folder
| Path | What it is |
|---|---|
| `root/ca.crt` | The trust anchor: give it to every client and server. |
| `issued/<name>/fullchain.pem`, `key.pem` | What a TLS endpoint presents (certificate + intermediate) and its key. |
| `crl-bundle.pem` | Revocation lists for both CAs, nearest first: point nginx's `ssl_crl` here. |
| `root/ca.key`, `intermediate/ca.key` | Encrypted CA keys. The root key is only needed for `init` and `crl --with-root`, so it can be kept offline. |
| `inventory.sqlite3` | Every certificate issued and revoked. Rebuilt from the files if lost or damaged. |

The folder writes its own `.gitignore`, so it is never committed by accident.

### Things to know
- **Certificate roles are strict:** a server certificate cannot be used as a client and vice versa.
- **Client identity:** every client certificate carries `urn:icanhazmtls:client:<name>` as a Subject
  Alternative Name, so your server has a stable identity to read.
- **Lifetimes:** defaults are short (servers 90 days, clients 30 days); `--days` sets any lifetime you want.
  `renew` issues a new key with the same names; the old certificate stays valid until it expires unless you
  pass `--revoke-old`.
- **Publish CRLs on a schedule.** Servers that check revocation (nginx with `ssl_crl`) reject every client once
  a CRL is past its expiry. `icanhazmtls crl` refreshes the intermediate CRL (valid 30 days by default); run it
  from cron or a scheduled task well inside that window. Refresh the root CRL (valid a year) with
  `icanhazmtls crl --with-root`.
- **Name constraints:** `init --permit-dns example.com --permit-ip 10.0.0.0/8` limits which names the CA can
  ever issue for.
- **CRL URL:** `init --crl-url http://ca.internal` makes every certificate name where its CRL is published
  (`/crl.pem` for leaves, `/root-crl.pem` for the intermediate), so verifiers that fetch CRLs themselves
  can. Use the CA service's address, preferably plain `http://` (CRLs are signed, and fetching them must not
  depend on TLS that needs them). It is fixed for the life of the CA.
- **Windows:** key files are created owner-only on Linux and macOS. On Windows they inherit the folder's
  permissions, so keep the CA folder somewhere only you can read.

## Quick start: connecting with a client certificate

A client needs two files from the CA: its own certificate bundle and the CA certificate it trusts.

```
icanhazmtls export alice --out alice.pem      # key + certificate + intermediate, one file
cp ~/my-ca/root/ca.crt ca.crt                  # the trust anchor
```

### Check an endpoint from the command line
```
icanhazmtls connect https://api.internal:8443/ --cert alice.pem --ca ca.crt
icanhazmtls connect db.internal:5432 --cert alice.pem --ca ca.crt      # any TLS service
```
It prints the server's certificate, the TLS version and cipher, and the HTTP response; if anything fails
(the server's certificate, or the server refusing yours) it says which and exits with status 1.

### In Python
```python
from icanhazmtls.tls import client_context

ctx = client_context("alice.pem", ca="ca.crt")  # or ("fullchain.pem", "key.pem", ca=...), or a .p12
```

| Library | How to use the context |
|---|---|
| httpx | `httpx.Client(verify=ctx)` |
| aiohttp | `session.get(url, ssl=ctx)` |
| asyncio | `asyncio.open_connection(host, port, ssl=ctx)` |
| requests | `session.mount("https://", MTLSAdapter(ctx))` with `from icanhazmtls.requests_adapter import MTLSAdapter` |

The context trusts only your CA (not the public CAs), checks the server's name, and requires TLS 1.3 (pass
`minimum_version=` to change it). Encrypted keys take `key_passphrase=`.

A `.p12` file works too. Python's `ssl` module can only load keys from files, so the key is briefly written to
a private temporary file, re-encrypted with a random one-time password (never in the clear), and deleted at
once.

### Checking clients in a Python server
```python
from icanhazmtls.tls import peer_identity, server_context

ctx = server_context("fullchain.pem", "key.pem", ca="ca.crt", crl="crl-bundle.pem")
# ... after the TLS handshake on a connection made with ctx:
who = peer_identity(ssl_socket)  # who.name == "alice", who.serial, who.subject, ...
```

Behind nginx, `peer_identity_from_headers(request.headers, peer_address)` reads the identity nginx forwards
(`X-SSL-Client-Verify`, `X-SSL-Client-Cert`). It only believes those headers from trusted proxy addresses
(loopback by default), because anyone reaching the application directly could forge them.

## Quick start: the CA service

The service needs the optional extra: `pip install "icanhazmtls[server]"`.

```
export ICANHAZMTLS_HOME=~/my-ca
export ICANHAZMTLS_CA_PASSPHRASE=...           # or --ca-passphrase-file; the root key is never needed
icanhazmtls serve                               # plain HTTP on 127.0.0.1:8080, behind nginx
```

In production it runs behind nginx, which handles TLS and checks client certificates, and forwards the
verified client to the service (`X-SSL-Client-Verify`, `X-SSL-Client-Cert`). The service only believes those
headers from trusted proxy addresses (`--trusted-proxy`, loopback by default). `icanhazmtls nginx` (below)
generates that setup.

For development the service can do mTLS itself:
```
icanhazmtls issue server ca-service --san 127.0.0.1 --san localhost
icanhazmtls serve --listen 127.0.0.1:8443 --tls-cert ca-service
```

### Endpoints
| Endpoint | Who | What |
|---|---|---|
| `GET /ca.crt`, `/chain.pem` | anyone | The root certificate; the intermediate and root. |
| `GET /crl.pem`, `/root-crl.pem`, `/crl-bundle.pem` | anyone | Each CRL; both, nearest first (nginx `ssl_crl`). |
| `GET /health` | anyone | CRL freshness. 503 when the CRL expires within a day. |
| `POST /enroll` | holder of a token | Body: a PEM CSR; header `Authorization: Bearer <token>`. Returns the certificate and intermediate (PEM). |
| `POST /renew` | client certificate | Body: a PEM CSR with a **new** key. Allowed within `--renew-window-days` (10) of expiry. Same names and lifetime. |
| `GET/POST /whoami` | client certificate | JSON describing the client identity that reached the application. |

### Enrolling a new device
```
# On the CA host: a single-use token, valid 24 hours; the certificate's names are fixed here.
icanhazmtls token create device-7 --profile client
# On the device: make a key and CSR (it never leaves the device), then send the CSR with the token.
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout device.key \
    -subj /CN=device-7 -out device.csr
curl --cacert ca.crt -H "Authorization: Bearer ihm_..." --data-binary @device.csr \
    https://ca.internal/enroll -o device.pem
```
Only a hash of each token is stored. Tokens are lost if the inventory ever has to be rebuilt (create new
ones).

Windows' built-in curl checks revocation online and fails ("the revocation status is unknown") for
certificates that do not say where their CRL is: add `--ssl-no-revoke`, or create the CA with `--crl-url`.

### The admin API
Issue, revoke, list, renew, create tokens and publish CRLs over HTTPS, from processes on the CA host only:
```
icanhazmtls issue server admin-api --san 127.0.0.1
icanhazmtls issue admin ops
icanhazmtls serve --admin-listen 127.0.0.1:8444 --admin-cert admin-api
```
The admin listener refuses to bind anything but loopback, re-checks the peer address on every request,
never goes through nginx, and requires a certificate issued with `issue admin`
(`urn:icanhazmtls:admin:<name>`). On a shared host any local user can reach the port, so the admin
certificate's key is what keeps them out: keep it private.

| Endpoint | What |
|---|---|
| `GET /admin/certificates[?all=1]` | List certificates. |
| `POST /admin/certificates` | `{"name", "profile", "sans", "days", "csr"?}`: issue (returns the key too unless a CSR is given). |
| `POST /admin/certificates/{name}/revoke` | `{"reason"?, "serial"?}` |
| `POST /admin/certificates/{name}/renew` | `{"days"?, "revoke_old"?}` |
| `POST /admin/tokens` | `{"name", "profile", "sans"?, "days"?, "valid_hours"?}`: returns the token. |
| `POST /admin/crl` | Publish a fresh CRL now. |

### What the service looks after
- **CRLs stay fresh:** it republishes the CRL when a third of its lifetime has passed, and revocations made
  through the service or with the CLI on the same host reach its own TLS listeners at once (new
  connections). A failure to publish shows in `/health`; it keeps retrying.
- **One owner of the CA:** all CA operations run one at a time on a single worker thread; only the
  intermediate key is unlocked.
- **Every request is answered:** oversized bodies get 413, bodies that do not arrive in time 408, and
  unexpected errors a logged 500.
- **Stopping:** Ctrl+C (or SIGTERM, or Ctrl+Break on Windows) stops gracefully, waiting up to 10 seconds
  for open requests.
- nginx reads `ssl_crl` only when it (re)loads its configuration; the generated deployment reloads it
  when a new CRL is published (below).

### Testing non-HTTP clients
`icanhazmtls echo --cert <server cert name> --listen 127.0.0.1:9443` is a raw TCP mTLS server: it sends the
verified client identity as one JSON line, then echoes each line back.

## Quick start: nginx in front of your app

```
icanhazmtls issue server web --san api.internal
icanhazmtls issue server ca-service --san ca.internal          # optional: the CA service behind nginx
icanhazmtls nginx --out deploy \
    --app-cert web --app-name api.internal --app-upstream http://127.0.0.1:8000 \
    --ca-service-cert ca-service --ca-name ca.internal
```

It writes:

| Folder | For | What |
|---|---|---|
| `deploy/nginx-host/` | nginx installed on the host | Server blocks reading the CA folder directly; include from `nginx.conf`. |
| `deploy/compose/` | Docker | `compose.yaml` with nginx and the CA service, the nginx config, the CRL watcher, the CA service `Dockerfile`. |
| `deploy/systemd/` | hosts without Docker | `icanhazmtls-ca.service` (the CA service) and units that reload nginx when the CRL changes. |

What the generated nginx does:
- **Your app** (`--app-port`, 443): TLS 1.3, a valid client certificate from your CA is required (others get
  400), CRLs of both CAs are checked, and the verified identity is passed to your app as
  `X-SSL-Client-Verify` / `X-SSL-Client-Cert`, always overwritten so a client cannot forge them. Read it with
  `peer_identity_from_headers` (see the client quick start).
- **The CA service** (`--ca-port`, 8443, optional): client certificates optional, so devices can enroll with a
  token; renew and whoami still see the client's certificate. The admin API is never exposed.
- **Fresh CRLs:** nginx only reads CRLs when it reloads. In compose, a watcher in the nginx container
  reloads it when the CRL or its certificate changes (after `nginx -t` passes); with systemd, a path unit does
  the same, plus an hourly safety net. If the CRL ever expires, nginx refuses every client (tested), so keep
  the CA service running.

### Running the compose project
```
cd deploy/compose
# The CA passphrase, readable only by you (compose hands it to the service as a secret):
printf '%s' "$ICANHAZMTLS_CA_PASSPHRASE" > secrets/ca_passphrase && chmod 600 secrets/ca_passphrase
docker compose up -d --build
```
- Ports are published on 127.0.0.1 only unless you pass `--publish-all`. An app running on the host is
  `http://host.docker.internal:8000` from inside compose.
- nginx gets read-only access to the CA's `public/` folder and its own certificate folders only. The CA
  service gets the CA folder, with the root key hidden behind an empty file; it trusts identity headers only
  from the nginx container's fixed address.
- Until icanhazmtls is on PyPI, build a wheel (`uv build`) and pass it with `--wheel`; the generated
  `Dockerfile` installs it.
- On Docker Desktop (Windows, macOS) the CA folder is shared into a Linux VM. Revoking with the CLI on the
  host while the service runs worked in testing, but SQLite over shared folders is less proven than on
  Linux: prefer one writer at a time.

## mTLS in a nutshell
There are 4 basic ingredients in an mTLS setup:

- A trusted CA that issues the certificates.
- A server certificate that proves to the client that the server is trusted by the CA.
- A client certificate that proves to the server that the client is trusted by the CA.
- Programs that can speak TLS using those certificates.

An mTLS session in layman's terms: [^1]

- A client contacts a server.
- The client verifies the server's certificate.
- The server in return verifies the client's certificate.

Both sides can then be sure they are dealing with the system they claim to be.

## Development
Requires [uv](https://docs.astral.sh/uv/).

```
uv sync
uv run pytest
uv run ruff check .
uv run pyright
uv run prek install      # git hook: ruff + pyright before each commit
uv run icanhazmtls --help
```

## References
- https://blog.cloudflare.com/how-to-build-your-own-public-key-infrastructure/
- https://cryptography.io/en/latest/x509/

[^1]: https://www.cloudflare.com/learning/access-management/what-is-mutual-tls/
