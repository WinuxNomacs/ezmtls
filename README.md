# icanhazmtls

Mutual TLS for your Python application, without the PKI homework.

> **Status: pre-alpha, under construction.** The CA and the client helpers (below) work; the CA service,
> nginx config and test endpoint are being built phase by phase (see
> [upcoming-changes.md](upcoming-changes.md)). Nothing is on PyPI yet.

## Accessibility is the Foundation of Adoption
You can have the most powerful API and functionality in the world and it will be utterly useless to the masses
if bootstrapping it requires building a bomb that can blow open the bunker it was left in. Certificates and TLS
tend to be a difficult subject for many admins and engineers alike. This project aims to make a trusted,
encrypted, mutually authenticated connection as simple to pick up and wield as a dinner fork. And people will
flock to it. I mean just look at the prevalence of dinner forks!

## What it does
From Python code or the `icanhazmtls` command line:

- **Run a small CA:** a root CA and an intermediate CA, both keys encrypted with their own passphrase.
- **Issue certificates:** server certificates (with Subject Alternative Names) and client certificates; list,
  renew, revoke, and publish a certificate revocation list (CRL).
- **Connect as a client:** a ready `ssl.SSLContext` for httpx, aiohttp, requests or plain asyncio TCP
  streams, and `icanhazmtls connect` to test an endpoint.
- **Check clients in Python servers:** a server `ssl.SSLContext` that requires client certificates and
  checks revocation, and `peer_identity` to see who connected.

Coming next:

- **Run the CA as a service:** CA certificates and CRLs over HTTP, automatic CRL refresh, enrollment and
  renewal of client certificates.
- **Configure the server side:** generate an nginx config that requires client certificates and passes the
  verified client identity to your application, plus a `compose.yaml` to run it.
- **Prove it end to end:** a test receiving server that runs behind nginx (or terminates mTLS itself) and echoes
  back the client identity it received, so you can see it reach the application layer.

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
