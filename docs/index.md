# ezmtls

Said "easy mTLS". Mutual TLS for your Python application, without the PKI homework.

The most powerful API is useless to the masses if bootstrapping it means the equivalent of learning to defuse
a bomb in order to get it up and running. Certificates and TLS are hard for admins and engineers alike. ezmtls
makes a trusted, encrypted, mutually authenticated connection as simple to pick up and wield as a steak knife.
Just as with steak knives, ezmtls should only be wielded by responsible individuals.

```
pip install ezcerts ezmtls     # the CA, and the client side
```

[Get started](getting-started.md){ .md-button .md-button--primary } [Install](install.md){ .md-button }

## Why ezmtls

Setting up mTLS in a Python project usually means stitching together openssl commands, a hand-run CA, PEM
files copied around, and `ssl` settings that fail with unhelpful errors. The ezmtls packages do the whole
loop in Python:

- **Nothing to install outside Python.** No openssl or cfssl binaries, no GnuPG, no Docker, no system
  certificate stores. The CA, certificates, revocation lists and verification all use
  [pyca/cryptography](https://cryptography.io).
- **It ends in an object your code already uses.** `client_context(...)` returns an `ssl.SSLContext` that
  httpx, aiohttp and asyncio take as is (requests gets a one-line adapter), and `server_context(...)` /
  `peer_identity(...)` cover the server side.
- **The whole lifecycle, not just the first certificate.** Create the CA, issue certificates, hand them to
  clients (a single export file, or enrollment with a one-time token so keys never leave the device),
  renew, revoke, and check the result with `/whoami` or `ezmtls connect`.
- **Secure by default.** TLS 1.3, strict certificate roles (a server certificate cannot act as a client),
  encrypted CA keys, and trust in your CA only. That last one takes active care: left alone, requests adds
  over a hundred public CAs to the trust store.
- **Errors that say what to fix**, such as "wrong passphrase for the CA key" or "the server rejected the
  connection after the handshake (is the client certificate issued by the CA the server trusts, unexpired
  and unrevoked?)".
- **Revocation that keeps itself working.** The CA service republishes CRLs before they expire, applies
  them without a restart, and reports trouble in `/health`, so a forgotten cron job cannot lock every
  client out.

## What it does

Three packages, each for one role, from Python code or the command line:

- **Run a small CA** (ezcerts): a root CA and an intermediate CA, both keys encrypted with their own passphrase.
  Issue server and client certificates; list, renew, revoke, and publish a certificate revocation list
  (CRL). [CA guide](guides/ca.md)
- **Connect as a client** (ezmtls): a ready `ssl.SSLContext` for httpx, aiohttp, requests or plain asyncio, and
  `ezmtls connect` to test an endpoint. [Client guide](guides/clients.md)
- **Check clients in Python servers** (ezmtls): a server context that requires client certificates and checks
  revocation, and `peer_identity` to see who connected. [Client guide](guides/clients.md#checking-clients-in-a-python-server)
- **Run the CA as a service** (ezcerts): CA certificates and CRLs over HTTP, automatic CRL refresh, enrollment with
  one-time tokens, renewal, `/whoami`, and a loopback-only admin API. [CA service guide](guides/service.md)
- **Configure the server side** (ezcerts): `ezcerts nginx` generates nginx server blocks that require
  client certificates and pass the verified identity to your application, a compose project and systemd
  units. [nginx guide](guides/nginx.md)
- **Receive mTLS directly** (ezmtls-server): for trusted networks where nothing can sit in front of your
  application: HTTPS and raw TLS handlers.
  [Server guide](guides/server.md)

Secure defaults (ECDSA P-256 keys, TLS 1.3, strict certificate roles, short-lived certificates), with the
final say left to you, such as how long a certificate lives.

## How it compares

Other Python packages named for mTLS solve different problems (as of 2026-11-30, from their PyPI pages):

| Package | What it is for | What it needs |
|---|---|---|
| ezcerts, ezmtls, ezmtls-server | mTLS between your own programs: a CA and CA service, Python client/server helpers, a direct mTLS server | Python only |
| [mtls](https://pypi.org/project/mtls/) + [mtls-server](https://pypi.org/project/mtls-server/) | Short-lived certificates for *people* (browser second factor), approved through a PGP web of trust | GnuPG, OS/Firefox certificate stores, Docker for the server |
| [mtls-pluggable](https://pypi.org/project/mtls-pluggable/) | "PKI, crypto, and handshake utilities" | Not documented |

If you need short-lived browser certificates for people, mtls and mtls-server are built for that. For an
organisation-wide PKI with ACME and many kinds of clients, [step-ca](https://smallstep.com/docs/step-ca/) is
the established choice. The ezmtls packages are for the developer who wants mTLS in a Python project without running
separate infrastructure.
