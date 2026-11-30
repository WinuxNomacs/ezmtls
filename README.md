# icanhazmtls

Mutual TLS for your Python application, without the PKI homework.

> **Status: pre-alpha, under construction.** The package skeleton exists; the features below are being built
> phase by phase (see [upcoming-changes.md](upcoming-changes.md)). Nothing is on PyPI yet.

## Accessibility is the Foundation of Adoption
You can have the most powerful API and functionality in the world and it will be utterly useless to the masses
if bootstrapping it requires building a bomb that can blow open the bunker it was left in. Certificates and TLS
tend to be a difficult subject for many admins and engineers alike. This project aims to make a trusted,
encrypted, mutually authenticated connection as simple to pick up and wield as a dinner fork. And people will
flock to it. I mean just look at the prevalence of dinner forks!

## What it will do
From Python code or the `icanhazmtls` command line:

- **Run a small CA:** a root CA and an intermediate CA, with the root key encrypted.
- **Issue certificates:** server certificates (with Subject Alternative Names) and client certificates; list,
  renew, revoke, and publish a certificate revocation list (CRL).
- **Connect as a client:** get a ready `ssl.SSLContext` for httpx, requests, aiohttp or plain asyncio
  TCP streams.
- **Configure the server side:** generate an nginx config that requires client certificates and passes the
  verified client identity to your application, plus a `compose.yaml` to run it.
- **Prove it end to end:** a test receiving server that runs behind nginx (or terminates mTLS itself) and echoes
  back the client identity it received, so you can see it reach the application layer.

Secure defaults (ECDSA P-256 keys, TLS 1.3, strict certificate roles, short-lived certificates) with the
final say left to you, such as how long a certificate lives.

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
