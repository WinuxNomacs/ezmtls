# ezmtls

Said "easy mTLS". Mutual TLS for your Python application, without the PKI homework.

**Documentation: https://winuxnomacs.github.io/ezmtls/**

## Accessibility is the Foundation of Adoption

The most powerful API is useless to the masses if bootstrapping it means building a bomb to blow open the
bunker it was left in. Certificates and TLS are hard for admins and engineers alike. ezmtls makes a
trusted, encrypted, mutually authenticated connection as simple to pick up and wield as a dinner fork. And
people will flock to it: just look at the prevalence of dinner forks!

## What it does

- **Runs a small CA:** a root and an intermediate CA in one folder, encrypted keys, server and client
  certificates, renewal, revocation and CRLs. From the `ezmtls` command or from Python.
- **Gives your code a ready `ssl.SSLContext`:** for httpx, aiohttp, requests and asyncio on the client
  side; a server context and `peer_identity` to see who connected on the server side.
- **Runs the CA as a service:** CA certificates and CRLs over HTTP, automatic CRL refresh, enrollment with
  one-time tokens, renewal, `/whoami`, and a loopback-only admin API.
- **Configures the server side:** `ezmtls nginx` generates nginx server blocks that require client
  certificates and pass the verified identity to your app, plus a compose project and systemd units.

Nothing to install outside Python: everything uses [pyca/cryptography](https://cryptography.io). Secure
by default: ECDSA P-256, TLS 1.3, strict certificate roles, trust in your CA only, short lifetimes.

## Install

```
pip install ezmtls
pip install "ezmtls[server]"     # with the CA service
```

Python 3.12 or later, on Linux, macOS and Windows.

## Quick start

```
export EZMTLS_HOME=~/my-ca
ezmtls init "My Project"                                  # asks for root and CA passphrases (16+ chars)
ezmtls issue server web --san localhost --san 127.0.0.1
ezmtls issue client alice
ezmtls export alice --out alice.pem
```

```python
import httpx

from ezmtls.tls import client_context

ctx = client_context("alice.pem", ca="/home/me/my-ca/root/ca.crt")
with httpx.Client(verify=ctx) as client:
    client.get("https://localhost:8443/")  # any server that requires client certificates
```

The [getting started guide](https://winuxnomacs.github.io/ezmtls/getting-started/) runs a server that
requires client certificates and connects to it in ten minutes.

## Learn more

- [Guides](https://winuxnomacs.github.io/ezmtls/guides/ca/): the CA, clients, the CA service, nginx.
- [Security notes](https://winuxnomacs.github.io/ezmtls/security/): what to protect and the defaults.
- [CLI](https://winuxnomacs.github.io/ezmtls/reference/cli/) and
  [API](https://winuxnomacs.github.io/ezmtls/reference/api/) reference.
- [Changelog](https://github.com/WinuxNomacs/ezmtls/blob/main/CHANGELOG.md).

## Development

Requires [uv](https://docs.astral.sh/uv/).

```
uv sync
uv run pytest
uv run ruff check .
uv run pyright
uv run prek install                          # git hook: ruff + pyright before each commit
uv run --group docs zensical serve           # preview the docs site
```

## Licence

MIT: see [LICENSE](https://github.com/WinuxNomacs/ezmtls/blob/main/LICENSE).
