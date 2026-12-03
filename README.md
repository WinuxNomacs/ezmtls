# ezmtls

![ezmtls: mutual TLS, without the PKI homework. Your CA gives a client and a server a certificate each, and they connect directly over an encrypted connection.](.github/banner.png)

Said "easy mTLS". Mutual TLS for your Python application, without the PKI homework.

**Documentation: https://winuxnomacs.github.io/ezmtls/**

## Accessibility is the Foundation of Adoption

The most powerful API is useless to the masses if bootstrapping it means the equivalent of learning to defuse a bomb in order to get it up and running. Certificates and TLS are hard for admins and engineers alike. ezmtls makes a trusted, encrypted, mutually authenticated connection as simple to pick up and wield as a steak knife. Just as with steak knives, ezmtls should only be wielded by responsible individuals.

## Three packages

| Package | Install it on | What it does |
|---|---|---|
| [ezcerts](packages/ezcerts/) | The CA host | Runs a small CA: a root and an intermediate in one folder, encrypted keys, server and client certificates, renewal, revocation and CRLs. The CA service hands out certificates and CRLs over HTTP (one-time enrollment tokens, renewal, EST, a loopback-only admin API). `ezcerts nginx` generates nginx, compose and systemd files. |
| [ezmtls](packages/ezmtls/) | Every client and app | A ready `ssl.SSLContext` with a client certificate for httpx, aiohttp, requests and asyncio; a server context and `peer_identity` to see who connected; `ezmtls connect` to test any mTLS endpoint. |
| [ezmtls-server](packages/ezmtls-server/) | Apps receiving mTLS directly | Receives mTLS connections in Python when nothing (such as nginx) can sit in front. For trusted networks or behind a firewall. |

Nothing to install outside Python: everything uses [pyca/cryptography](https://cryptography.io). Secure
by default: ECDSA P-256, TLS 1.3, strict certificate roles, trust in your CA only, short lifetimes.
Python 3.12 or later, on Linux, macOS and Windows.

## Quick start

With [Docker](https://docs.docker.com/get-started/get-docker/) and
[uv](https://docs.astral.sh/uv/getting-started/installation/) installed, and Docker running, one command gives
you a CA behind nginx, a server, and a client that registers itself and renews its own certificate:

```
uv run https://winuxnomacs.github.io/ezmtls/oneshot.py
```

It takes about 30 seconds and prints each step as it goes. Read [the script](docs/oneshot.py) first, or see
[what it sets up](https://winuxnomacs.github.io/ezmtls/getting-started/#in-one-command).

Without Docker, create a CA and certificates yourself:

```
pip install ezcerts ezmtls
export EZCERTS_HOME=~/my-ca
ezcerts init "My Project"                                # asks for root and CA passphrases (16+ chars)
ezcerts issue server web --san localhost --san 127.0.0.1
ezcerts issue client alice
ezcerts export alice --out alice.pem
```

```python
import httpx

from ezmtls.tls import client_context

ctx = client_context("alice.pem", ca="/home/me/my-ca/public/ca.crt")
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

Requires [uv](https://docs.astral.sh/uv/). The repo is a uv workspace: the three packages live under
`packages/`, with one lock file and one test suite (`tests/`).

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
