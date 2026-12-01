# ezcerts

A small certificate authority for mutual TLS, without the PKI homework. Part of the ezmtls family.

**Documentation: https://winuxnomacs.github.io/ezmtls/**

```
pip install ezcerts                # the CA and its command
pip install "ezcerts[server]"      # with the CA service
```

```
export EZCERTS_HOME=~/my-ca
ezcerts init "My Project"                                # asks for root and CA passphrases (16+ chars)
ezcerts issue server web --san localhost --san 127.0.0.1
ezcerts issue client alice
ezcerts export alice --out alice.pem
```

- **The CA:** a root and an intermediate in one folder, encrypted keys, server, client and admin
  certificates, renewal, revocation and CRLs. From the `ezcerts` command or from Python
  (`ezcerts.CertificateAuthority`).
- **The CA service** (`ezcerts serve`): CA certificates and CRLs over HTTP, automatic CRL refresh,
  enrollment with one-time tokens, renewal, EST (RFC 7030) for devices and tools that speak it, and a
  loopback-only admin API.
- **Deployment:** `ezcerts nginx` generates nginx server blocks that require client certificates and pass
  the verified identity to your app, plus a compose project and systemd units.

Secure by default: ECDSA P-256, TLS 1.3, strict certificate roles, encrypted CA keys, short lifetimes.
Clients use [ezmtls](https://pypi.org/project/ezmtls/) to connect with the certificates.

Python 3.12 or later, on Linux, macOS and Windows. MIT licence.
