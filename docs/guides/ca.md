# The CA

ezcerts runs a two-tier certificate authority in one folder: a root CA (the trust anchor) and an
intermediate CA that signs every server and client certificate. Both keys are encrypted, each with its
own passphrase.

## Command line

```
export EZCERTS_HOME=~/my-ca                 # the CA folder (or pass --home)
ezcerts init "My Project"                   # prompts for root and CA passphrases (16+ characters)
ezcerts issue server web --san localhost --san 127.0.0.1
ezcerts issue client alice
ezcerts list
ezcerts revoke alice --reason key_compromise
ezcerts export alice --format pkcs12 --encrypt --out alice.p12
```

Passphrases are prompted for (hidden), or read from `EZCERTS_ROOT_PASSPHRASE`, `EZCERTS_CA_PASSPHRASE`,
`EZMTLS_KEY_PASSPHRASE` and `EZCERTS_EXPORT_PASSPHRASE` for scripts. Every command and option is in the
[CLI reference](../reference/cli.md).

## Python

```python
from ezcerts import CertificateAuthority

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

Read passphrases from your environment or a secret manager; never write them into code. The whole API is
in the [API reference](../reference/api.md#ezcertsca).

## What is in the CA folder

| Path | What it is |
|---|---|
| `root/ca.crt` | The trust anchor: give it to every client and server. |
| `issued/<name>/fullchain.pem`, `key.pem` | What a TLS endpoint presents (certificate + intermediate) and its key. |
| `crl-bundle.pem` | Revocation lists for both CAs, nearest first: point nginx's `ssl_crl` here. |
| `public/` | The CA certificates and CRLs, kept current: safe to share and to mount read-only. |
| `root/ca.key`, `intermediate/ca.key` | Encrypted CA keys. The root key is only needed for `init` and `crl --with-root`, so it can be kept offline. |
| `inventory.sqlite3` | Every certificate issued and revoked. Rebuilt from the files if lost or damaged: only certificates and CRLs the intermediate signed count, and revocations are merged from every CRL copy. |

The folder writes its own `.gitignore`, so it is never committed by accident.

## Certificates

- **Roles are strict:** a server certificate cannot be used as a client and vice versa.
- **Client identity:** every client certificate carries `urn:ezmtls:client:<name>` as a Subject
  Alternative Name, so your server has a stable identity to read.
- **Lifetimes:** defaults are short (servers 90 days, clients 30 days); `--days` sets any whole number of
  days, but a certificate never outlives the intermediate that signs it: a longer one ends with the
  intermediate.
- **Renewal:** `renew` issues a new key with the same names; the old certificate stays valid until it
  expires unless you pass `--revoke-old`.
- **Keys the requester keeps:** `sign-csr` issues a certificate for a certificate signing request, so the
  private key never reaches the CA. Only DNS names and IP addresses are taken from the CSR; a CSR asking
  for anything else (an email, a URI, an ezmtls identity) is refused. The
  [CA service](service.md#enrolling-a-new-device) does the same over HTTP with one-time tokens.
- **Name constraints:** `init --permit-dns example.com --permit-ip 10.0.0.0/8` limits which names the CA
  can ever issue for.

## Revocation lists (CRLs)

Servers that check revocation (nginx with `ssl_crl`, `server_context(crl=...)`) reject **every** client
once a CRL is past its expiry, so CRLs must be republished on a schedule:

- `ezcerts crl` refreshes the intermediate CRL (valid 30 days by default). Run it from cron or a scheduled
  task well inside that window, or let the [CA service](service.md) do it. A revocation republishes it
  at once, keeping the lifetime of the CRL already published (the service's `--crl-days`, say).
- `ezcerts crl --with-root` also refreshes the root CRL (valid a year), which needs the root passphrase.
- **CRL URL:** `init --crl-url http://ca.internal` makes every certificate name where its CRL is
  published (`/crl.pem` for leaves, `/root-crl.pem` for the intermediate), so verifiers that fetch CRLs
  themselves can. Use the CA service's address, preferably plain `http://` (CRLs are signed, and fetching
  them must not depend on TLS that needs them). It is fixed for the life of the CA.

## Several processes, one CA

The CLI and the CA service can use the same CA folder at once: every operation that changes the CA
holds a lock (`.ezcerts.lock` in the folder), so the others wait a moment (up to 30 seconds) instead of
interleaving. If publishing a CRL fails after a revocation, the revocation is still recorded: run
`ezcerts crl`, or let the CA service, which republishes by itself. The lock may not work across
Docker Desktop's shared folders (a VM in between): there, change the CA from inside the container or
while the service is stopped ([nginx guide](nginx.md)).

## Windows

Key files are created owner-only on Linux and macOS. On Windows they inherit the folder's permissions, so
make the CA folder private to you first:

```powershell
icacls $ca /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:(OI)(CI)F"
icacls "$ca\*" /reset /T /Q
```

[Securing files on Windows](../security.md#securing-files-on-windows) explains the commands, how to
check the result, and what to do for single files and a CA service running under another account.
