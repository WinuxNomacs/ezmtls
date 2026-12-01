# Security notes

What the ezmtls packages (ezcerts, ezmtls, ezmtls-server) protect, what they rely on you to protect,
and the defaults they choose.

## What to protect

| Secret | Why it matters | How to keep it |
|---|---|---|
| Root key and passphrase | Whoever holds them can create a new intermediate and so issue any certificate. | Only `init` and `crl --with-root` need them: keep the key offline and the passphrase in a secret manager. |
| CA (intermediate) passphrase | Unlocks the key that signs every certificate. | Give it to the CA service as a file readable only by its user, or as a compose secret. |
| Admin certificate key | On a shared host, any local user can reach the admin port; the key is what keeps them out. | Keep it owner-only, issue it encrypted (`--encrypt-key`), short-lived. |
| Client and server keys | Whoever holds one is that client or server until it expires or is revoked. | Prefer enrollment with a CSR (the key never leaves the device); revoke on loss. |

## Trust model

- **Your CA only.** Contexts from `client_context` and `server_context` trust your root certificate and
  nothing else. A client of an ezmtls server cannot use a public certificate, and an ezmtls client will not
  accept a public server certificate.
- **No session resumption on servers.** `server_context` turns TLS session tickets off: a resumed
  session would skip the certificate and CRL checks, letting a client revoked after its first
  handshake back in.
- **Strict roles.** Server certificates carry only the serverAuth purpose, client certificates only
  clientAuth: a stolen server key cannot log in as a client.
- **Identity headers are only believed from nginx.** Behind nginx, the application reads the client
  identity from headers, which the generated nginx always overwrites. The CA service (and
  `peer_identity_from_headers` with `proxy_secret`) believes them only from configured proxy addresses,
  with the proxy secret nginx sends, and for a certificate this CA issued. Trusting loopback alone would
  mean trusting every local user and process.
- **Enrollment tokens are single use** and stored only as hashes; the certificate's names are fixed when
  the token is created, not taken from the request.
- **Identities are assigned by the CA, never requested.** A signed CSR contributes only DNS names and IP
  addresses; a certificate carrying more than one ezmtls identity is not accepted as anyone.

## Write access to the CA folder

Anyone who can write to the CA folder can delete the inventory and restore old files. A rebuild only
trusts what the intermediate signed and merges every CRL copy, so planting certificates or restoring one
old CRL does not work, but replacing *every* CRL copy with an older genuine one cannot be told apart
from the files alone. Keep the folder writable only by the CA's owner (and the CA service's user), and
back it up.

## Revocation

Revocation uses CRLs. A server that checks CRLs rejects **every** client once the CRL is past its expiry,
so publishing must never stop: run the CA service (it republishes after a third of the lifetime and reports
trouble in `/health`), or schedule `ezcerts crl` well inside the CRL lifetime. Short certificate lifetimes
limit how long a missed revocation matters.

## Defaults

| Setting | Default |
|---|---|
| Keys | ECDSA P-256 |
| Keys certified from CSRs | EC P-256, P-384, P-521; RSA of 2048 bits or more; Ed25519, Ed448 (others refused) |
| TLS | 1.3 minimum (contexts accept `minimum_version=` to lower it) |
| CA keys | Encrypted, each with its own passphrase of at least 16 characters: PKCS#12 with PBKDF2-HMAC-SHA256 at 600,000 rounds (the OWASP figure) and AES-256 |
| Key files | Owner-only (0600) on Linux and macOS; on Windows they inherit the folder's permissions |
| Lifetimes | Root 10 years, intermediate 5 years, servers 90 days, clients 30 days, CRLs 30 days |

Lifetimes are the developer's choice: every one has an option.

## Reporting a vulnerability

Please report security problems privately through
[GitHub's security advisories](https://github.com/WinuxNomacs/ezmtls/security/advisories/new) rather than
a public issue.
