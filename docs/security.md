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

## Securing files on Windows

On Linux and macOS, ezcerts and ezmtls create key files readable by their owner only (mode 0600). Windows
has no such mode: a new file takes the permissions of its folder, which usually let administrators and
the SYSTEM account read it too, and sometimes other users. The packages do not change Windows
permissions themselves, so secure the folders yourself.

**The CA folder.** Do this once, before or after `ezcerts init`. The first command makes the folder
private to you; the second makes everything already inside it follow the folder. Files ezcerts writes
later (new keys, renewals, CRLs) are created inside the folder and get the same permissions.

```powershell
$ca = "$HOME\my-ca"
New-Item -ItemType Directory -Force $ca | Out-Null
icacls $ca /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:(OI)(CI)F"
icacls "$ca\*" /reset /T /Q
```

Check the result: `icacls $ca` should list only your account, and `icacls "$ca\root\ca.key"` only your
account, marked `(I)` (inherited).

!!! warning "Do not add `/T` to the first command"
    Applied recursively, `/inheritance:r` strips every file inside of its inherited permissions, your own
    included. Reset the contents to inherit from the folder instead, as the second command does.

The same two commands secure any other folder holding secrets, such as the `secrets` folders that
`ezcerts nginx` writes (set `$ca` to that folder).

**A single file**, such as a file from `ezcerts export` or a client's key:

```powershell
icacls alice.pem /inheritance:r /grant:r "${env:USERDOMAIN}\${env:USERNAME}:F"
```

**The CA service under another account** (a Windows service, for example) needs modify access to the CA
folder:

```powershell
icacls $ca /grant "DOMAIN\ca-service-account:(OI)(CI)M"
```

Administrators can still take ownership of any file, and backup software that runs as SYSTEM loses access
unless you also grant `"NT AUTHORITY\SYSTEM:(OI)(CI)F"`. Keep the CA on a machine whose administrators
you trust.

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
| TLS | 1.3 minimum. Client contexts and servers without client certificates accept `minimum_version=` to lower it; servers that require client certificates refuse below 1.3 (TLS 1.2 session resumption cannot be turned off in Python and would skip the revocation check). For TLS 1.2 clients, nginx in front (`ezcerts nginx --ca-min-tls 1.2`) |
| CA keys | Encrypted, each with its own passphrase of at least 16 characters: PKCS#12 with PBKDF2-HMAC-SHA256 at 600,000 rounds (the OWASP figure) and AES-256 |
| Key files | Owner-only (0600) on Linux and macOS; on Windows they inherit the folder's permissions ([secure the folder](#securing-files-on-windows)) |
| Lifetimes | Root 10 years, intermediate 5 years, servers 90 days, clients 30 days, CRLs 30 days |

Lifetimes are the developer's choice: every one has an option.

## Reporting a vulnerability

Please report security problems privately through
[GitHub's security advisories](https://github.com/WinuxNomacs/ezmtls/security/advisories/new) rather than
a public issue.
