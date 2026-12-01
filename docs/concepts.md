# mTLS in a nutshell

In ordinary TLS (HTTPS), only the server proves who it is. In **mutual** TLS both sides do: the client
also presents a certificate, and the server checks it before the application sees a single byte.

There are four basic ingredients in an mTLS setup:

- A trusted **certificate authority** (CA) that issues the certificates.
- A **server certificate** that proves to the client that the server is trusted by the CA.
- A **client certificate** that proves to the server that the client is trusted by the CA.
- **Programs that speak TLS** using those certificates.

A session, in short:

1. A client contacts a server.
2. The client verifies the server's certificate.
3. The server in return verifies the client's certificate.

Both sides can then be sure they are dealing with the system they claim to be, and the server knows
exactly which client it is talking to, without passwords or API keys.

## How the ezmtls packages map onto this

| Ingredient | In the ezmtls packages |
|---|---|
| CA | `ezcerts init`: a root CA (the trust anchor, `root/ca.crt`) and an intermediate CA that signs everything else. |
| Server certificate | `ezcerts issue server NAME --san HOST` |
| Client certificate | `ezcerts issue client NAME`, or enrollment through the CA service |
| Programs | ezmtls's `client_context` / `server_context` for Python, ezmtls-server to receive connections directly, the generated nginx config for everything else |

Revocation lists (CRLs) let the CA withdraw a certificate before it expires; see
[the CA guide](guides/ca.md#revocation-lists-crls).

## Further reading

- [What is mutual TLS?](https://www.cloudflare.com/learning/access-management/what-is-mutual-tls/) (Cloudflare)
- [How to build your own public key infrastructure](https://blog.cloudflare.com/how-to-build-your-own-public-key-infrastructure/) (Cloudflare)
- [X.509 in pyca/cryptography](https://cryptography.io/en/latest/x509/)
