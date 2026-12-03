# Changelog

All notable changes to the ezmtls packages: ezmtls, ezcerts and ezmtls-server, released from this
repository with their own versions and tags (`ezmtls-v1.0.0`, `ezcerts-v1.0.0`, `ezmtls-server-v1.0.0`). The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [ezcerts 1.1.0] - 2026-12-03

### Added

- ezcerts: `ezcerts nginx` can put only the CA service behind nginx: the `--app` options are now optional
  (in Python, `Deployment`'s app fields). `--no-host` leaves out the files for nginx on the host.
- A one-command setup, [oneshot.py](https://winuxnomacs.github.io/ezmtls/getting-started/): a CA behind
  nginx, a server, and a client that registers itself and renews its own certificate.

### Fixed

- ezcerts: the generated compose project works when the CA folder's path contains spaces.

## [1.0.0] - 2026-12-03

The first release of all three packages.

- **ezcerts:** the CA, the CA service and deployment generation (the `ezcerts` command).
- **ezmtls:** the client side and server helpers (the `ezmtls` command).
- **ezmtls-server:** receiving mTLS directly (the `ezmtls-server` command).

### Added

- ezcerts: a two-tier CA in one folder: `init`, `issue server|client|admin`, `sign-csr`, `list`, `renew`,
  `revoke`, `crl`, `export` (PEM or PKCS#12). Encrypted CA keys, ECDSA P-256, strict certificate roles,
  name constraints, an optional CRL URL, an inventory rebuilt from the files if lost.
- ezmtls: an EST client, `ezmtls.est.ESTClient` and `ezmtls est enroll | renew | cacerts`: certificates
  from the CA service with the key made on the device, renewal in place, CA-made keys on request.
- ezmtls: automatic renewal: `ezmtls.renew.Renewer` (a background thread or a blocking loop; renews at
  a third of the lifetime, retries failures, `on_renewed` callback), `ezmtls est keep` and
  `ezmtls est renew --if-due`.
- ezmtls: client-side CRL checking: `client_context(crl=...)`, `ezmtls.crl.CRLCache` (fetched from the
  CA service, signature and rollback checked, refreshed at half-life, `on_stale="fail" | "allow"`),
  `ezmtls crl fetch` and `ezmtls connect --crl`.
- ezmtls: client and server helpers: `client_context`, `server_context`, `peer_identity`,
  `peer_identity_from_headers`, an adapter for requests, and `ezmtls connect` to test any TLS endpoint.
- ezcerts: the CA service (`ezcerts serve`, extra `server`): CA certificates and CRLs over HTTP, automatic CRL
  refresh, enrollment with one-time tokens, renewal, `/whoami`, `/health`, and a loopback-only admin API.
- ezmtls-server: `HTTPSServer`, HTTPS handlers per method and path (plain functions in a worker thread,
  or `async`), with every request answered with a proper status; `TLSServer`, raw TLS handlers with the client's verified identity, built-in deadlines,
  a connection limit, certificate and CRL reloading and a graceful stop; `ezmtls-server echo` for
  testing non-HTTP clients (encrypted server keys supported).
- ezcerts: EST (RFC 7030) in the CA service: cacerts, csrattrs, simpleenroll (name and token as HTTP
  Basic), simplereenroll, serverkeygen; tested with globalsign/est's estclient. Renewal with the same
  key (keys in hardware) is opt-in: `ezcerts serve --allow-same-key-renewal`.
- ezcerts: `ezcerts nginx`: nginx server blocks requiring client certificates, a compose project with nginx and the
  CA service, and systemd units, all reloading nginx when the CRL changes; no TLS session resumption;
  `--ca-min-tls 1.2` for EST devices without TLS 1.3.
- A documentation site, with CLI and API reference pages generated from the code.

### Security and robustness

- CA keys are stored as PKCS#12 with 600,000 PBKDF2-HMAC-SHA256 rounds; new CA passphrases need at least
  16 characters.
- CSRs are checked against a key policy (ECDSA P-256/P-384/P-521, Ed25519, Ed448, RSA of 2048 bits or
  more); only DNS names and IP addresses are taken from a CSR, and identities are the CA's to assign.
- Server contexts issue no TLS session tickets and refuse TLS below 1.3 when they require client
  certificates, so a revoked or expired client certificate cannot resume an earlier session.
- Behind nginx, the CA service trusts identity headers only with a shared proxy secret
  (`X-Ezmtls-Proxy-Secret`, `serve --proxy-secret-file`), which the generated deployment sets up.
- A lock on the CA folder lets the CLI and the CA service work on one CA at once.
- A renewal or enrollment whose answer was lost can be asked for again: the client keeps the new key
  until it is saved, and the CA answers a repeat with the same key with the certificate it already
  issued. A key and certificate saved to separate files are replaced together or not at all.
- ezmtls-server decodes the request path once and refuses segments that decode to `.`, `..` or hold
  a slash, backslash or NUL, so a `{name}` value is always one plain path segment.
- All errors derive from `ezmtls.errors.EzmtlsError` (ezcerts' through `ezcerts.errors.EzcertsError`);
  `CABusyError` (the service answers 503 with `Retry-After`) and `CAStorageError` (CA files cannot be
  written) name conditions worth retrying or fixing.
- The CA service bounds connections and request-head time, stops within a deadline, picks up new
  certificates and CRLs from disk, republishes missing or damaged CRLs, and reports the root CRL's expiry,
  listener errors and a busy CA in `/health`.

[Unreleased]: https://github.com/WinuxNomacs/ezmtls/compare/ezcerts-v1.1.0...HEAD
[ezcerts 1.1.0]: https://github.com/WinuxNomacs/ezmtls/compare/ezcerts-v1.0.0...ezcerts-v1.1.0
[1.0.0]: https://github.com/WinuxNomacs/ezmtls/releases/tag/ezmtls-v1.0.0
