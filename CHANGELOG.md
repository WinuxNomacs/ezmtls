# Changelog

All notable changes to ezmtls. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/) (before 1.0, a minor version may break
compatibility).

## [Unreleased]

## [0.1.0] - not yet released

The first release (dated when tagged).

### Added

- A two-tier CA in one folder: `init`, `issue server|client|admin`, `sign-csr`, `list`, `renew`,
  `revoke`, `crl`, `export` (PEM or PKCS#12). Encrypted CA keys, ECDSA P-256, strict certificate roles,
  name constraints, an optional CRL URL, an inventory rebuilt from the files if lost.
- Client and server helpers: `client_context`, `server_context`, `peer_identity`,
  `peer_identity_from_headers`, an adapter for requests, and `ezmtls connect` to test any TLS endpoint.
- The CA service (`ezmtls serve`, extra `server`): CA certificates and CRLs over HTTP, automatic CRL
  refresh, enrollment with one-time tokens, renewal, `/whoami`, `/health`, and a loopback-only admin API.
  `ezmtls echo` for testing non-HTTP clients.
- `ezmtls nginx`: nginx server blocks requiring client certificates, a compose project with nginx and the
  CA service, and systemd units, all reloading nginx when the CRL changes.
- A documentation site, with CLI and API reference pages generated from the code.

### Security and robustness

- CA keys are stored as PKCS#12 with 600,000 PBKDF2-HMAC-SHA256 rounds; new CA passphrases need at least
  16 characters.
- CSRs are checked against a key policy (ECDSA P-256/P-384/P-521, Ed25519, Ed448, RSA of 2048 bits or
  more); only DNS names and IP addresses are taken from a CSR, and identities are the CA's to assign.
- Server contexts issue no TLS session tickets, so a revoked or expired client certificate cannot resume
  an earlier session.
- Behind nginx, the CA service trusts identity headers only with a shared proxy secret
  (`X-Ezmtls-Proxy-Secret`, `serve --proxy-secret-file`), which the generated deployment sets up.
- A lock on the CA folder lets the CLI and the CA service work on one CA at once.
- All errors derive from `EzmtlsError` in `ezmtls.errors`; `CABusyError` (the service answers 503 with
  `Retry-After`) and `CAStorageError` (CA files cannot be written) name conditions worth retrying or fixing.
- The CA service bounds connections and request-head time, stops within a deadline, picks up new
  certificates and CRLs from disk, republishes missing or damaged CRLs, and reports the root CRL's expiry,
  listener errors and a busy CA in `/health`.

[Unreleased]: https://github.com/WinuxNomacs/ezmtls/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/WinuxNomacs/ezmtls/releases/tag/v0.1.0
