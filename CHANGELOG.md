# Changelog

All notable changes to ezmtls. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/) (before 1.0, a minor version may break
compatibility).

## [Unreleased]

## [0.1.0] - 2026-11-30

The first release.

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

[Unreleased]: https://github.com/WinuxNomacs/ezmtls/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/WinuxNomacs/ezmtls/releases/tag/v0.1.0
