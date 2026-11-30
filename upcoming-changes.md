# upcoming-changes

## Phases (current and upcoming)

### Up next
1. **CA core** - CA home, root + intermediate CA, issue server/client certs, inventory, renew, revoke, CRL.

### Then
2. **Client helpers + test receiving server** (direct mTLS, HTTP and raw TCP) with failure tests.
3. **nginx + compose generation** and an end-to-end test through nginx in a container.
4. **CLI polish, README rewrite, docs; release 0.1.0** (PyPI trusted publishing from a tag).

### Later
5. **Client certificate auto-rotation.**
6. **Go client library** - its own repository, not this one.

### Done
- **Clean slate (phase 1)** - removed committed dev keys/certs, the bash/openssl and cfssl scripts, Go and
  Python stubs, Pipfile and IDE files; added the uv project (`pyproject.toml`, `src/icanhazmtls/`, `tests/`),
  `CLAUDE.md` and this file. Tests: `tests/test_cli.py`.

## Goal
A PyPI-worthy Python package so any developer can (1) run a small CA and issue server/client certs, (2) get a
ready mTLS client for HTTPS/TCP connections, (3) generate the nginx config for the server side, and (4) run a
test receiving server behind nginx to prove the client identity reaches the application layer. Usable as a
library and from the CLI.

## Decisions made (2026-11-30)
- Rebuild rather than adapt: the old code was stubs and shell scripts.
- No external PKI binary: pyca/cryptography only (Python). cfssl and step-ca are heavier than needed; step-ca
  gets a docs mention as the path for larger setups.
- Old dev keys deleted, not purged from history (they were only test keys). Tests generate keys at runtime;
  no key material is committed.
- Go: a separate repository later. Python first.
- Revocation: short-lived certificates by default plus a CRL. Duration is never enforced: the developer decides.
- bash/ and cfssl/ scripts deleted.
- Python >= 3.12 supported (oldest available here for testing); development on 3.14 (latest stable; 3.15 only rc1 on 2026-11-30).
- CLI: click. Build backend: uv_build.

## Vetting evidence (web search, 2026-11-30; re-check when upgrading)
- **pyca/cryptography:** 50.0.2 released 2026-09-30; 50.0.1 (2026-08-25) wheels built with OpenSSL 4.0.2;
  51.0.0 in development. Regular releases, CVE fixes shipped promptly (CVE-2026-39892 in 46.0.7). Locked: 50.0.2.
- **click (Pallets):** 8.5.x current (8.5.0 2026), 8.4.0/8.4.1 May 2026; CVE-2026-7246 affects <= 8.3.2 (fixed
  in our version). Chosen over Typer (0.27.0, 2026-07, still pre-1.0 and built on click). Locked: 8.5.1.
- **uv_build:** official uv docs recommend `uv_build>=0.12.3,<0.13`; marked Production/Stable. Pure-Python
  package needs no Hatchling plugins.
- **cfssl:** last release 1.6.5 (2024-03); not used.
- **step-ca:** 0.30.x line in 2026; full online CA with ACME; not used, mentioned in docs.
- **trustme:** 1.2.1 (2025-01); test-CA prior art only, not a dependency.
- Still to vet before use: template engine (stdlib `string.Template` vs Jinja2), httpx (for examples/tests),
  pytest plugins if any.

## Phase 1: CA core (to plan with the user before building)
- CA home directory layout and inventory format (JSON vs SQLite); where it lives by default.
- Root CA -> intermediate CA -> leaves. Root key encrypted with passphrase from an env var.
- Issue server certs (SANs: DNS and IP) and client certs; ECDSA P-256 default; strict EKUs; name constraints.
- Renew (same subject/SANs, new key), revoke, CRL generation.
- Export formats: PEM chain, key, PKCS#12 for clients that want it.
- Failure tests: wrong passphrase, missing env var, corrupt inventory set aside (not fatal), partial writes
  (write-then-rename).

## Later: client certificate auto-rotation
Renewal endpoint shipped in the package, served behind nginx: any client with a valid, unrevoked certificate may
request a replacement within N days of expiry, authenticated by its current certificate; same subject/SANs, new
key generated client-side (CSR). A client helper renews automatically on a schedule. Learn from EST (RFC 7030,
`simplereenroll`; from training knowledge, verify the spec) before designing. Needs an unattended-failure list:
CA unreachable, clock skew, partial write of the new cert, restart mid-renewal, revoked-during-renewal.

## Open decisions
- **Licence** for the PyPI package (none chosen yet; required before release).
- **PyPI name availability** for `icanhazmtls` (not checked: would send the name to an external service).
- CA key protection beyond a passphrase (OS keyring, PKCS#11/HSM) - later, if wanted.
- `dafuq.md` and `scratch.md`: old personal notes on openssl/WSL; keep, move to memory, or delete.
