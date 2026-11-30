# upcoming-changes

## Phases (current and upcoming)

### Up next
1. **Client helpers + test receiving server** (direct mTLS, HTTP and raw TCP) with failure tests.

### Then
2. **nginx + compose generation** and an end-to-end test through nginx in a container.
3. **CLI polish, README rewrite, docs; release 0.1.0** (PyPI trusted publishing from a tag).

### Later
4. **Client certificate auto-rotation.**
5. **Go client library** - its own repository, not this one.

### Done
- **Clean slate (phase 1)** - removed committed dev keys/certs, the bash/openssl and cfssl scripts, Go and
  Python stubs, Pipfile and IDE files; added the uv project (`pyproject.toml`, `src/icanhazmtls/`, `tests/`),
  `CLAUDE.md` and this file. Tests: `tests/test_cli.py`.
- **CA core (phase 2, 2026-11-30)** - `src/icanhazmtls/ca.py` (`CertificateAuthority`), `_x509.py` (builders),
  `_inventory.py` (SQLite), `_files.py` (atomic writes), `errors.py`, `cli.py` (init, issue, sign-csr, list,
  renew, revoke, crl, export). Tests: `tests/test_ca_lifecycle.py`, `test_issue.py`, `test_tls_handshake.py`
  (in-memory TLS 1.3 handshakes with chain-wide CRL checks), `test_inventory_recovery.py`,
  `test_openssl_crosscheck.py`, `test_files.py`, `test_cli.py`. README has the CA quick start.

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

## CA core (built 2026-11-30)
Learned while building (changes to the plan below):
- **Client certificates carry a URI SAN** `urn:icanhazmtls:client:<name>`: pyca/cryptography's client verifier
  rejects client certificates without a SAN (checked), and it gives servers a stable identity. URIs are not
  limited by DNS/IP name constraints (checked with openssl and cryptography).
- **A missing inventory is rebuilt from disk too**, not only a corrupt one: recreating it empty would un-revoke
  certificates in the next CRL.
- **An inventory with a newer schema version is refused** with a clear error, never moved aside as corrupt.
- **`revoke` rewrites the CRL immediately**, so the CRL on disk always matches the inventory (the rebuild relies
  on it).
- An expired CRL makes Python's ssl reject every client (tested); same expected of nginx (verify in the nginx phase).
- Test helpers use fixed passphrases for throwaway keys (ruff S105/S106 allowed in `tests/` only).


Decisions (user, 2026-11-30):
- **CA home:** explicit path only (`home=` in the API, `--home` or `ICANHAZMTLS_HOME` in the CLI); no hidden
  default. `init` writes a `.gitignore` of `*` inside it so it can never be committed by accident.
- **Inventory:** SQLite (stdlib `sqlite3`), transactional; ready for concurrent writers (renewal endpoint later).
- **CA keys:** root and intermediate keys both encrypted, separate passphrases. Library takes passphrases as
  arguments; the CLI reads `ICANHAZMTLS_ROOT_PASSPHRASE` / `ICANHAZMTLS_CA_PASSPHRASE`, else prompts (hidden).
  The root key is only needed for `init`, signing the root CRL, and revoking or replacing the intermediate,
  so it can be kept offline.
- **Tests:** coverage may be measured, but every test checks a real behaviour or failure with a meaningful
  assertion; none exist only for coverage.

Design:
- Library: `CertificateAuthority` (sync: CPU-bound crypto and small file writes) with `init`, `open`,
  `issue_server(name, sans, days)`, `issue_client(name, days)`, `sign_csr(csr, profile)`, `list`,
  `renew(name, revoke_old=False)` (new key, same subject/SANs), `revoke(name, reason)`, `crl()`,
  `export(name, format)` (PEM chain/key/fullchain, PKCS#12). CLI wraps it.
- Layout: `<home>/.gitignore`, `inventory.sqlite3`, `root/{ca.crt,ca.key,crl.pem}`,
  `intermediate/{ca.crt,ca.key,crl.pem,chain.pem}`, `issued/<name>/{cert,key,chain,fullchain}.pem`,
  `crl-bundle.pem` (intermediate CRL first, then root).
- Defaults (all overridable): root 10 y, intermediate 5 y, server 90 d, client 30 d; ECDSA P-256; random
  serials; EKU server = serverAuth only, client = clientAuth only; optional name constraints (DNS/IP) on the
  intermediate; leaf keys unencrypted with 0600 by default (nginx must read them), optional encryption.
- CRLs: nginx with `ssl_crl` requires a CRL for every CA in the chain (nginx mailing list; verify in the nginx
  phase), and very likely rejects expired CRLs (unconfirmed). So: intermediate CRL valid 30 days by default,
  regenerated by `crl` (docs say to schedule it); root CRL valid 1 year, regenerated on intermediate revocation.
- Writes: temp file + `os.replace`; key files created 0600 on POSIX. Windows: permissions documented, not
  enforced (no ACL changes).
- Verification in tests: `cryptography.x509.verification` (`PolicyBuilder`, `ServerVerifier`,
  `ClientVerifier`), plus a cross-check with the system `openssl verify -crl_check_all` when available
  (dev-only; skipped if openssl is missing).
- Failure tests: wrong passphrase; missing passphrase; `init` on an existing home refused; duplicate name
  refused; corrupt inventory set aside (renamed), not fatal; crash mid-write leaves the old file intact;
  expired/revoked certs fail verification; client cert rejected as server and vice versa; name-constraint
  violation rejected.

## Development tools (approved 2026-11-30)
- Added: pyright 1.1.414 (`pyright[nodejs]`, strict), pytest-cov 7.1.0, prek 0.5.12 (git hooks:
  ruff, pyright). Claude Code `pyright-lsp` plugin (official marketplace) needs `pyright-langserver` on PATH.
- Considered: ty (Astral) is faster but still beta (0.0.96, 2026-11-03); revisit at 1.0.
- Later: a repo skill for the throwaway nginx + test-server check, once that check exists.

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
