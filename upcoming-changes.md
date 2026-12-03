# upcoming-changes

## Phases (current and upcoming)

### Up next
Nothing planned.

### Later
1. **Go and Rust versions of the packages** (requested 2026-11-30): separate projects related
   to this one, approached only once the Python release is feature complete. How to manage the repos and
   sessions is to be discussed then.

### Done
- **One-command setup, ezcerts 1.1.0 (2026-12-03)** - `docs/oneshot.py`, first in "Getting started": a CA
  behind nginx, and a client that registers and renews itself and exchanges "ping" and "pong" with an
  ezmtls-server. Tag `ezcerts-v1.1.0`. Design and decisions under "One-command setup". Tests:
  `tests/test_oneshot.py`, `tests/test_deploy.py`.
  - Checked 2026-12-03: Windows 3.14 519 passed (4 skipped), 3.12 517 passed (6 skipped); Linux (WSL) 522
    passed (1 skipped), pyright clean; `-m docker` 14 passed on both; check-ca-service, check-systemd-unit;
    upgrade from 1.0.0 rehearsed with its containers running, a client renewing and an unused token.
  - macOS run (2026-12-03, macOS 26 on Apple silicon, commit e1896f7): passed unchanged. 3.14 522 passed
    (1 skipped, Windows only), 3.12 520 passed (3 skipped), ruff, pyright and the strict docs build clean,
    `-m docker` 14 passed (the one-command setup included), check-ca-service, check-systemd-unit.
  - After publishing (Windows): the README's command, with everything from PyPI, gave its first "pong" after
    15 s (base images present).
- **Release 1.0.0 (2026-12-03)** - ezmtls, ezcerts and ezmtls-server on PyPI, tags `ezmtls-v1.0.0`,
  `ezcerts-v1.0.0` and `ezmtls-server-v1.0.0`; the repository is public and the docs site is live. Steps and
  checks under "Release 1.0.0". The final review's lows and notes stay open (see "Final review before 1.0").
  - Before the Mac clone (2026-12-02): Windows 3.14 and 3.12, Linux 3.14 (512 passed) pass; history cut
    at the clean slate (see "Open decisions") and `main` force-pushed once.
  - macOS run (2026-12-02, macOS 26 on Apple silicon, uv 0.12.10, Docker Desktop 29.5.3; branch
    `macos-fixes`, merged). First run: pytest 3.14 512 passed, 3.12 510 passed and 2 skipped (the
    docs reference tests, 3.14 only), ruff and the strict docs build clean, check-ca-service passed
    (exit 0 on SIGTERM), check-systemd-unit passed (first time on Docker Desktop for Mac). Found and fixed:
    - pyright strict: 11 errors off Windows (`hasattr(signal, "SIGBREAK")` doesn't narrow; now
      `sys.platform == "win32"`). pyright had only been run on Windows.
    - Docker Desktop for Mac's shared folder kept showing the containerised CA service's open SQLite
      connection a stale inventory: a token created with the CLI on the host was refused (docker test
      failed every run; a held connection saw nothing for 12 s, a new process saw it at once). User's
      decision: the service reopens the inventory before each operation (`Inventory.reopen`, `mode=rw`,
      called from `CAService._timed`), and the docs (nginx guide, CA guide) say to change the CA from
      inside the container (`docker compose exec ca-service ezcerts ...`) or with the service stopped,
      since the CA lock may not cross the VM. Tests: `test_service_edges.py` (stale view simulated with
      a frozen connection, seen failing first), `test_inventory_recovery.py` (reopen of a deleted file
      fails and keeps the connection; odd folder names), docker test for the in-container command.
    - The expired-CRL docker test wrote the bundle in place, which the nginx container sometimes did not
      see (2 of 4 runs); it now replaces it by rename, as the CA does.
    After the fixes: 3.14 515 passed, 3.12 513 passed and 2 skipped, pyright clean, `-m docker` 13 passed
    three runs in a row. One earlier docker run (before the inventory fix) had 5 failures whose output
    was lost; not seen again in the 9 later runs.
- **API review for 1.0 (2026-12-01)** - report and decisions under "API review for 1.0"; A1-A3 applied
  (errors in `ezmtls.errors`, internals private, root shortcuts in `ezmtls`).
- **Client-side automatic renewal (2026-12-01)** - `packages/ezmtls/src/ezmtls/renew.py` (`Renewer`),
  CLI `ezmtls est keep` and `ezmtls est renew --if-due`; design and failure list under "Client-side
  automatic renewal". Tests: `tests/test_renew.py` (not due without contacting the CA, renewal and
  callback, unreachable CA with retry timing and the expired-certificate error, refusal reason, failed
  save, failing callback, thread surviving an unexpected error and stopping promptly, `--if-due`, the
  real `ezmtls est keep` process stopped by a signal).
- **Docs for the three packages (2026-12-01)** - written along with each phase (install, home page,
  guides for the CA service, clients, nginx, ezmtls-server, EST, security notes, READMEs); this phase
  added `docs/guides/devices.md` (token, EST enrollment, renewal, CRL checks, revoking, other EST
  clients), linked from getting started, and audited the pages for stale statements (none left).
- **Client-side CRL checking (2026-12-01)** - `client_context(crl=...)` in `ezmtls/tls.py`;
  `packages/ezmtls/src/ezmtls/crl.py` (`CRLCache`, `CRLError`); CLI `ezmtls crl fetch`, `ezmtls connect
  --crl`. The user's decision: `on_stale="fail" | "allow"`, fail closed by default. Claude's calls: the
  cache path is the developer's; fetched over TLS trusting the root; accepted only when signed by the
  root or a root-signed intermediate (from /chain.pem) and not older than the cache (CRL number, else
  last update); refresh at half-life; `refresh_if_due` logs and keeps the cache on failure. Tests:
  `tests/test_crl_cache.py` (revoked server refused, due timing, foreign signer, replay, stale fail and
  allow, unreachable service, CLI), `test_client_helpers.py`; signature and rollback checks fail their
  tests when removed.
- **E2: EST client in ezmtls (2026-12-01)** - `packages/ezmtls/src/ezmtls/est.py` (`ESTClient`:
  cacerts, csrattrs, enroll, serverkeygen, reenroll; `Enrollment.save`; `ESTError`), CLI `ezmtls est
  cacerts | enroll | renew`. Claude's calls: stdlib http.client only; a CA file is required (no blind
  first contact); keys P-256 made locally; the saved file includes the intermediate (fetched with
  cacerts); renewal replaces a combined file in one atomic step and keeps an encrypted key encrypted;
  the token comes from `EZMTLS_EST_TOKEN` or a prompt. Tests: `tests/test_est_client.py` (real service:
  enroll, serverkeygen, rekey, same-key with and without the server option, wrong token, untrusted
  server, unreachable server, URL checks, CLI round trip with an encrypted key).
- **E1: EST in the CA service (2026-12-01)** - `packages/ezcerts/src/ezcerts/service/est.py` (encodings,
  csrattrs DER, multipart) and the `/.well-known/est/` routes in `service/app.py`; CA methods
  `enroll_with_server_key`, `renew_with_server_key`, and `name=` on enroll (a token for another name
  is refused and stays usable). TLS 1.2 nginx-only (user's decision): `ezcerts nginx --ca-min-tls 1.2`;
  `ezmtls.tls.server_context` refuses below TLS 1.3 with client certificates (closed a real hole:
  tested that TLS 1.2 resumption let a revoked client in, even after the CRL reloaded); the generated
  nginx turns session tickets and the session cache off. Policy, Claude's call: simpleenroll needs the
  token even when a client certificate is presented (a certificate holder uses simplereenroll).
  Tests: `tests/test_est.py`, `test_enrollment.py` additions, docker tests with estclient (enroll,
  rekey, serverkeygen, cacerts, csrattrs) and the TLS 1.2 opt-in. Same-key renewal: opt-in (below).
- **S3: ezmtls-server HTTPS handlers (2026-12-01)** - `packages/ezmtls-server/src/ezmtls_server/https.py`
  (`HTTPSServer`, `Request`, `Response`, `Route`; `HTTPError` in `errors.py`), on h11 (new runtime
  dependency `h11>=0.16.0`). Claude's calls within the recorded decisions: `{name}` path segments,
  errors as JSON `{"error": ...}`, limits `max_header_bytes` 16 KiB, `max_body` 1 MiB, `head_timeout`
  10 s, `body_timeout` 30 s. Found while testing: h11 limits only an incomplete head (a whole oversized
  head was served: now 431), h11 accepts Content-Length with Transfer-Encoding (now 400), and a
  kept-alive connection held a stop for the full grace period (now closed at once when idle). Tests:
  `tests/test_https_server.py` (each answer made to happen; CL+TE and declared-size checks fail with
  their code removed); shared harness `tests/ezserver_harness.py`.
- **S2: ezmtls-server core and raw TLS handlers (2026-12-01)** - `packages/ezmtls-server/src/ezmtls_server/`:
  `_base.py` (`ServerBase`: listener, handshake deadline, connection cap, reloads, CRL expiry warnings,
  graceful then forced stop, signals), `tls.py` (`TLSServer`, `Connection`), `errors.py`
  (`IdleTimeoutError`, `LineTooLongError`), `echo.py` rebuilt on `TLSServer` (encrypted keys: closes
  R3-19 for `echo`). Tests: `tests/test_tls_server.py`, one per failure-list item (three checked to fail
  with their protection removed; the stop tests failed before the fix for lingering TLS shutdowns).
  Guide: `docs/guides/server.md`. The reference generator now shows `async def`, aliases as written,
  and members inherited from private bases.
- **Windows: securing private files, documented (2026-12-01)** - `docs/security.md` "Securing files on
  Windows" (icacls: make the CA folder private, reset its contents to inherit, single files, a service
  account, SYSTEM and backups), with pointers from install, getting started, the CA guide and the nginx
  guide. Every command was run on Windows 11 against a scratch folder and a real `ezcerts init`: keys and
  inventory written later inherit owner-only permissions. Found while testing: adding `/T` to the
  `/inheritance:r` command strips the files inside of all permissions, so the docs warn against it.
- **P1: split into ezcerts, ezmtls and ezmtls-server (2026-12-01)** - uv workspace with the three
  distributions under `packages/` (all 1.0.0, unreleased). ezmtls keeps the client side and the private
  helpers the siblings share (`_x509`, `_files`, `_net`, `_cli`); ezcerts has the CA, inventory, lock,
  service, deploy and its CLI (variables `EZCERTS_*`, generated names `ezcerts-*`, errors under
  `EzcertsError(EzmtlsError)`); ezmtls-server has `echo` (now taking files). `ezcerts nginx --wheel` is
  repeatable (unreleased ezmtls and ezcerts wheels). Release workflow per package tag (`ezmtls-v*`,
  `ezcerts-v*`, `ezmtls-server-v*`, package choice for the TestPyPI run). Docs, READMEs (root and one per
  package), CHANGELOG (1.0.0) and CLAUDE.md updated. Tests: one root suite (`tests/`); checked on 3.14 and
  3.12, `-m docker`, check-ca-service, check-systemd-unit, actionlint, the three builds.
- **Code review R1-R5 (2026-11-30 to 2026-12-01)** - reports and fix status under "Code review before
  going public". All highs and mediums of R2-R4, the R4 lows, all of R5, and R2-13/17/18 fixed, each with
  a test seen failing first where code changed. New checks: `tests/test_ca_concurrency.py`,
  `test_cli_errors.py`, `test_session_resumption.py`, `test_docs_reference.py`; skill
  `.claude/skills/check-systemd-unit/`.
- **Clean slate (phase 1)** - removed committed dev keys/certs, the bash/openssl and cfssl scripts, Go and
  Python stubs, Pipfile and IDE files; added the uv project (`pyproject.toml`, `src/ezmtls/`, `tests/`),
  `CLAUDE.md` and this file. Tests: `tests/test_cli.py`.
- **CA core (phase 2, 2026-11-30)** - `src/ezmtls/ca.py` (`CertificateAuthority`), `_x509.py` (builders),
  `_inventory.py` (SQLite), `_files.py` (atomic writes), `errors.py`, `cli.py` (init, issue, sign-csr, list,
  renew, revoke, crl, export). Tests: `tests/test_ca_lifecycle.py`, `test_issue.py`, `test_tls_handshake.py`
  (in-memory TLS 1.3 handshakes with chain-wide CRL checks), `test_inventory_recovery.py`,
  `test_openssl_crosscheck.py`, `test_files.py`, `test_cli.py`. README has the CA quick start.
- **Client helpers (phase 3, 2026-11-30)** - `src/ezmtls/tls.py` (`client_context`, `server_context`,
  `peer_identity`, `peer_identity_from_headers`, `PeerIdentity`), `requests_adapter.py` (`MTLSAdapter`),
  `probe.py` + `cli.py` (`ezmtls connect`). Tests: `tests/test_client_helpers.py` (in-memory),
  `test_http_clients.py` (httpx, aiohttp, requests, asyncio against a loopback server in `tests/servers.py`),
  `test_cli_connect.py`. README has the client quick start.
- **CA service (phase 4, 2026-11-30)** - `src/ezmtls/service/` (`core.py` CA owner and CRL refresh,
  `app.py` Starlette endpoints, `runner.py` uvicorn listeners and signals, `echo.py`), CA additions in
  `ca.py` (tokens, `enroll`, `renew_with_csr`, `issue_admin`, `crl_url`), `tls.ReloadableServerContext`,
  CLI `serve`, `echo`, `token create`, `issue admin`, `init --crl-url`. Tests: `tests/test_enrollment.py`,
  `test_service.py` (proxy mode), `test_service_tls.py` (direct mTLS, admin API, echo), with
  `tests/service_harness.py`. Real-process check: `.claude/skills/check-ca-service/`. README has the
  service quick start.
- **nginx, compose and systemd generation (phase 5, 2026-11-30)** - `src/ezmtls/deploy.py`, CLI
  `ezmtls nginx`, the CA's `public/` folder. Tests: `tests/test_deploy.py` (content, injection, safety),
  `tests/test_nginx_docker.py` (`-m docker`: real nginx + CA service containers). Skill:
  `.claude/skills/check-nginx-e2e/`. README has the nginx quick start.
- **Rename to ezmtls, MIT licence (phase 6, 2026-11-30)** - package `src/ezmtls/`, CLI `ezmtls`,
  `EzmtlsError`, `EZMTLS_*` variables, `urn:ezmtls:` identities, generated paths and unit names; `LICENSE` and
  PEP 639 metadata (wheel shows `License-Expression: MIT`). Checked with the full suite on 3.14 and 3.12, the
  docker tests and the check-ca-service skill. The GitHub repo rename follows the merge; the local folder
  rename is the user's (see "Rename to ezmtls" below).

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
- Go (and, requested 2026-11-30, Rust): separate projects later, once the Python release is feature
  complete.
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
- **Starlette:** 1.0.0 2026-03-22 (first stable), 1.0.1 2026-05-21; 1.1.0 in Debian testing 2026-05;
  later 1.x reported but unconfirmed. No published support lifecycle, no backports to old lines. Chosen for
  the CA service.
- **uvicorn:** 0.52.4 2026-08-18 (third-party tracker), 0.53.0 cited in 2026 benchmarks. PR #2920 (merged
  2026-04-28) added `ssl_context_factory` for custom TLS (needed for CRL checks in direct mode): confirm which
  release ships it before relying on it. Chosen with Starlette.
- **granian:** 2.8.9 2026-11-20; fast, low memory; maturity reports conflict. Not chosen.
- **requests:** 2.34.2 2026-05-14. Optional at runtime (the adapter imports it lazily); dev dependency for
  tests.
- **aiohttp:** 3.14.5 2026-10-11. Dev dependency for tested examples.
- **httpx:** last stable 0.28.1 (2024-12); 1.0.dev6 2026-08-31 pre-release; Snyk rates it inactive; an
  `httpx2` fork is promoted by some projects. Dev dependency only (compatibility tests, README example),
  never a runtime requirement. Re-check before release.
- Still to vet before use: template engine (stdlib `string.Template` vs Jinja2).

## CA core (built 2026-11-30)
Learned while building (changes to the plan below):
- **Client certificates carry a URI SAN** `urn:ezmtls:client:<name>`: pyca/cryptography's client verifier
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
- **CA home:** explicit path only (`home=` in the API, `--home` or `EZMTLS_HOME` in the CLI); no hidden
  default. `init` writes a `.gitignore` of `*` inside it so it can never be committed by accident.
- **Inventory:** SQLite (stdlib `sqlite3`), transactional; ready for concurrent writers (renewal endpoint later).
- **CA keys:** root and intermediate keys both encrypted, separate passphrases. Library takes passphrases as
  arguments; the CLI reads `EZMTLS_ROOT_PASSPHRASE` / `EZMTLS_CA_PASSPHRASE`, else prompts (hidden).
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

## nginx, compose and systemd generation (built 2026-11-30)
Learned while building:
- **Single-file bind mounts keep the old inode:** the CA replaces files by rename, so containers would
  never see a new CRL. The CA now mirrors ca.crt, chain.pem and the CRLs into `public/`, and containers mount
  folders only.
- **The nginx image skips non-executable entrypoint scripts** (with only a log line), and bind mounts from
  some hosts drop the executable bit: the compose command starts the watcher with `sh` explicitly instead.
- **nginx refuses every client while its CRL is expired** and recovers after a fresh CRL and reload
  (end-to-end test). Revocation reaches nginx through the watcher (test seen failing with the watcher off).
- **Revoking with the CLI on the Windows host while the containerised service holds the SQLite inventory**
  over Docker Desktop's shared folder worked in the test; documented as less proven than Linux.
- `ssl_client_certificate` points at `chain.pem` (intermediate + root), so clients that send only their leaf
  certificate still verify.
- systemd units were checked with `systemd-analyze verify` in a throwaway Debian container (only complaints:
  nginx not installed there, executable bits from the Windows copy). Not run on a real systemd host yet.
- Docker test output must be decoded as UTF-8 on Windows (cp1252 failed on compose logs).
- nginx 1.30.8 / Python 3.14.10 images pinned by digest (newer than the web search reported).

Plan as decided:
Decisions (user, 2026-11-30):
- **Generate all three:** nginx server blocks, `compose.yaml`, systemd units.
- **CA service behind nginx in its own server block** (own hostname or port, client certificate optional);
  the app's block keeps `ssl_verify_client on` with no exceptions.
- **CA service image:** generated Dockerfile installs a locally built wheel (`uv build`) until ezmtls is
  on PyPI, then `ezmtls[server]==X`.
- **Hide the root key** from the CA service container: an empty file is mounted over `root/ca.key`.

Facts checked (2026-11-30):
- nginx 1.30.x is stable (April 2026), 1.31.x mainline. Image pinned: `nginx:1.30-alpine` = nginx 1.30.8,
  `sha256:8eb04fe3b385090e9aa02961f77398ad09b6bf33ab07f6669a5bb7acce22c0d3` (built 2026-11-23). Python image:
  `python:3.14-slim` = 3.14.10, `sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604`.
- nginx loads `ssl_crl` into memory at configuration load; only a full reload re-reads it, without dropping
  connections (nginx mailing list, Maxim Dounin 2014; Server Fault). Each SSL context loads its own copy.
- The official image runs `/docker-entrypoint.d/*.sh` in order before nginx starts (seen in the image).
- With `ssl_crl`, nginx needs a CRL for every CA in the chain (nginx mailing list); an expired CRL is
  expected to fail closed: verify in the end-to-end test.

Design:
- Library `ezmtls/deploy.py` (stdlib `string.Template`, no new dependency): pure functions returning
  file contents; CLI `ezmtls nginx --out DIR` writes them (refuses to overwrite without `--force`).
- App server block: `listen` (default 443), `server_name`, TLS 1.3, `ssl_certificate`/`_key` (the server
  certificate's fullchain/key), `ssl_client_certificate` (root), `ssl_verify_client on`, `ssl_verify_depth
  2`, `ssl_crl` (bundle), `client_max_body_size`, `proxy_pass` to the app upstream with
  `X-SSL-Client-Verify $ssl_client_verify` and `X-SSL-Client-Cert $ssl_client_escaped_cert` (always set, so a
  client cannot inject them), plus Host / X-Forwarded-For / X-Forwarded-Proto.
- CA service server block (optional): own `server_name`/port, `ssl_verify_client optional`, proxies the
  public endpoints to `ezmtls serve`, identity headers as above, body limit matching the service. The
  admin listener is never proxied.
- compose.yaml: nginx (pinned digest, ports bound to 127.0.0.1 unless `--publish-all`), read-only mounts of
  only its certificate, key, trust anchor and CRL bundle; CRL watcher script in `/docker-entrypoint.d/`
  (background loop: checksum every 30 s, `nginx -t && nginx -s reload` on change, logs failures, never stops
  nginx); CA service container built from a generated Dockerfile (local wheel), CA folder mounted with an
  empty file over `root/ca.key`, CA passphrase from a compose secret file, healthcheck on `/health`.
- systemd: `ezmtls-crl-reload.path` (PathModified on the bundle) + `.service` (`nginx -t` then
  `systemctl reload nginx`), and `ezmtls-ca.service` for `serve` (passphrase via
  `LoadCredential=`/file, restart on failure).
- Failure list for what runs unattended: watcher sees a half-written bundle (writes are atomic renames, and
  `nginx -t` gates the reload); `nginx -t` fails (keep the running config, log, retry next change); bundle
  deleted (log, keep running); CA service down (nginx returns 502 for CA endpoints, the app is unaffected);
  CRL expires because the service is down (nginx fails closed: documented, `/health` alerts).
- End-to-end test (marker `docker`, skipped when Docker is unavailable): real nginx container on 127.0.0.1
  random ports with the generated config; good client reaches `/whoami` with its identity; revoked, other-CA
  and no-certificate clients refused; revocation applied after the watcher reloads; expired CRL refused.
  Becomes a repo skill once it runs.

## Development tools (approved 2026-11-30)
- Added: pyright 1.1.414 (`pyright[nodejs]`, strict), pytest-cov 7.1.0, prek 0.5.12 (git hooks:
  ruff, pyright). Claude Code `pyright-lsp` plugin (official marketplace) needs `pyright-langserver` on PATH.
- Considered: ty (Astral) is faster but still beta (0.0.96, 2026-11-03); revisit at 1.0.
- Later: a repo skill for the throwaway nginx + test-server check, once that check exists.

## Client helpers (built 2026-11-30)
Learned while building:
- **requests would load certifi's public CAs into our context** (114 CAs, measured) through its
  `cert_verify` step, trusting any public certificate for the name. `MTLSAdapter` disables that step; a test
  checks the context still holds only our CA and was seen failing without the guard.
- **PKCS#12 keys are never written in the clear:** the temp file holds the key re-encrypted under a random
  one-time password (tested by inspecting what `load_cert_chain` receives).
- httpx resolved to **0.29.0** (newer than the 0.28.1 the web search reported as latest stable); pinned as a
  dev dependency. aiohttp 3.14.5, requests 2.34.2, types-requests pinned likewise.
- `peer_identity_from_headers(ca=...)` needs the intermediate too (nginx forwards only the leaf): pass the
  CA's `intermediate/chain.pem`.
- On Windows a refused connection takes about 2 s to report (OS retries), visible in `connect` tests.


Decisions (user, 2026-11-30): requests adapter, tested httpx/aiohttp examples, PKCS#12 input and an
`ezmtls connect` command are all in. Tests may open listeners on 127.0.0.1 random ports only, closed at
the end of each test; manual checks stop their server by its own PID.

Design (module `ezmtls.tls`, stdlib `ssl` only at runtime):
- `client_context(cert, key=None, *, ca, key_passphrase=None) -> ssl.SSLContext`: `cert` is the combined file
  from `export` (key + chain) or a certificate with a separate `key`; a `.p12`/`.pfx` is accepted too. TLS 1.3
  minimum, hostname checking on. Works directly with httpx (`verify=`), aiohttp (`ssl=`) and asyncio.
- PKCS#12: stdlib `ssl` loads only PEM files, so the key is decrypted with cryptography and written to a
  private temp file (0600, deleted right after `load_cert_chain`, also on error). Documented.
- `server_context(cert, key, *, ca, crl=None)`: client certificate required; with `crl`, CRLs checked for the
  whole chain (`VERIFY_CRL_CHECK_CHAIN`), like nginx `ssl_crl`.
- `peer_identity(...)` returns `PeerIdentity(name, subject, serial, sans, not_after)`: from an `ssl.SSLObject`
  or `SSLSocket` (verified peer certificate) or from forwarded headers. Headers are trusted only when the
  immediate peer address is in a trusted-proxy list (default loopback); otherwise refused. Header names are
  fixed here and generated into the nginx config in the nginx phase.
- `MTLSAdapter(ssl_context)` for requests (`session.mount("https://", ...)`); requests is imported lazily, so
  it is not a dependency.
- CLI `ezmtls connect URL|HOST:PORT --cert --key --ca`: does the handshake, prints the server certificate
  seen, TLS version, cipher, and for HTTPS the response status and the start of the body. Non-zero exit code
  on handshake or verification failure, with the reason.
- Tests: in-memory handshakes reuse the public helpers (test helpers rewritten on top of them); loopback
  servers (127.0.0.1:0) for httpx, aiohttp, requests and `connect`; failures: wrong CA, revoked, expired,
  wrong passphrase for key or p12, missing key, headers from an untrusted peer refused, malformed headers.

## CA service (built 2026-11-30)
Learned while building:
- **uvicorn 0.55.0 has `ssl_context_factory`** (confirmed in the installed code) but **no ASGI TLS
  extension**: the app cannot see the client certificate. `runner._PeerAwareH11` (a subclass of uvicorn's
  h11 protocol, passed as `Config(http=...)`) copies the DER certificate into the per-connection state each
  request scope receives. Relies on uvicorn internals: re-check on every uvicorn upgrade (tests fail if it
  breaks).
- **uvicorn rewrites the client address from X-Forwarded-For by default** (`proxy_headers=True`): turned
  off, or the trusted-proxy check could be bypassed with that header (tested).
- **Python's ssl loads a CRL once:** `ReloadableServerContext` swaps in a fresh context from the
  server-name callback, which also runs without SNI (checked by experiment). New CRLs from the service, and
  from the CLI on the same host (file change), reach direct and admin listeners for new connections.
- **nginx also reads `ssl_crl` only at load:** the nginx phase must reload it after each CRL publish.
- **Starlette 1.10 deprecates its test client with httpx** (recommends `httpx2`); tests use real loopback
  servers instead (warnings fail the suite).
- **The CA object must stay on its thread:** SQLite connections belong to the opening thread; a lookup
  made on the event loop failed in tests and now goes through `CAService.call`.
- **Every request answered:** Starlette re-raises after its 500 and uvicorn then drops the connection;
  `CatchAllMiddleware` answers with a JSON 500 instead (test failed before the fix).
- **Supervision:** the runner re-raised the crashed CRL task's error on shutdown instead of exiting with
  code 1 (test failed before the fix).
- **Windows curl (Schannel) checks revocation online** and fails for certificates without a CRL URL:
  `--ssl-no-revoke`, or `init --crl-url`. The optional CRL Distribution Point (decided for this phase)
  was added: leaves name `<base>/crl.pem`, the intermediate `<base>/root-crl.pem` (new endpoint); openssl's
  `-crl_check_all` accepts them with our CRLs (tested). Stored in the CA folder's `settings.json`.
- **EST** (RFC 7030, confirmed by search: `/.well-known/est/cacerts`, `simpleenroll`, `simplereenroll`,
  base64 PKCS#10 requests; response encoding not confirmed) was the model for `/chain.pem`, `/enroll`,
  `/renew`, but the service speaks plain PEM, not EST. EST compatibility is listed under Later.
- Pending enrollment tokens are not on disk outside the inventory, so a rebuilt inventory loses them
  (fails closed: create new tokens).
- `uv sync` installs the `server` extra through the dev group (`ezmtls[server]`), so a fresh clone
  can run every test (checked in a fresh worktree).

Planned design (kept for reference):
Decisions (user, 2026-11-30):
- **Stack:** Starlette + uvicorn, as the optional extra `ezmtls[server]`.
- **Enrollment of new clients:** both one-time tokens (`ezmtls token create alice --profile client`;
  the client posts its CSR with the token once; tokens expire and are single-use) and admin issuance with the
  CLI.
- **Admin operations:** the CLI on the CA host, plus an admin API reachable only on loopback and requiring an
  admin client certificate. Never exposed through nginx.
- **CRL Distribution Point:** optional, off by default (`init --crl-url`); kept consistent once set.

Design:
- Public endpoints (via nginx): `GET /ca.crt`, `/chain.pem`, `/crl.pem`, `/crl-bundle.pem`, `/health`;
  `POST /enroll` (token + CSR); `POST /renew` (mTLS: current, unrevoked certificate; within N days of expiry;
  same names; new key via CSR); `GET|POST /whoami` (echoes the identity that reached the app: the test
  receiving endpoint).
- Admin listener: a second uvicorn server in the same process, bound to 127.0.0.1 and ::1 only (refuses other
  addresses at start), its own mTLS (`server_context` with CRL), admin identity
  `urn:ezmtls:admin:<name>` (issued by the CLI only), peer address re-checked on every request. Routes:
  issue, revoke, list, token create. Caveat: on a shared host any local user can reach the port; the admin
  certificate is the gate.
- One owner of CA state: a single service object; CA calls (sync, CPU-bound) run in a worker thread, one
  writer at a time; the intermediate key is unlocked at start from an env var or secret file; the root key is
  never on the service.
- Automatic CRL refresh: a supervised background task republishes well inside the CRL lifetime; a failure
  shows in `/health` (and ends the process if it cannot recover), never a silently dead task.
- Production behind nginx; direct mTLS mode for development (uvicorn `ssl_context_factory`, CRL checked).
- Raw TCP echo tool (`ezmtls echo`) for non-HTTP apps: sends the identity as a JSON line, then echoes
  lines.
- Failures to design for and test: slow or stalled clients (timeouts), oversized requests, malformed CSR or
  token, replayed or expired token, renewal outside the window or by a revoked certificate, concurrent renewals
  of one name, CRL refresh failure (disk full, key unreadable), port in use, SIGINT/SIGTERM with a deadline,
  inventory rebuilt at start, every request answered (500 on unexpected errors).
- Learn from EST (RFC 7030 `simpleenroll`/`simplereenroll`; from training knowledge, verify the spec) and
  ACME before fixing the endpoint shapes.

## Rename to ezmtls (built 2026-11-30)
The project, package, module, CLI and repository become `ezmtls` (said "easy mTLS"). Nothing is released, so
there are no compatibility shims or aliases: every old name goes.

Decisions (2026-11-30):
- Name: `ezmtls`. Checked 2026-11-30 (HTTP lookups): `pypi.org/pypi/<name>/json` returns 404 for `ezmtls`,
  `ez-mtls`, `ezmtl`, `easymtls`, `easy-mtls`; `github.com/WinuxNomacs/ezmtls` returns 404. A 404 does not
  guarantee PyPI accepts the name at first upload (PyPI can refuse names it considers confusable); the release
  phase finds out.
- Licence: MIT, `Copyright (c) 2026 Winux Nomacs`. `LICENSE` file plus `license = "MIT"` and
  `license-files = ["LICENSE"]` in `pyproject.toml` (PEP 639), and the licence classifier left out (PEP 639
  replaces it).
- Claude renames the GitHub repository with `gh repo rename ezmtls` after the branch is merged and pushed,
  then points `origin` at `git@github.com:WinuxNomacs/ezmtls.git`. GitHub redirects the old URL.
- Git history is kept as is (no rewrite); old commit messages keep the old name.

What changes (from a search of the tree, 2026-11-30: 41 files):
- Package: `src/icanhazmtls/` -> `src/ezmtls/` (`git mv`, history follows); `pyproject.toml` name, script
  entry point `ezmtls = "ezmtls.cli:main"`, dev group `ezmtls[server]`; `uv.lock` regenerated.
- Public API: `IcanhazError` -> `EzmtlsError` (base of every error); internal `_icanhaz_error` likewise.
- Environment variables: `ICANHAZMTLS_*` -> `EZMTLS_*` (HOME, ROOT/CA/KEY/EXPORT_PASSPHRASE, WATCH_INTERVAL,
  UID, GID).
- Certificate identities: `urn:icanhazmtls:client:` / `urn:icanhazmtls:admin:` -> `urn:ezmtls:client:` /
  `urn:ezmtls:admin:`. A CA made before the rename issues identities the new code does not recognise:
  any local test CA must be re-created (none is in the repo).
- Generated deployment: container paths `/etc/ezmtls`, `/var/lib/ezmtls`; files `ezmtls.conf`,
  `ezmtls-ca.service`, `ezmtls-nginx-reload.{service,path,timer}`; log lines `ezmtls: reloaded nginx`;
  scope key `ezmtls.peer_cert_der`; the docker test's compose project name.
- Docs and tooling: README (title, Why section, every example), `CLAUDE.md`, this file (the Done entries'
  paths too), both skills under `.claude/skills/`, tests.
- After the edit, a search for `icanhaz` (any case) finds only this section and history notes.

Steps:
1. Branch `phase-rename-ezmtls`. `git mv` the package, then one scripted replacement over tracked text files
   (`icanhazmtls` -> `ezmtls`, `ICANHAZMTLS` -> `EZMTLS`, `IcanhazError` -> `EzmtlsError`, `_icanhaz_error`
   -> `_ezmtls_error`) that asserts the expected counts before writing; then the search above, and a hand
   read of the README and the Why section (sentences, not only identifiers).
2. `LICENSE` and the licence metadata.
3. `uv lock`, `uv sync` (the old editable install is removed with it); check that `.venv` no longer has an
   `icanhazmtls` package or script.
4. Checks: `uv run pytest` on 3.14 and `uv run --isolated --python 3.12 pytest`, pyright, ruff, prek;
   `uv run pytest -m docker` (images, paths and units renamed); the check-ca-service skill;
   `uv build` and look inside the wheel and sdist (only `ezmtls/`, `LICENSE` included, metadata says MIT).
5. Commit, merge `--no-ff` into `main`, push (allowed until the first release).
6. `gh repo rename ezmtls`; `git remote set-url origin git@github.com:WinuxNomacs/ezmtls.git`;
   `git fetch` to confirm.
7. Local folder `d:\gitRepos\python\icanhazmtls` -> `...\ezmtls`: done by the user with VS Code closed (this
   session runs inside it). `.vscode/settings.json` uses `${workspaceFolder}`, so it needs no change. After
   the move: `uv sync --reinstall` (venv scripts hold absolute paths), reopen VS Code, check the interpreter
   and the pyright plugin. Claude's memory for this project lives under a folder named after the old path:
   copy it to the new project's memory folder and update its old names.

Failure points: a missed reference (caught by the search and the full suite, docker included); a stale
`icanhazmtls` editable install left in `.venv` shadowing nothing but confusing the editor (step 3 check);
the repo rename breaking the remote (GitHub redirects; step 6 updates it anyway).

## Release 0.1.0 (planned 2026-11-30)
The first public release: a CLI that explains itself, a short README for PyPI, a docs site for the rest,
workflows that publish the package and the site from a tag, and the repository made public.

Decisions (2026-11-30):
- Docs: a site on GitHub Pages built with **Zensical**; the README becomes a short pitch with an install line,
  one quick start and links into the site.
- The repository goes public before the tag (the user flips it after the release branch is merged).
- `dafuq.md` and `scratch.md` are removed from the repo (history keeps them).
- The "Accessibility is the Foundation of Adoption" paragraph is tightened: same idea, the fork line kept.

Vetting evidence (2026-11-30, PyPI and GitHub release pages, read by a fetch agent; web search for status):
- Zensical 0.1.4 (2026-11-27), MIT, Python >= 3.11, Rust core, by the Material for MkDocs team. 0.1.0
  (2026-11-05) started a three-month beta, "expected to work reliably in production"; releases 0.1.1-0.1.4
  came weekly. API reference through mkdocstrings-python is "preliminary" (backlinks missing; Zensical says
  the API reference system will be reworked). Checked 2026-11-30 (GitHub and PyPI pages): 6.3k stars, last
  commit 2026-11-27, commits mostly by two people (squidfunk, pawamoy); the five latest issues all had a
  maintainer reply the same or next day; no published security advisories; it pulls in click, jinja2,
  markdown, pathspec, pygments, pymdown-extensions, pyyaml, tomli and zensical-ui (pinned by Zensical).
- **No mkdocstrings (decided 2026-11-30):** mkdocstrings 1.0.8 requires `mkdocs>=1.6` (the unmaintained
  MkDocs rejected above), and mkdocstrings-python had a "maintenance mode" commit on 2026-06-19. The API
  reference is generated by a small script in the repo instead, like the CLI reference.
- Rejected: MkDocs 1.x (last release 1.6.1, 2024-08-30; 2.0 only pre-release and config-incompatible) and
  Material for MkDocs (maintenance mode, end of life 2027-05-05). Sphinx 9.2.0 + myst-parser 5.2.0 +
  furo 2025.12.19 was the mature alternative (more dependencies; Sphinx needs Python >= 3.13).
- pypa/gh-action-pypi-publish v1.14.3 (2026-10-20, commit `7245906fb61fa33a13554f9d5fb856fe61758086`),
  trusted publishing via OIDC, PEP 740 attestations by default. The other actions (checkout, setup-uv,
  upload-pages-artifact, deploy-pages) are vetted and pinned by commit in step 4.

Steps (branch `phase-release-0.1.0`, then `release/0.1.0`):
1. **Leftovers and housekeeping.** Token prefix `ihm_` (old name) becomes `ezm_` (`ca.py`, README, tests).
   `git rm dafuq.md scratch.md`. A `docs` dependency group with `zensical==0.1.4` only (kept out of
   `dev`, so the 3.12 check is unaffected; use `uv run --group docs`).
2. **CLI polish.** Help text for every option that has none (`init --root-days/--ca-days/--crl-days`,
   `crl --days/--root-days`, `export --format/--out`, `revoke --reason`, `connect --timeout/--max-body`,
   `serve --renew-window-days/--crl-days/--log-level`, `echo --listen/--idle-timeout`, `nginx --out/
   --subnet/--watch-interval/--no-compose/--no-systemd`, `token create --valid-hours`). Top-level help:
   commands listed in workflow order (CA, clients, service, deployment) with a short example epilog.
   `serve`'s hint quoted (`pip install "ezmtls[server]"`). `nginx --wheel` help and the README stop saying
   "until it is on PyPI" (without `--wheel` the Dockerfile already installs `ezmtls[server]==<version>`).
   Tests where behaviour changes (command order, the token prefix); help wording is read, not tested.
3. **Docs site** (`docs/`, `zensical.toml`): home (pitch), install, getting started (CA -> client -> nginx in
   ten minutes), guides moved from the README (CA, clients, CA service, enrollment, admin API, nginx/compose/
   systemd), security notes ("Things to know", trust model, what to protect), API reference
   and CLI reference, both generated by a small script in the repo (signatures and docstrings of the
   public API via `inspect`; the click commands' help), with a test that fails when a page is out of date;
   changelog. Strict build;
   then the rendered pages are looked at in a headless browser.
4. **Workflows** (only tag and manual triggers, as agreed):
   - `.github/workflows/release.yml`: on tag `v*`: build with `uv build`, fail unless the tag equals the
     package version, run the tests on Linux, then publish with trusted publishing from the `pypi`
     environment. Manual run (`workflow_dispatch`) publishes to TestPyPI only, from the `testpypi`
     environment: the rehearsal.
   - `.github/workflows/docs.yml`: on tag `v*` and by hand: Zensical build, deploy to GitHub Pages.
   - Least privilege: `contents: read` by default; `id-token: write` only on the publish job;
     `pages: write` + `id-token: write` only on the deploy job.
5. **README rewrite**: tightened fork paragraph, why, install (`pip install ezmtls`, `ezmtls[server]`), one
   quick start, link to the site, licence. Absolute links only (PyPI does not resolve relative ones).
6. **Release branch** `release/0.1.0`: version `0.1.0`, classifier `Development Status :: 3 - Alpha`,
   `[project.urls]` (Homepage, Documentation, Source, Changelog, Issues), `CHANGELOG.md`, `uv lock`. Checks:
   full suite on 3.14 and 3.12, ruff, pyright, `-m docker`, check-ca-service, `uv build` and a look inside the
   wheel and sdist (no notes files, no tests key material, README renders: `uvx twine check` or equivalent).
   Merge into `main`.

What the user does, and what happens after the release: replaced by "Release 1.0.0" (2026-12-03).

Status (2026-11-30): steps 1-6 built and merged into `main` (version 0.1.0). Checked: suite on 3.14
(230 passed) and 3.12 (228 passed), and on Linux in the pinned python container (235 passed, reference
pages identical); ruff, pyright; check-ca-service; `-m docker` (8 passed, after the service fix); strict
docs build and the pages looked at in headless Edge; the getting-started steps run against a scratch CA;
`uv build`, wheel and sdist contents (package, LICENSE, README only; uv_build adds `pyproject.toml.orig`
to the sdist), classifiers valid, `twine check --strict` passed. No upgrade rehearsal: nothing was
published before. Found and fixed on the way (own branches, merged): the service picked up CLI
revocations only hourly (`crl_watch_interval`, 5 s), and `connect` gave no hint when a server closed
silently after the handshake.

History scan (2026-11-30, `git log --all`): no tokens (GitHub, AWS, PyPI, Slack patterns: none). Eleven
unencrypted private keys in old commits: `cfssl/test_certs/*` (3, 2024-02-24), `go/test_certs/*` (4,
2024-02-17..19; root "CN=Bueller", valid until 2029-02-16), `ignore/ca/ca.key` and two leaf keys
(2024-02-11; CA "CN=fof_root_ca", expired 2024-12-23), `privkey.pem` (2023-12-24, certificate unknown).
Decided 2026-11-30: all of them were test keys, used only by tests in the old code and never for
anything else; they stay in history and may be disclosed when the repo goes public. No purge.

Failure points: PyPI refusing the name at first upload (the TestPyPI rehearsal finds most publisher problems,
not this one; a refusal means choosing a new name before tagging again); tag and version disagreeing
(checked in the workflow before publishing); the docs deploy failing (independent of publishing, re-run by
hand); Zensical's beta changing config between releases (pinned exactly); a relative link broken on PyPI.

## Code review before going public (planned 2026-11-30)
A complete review of the package before the repo goes public: dependencies, security, bugs, unattended
failure handling, errors that reach users, and code quality. Scope: `src/ezmtls/` (16 modules, about
4,600 lines; branch coverage 92% on 2026-11-30, lowest `probe.py` 81%, `runner.py` 86%, `deploy.py`
89%), the generated deployment files, the workflows, the scripts and the tests.

Decisions (2026-11-30):
- Readers: Claude reviews every area; for R2 and R3 also 2-3 fresh subagents per phase read the code
  without Claude's conclusions. Their findings count only once Claude confirms them.
- Report first, then decide: each phase only reports. The user picks what to fix (and in what order)
  before any change; fixes then follow as their own branches.
- Dependabot: alerts and security updates (PRs for vulnerable versions only, no routine version bumps).
  The user enables both in Settings > Code security (Claude's gh login lacks the admin scope).
  Dependabot PRs start no workflow (no pull-request triggers), so they cost no Actions minutes.

How every phase works:
- Findings go into a table in this section: id (R2-3), severity (critical / high / medium / low / note),
  where, what happens, how it was confirmed. A finding is confirmed by a failing test, a reproduction
  or a cited line, never by reading alone; unconfirmed suspicions are listed as such.
- The phase ends with its report (findings table merged into this file). Fixes the user picks are each a
  branch of its own with a test seen failing first.
- Checks before each merge: full suite on 3.14 and 3.12, ruff, pyright, and the skills (check-ca-service,
  `-m docker`) when the service or nginx-facing code changed.

R1 - dependencies and automated baseline:
- Dependabot alerts on GitHub (the user enables them; they are off on 2026-11-30) and a local audit of
  `uv.lock` (runtime and dev) against the OSV/PyPI advisory databases. Each runtime dependency's lower
  bound checked: no bound that allows a version with a known advisory (cryptography above all).
- The pinned container images in `deploy.py` (nginx, python) and the workflow actions checked for
  advisories and newer digests.
- A one-off ruff run with every rule enabled, triaged (findings, not a config change), and the coverage
  report's untested lines read as a map of unexercised behaviour.

R2 - security, by trust boundary (the attacker's view of each input):
- CA service public endpoints (`service/app.py`): enroll, renew, whoami, CRL/CA downloads, health; body
  limits, header trust (`X-SSL-Client-*` from proxies only), token handling (timing, single use, races),
  CSR validation (key types and sizes, signature, extensions the CA must ignore).
- Admin API: loopback binding and peer re-check, admin identity, input validation, `_PeerAwareH11` (the
  uvicorn internals it relies on).
- Certificate issuance (`ca.py`, `_x509.py`): EKUs, basic constraints, name constraints enforcement,
  serial numbers, validity, CRL contents, the root/intermediate key handling and encryption.
- Files (`_files.py`, CA folder): name validation and path traversal, permissions (POSIX and Windows),
  atomic writes, the `.gitignore`, temporary files (`.p12` loading), symlinks.
- Generated deployment (`deploy.py`): injection into nginx, compose and systemd files from every option,
  secrets in generated files, container privileges, published ports.
- Client side (`tls.py`, `probe.py`, `requests_adapter.py`): verification can't be silently weakened,
  hostname checks, TLS versions, what `connect` prints from an untrusted server.
- Also `security-review` and `code-review` (high) over the whole tree as a second reading.

R3 - correctness and unattended robustness:
- Bugs: logic, edge cases (empty and huge inputs, unusual names, clocks, IPv6, Windows paths), races.
- The service's failure list (disk full, CA folder unreadable, SQLite locked or damaged, CRL write
  failing, client vanishing mid-request, signals during work, restart): each one injected by a test,
  with the behaviour checked against CLAUDE.md's rules (supervised loops, deadlines, health shows it).
- CA ownership on one thread, SQLite across the CLI and the service at once, inventory rebuild.

R4 - errors that reach the user:
- Every way an exception can leave the CLI, the library API and the service: list the raise sites and
  the exceptions third-party code can raise (cryptography, sqlite3, OSError, click, uvicorn, ssl), and
  provoke each kind. Target: the CLI never shows a traceback for a user's mistake or the environment
  (missing file, wrong passphrase, port in use, permissions, corrupt files); messages say what failed
  and what to do; the service answers JSON errors without internals; the library raises `EzmtlsError`
  subclasses for expected failures.

R5 - code quality, tests and docs against behaviour:
- Public API consistency (names, argument order, keyword-only arguments, return types), dead code,
  duplicated logic, comments that no longer match, typing escapes (`cast`, `Any`, `type: ignore`).
- Tests: names as sentences, each test asserting behaviour, failure tests for every unattended path,
  flaky timing, leftover skips.
- Docs site, README and help texts checked against what the code does.

### R1 report (2026-11-30)

Checked:
- **Dependabot** (enabled by the user 2026-11-30): 0 alerts. GitHub's dependency graph reads `uv.lock` (40
  packages listed), so the 0 is meaningful.
- **`uv audit --locked`** (uv 0.12.3, OSV; experimental command) over everything: no known vulnerabilities
  in 47 packages (runtime, `server` extra, dev) and 11 in the docs group.
- **Runtime lower bounds** (`cryptography>=50.0.2`, `click>=8.5.1`, `starlette>=1.10.0`,
  `uvicorn>=0.55.0`) equal the locked versions, so no older vulnerable version can be installed.
- **Actions** (GitHub advisory database): no advisory affects the pinned versions. pypa/gh-action-pypi-publish
  GHSA-5xjx-3w67-w9x9 (critical, `<= 1.14.2`, Sigstore CA revocation) is fixed in the pinned 1.14.3.
- **Images:** both pinned digests still equal their tags' current digests (`nginx:1.30-alpine`,
  `python:3.14-slim`). Docker Scout needs a Docker login (not used); instead the images' OS packages were
  listed and checked against OSV, then each image's own package manager was asked what it would upgrade.
- **Ruff with every rule** (497 hits, no config change): triaged the categories that hide bugs (unused
  arguments, swallowed tracebacks, private access, complexity, blind excepts, naive datetimes, async
  pitfalls). Every hit is a framework signature (click callbacks, Starlette handlers, requests' adapter
  hook, an SNI callback, a signal handler), intentional, or style the project does not follow (exception
  message style, docstring mood, trailing commas). No bug found by it.
- **Coverage map** (untested behaviour, input to R3/R4): corrupt `settings.json` (`ca.py` 846-859), the
  inventory integrity-check failure (`_inventory.py` 134), handshake errors in `connect` (`probe.py`
  86-95, 129-132), the service's 500 mapping (`app.py` 109-110), the signal handler (`runner.py`
  223-236, exercised only by the check-ca-service skill), the `--wheel` copy in `nginx` (`cli.py` 805).

| Id | Severity | Where | What | Confirmed by |
|---|---|---|---|---|
| R1-1 | medium | `deploy.py` pinned images | Both images lack security fixes their own distros already ship. nginx (Alpine 3.24): libexpat 2.10.0-r0 -> 2.11.0-r0 (3 CVEs), zlib 1.3.2-r1 -> 1.4-r0 (1 CVE, network, user interaction), libxml2 -> 2.13.9-r5, zstd-libs -> 1.6.0-r1, apk-tools -> 3.0.11-r0. python (Debian 13): libzstd1 (DSA-6657-1) and passwd/login.defs (DSA-6661-1). The pins equal the current upstream tags: upstream has not rebuilt yet. nginx is the network-facing one. Options: generated images upgrade OS packages at build (`apk upgrade` / `apt-get upgrade`: patched, less reproducible; nginx would need a small Dockerfile instead of `image:`), or keep the pins and bump the digests when upstream rebuilds, with a documented re-check. | `apk version -l "<"` and `apt list --upgradable` in throwaway containers; OSV querybatch |
| R1-2 | low | `pyproject.toml` dependencies | The lower bounds are the newest releases, so installing ezmtls forces users onto the latest cryptography, click, starlette and uvicorn. Safe, but it can conflict with other packages in their environment. Lowering them needs the oldest versions without known advisories, tested (an isolated run with `--resolution lowest-direct`). | Read; the trade-off is the user's |
| R1-3 | note | `service/echo.py` `_watch_crl` | Suspicion, for R3: the watcher catches only `OSError` and `ssl.SSLError`; if `reload()` raises anything else the task may end silently and `echo` keeps the old CRL. | Read only (unconfirmed) |
| R1-4 | note | tooling | `uv audit` is experimental in uv 0.12.3, so Dependabot stays the second source. Docker Scout would add image CVE tracking but needs a Docker login. | - |

Decided 2026-11-30: R1-1 and R1-2 deferred (re-check the image digests and the lower bounds before the
release).

### R2 report (2026-11-30)

Readers: Claude, plus three fresh subagents (CA service; CA core, files and client side; deployment, CLI
and workflows), none told Claude's conclusions. R2-1 was found by Claude and by two readers on their
own. Every finding below was reproduced by Claude against throwaway CAs on 127.0.0.1, unless the last
column says "read". Versions: cryptography 50.0.2, uvicorn 0.55.0, starlette 1.10.0, OpenSSL 3.5.7.

| Id | Severity | Where | What happens | Confirmed by |
|---|---|---|---|---|
| R2-1 | high | `ca.py` `sign_csr` (417-419), `tls.py` `PeerIdentity.from_certificate` (257-260) | `sign_csr` copies every SAN type from the CSR and adds the client URN only when it is missing; the identity is the first ezmtls URN found. A CSR with `urn:ezmtls:admin:x, urn:ezmtls:client:<name>` signed by the operator (`ezmtls sign-csr`, or the admin API with `csr`) yields role admin: full admin API access (issued a certificate with its key, created tokens). `urn:ezmtls:client:alice` first impersonates alice. Email, DirectoryName, OtherName (Microsoft UPN) SANs are copied too. | Reproduced end to end against the real admin listener |
| R2-2 | high | `service/app.py` 78-85, 252-263; `tls.py` 284-321; `ca.py` `renew_with_csr`; `deploy.py` systemd unit | In proxy mode (the host install: plain HTTP on 127.0.0.1:8080, trusting loopback) any local process (or SSRF on the host) can skip nginx and send `X-SSL-Client-Verify: SUCCESS` with any certificate. The chain is never checked (no `ca=`) and `renew_with_csr` matches only the serial: a self-signed certificate carrying the victim's serial got a real certificate for the victim with the attacker's key (inside the renewal window). `/whoami`, and apps using `peer_identity_from_headers` with default trust, accept the same forgery. Compose is not affected (trusts only nginx's fixed IP). | Reproduced (201, victim's name, attacker's key) |
| R2-3 | high | `tls.py` `server_context` / `ReloadableServerContext` | TLS 1.3 session tickets (7200 s) survive `reload()`; a resumed session skips chain and CRL checks. A revoked client (or admin) with a ticket from before the revocation gets in for up to 2 hours: direct-mode public listener, admin listener, `echo`, and any library user's server. Reader verified `ctx.num_tickets = 0` closes it. | Reproduced: full handshake refused, resumed session 200 |
| R2-4 | medium | `requests_adapter.py` 33-44 | requests still hands `verify=<bundle>`, `REQUESTS_CA_BUNDLE`/`CURL_CA_BUNDLE` and `cert=` to urllib3, which loads them into the shared context: another CA (even public ones) becomes trusted for every later request, and `cert=` swaps the identity. Contradicts docs/security.md ("your CA only"). | Reproduced: server from another CA accepted, context grew from 1 to 2 CA certificates |
| R2-5 | medium | `ca.py` inventory rebuild (828-873) | The rebuild (automatic when the inventory is missing or unreadable) trusts files without signature checks: an older `crl.pem` restored by someone with write access to the CA folder un-revokes certificates, and the next CRL is signed with the real key without them; certificates are matched to the CA by issuer name only. | Reproduced: revoked certificate valid after rebuild |
| R2-6 | medium | `service/runner.py` 87-104 (uvicorn config) | No deadline for receiving a request head and no connection limit: half-sent requests hold sockets indefinitely (slowloris) on the public listener (direct mode, or local users in proxy mode) and the admin listener. | Reproduced: 30 of 30 held after 20 s |
| R2-7 | medium | `_x509.py` `load_csr`; `ca.py` `sign_csr`, `enroll`, `renew_with_csr` | Any CSR key is certified: RSA-1024, DSA-1024, secp192r1, secp256k1, Ed25519. Against the stated secure defaults. | Reproduced (sign_csr and enroll) |
| R2-8 | medium | `deploy.py` 398, `cli.py` `_address` | `--service-listen` is only checked when the CA service is fronted (and never in the library's `systemd_files`): a newline adds directives to `ezmtls-ca.service`, including `ExecStartPre=+...` (runs as root); without a newline, extra arguments such as `--trusted-proxy 0.0.0.0/0`. Needs an attacker-influenced option value (scripts passing outside input). | Reproduced |
| R2-9 | medium | `_x509.py` `key_to_pem` (69-79) | CA and leaf keys are PKCS#8 with PBKDF2-HMAC-SHA256 at 2048 iterations (cryptography's fixed `BestAvailableEncryption`); no passphrase strength is required. A copied `ca.key` is cheap to attack offline with a weak passphrase. | Reproduced (iteration count read from `intermediate/ca.key`) |
| R2-10 | low | `ca.py` names and folders | Names differing only in case (`bob`/`Bob`) share a folder on Windows and macOS: the second overwrites the first's key and certificate while the inventory keeps both (export would hand out the wrong key). A trailing dot maps to the same folder; Windows device names (`nul`) fail with an OS error. | Reproduced (case) |
| R2-11 | low | `_x509.py` `build_leaf` | A leaf can outlive its intermediate (days=100000 gave 2300 vs 2031). | Reproduced |
| R2-12 | low | `service/core.py` 77, 117, 124, 175-192 | `/health` watches only the intermediate CRL; an expiring root CRL (renewable only with the root key) breaks every CRL-checking server while `/health` says ok. | Read |
| R2-13 | low | `service/core.py` 133, 185 | Unauthenticated `/health` returns raw exception text (OS errors with absolute CA paths). | Read |
| R2-14 | low | `deploy.py` 381-426 | `%` is not escaped in systemd units: systemd expands specifiers (`%h`, `%u`) in the CA path and `--executable`. | Reproduced |
| R2-15 | low | `deploy.py` 322-323 | With the root key offline (as recommended), the compose overmount makes Docker create an empty `root/ca.key` in the host CA folder. | Read (reader reproduced with Docker) |
| R2-16 | low | `deploy.py` 156-158 | The CRL watcher records a change as handled even when `nginx -s reload` fails (never retried); the watcher is unsupervised, so if it dies revocations stop applying unnoticed. | Read |
| R2-17 | low | `deploy.py` templates, `cli.py` 782 | Hardening: nginx container runs as root without `cap_drop`/`no-new-privileges`/`read_only`; ca-service lacks `no-new-privileges`/`cap_drop`; the systemd unit lacks most sandboxing options and `UMask=0077`; default `--executable` is the developer's (user-writable) venv binary, run as the service user holding the CA key. | Read |
| R2-18 | low | `.github/workflows/` | Any `v*` tag on any commit publishes (only the version is checked); a manual Docs run from any branch deploys Pages; the environments do not exist yet (no protection); setup-uv installs the latest uv; the build backend is a range. | Read (`gh api` environments: none) |
| R2-19 | note | `ca.py` `enroll` 525-532 | The token is used up before the name and constraints checks: a failed enrollment burns it. | Read (reader reproduced) |
| R2-20 | note | `service/app.py` 242-250 | Unauthenticated `/enroll` parses the CSR and verifies its signature on the single CA thread before checking the token: a flood delays renewals and admin work (cost not measured). | Read |
| R2-21 | note | `cli.py` 498-503, `probe.py` | `connect` prints server bytes raw (terminal escape sequences pass; the server must hold a CA certificate) and has no overall deadline (each read gets the full timeout). | Read |
| R2-22 | note | `ca.py` `_write_root_crl` | The root CRL can never list anything: there is no way to revoke the intermediate. | Read |
| R2-23 | note | various | Smaller points: nginx passes the client's `X-Forwarded-For` chain; `https://` upstreams are not verified (`proxy_ssl_verify`); only the two `X-SSL-*` headers are overwritten (docs should say apps must not read other names); `export` without `--encrypt` writes a stored-encrypted key in the clear without a warning; `--ca-passphrase-file` permissions are not checked; `nginx --wheel` overwrites an existing wheel without `--force`; the Dockerfile installs without hashes; the compose CA service holds every leaf key (document); `server_context(crl=None)` (the default) checks no revocation; passphrases are not Unicode-normalised; POSIX folders and the inventory follow the umask. | Read |
| R2-24 | note | `service/app.py` 319, 376-383 | Admin API answers an invalid `profile` or huge `days`/`valid_hours` with 500 (R4). | Read |
| R2-25 | note | generated nginx | Revoked clients resuming TLS sessions in nginx: probably closed (no session cache by default; ticket keys renewed on each reload, which the watcher triggers). | Unconfirmed |

Fixed (2026-11-30, the user chose: the three highs, then the mediums; each its own branch, test seen
failing first, merged into `main`):
- R2-3: `server_context` turns session tickets off (`num_tickets = 0`, `OP_NO_TICKET`).
- R2-1: `sign_csr` takes only DNS names and IPs from a CSR (anything else refused); the client identity
  always comes first; `PeerIdentity` refuses certificates with two ezmtls identities.
- R2-2: forwarded certificates must chain to this CA; `renew_with_csr` takes the presented certificate's
  fingerprint (new required keyword); proxy secrets (user's choice): `ezmtls nginx` generates one for the
  app and one for the CA service, sent by nginx in `X-Ezmtls-Proxy-Secret` from include files;
  `serve --proxy-secret-file`, `peer_identity_from_headers(proxy_secret=...)`.
- R2-7: CSR keys limited to EC P-256/384/521, RSA >= 2048, Ed25519/Ed448.
- R2-8: `service_listen` must be an IP address and port everywhere it is used.
- R2-4: `MTLSAdapter` keeps requests' `verify`/`cert`/`REQUESTS_CA_BUNDLE` out of the context (`cert=`
  raises).
- R2-6: request-head deadline (`head_timeout`, 10 s, also after each response) and 256 connections max.
- R2-5: rebuild trusts only certificates and CRLs the intermediate signed, merges every CRL copy, keeps the
  highest CRL number; the security notes state what remains undetectable.
- R2-9 (user's choice: both): CA keys as PKCS#12 with PBKDF2-HMAC-SHA256 at 600,000 rounds (OWASP Password
  Storage Cheat Sheet, looked up 2026-11-30) and AES-256; root/CA passphrases of at least 16 characters.
  Measured: init 0.27 s, unlock 0.06 s.

Still open: the lows (R2-10 to R2-18) and notes (R2-19 to R2-25), for the user to pick after R3/R4. For
R5: one full-suite run on 3.14 failed one test (name lost) during the R2-7 work and passed on five reruns:
a flaky test to find.

Checked and sound (summary of all four readings): trusted-proxy address from the real socket peer,
IPv4-mapped peers fail closed, `SUCCESS` matched exactly; admin listener loopback-only at bind and per
request, `CERT_REQUIRED` with CRL; strict roles enforced by OpenSSL (`unsuitable certificate purpose`);
CSR proof of possession, CSR extensions ignored, `enroll`/`renew_with_csr` take names from the token or
inventory; tokens 256-bit, SHA-256 stored, taken atomically (`BEGIN IMMEDIATE`); renewal policy enforced;
body size and time limits, 16 KiB headers; generic 5xx bodies; `_PeerAwareH11` per-connection state;
certificate profiles (basic constraints, path lengths, key usage, one EKU, SKI/AKI, name constraints on
every issuance path); 159-bit random serials; all SQL parameterised; atomic 0600 key writes, `.gitignore`,
no path traversal in names; client contexts trust only the CA, check hostnames, TLS 1.3; PKCS#12 keys
never on disk in the clear; nginx requires and verifies client certificates, checks both CRLs, overwrites
the identity headers (tested with the pinned image), never exposes the admin API; compose quoting and
mounts; passphrases never on command lines or printed; workflow permissions minimal, no injection through
`github` context, action SHAs match their tags.

### R3 report (2026-11-30)

Readers: Claude, plus three fresh subagents (service robustness; CA core and storage; client side and
CLI). Findings reported by more than one reader are merged. "Reproduced" means Claude reproduced it
against throwaway CAs on 127.0.0.1 (Windows 11, Python 3.14, uvicorn 0.55.0); "read" means Claude
checked the cited code and the reader reproduced it. Severity is Claude's (some readers' differ).

| Id | Severity | Where | What happens | Confirmed by |
|---|---|---|---|---|
| R3-1 | high | `_inventory.py` `_Transaction.__exit__` | A failed COMMIT (database locked past the busy timeout by a backup, a DB browser or another process; disk full) leaves the connection inside its write transaction: every later write fails ("cannot start a transaction within a transaction") and the held lock blocks other processes, until restart; `/health` stays ok. | Reproduced |
| R3-2 | high | `_inventory.py` `Inventory.open` | `sqlite3.OperationalError` (locked, read-only) is a `DatabaseError`, so a busy or read-only inventory is treated as corrupt: moved aside and rebuilt (tokens lost). On Windows the move fails with a raw `PermissionError`; on POSIX a live inventory would be moved away under a running service (two inventories). | Reproduced (read-only file moved aside) |
| R3-3 | high | `ca.py` rebuild (326-336, 878) | One unreadable file in `issued/` makes the rebuild raise a raw `ValueError` halfway, after some rows were committed, and the CA is not closed. The next open finds a readable inventory and never rebuilds: the remaining certificates and their revocations are gone, so the next CRL un-revokes them. | Reproduced |
| R3-4 | high | `ca.py` 326, `_inventory.py` 113-126 | A zero-byte (or schema-less) inventory passes the integrity check and is accepted as an empty CA: every certificate and revocation forgotten, CRL numbering restarts at 1. | Reproduced |
| R3-5 | high | `ca.py` `_require_new`/`_store`, `crl()` (756-764) | Nothing serialises CA operations across processes (CLI and service, two CLIs, two services): two `issue client <same name>` at once both succeed (5 of 5 attempts), and could interleave key and certificate files; a CRL published by one instance can overwrite a newer one without a revocation (the service's own write then hides it from its watcher). | Reproduced (issue); read (CRL race, reader forced the interleaving) |
| R3-6 | high | `ca.py` `revoke` (731-736), `_files.py` 27, `service/core.py` | A revocation is committed to the inventory, then the CRL write fails (on Windows any reader of the file makes the replace fail: 20 of 40 revokes failed under concurrent downloads; disk full): the certificate stays valid in the CRL until the CRL is due by age (up to 10 days), nothing retries, `/health` stays ok, and `crl-bundle.pem`/`public/` can be left older than `crl.pem`. | Reproduced (revoked in inventory, not in CRL) |
| R3-7 | high | `service/core.py` health | The root CRL's expiry is ignored (R2-12, now reproduced): once it passes, every CRL-checking handshake fails while `/health` says ok. | Reproduced |
| R3-8 | medium | `ca.py` `revoke` 732, admin API | Any `ReasonFlags` member is accepted; `remove_from_crl` publishes an entry OpenSSL treats as not revoked: the inventory says revoked, the client is still accepted. The admin API passes any reason string. | Reproduced |
| R3-9 | medium | `ca.py` `_NAME` | On Windows `web.` shares `web`'s folder (trailing dots are stripped): issuing it overwrites web's certificate and key while the inventory keeps the old serial; `web..` and `nul` fail with raw OS errors. With R2-10 (case). | Reproduced |
| R3-10 | medium | `service/core.py` 79-80, 109, 119, 172 | A damaged or missing intermediate `crl.pem` is fatal at start (raw `ValueError`/`FileNotFoundError`) and stops a running service; deleted mid-run, every CA request fails with 500 and nothing republishes while `/health` says ok. The service holds the key and could republish. | Reproduced |
| R3-11 | medium | `service/core.py` 174 | A temporary `sqlite3.OperationalError` (locked, disk full) in the CRL loop escapes and stops the service (exit 1), while a disk-full file write is retried. | Read |
| R3-12 | medium | `service/core.py` 144-152, `runner.py` 193 | A listener whose reload fails keeps its old context (revoked clients accepted until the old CRL expires) and only logs it; listeners reload only on CRL changes, so a CLI renewal of the listener's own certificate is not picked up (can serve an expired certificate). | Read |
| R3-13 | medium | `service/core.py` 87-105, `runner.py` 168-173 | No deadline on CA calls (a hung call stalls every request and the CRL loop; health ok), and the forced stop does not force: it still waits for open connections and joins the CA thread (stop took 11.5 s with force requested at 0.5 s). | Read (reader measured) |
| R3-14 | medium | `service/echo.py` `_watch_crl` | The watcher catches only `OSError`/`ssl.SSLError`: any other error ends the task silently while `echo` keeps serving a CRL that never reloads (R1-3). | Reproduced |
| R3-15 | medium | `probe.py` `_read_until_closed` | `connect` crashes with a `TimeoutError` traceback when a read times out: a server silent after the handshake, and a server that sent a complete response but keeps the connection open (the response is lost). | Reproduced |
| R3-16 | medium | `tls.py` 90/115, `cli.py` echo/serve, `probe.py` 146-151, `ca.py` 160 | Tracebacks instead of messages: a garbage `--ca` file (`ssl.SSLError`); `echo` port in use / port 70000 (`OSError`, `OverflowError`; the "echo server on ..." line is printed before binding); `serve --admin-listen localhost:0` / `--listen ...:70000` (`ValueError`, `OverflowError`; `--listen` is checked only after the passphrase prompt); a non-ASCII path in `connect` (`UnicodeEncodeError`); a damaged `ca.crt` (`ValueError`); a damaged CA key reads as "wrong passphrase". | Reproduced |
| R3-17 | medium | `ca.py` `enroll` 540-558, `create_token` | A failed enrollment burns its one-time token (R2-19): a disk-full write gave 500 then 401 on retry; `create_token(days=10**9)` is accepted and every enrollment with it fails. | Read (reader reproduced) |
| R3-18 | low | `cli.py` connect/export | `EZMTLS_KEY_PASSPHRASE` set (for new keys) breaks `connect` and `export` with unencrypted keys ("not encrypted but a passphrase was given"). | Reproduced |
| R3-19 | low | `service/echo.py` 37, `runner.py` | `echo` and `serve --tls-cert/--admin-cert` cannot use an encrypted server key; the message suggests a passphrase that cannot be given. | Reproduced |
| R3-20 | low | `_x509.py`, `ca.py`, admin API | Out-of-range numbers raise raw errors (`days=10**9` OverflowError; `valid_hours=inf`/`1e308`; admin API answers 500 for those, a bogus `profile` and a 50000-deep JSON body); `days=0` is silently replaced by a default in `renew`/`create_token`; `init` with a long name or `*.`/IDN/empty DNS constraint gives a raw `ValueError` (an empty constraint is accepted and means "everything" to OpenSSL). | Reproduced (most) |
| R3-21 | low | `probe.py` 40-62, 159-161, `cli.py` nginx | `connect` target parsing: `https://h:0/` becomes port 443, `h:443/path` drops the path, unbracketed IPv6 gives no hint; oversized headers reported as "not HTTP"; `nginx --wheel` silently ignored without the CA service block (and the copy skips the overwrite check). | Reproduced |
| R3-22 | low | `ca.py` `_store` 658-679 | A failure between writing files and recording the row during a renew leaves a deployed certificate the inventory does not know (cannot be revoked); `open()` does not reconcile. | Read (reader simulated) |
| R3-23 | low | `ca.py` 736, `service/core.py` 107-114 | Revoking republishes with the default 30 days, not the service's `crl_days`; `/health` then shows a stale next update. | Read |
| R3-24 | low | `service/runner.py` 182-188 | A failed start (e.g. wrong passphrase) leaks the bound sockets and the CA thread (matters in-process and in tests). | Read |
| R3-25 | low | `service/echo.py` 85-93 | `drain()` has no deadline: a client that never reads holds the handler forever. | Read |
| R3-26 | low | `service/app.py` 156-163 | A client leaving mid-body is logged as an unexpected error with a traceback (`ClientDisconnect`). | Read |
| R3-27 | low | `service/app.py` 208, 350-382 | Responses read certificate and key files on the event loop, outside the CA thread: a concurrent renew can return files of another serial than the JSON says; on Windows a concurrent replace can turn a successful issuance into a 500. | Read |
| R3-28 | low | `ca.py` | Other raw errors: `renew_with_csr` with `cert.pem` missing, `crl()` with `root/crl.pem` missing (`FileNotFoundError`), `IssuedCertificate.expired(naive datetime)` (`TypeError`). | Read |
| R3-29 | note | various | Behaviour to decide: duplicate SANs kept (`a.example`/`A.EXAMPLE`); unusual DNS names accepted (trailing dot, `*`, `a..b`, 300-character labels); a `urn:` server SAN changes type on renew; scoped IPv6 loses its scope; `sign_csr(replace=True)` on an admin name downgrades it; `ca_days > root_days` accepted; `crl_base_url` from `settings.json` not re-validated; no directory fsync after rename (POSIX durability); `settings.json` that does not read is fatal at start (right: it holds the CRL URL); Windows console close gives about 5 s, less than the 10 s graceful stop; `timeout_graceful_shutdown=int(...)` truncates; chunked bodies printed raw by `connect`; a garbage `.p12` prompts for a passphrase first; `peer_identity_from_headers` refuses `::ffff:127.0.0.1` (fails closed; matters for dual-stack apps). | Read |
| R3-30 | note | tests | The flaky failure seen once during R2 did not recur in eleven full runs (2026-11-30); left for R5. | Eleven runs |

Fixed (2026-11-30, the user chose: the highs, then the mediums; each with tests seen failing first,
merged into `main`):
- R3-1, R3-2: a failed COMMIT rolls back; only SQLite corruption codes (or a failed integrity check) set
  the inventory aside; locked, read-only and disk-full are clear errors (`BUSY_TIMEOUT`).
- R3-3, R3-4: the inventory carries a completion mark (init, end of a rebuild); a missing mark triggers a
  rebuild, which is one transaction and skips unreadable files; `crl()` keeps every entry of the genuine
  CRLs already published, so a lost row never un-revokes.
- R3-5: `ezmtls._lock`: an OS file lock on `.ezmtls.lock`, reentrant per CA object, 30 s deadline, around
  every changing operation; `ca.locked()`. Verified on Linux (fcntl) in the pinned container.
- R3-6: `atomic_write` and the service's downloads retry a Windows `PermissionError` for up to 1 s;
  `revoke` reports a recorded-but-unpublished revocation; the service republishes whenever the published
  CRL lacks recorded revocations.
- R3-7: `/health` degraded within 30 days of the root CRL's expiry (hint: `ezmtls crl --with-root`),
  failing within a day.
- R3-8, R3-9 (+ R2-10): only the documented revocation reasons; names ending in '.', Windows device names
  and names differing only in case are refused.
- R3-10, R3-11: a missing or damaged CRL is republished (start and mid-run); temporary SQLite errors in
  the CRL loop are retried and shown in `/health`.
- R3-12: listeners reload when their certificate files change; reload failures show in `/health`.
- R3-13: CA calls wait at most `ca_call_timeout` (60 s) then 503 (`CABusyError`); a forced stop cancels
  requests, waits for the CA thread at most `stop_timeout` (10 s), and `serve` then exits at once.
- R3-14 (+ R3-25): echo's watcher logs and retries unexpected errors; its writes share the idle timeout.
- R3-15, R3-16: connect handles read timeouts and non-ASCII paths; unusable `--ca`/CRL files, bad listen
  addresses, ports in use and damaged CA files give one-line errors.
- R3-17: a failed enrollment gives its token back; tokens that could never enroll are refused.
- Found on the way: the forced stop also cancelled the abandoned CA's queued close (an intermittent
  ResourceWarning in later tests); fixed.

Still open: the lows R3-18 to R3-24, R3-26 to R3-28 and notes R3-29/R3-30, with the R2 lows, for the user
to pick after R4.

Checked and sound (summary): every service CA call runs on the one executor; `/health` does no CA work; the
CRL loop is supervised; port-in-use is a clear error for `serve`; signal handlers are main-thread only and
restored; the head deadline and body limits; `CatchAllMiddleware`; CRL due maths and thresholds; monotonic
scheduling; `ReloadableServerContext` keeps the previous context on failure; the watcher skips the
service's own writes; atomic writes clean up temp files; corrupt inventory and newer schema handled
(except R3-2/R3-4); name regex and `.`/`..`; IDNs refused cleanly; revoking twice is idempotent; the
`current` flag; CRL numbering in one process; token single use; `settings.json` errors; `export` errors;
`write_deployment` refuses before writing; target parsing for bracketed IPv6, defaults and query strings;
timeouts on connect and handshake; silent-close and early-close handling; PKCS#12 temp file removed on
every path; encrypted PEM keys via env, prompt and wrong passphrase; the requests adapter; `peer_identity`
on sockets and SSL objects; CLI home handling and paths with spaces and non-ASCII characters; parallel
issues with different names.

### R4 report (2026-11-30)

Method: a fault survey by Claude (no subagents, as agreed for R4). Every CLI command was run against
broken inputs and environments (missing, damaged or unwritable files, wrong passphrases, invalid names,
SANs, numbers and targets) with click's test runner; the public library API was called with bad values;
the CA service was sent bad requests on both listeners, checking status, JSON shape and leaks.

| Id | Severity | Where | What happens | Confirmed by |
|---|---|---|---|---|
| R4-1 | medium | `service/app.py` `_STATUS`, `_lock.py`, `_inventory.py` | Server-side failures are answered as the client's fault: every plain `EzmtlsError` maps to 400, including the CA lock timing out, a locked or read-only inventory and a full disk. Should be 503 (with `Retry-After`) or 500. | Read |
| R4-2 | medium | `cli.py` `_Group` | The CLI turns only `EzmtlsError` into a message: file-system errors become tracebacks. `export --out` to a path that cannot be created (`FileNotFoundError`), `crl` with `root/crl.pem` missing (`FileNotFoundError`) or damaged (`ValueError`). | Reproduced |
| R4-3 | medium | `_x509.py` `_builder`/`build_crl`, `ca.py`, admin API | Lifetimes past year 9999 raise `OverflowError`: `issue --days 999999999` (CLI traceback), library `issue_*`, `crl` and `init(root_days=...)`; the admin API answers 500 for a huge `days` on issue and renew. Only tokens are checked (R3-17). | Reproduced |
| R4-4 | medium | `ca.py` `issue_server`/`issue_client` | A plain string for `sans` (`issue_server("x", "a.example")`) is accepted and iterated character by character, so each character is tried as a SAN. | Reproduced |
| R4-5 | low | `ca.py` `sign_csr`/`create_token`, admin API | A profile string that is neither `server` nor `client` raises a raw `ValueError` from the library (the signature accepts `Profile \| str`); the admin API answers 500 for it on issue and on tokens. | Reproduced |
| R4-6 | low | `ca.py` `init` | A wildcard or IDN `permitted_dns` and a CA name over about 48 characters raise raw `ValueError` (CLI tracebacks); an empty name is accepted (CN " Root CA"). | Reproduced |
| R4-7 | low | `tls.py` | A missing certificate file raises `FileNotFoundError` from `client_context`/`server_context`; `peer_identity_from_headers(ca=...)` with a missing or non-certificate file raises `FileNotFoundError`/`ValueError`. | Reproduced |
| R4-8 | low | `probe.py` `parse_target` | A malformed IPv6 URL (`https://[::1/`) raises `ValueError` (CLI traceback). | Reproduced |
| R4-9 | low | `service/app.py` `/enroll`, `ca.py` `enroll` | The CSR is parsed before the token is checked: a wrong token with a bad CSR gets 400 about the CSR instead of 401 (and unauthenticated work on the CA thread, R2-20). | Reproduced |
| R4-10 | low | `_x509.py` `load_csr`, `parse_san` | Messages carry cryptography's internals: "Unable to load PEM file. See https://cryptography.io/en/latest/faq/...", "DNSName values should be passed as an A-label string...", in the CLI and in service responses. | Reproduced |
| R4-11 | low | `ca.py` `export` | With `key.pem` missing, `export` says the certificate "was issued from a CSR". | Reproduced |
| R4-12 | note | `ca.py` | `IssuedCertificate.expired(naive datetime)` raises `TypeError`; fractional `days` (1.5) are accepted. | Reproduced |

Carried over (same theme, already listed): R3-18 (`EZMTLS_KEY_PASSPHRASE` breaks commands with
unencrypted keys), R3-21 (connect target parsing), R3-26 (a client leaving mid-body logged as an
unexpected error), R3-28 (raw `FileNotFoundError`s; partly R4-2), R2-24 (admin API 500s; R4-3/R4-5).

Checked and sound: a missing, file or empty CA home; a damaged `settings.json`; wrong and missing
passphrases ("Aborted!" on EOF); invalid, existing and unknown names; bad SANs (URL, empty, IDN); revoke
serial forms; token checks; `init` into an existing CA, bad CRL URL, bad permitted IP; connect with
http://, no port, a key that does not match, a certificate without a key; nginx option errors; service
404/405 as JSON, authentication errors, body size and JSON errors, generic 5xx bodies; no file paths or
exception types in any service response.

R4 fixed (2026-11-30, the user chose: the mediums and the lows; each with tests seen failing first, merged
into `main`): R4-1 (`CABusyError` 503 for the lock and a locked inventory, new `CAStorageError` 500 for
storage), R4-5 (`parse_profile`), R4-9 (token checked before the CSR), R3-26 (client leaving mid-body at
debug level); R4-2, R3-28 (the CLI names the file in any `OSError`; missing or damaged CRLs say how to
republish), R4-7 (TLS helpers name missing files), R4-11 (export's message); R4-3 (lifetimes checked
against year 9999 where certificates and CRLs are built), R4-4 (a string `sans` refused), R4-6 (`init`
checks its name and permitted DNS names first); R4-8, R3-21 (connect target hints, header limit message,
`nginx --wheel` checks); R4-10 (no crypto-library internals in messages); R3-18 (`EZMTLS_KEY_PASSPHRASE`
and unencrypted keys). Found on the way: the forced stop's queued close was cancelled by the asyncio
timeout, leaking the abandoned CA's connection (an intermittent failure in a later test, which slipped into
`main` once because a commit was chained after a failing run); fixed with a test.

### R5 report (2026-11-30)

Method: Claude alone (as agreed for R5): typing escapes, the coverage map, the public API (from the
generated reference), test names, skips and sleeps, and the docs, README, help texts, docstrings and
CLAUDE.md against the code.

| Id | Severity | Where | What | Confirmed by |
|---|---|---|---|---|
| R5-1 | low | `CHANGELOG.md` | The 0.1.0 entry is dated 2026-11-30 though nothing is released, and lists none of what the review added (proxy secrets, the CA folder lock, `/health` fields, `CABusyError`/`CAStorageError`, the CSR key policy, PKCS#12 CA keys with 600,000 rounds, no session tickets, the 16-character passphrase minimum). | Read |
| R5-2 | low | `ca.py` `_build_leaf` | `def _build_leaf(self, *args: Any)` hides `_x509.build_leaf`'s signature: pyright checks none of its four call sites. | Read |
| R5-3 | low | `ca.py` `locked()` | The public method returns `CALock`, a type from the private `_lock` module. | Read |
| R5-4 | low | `tls.py`, `probe.py`, `errors.py` | `PeerNotVerifiedError`, `UntrustedProxyError` (tls) and `ProbeError` (probe) are not in `ezmtls.errors`, whose docstring says all errors derive from `EzmtlsError` there; callers must know three modules. | Read |
| R5-5 | low | `tls.py` `PeerIdentity.role` | Typed `str \| None` though only `"client"`, `"admin"` or `None` occur (a `Literal` would let type checkers help). | Read |
| R5-6 | low | docs, help, docstrings | The clients guide does not say the requests adapter ignores `verify=`/`REQUESTS_CA_BUNDLE` and refuses `cert=`; the service guide's "every request is answered" list predates the 503s; `connect --help` says the key passphrase "is read from EZMTLS_KEY_PASSPHRASE" (now: for keys that need one); the `ca.py` layout docstring misses `.ezmtls.lock`, `settings.json`, `intermediate/chain.pem` and `public/`; CLAUDE.md's structure misses `_lock.py`, `service/_net.py` and the rule that changing operations go through the CA lock. | Read |
| R5-7 | note | tests | `test_renewal_over_direct_tls` is not a sentence; the other 285 test names are. Fixed sleeps are few (8) and used only to let something happen or not happen. Skips: 5 on Windows (POSIX permissions; openssl cross-checks without openssl), +2 on 3.12 (the docs generator needs 3.14), all with reasons. | Read |
| R5-8 | note | coverage (93% branches) | No dead code found. User-visible behaviour without a test: connect's "TLS handshake failed" / "connection lost during the handshake" messages, binding an IPv6 listener; the signal handler is exercised only by the check-ca-service skill. | Coverage report |
| R5-9 | note | tests | R3-30 (the flaky test): two causes of intermittent failures were found and fixed during R3/R4 (leaked SQLite connections after an abandoned CA operation); not seen in over ten full runs since. Closed. | Runs |
| R5-10 | note | process | The R2 plan also named `security-review` and `code-review` passes over the tree; three independent subagent readers were used instead. A `code-review` pass on the final tree before the release is still possible. | - |

Typing escapes reviewed and justified: click's loosely typed choices (`cast` in `cli.py`), uvicorn's
`connection_made` override, Starlette's untyped scope and exception handler, the `Any` for cryptography's
key-type union in the CRL signature check (commented), `MTLSAdapter`'s pass-through `**kwargs`.

Status (2026-12-01): fixed on branch `review-r5-fixes`, at the user's choice: all of R5 (R5-7's test
name too) and R2-13, R2-17, R2-18.
- R5-2..5: `_build_leaf` spells out its parameters; `locked()` returns `AbstractContextManager[None]`;
  `PeerNotVerifiedError`, `UntrustedProxyError`, `ProbeError` moved to `ezmtls.errors`; `PeerRole`
  Literal. R5-1/6: CHANGELOG 0.1.0 "not yet released" with the review's additions; the docs gaps closed.
- R2-13: `/health` names only the error type (`OSError (details in the service log)`); tests check that
  file names stay out.
- R2-17: both compose containers `no-new-privileges`, `cap_drop: ALL`, read-only root (nginx keeps
  CHOWN, DAC_READ_SEARCH, NET_BIND_SERVICE, SETGID, SETUID); the systemd unit sandboxed with `UMask=0077`
  (`systemd-analyze security` 1.4 "OK"); `--executable` defaults to `/usr/local/bin/ezmtls` and warns when
  users other than root can change it. Checked with `-m docker` (8 passed) and the new check-systemd-unit
  skill (real systemd 257 in a container: health, enrollment, a 0700 folder, clean stop). The nginx
  capabilities were also checked on a Docker volume with real ownership (key 0600, uid 1000): `nginx -t`
  passes with them and fails without DAC_READ_SEARCH (Docker Desktop's shared folders, used by the docker
  tests, do not keep host ownership).
- R2-18: a tag publishes only if it names a commit on `main`; Pages deploys only from `main` or a `v*` tag;
  uv pinned to 0.12.3 with setup-uv's bundled checksum; `uv_build==0.12.3`. actionlint 1.7.12 clean. The
  environment protection rules are the user's GitHub steps (listed under "Release 0.1.0").

Lows fixed before 1.0 (2026-12-01, the user's choice of all three groups; each with a test failing on
the old code):
- CA correctness: R2-11 (leaves capped to the intermediate's expiry), R3-20 (`days=0` refused in
  renew/create_token), R3-22 (`open()` records current certificates the inventory lacks), R3-23
  (revocation keeps the published CRL's lifetime), R4-12 (whole days; `expired()` needs an aware
  datetime). Tests: `tests/test_ca_edges.py`.
- Deployment: R2-14 (`%%` in systemd units), R2-15 (root key hidden only when present), R2-16 (watcher
  retries failed reloads, restarts itself, heartbeat and nginx healthcheck), R2-23 (X-Forwarded-For is
  the client address, `https://` upstreams verified against the CA, export warns about a cleartext
  copy of an encrypted key, passphrase file permission warning, CA folder 0700; the rest documented).
  Tests: `tests/test_deploy_edges.py`.
- CA service: R3-19 (TLS certificate keys may be encrypted: `ServiceRunner(tls_key_passphrase=)`,
  `serve` prompts), R3-24 (a failed start releases ports and the CA thread), R3-27 (answers carry the
  files read with the operation, under the CA lock); R2-20 was already closed (token before any CSR
  work). Tests: `tests/test_service_edges.py`.
- Also closed along the way: R2-19 (token released on failure), R2-25 (nginx session resumption off).
Not changed (notes): R2-21 (`connect` prints server bytes raw), R2-22 (no way to revoke the
intermediate), R3-29 (behaviour notes), and from R2-23: the Dockerfile installs without hashes,
`server_context(crl=None)` checks no revocation (documented), passphrases are not Unicode-normalised.

Previously open list (before the fixes above): R2-11 (a leaf can outlive its intermediate), R2-14 (`%`
in systemd units), R2-15 (empty `root/ca.key` created by the compose overmount), R2-16 (CRL watcher
retries and supervision), R2-19/20/21/22/23/25; R3-19
(encrypted server keys for `echo`/`serve`), R3-20 rest (`days=0` silently replaced in `renew`), R3-22
(crash between files and inventory during a renew), R3-23 (revoke ignores the service's `crl_days`), R3-24
(a failed start leaks sockets and the CA thread), R3-27 (responses read files outside the CA thread),
R3-29 notes; R4-12 (naive datetime in `expired`, fractional days).

## ezmtls-server and EST (planned 2026-12-01)
Request (new.md, 2026-11-30): "a simple, yet hardened module known as ezmtls-server that allows for simple
setup of a python mtls capable asynchronous http/tcp server listener endpoint. Documentation should make
clear that it's only recommended for use behind a properly configured firewall or trusted network where
unable to use [a reverse proxy] such as nginx. The idea is to be the coded server side of ezmtls when
developers must use python code to serve mtls connections directly."

Clarified (2026-12-01): ezmtls-server is the easy button for receiving direct mTLS connections over TLS or
HTTPS, from ezmtls clients or any mTLS client, when nothing can sit in front of the application. It is
not where the CA API lives: the CA service stays behind nginx, a firewall, or on loopback.

### Decisions (user, 2026-12-01)
- **Release:** the first release is **v1.0.0**, once ezmtls and ezmtls-server are feature complete,
  including EST. Semantic versioning applies from then on, so an API review comes before the release.
- **Packaging:** a separate PyPI distribution `ezmtls-server`, in this repo as a uv workspace member
  (`packages/ezmtls-server/`). It shares the tests, the docs site and the review process, and keeps its
  own version and tag.
- **What developers write:**
  - **handler functions** for HTTPS: `@server.post("/upload") async def upload(req)`, where `req.peer` is
    the verified client;
  - **a raw TLS handler** for other protocols: `async def handle(conn)`.
  - Not included: ASGI app hosting, a CLI receiver and an allow-list hook (not chosen).
- **HTTP layer:** our own small server on asyncio + h11 (vetted below). No uvicorn or Starlette, and no
  hooks into another server's internals.
- **EST in the CA service:**
  - cacerts, simpleenroll and simplereenroll (mandatory), plus **csrattrs** and **serverkeygen**;
  - not fullcmc.
  - First enrollment: the existing one-time token as the HTTP Basic password, which RFC 7030 section 6
    describes.
  - Renewal: authenticated with the client certificate.
- **EST TLS:** TLS 1.3 by default. An explicit opt-in lowers the CA service's listener to TLS 1.2, for
  libest-based devices.
  - **Revised 2026-12-01 (user): nginx only.** Tested: with TLS 1.2 a revoked client resumes an
    earlier session on a Python server, even after the CRL reloads (OpenSSL looks sessions up in the
    listener's original context's cache, which Python's ssl module cannot turn off; disabling tickets
    is not enough). So TLS 1.2 is offered only by nginx in front of the CA service (`ezcerts nginx
    --ca-min-tls 1.2`); `ezmtls.tls.server_context` refuses a minimum below TLS 1.3 when it requires
    client certificates (this closed the same hole for any library user passing TLSv1_2), and the
    generated nginx config turns session tickets and the session cache off everywhere.
  - Consequence: proof-of-possession (tls-unique in challengePassword) can never be verified (direct
    mode is TLS 1.3, which has no tls-unique; behind nginx the service does not see the TLS session),
    so a CSR carrying challengePassword is refused with an explanation.
- **EST client in ezmtls:** a Python EST client and CLI commands. It is also the base for client-side
  automatic renewal.

### Vetting evidence (2026-12-01; re-check when upgrading)
- **h11:**
  - latest release 0.16.0 on 2025-04-24, which fixed critical advisory GHSA-vqfr-h8mv-ghfj (malformed
    chunked bodies);
  - no merges since, though PRs keep arriving (the newest 2026-11-28);
  - 59 open issues and PRs; MIT licence; no dependencies; one main maintainer (njsmith, 337 commits);
  - uvicorn 0.55.0 (2026-11-28) depends on it, so it is already in our trusted base.
  - Source: GitHub API and PyPI JSON.
  - Risk: quiet upstream. Mitigation: our own limits around it (head size, body size, deadlines), tests
    for request smuggling (Content-Length together with Transfer-Encoding, duplicate Content-Length), and
    re-vetting before each release.
- **EST** (subagent read of the primary sources: RFC 7030 and its errata, RFC 8951, RFC 8996, RFC 9908,
  RFC 9148, RFC 9266, and the globalsign/est and cisco/libest sources):
  - **Endpoints:** cacerts, simpleenroll and simplereenroll are required; csrattrs, serverkeygen and
    fullcmc are optional.
  - **Encoding:** bodies are base64 of DER (RFC 8951). Content-Transfer-Encoding is deprecated: ignore it
    on input, but still send it for older clients. Line breaks must be tolerated.
  - **Responses:** `application/pkcs7-mime; smime-type=certs-only`, a degenerate CMS SignedData;
    csrattrs is `application/csrattrs`.
  - **CA label:** an optional segment `/.well-known/est/<label>/...`; service must work with or without
    it.
  - **simplereenroll:** the subject and SANs must be identical to the old certificate; a new key is
    allowed (rekey).
  - **Proof of possession (tls-unique in challengePassword):** optional for clients, but if present the
    server MUST verify it. tls-unique does not exist in TLS 1.3. No EST-over-TLS-1.3 channel-binding
    profile was found (RFC 9148 has one for DTLS only), and Python's `ssl` has no exporter API.
  - **TLS:** effectively 1.2 minimum (RFC 8996), so TLS 1.3-only is compliant.
  - **Clients:**
    - globalsign/est (Go, `estclient`): MIT; v1.0.7 on 2025-11-19, last push 2026-11-27; TLS 1.3; HTTP
      Basic.
    - cisco/libest: capped at TLS 1.2; last release 2020-07-06, last commit 2022-09-22.
    - No maintained Python EST client exists.

### Design
**Workspace and releases**
- The repo root stays the `ezmtls` project. `packages/ezmtls-server/` is a workspace member that depends
  on `ezmtls>=1.0.0` (the `tls` contexts, `PeerIdentity`, the errors).
- **Tags:**
  - `v*` publishes ezmtls;
  - `server-v*` publishes ezmtls-server, from a second job or workflow in `release.yml`, with its own
    trusted publisher and the same main-only and version-match gates.
- **Docs:** one site with an ezmtls-server section; the reference generator covers both packages.
- **Tests:** server tests live in `packages/ezmtls-server/tests/`, and `uv run pytest` at the root runs
  everything.

**S2 decisions (user, 2026-12-01):** two classes, `TLSServer` (raw TLS, S2) and `HTTPSServer` (S3), with
the same options and `run()`/`serve()`. Raw TLS handlers are `async def` only; HTTPS handlers may also be
plain functions, run in a worker thread. Claude's calls: the constructor takes files only (cert, key, CA,
CRL), no CA-folder shortcut, so ezmtls-server stays independent of ezcerts' layout; `key_passphrase=` for
encrypted server keys (closes R3-19 for `echo`); `echo` is rebuilt on `TLSServer`.

**ezmtls-server: core (shared by TLS and HTTP)**
- `TLSServer(cert, key=None, *, ca, crl=None, key_passphrase=None, ...)`.
  - `server.run(listen="127.0.0.1:8443")` blocks and handles signals.
  - `await server.serve(...)` is for use inside an existing event loop.
  - The default listen address is loopback. Binding anything else must be explicit, and the docs say why.
- **Built in:**
  - TLS 1.3 and required client certificates;
  - no session tickets;
  - certificate and CRL reloading when their files change;
  - a TLS handshake deadline;
  - a connection cap;
  - per-connection idle and read deadlines;
  - a graceful stop with a deadline, then a forced one;
  - errors logged, never fatal to the server;
  - a warning in the log before the CRL expires.

**ezmtls-server: raw TLS**
- `@server.handler async def handle(conn)`, where `conn.peer` is a `PeerIdentity`.
- `conn` offers `read`, `readline` (with size limits), `write` and `close`.

**ezmtls-server: HTTPS**
- **Routes:** `@server.get/post/put/delete(path)` handlers.
- **Request:** `req.peer`, `method`, `path`, `query`, `headers`, and `body`/`json()` (read with a size
  limit and a deadline).
- **Responses:** return bytes, str, a dict (JSON) or `Response(status, body, headers)`.
- **Every request is answered:** 400, 404, 405, 408, 413 and 431, and 500 for a handler error (logged).
- HTTP/1.1 with keep-alive and a deadline for each request head. No HTTP/2.

**EST in the CA service (ezmtls)**
- **Routes:** `/.well-known/est/[<label>/]cacerts | simpleenroll | simplereenroll | csrattrs |
  serverkeygen` on the public app (direct mTLS and behind nginx). fullcmc answers 404.
- **First enrollment (simpleenroll):**
  - **Basic credentials:** user = the certificate name, password = the token.
  - **No credentials:** answer 401 with `WWW-Authenticate: Basic`.
- **Renewal (simplereenroll):** policy as `/renew` (window, new key, same names).
- **csrattrs:** EC P-256 and the expected attributes.
- **serverkeygen:** token- or certificate-authenticated. The key comes back as PKCS#8 in a multipart
  response, protected by TLS only, as RFC 7030 allows. Server-generated keys are marked in the inventory
  and logged.
- **Proof of possession:** on a direct TLS 1.2 connection, tls-unique is verified when present. Over TLS
  1.3, or behind nginx, a CSR carrying challengePassword is refused with a message that explains why. This
  limitation is documented.
- **TLS 1.2 opt-in:** applies to the CA service listener only (`serve`, and the nginx server block for
  the CA service); never for ezmtls-server or the app.
- **Interop test:** globalsign/est `estclient`, built at the v1.0.7 commit in a pinned Go image, in the
  `-m docker` suite.

**EST client in ezmtls**
- `ezmtls.est`: `cacerts`, `enroll`, `reenroll`, `csrattrs` and `serverkeygen`, on the stdlib only
  (http.client over our `client_context`). The core dependencies stay click and cryptography.
- **CLI:** `ezmtls est enroll URL NAME --token`, `ezmtls est renew URL`, `ezmtls est cacerts URL`.

### Unattended failure list (ezmtls-server; the CA service's list applies to EST)
| What fails | What happens |
|---|---|
| Handshake never finishes | Deadline, then the connection closes |
| Client sends nothing or drips bytes | Head and idle deadlines |
| Huge head or body | 431 / 413 |
| Too many connections | New ones are refused and logged |
| Handler raises | 500, or the TLS connection closes; logged |
| Handler hangs | Optional per-request deadline; at stop, cancelled after the grace period |
| Certificate or key file broken at reload | The previous context is kept; logged |
| CRL missing or expired | The previous context is kept; warned before expiry. Once expired, OpenSSL refuses clients (logged loudly) |
| Port in use | Clear error at start |
| Accept-loop error | Logged, and the loop continues; the accept task is supervised, and if it dies `run()` exits non-zero |
| Scanner or garbage TLS | Debug log only |
| SIGTERM or Ctrl+C | Graceful stop, then forced |

Each item gets a test that injects it.

Superseded in part by "Split into ezcerts, ezmtls and ezmtls-server" (2026-12-01): S1 became P1 (three
packages), EST server code lives in ezcerts, the EST client in ezmtls. Current order: the phase list at
the top.

### Proposed phases
1. **S1 Workspace:**
   - `packages/ezmtls-server/` skeleton;
   - the root test run covers both packages;
   - lint, types and the docs reference cover both;
   - the release workflow handles both tags (no publishing until the release).
2. **S2 ezmtls-server core and raw TLS:** listener, deadlines, reloads, stop, the TLS handler API. Tests
   inject each failure from the list.
3. **S3 ezmtls-server HTTPS:** handlers on h11; smuggling and limit tests; examples.
4. **E1 EST server:**
   - cacerts, simpleenroll and simplereenroll with Basic tokens, then csrattrs and serverkeygen;
   - the TLS 1.2 opt-in, in `serve` and `nginx`;
   - the estclient docker test.
5. **E2 EST client:** `ezmtls.est` and `ezmtls est ...`.
6. **Docs:**
   - an ezmtls-server guide: when to use it, firewall and trusted-network guidance, and that the CA API
     stays behind a proxy, firewall or loopback;
   - an EST guide covering devices and libest.
7. **API review for 1.0:** the public Python API of both packages, CLI names and options, HTTP endpoints,
   the CA folder layout and file formats. Each is checked against the semver commitment; renames happen
   now or never.
8. **Release v1.0.0:** ezmtls and ezmtls-server. CHANGELOG entries, going public and the history decision,
   the user's PyPI/GitHub steps (a second trusted publisher for ezmtls-server), the TestPyPI rehearsal,
   then the tags. No upgrade rehearsal: nothing earlier was published.

Open (to settle while building, not blocking): whether client-side automatic renewal is in 1.0. Settled
2026-12-01 (Claude's call): simpleenroll always needs the token; a client with a certificate uses
simplereenroll.

Decided 2026-12-01 (user), found by the estclient test: RFC 7030 renewal keeps the same key (estclient's
plain `reenroll`; devices with keys in hardware can do nothing else). Same-key renewal is an opt-in
service setting, off by default, for `/renew` and simplereenroll alike: `ezcerts serve
--allow-same-key-renewal` (built: `renew_with_csr(allow_same_key=)`, `ServiceConfig.allow_same_key_renewal`;
tests in `test_enrollment.py` and `test_est.py`).

## Split into ezcerts, ezmtls and ezmtls-server (planned 2026-12-01)
Requests (new.md, 2026-12-01):
- Maximum compatibility with Windows, macOS and Linux.
- Trust the system CA store as well as path-based chains.
- Break the CA functionality out into an `ezcerts` package: the developer runs and manages the CA on a
  server with ezcerts; the ezmtls client connects to ezcerts to obtain and renew certificates and for CRL
  checks; ezmtls and ezmtls-server stay focused on making client and server mTLS connections simple.

### Decisions (user, 2026-12-01)
- **The split:** yes. It comes before ezmtls-server and EST are built, because both build on the new layout.
- **System trust store:** left out for now. It does not suit mTLS and needs system verification outside
  this project's scope. Trust stays the CA paths the developer gives; a path may be any bundle.
- **macOS:** the user runs the suite on their Mac before the release. No macOS runner on GitHub.
- **Client-side CRL checking:** ezmtls clients check the server's certificate against the CA's CRLs.
  Part of 1.0.0.
- **Cross-platform:** a goal for all three packages. On Windows `chmod 0600` does almost nothing; the user
  secures private files themselves, guided by the docs (PowerShell examples), decided 2026-12-01.

### Proposed layout (Claude's proposal; object before P1 if needed)
| Distribution | Import | CLI | Contains | Depends on |
|---|---|---|---|---|
| `ezmtls` | `ezmtls` | `ezmtls` | Client contexts, `peer_identity` and `PeerIdentity`, the identity URNs, errors, the EST client, CRL fetching, renewal, `connect` | cryptography, click |
| `ezcerts` | `ezcerts` | `ezcerts` | The CA (`CertificateAuthority`, inventory, lock), its CLI, the CA service with EST and admin API (extra `server`), and nginx/compose/systemd generation | ezmtls, (starlette, uvicorn) |
| `ezmtls-server` | `ezmtls_server` | `ezmtls-server` (`echo`) | The listener with HTTPS and raw TLS handlers | ezmtls, h11 |

- **Repo:** a uv workspace with all three under `packages/`. One lock file, one test run, one docs site,
  shared tooling.
- **Tags:** `ezmtls-v*`, `ezcerts-v*` and `ezmtls-server-v*`, each publishing one distribution with the
  main-only and version-match gates. All three start at 1.0.0.
- **Code moves:**
  - CA files move to ezcerts: `ca.py`, `_inventory.py`, `_lock.py`, `service/`, `deploy.py`, and the CA
    commands from `cli.py`.
  - `_x509.py` and `_files.py` are split by who uses them. What both need stays in ezmtls as
    semi-internal API, documented for ezcerts' use.
  - `echo` moves to ezmtls-server.
- **Environment variables:** `EZMTLS_HOME`, `EZMTLS_ROOT_PASSPHRASE` and `EZMTLS_CA_PASSPHRASE` become
  `EZCERTS_*`. `EZMTLS_KEY_PASSPHRASE` stays (client keys).
- **Unchanged:**
  - the identities: `urn:ezmtls:client:` and `urn:ezmtls:admin:` (the protocol, shared by all three);
  - the generated container and unit names, `ezmtls-ca.service` and friends, which become `ezcerts-*`.
- **PyPI names:** `ezcerts`, `ezmtls` and `ezmtls-server` were all unclaimed on 2026-12-01 (PyPI JSON
  404). PyPI may still refuse a name too similar to an existing one; that only shows at the first upload.
  The TestPyPI rehearsal claims nothing on PyPI.

### Client-side CRL checking (ezmtls, for 1.0)
- `client_context(..., crl=)` accepts a CRL file.
- A fetching helper downloads the CRLs from the CA service (`/crl-bundle.pem`) or from the certificate's
  CRL URL, and refreshes them before `next_update`.
- Open, settled when building:
  - **Fail closed or open when the CRL cannot be fetched.** Proposal: fail closed once the cached CRL
    expires.
  - **Where the cache lives.**

### Cross-platform work
- Windows (decided 2026-12-01): no ACL code. The docs tell the user to secure the CA folder and key files
  themselves, with example PowerShell commands (`icacls` to remove inheritance and grant only the owner).
- Every new package is tested on Windows and Linux in this session. The user runs macOS before the
  release, and a short how-to for that run is written as a skill.

## API review for 1.0 (2026-12-01)
Everything public at 1.0 is a promise under semantic versioning: each module's `__all__`, the three CLIs
(commands, options, environment variables), the CA service's HTTP endpoints, the CA folder layout and
inventory format, the identity URNs and header names. Read from the generated reference pages and the
code.

Sound, no change proposed: environment variables (`EZCERTS_*` for the CA, `EZMTLS_*` for clients:
`EZMTLS_KEY_PASSPHRASE`, `EZMTLS_EST_TOKEN`); identities `urn:ezmtls:client:` / `admin:`; headers
`X-SSL-Client-Verify`, `X-SSL-Client-Cert`, `X-Ezmtls-Proxy-Secret`; errors per package under one base
(`EzmtlsError`); CLI verbs per role; EST method names follow RFC 7030 (enroll, reenroll, serverkeygen)
while the CLI uses `renew` for people (kept deliberately).

| Id | Finding | Proposal |
|---|---|---|
| A1 | `ESTError` (in `ezmtls.est`) and `CRLError` (in `ezmtls.crl`) break the R5-4 rule that ezmtls's errors live in `ezmtls.errors`. | Move both to `ezmtls.errors`. |
| A2 | Public names that are internals: `ezmtls.probe.parse_target`, `ezmtls_server.https.Route` (with its regex `pattern`) and `HTTPSServer.routes`. | Make them private: fewer promises. |
| A3 | `import ezmtls` gives only `__version__`; every example imports `ezmtls.tls`. | Optional: re-export `client_context`, `server_context`, `peer_identity`, `PeerIdentity` at the root. |
| A4 | Two enrollment protocols on the CA service: native `/enroll` (Bearer token, PEM) and `/renew`, and EST. | Keep both (native is curl-friendly and documented) or drop native for EST only. |
| A5 | ezcerts and ezmtls-server import ezmtls's private helpers but require only `ezmtls>=1.0.0`. | Keep the lower bound; CLAUDE.md already makes those helpers a sibling contract, kept compatible within 1.x. |

Decisions (user, 2026-12-01): A1, A2 and A3 applied; A4 keep both; A5 as proposed. Full client-side
automatic renewal goes into 1.0 (see "Client-side automatic renewal" below, now planned).

## Final review before 1.0 (2026-12-01)
Three independent readers (security, correctness under failure, docs against behaviour), each given only
the code and a scope, not Claude's conclusions; findings reproduced with scratch scripts unless marked
"read". Duplicates merged (S1 = C4 = D2; S5 = C6). Baseline: the default suite passed (487).

| Id | Sev | Where | Finding | Evidence |
|---|---|---|---|---|
| C1 | high | `renew.py`, `est.py`, `ca.py` renew | A lost renewal answer (failed save, timeout, failing follow-up `cacerts`, a 503 while the CA thread finishes) can never be retried: the old certificate is already "replaced", every retry gets 403 until expiry. Same for a lost enrollment answer (token used). | Reproduced |
| C2 | high | `est.py` `Enrollment.save` | With separate files, the key is replaced first; a failed certificate write leaves a new key next to the old certificate: the client cannot authenticate or renew again. | Reproduced |
| C3 | high | `ezmtls_server/https.py` `_send` | HEAD requests (404/405) and a handler's 204/304 with a body get no answer at all: h11 forbids those bodies, the connection is dropped. | Reproduced |
| S1 | medium | `https.py` `_answer` | Path parameters are percent-decoded twice: `%252F` becomes `/`, `%2e%2e` becomes `..`; the module docstring's upload example becomes a path traversal. | Reproduced |
| C5 | medium | `https.py` `_send` | A handler result that cannot be encoded (a dict with a datetime) drops the connection instead of a 500, and is logged as 200. | Reproduced |
| C6 | medium | `ca.py` `_record_strays` | The check runs outside the CA lock: a concurrent operation makes `open()` fail with an IntegrityError (CLI or `serve` start fails). | Reproduced |
| C7 | medium | `ezmtls_server/_base.py` `stop` | A stop (or signal) before `serve()` has started is lost: the server runs on, and the next stop counts as forced. | Reproduced |
| C8 | medium | `service/runner.py` `request_stop` | Same for the CA service during start. | Reproduced |
| D1 | medium | `ezmtls connect host:port` | A server that closes without data (a refused or revoked client) is reported as "client certificate accepted", exit 0. | Ran it |
| S2 | low | `_base.py`, uvicorn direct mode | The connection cap counts only connections past the handshake; handshakes in progress are uncapped (10 s each; 60 s in uvicorn direct mode, no handshake timeout set): descriptor exhaustion. | Read |
| S3 | low | `est.py`, `renew.py` | The client does not check that a returned certificate matches its key and chains to the CA before saving it over working credentials. | Read |
| S4 | low | `est.py`, `crl.py` | Response size uncapped; per-read timeouts only (a slow server stalls a renewal or CRL refresh). | Read |
| C9 | low | `crl.py` `refresh_if_due` | A non-PEM `/chain.pem` or a failed cache write raises, though documented as logged and kept. | Reproduced |
| C10 | low | `_base.py` `_check_files` | A failed reload is not retried until the files change again (a transient Windows lock keeps an old CRL). | Read |
| C11 | low | `service/core.py` `crl_loop` | No deadline on its CA-thread waits (visible in /health as `ca_busy`). | Read |
| C12 | note | `_base.py` `serve` | A socket `serve()` bound itself leaks if `start_server` fails. | Read |
| S6 | note | `https.py` | The decoded path is logged raw (CR/LF can forge log lines). | Read |
| S7 | note | `crl.py` | Only the first CRL per issuer is rollback-checked (not exploitable with OpenSSL's choice of the newest). | Reproduced |
| S8 | note | `ezmtls-server echo` | Without `--crl`, revoked clients are accepted with no warning. | Read |
| D3 | low | `tls.py` docstrings | Say `ezmtls export` / `ezmtls nginx` (they are `ezcerts`). | Read |
| D4 | low | CLI messages | Library wording on the CLI: "pass replace=True" (is `--replace`), "pass the key file with `key`" (is `--key`). | Ran it |
| D5 | low | `ezcerts init` | Asks for both passphrases before checking the folder (an existing CA: refused after typing both). | Ran it |
| D6 | low | `docs/install.md` | "depend only on cryptography and click": ezmtls-server also needs h11, the `server` extra Starlette and uvicorn. | Read |
| D7 | low | missing `ca` file | "holds no usable CA certificate (No such file...)" reads like a bad file, not a missing one. | Ran it |
| D8 | low | `peer_identity_from_headers(ca=)` | Needs `intermediate/chain.pem` (elsewhere `ca` is the root); passing the root gives a cryptic validation error. | Ran it |
| D9 | low | `MTLSAdapter` with `cert=` | Refused (as documented) with the wrong exception type (`InvalidURL`). | Ran it |
| D10 | note | API reference | `ProbeResult` shows the dataclass repr as its doc; private `_StrPath` in signatures; `renew_within: 0.333...`. | Read |
| D11 | note | getting started vs README | `root/ca.crt` vs `public/ca.crt` for the same trust anchor. | Read |
| D12 | note | `HTTPSServer` | Default listen 9443 (as TLSServer) while every HTTPS example uses 8443. | Read |
| D13 | note | `issue --days 4000` | Silently capped to the intermediate (documented), no CLI warning. | Ran it |
| D14 | note | Python `init` | Same root and CA passphrase accepted silently (the CLI warns). | Ran it |
| D15 | note | CLAUDE.md | Tag naming still `v*` in one place. | Read |

Fixed (2026-12-01, the user's choice: all highs and mediums; each with a test seen failing on the old
code), branch `fix-review-highs-mediums`:
- C1: the CA answers a renewal asked again by the replaced certificate (fingerprint checked against
  `issued/<name>/archive/`) with a CSR for the successor's key, and an enrollment asked again with the
  same unexpired token and key, with the certificate already issued (`ca.py` `_renewal_again`,
  `_enrollment_again`). The client keeps the new key in `<key file>.pending` until saved (deleted on
  a 4xx), and fetches cacerts before the request (`est.py`; `ezmtls est enroll` too). Not covered:
  `--revoke-on-renew` (the old certificate is revoked at once, so it cannot authenticate again) and
  CA-made keys (serverkeygen); both documented. Tests: `test_ca_edges.py`, `test_renew.py`,
  `test_est_client.py`.
- C2: `_files.atomic_write_all` (all temp files first, restore on a failed rename) for
  `Enrollment.save`. Test: `test_est_client.py`.
- C3, S1, C5 (`https.py`): HEAD answered by the GET handler without a body; 204/304 sent without a
  body; the path decoded once, segments decoding to `.`/`..` or holding `/`, `\`, NUL refused (400);
  results checked before sending (`_prepare`), a 500 otherwise. Tests: `test_https_server.py`.
- C6: strays found without the lock are checked again under it. Test: `test_ca_edges.py`.
- C7, C8: an early stop is kept and acted on once listening. Tests: `test_tls_server.py`,
  `test_service_edges.py`.
- D1: a silent close on a host:port `connect` is a rejection (exit 1). Test: `test_cli_connect.py`.
Still open: the lows and notes above (S2-S4, C9-C11, D3-D9; C12, S6-S8, D10-D15).

Checked and sound (all three readers, highlights): EST token handling and name check, renewal
fingerprint and policy, proxy identity (address, secret, chain), admin API gating, TLS settings (1.3,
no resumption, nginx-only TLS 1.2), h11 smuggling defences and limits, deploy.py value checks, key file
modes, no secrets in logs or answers, the getting-started and guide examples end to end, every CLI
error path tried, the reference pages current.

## Client-side automatic renewal (planned 2026-12-01, in 1.0 by the user's decision)
Design (Claude's calls): `ezmtls.renew.Renewer(client, cert, key=None, *, key_passphrase, same_key,
renew_within=1/3, check_every=3600, retry_every=300, on_renewed=None)`, over EST simplereenroll.
`check()` renews when under a third of the certificate's lifetime is left (the default 30-day client
certificates then renew in the CA service's default 10-day window), saves atomically, calls
`on_renewed(enrollment)`; `start()`/`stop()` run it in a daemon thread, `run()` in the foreground;
`last_error`, `last_check`, `next_check` for an app's health check. CLI: `ezmtls est renew --if-due`
(cron) and `ezmtls est keep` (long-running; SIGTERM, Ctrl+C, Ctrl+Break stop it). Only client
certificates: a server certificate cannot authenticate as a TLS client (strict EKUs), so servers renew
with `ezcerts renew` on the CA host.

Unattended failure list:
| What fails | What happens |
|---|---|
| CA service unreachable | Logged (warning; error once the certificate has expired), retried every `retry_every` |
| Renewal refused (window not open, revoked, same key not allowed) | Logged with the server's reason, retried later |
| Writing the new files fails (disk full, permissions) | Logged; the old files are untouched (atomic writes); retried |
| A crash or restart mid-renewal | Each file is replaced atomically; the next start checks again |
| `on_renewed` raises | Logged; the renewal stands |
| Anything unexpected in the loop | Logged with the traceback; the loop goes on (never a silently dead thread) |
| Clock skew | Due-ness uses the local clock against the certificate's own dates |
| Stop requested | The wait ends at once; a renewal in progress finishes (bounded by the request timeout) |

## Release 1.0.0 (planned 2026-12-03)
Decisions (user, 2026-12-03): this repository is made public as it is (not recreated); PyPI shows
"4 - Beta".

1. **macOS results:** done (2026-12-03), reviewed on Windows. Two problems found in the Mac fixes, both fixed
   on this branch: the CA service could not reopen an inventory on a Windows network share (`\\server\share`),
   and one new test failed on Windows (it renamed an open file).
2. **Release branch `release/1.0.0`:** done (2026-12-03). Checked with the macOS fixes merged: Windows 3.14
   512 passed (4 skipped) and 3.12 510 passed (6 skipped); Linux (pinned python container) 515 passed (1
   skipped, Windows only) and pyright clean; `-m docker` 13 passed; check-ca-service and check-systemd-unit
   passed; ruff; strict docs build; 47 locked packages without known advisories (OSV); no keys, tokens or
   personal addresses in the history; all six built files pass `twine check --strict`; the getting-started
   steps run from the built wheels. No upgrade rehearsal: nothing was published before.
3. **GitHub (user), done 2026-12-03:** push `main` and make the repository public first (GitHub Free offers environments and
   tag rulesets only on public repositories). Then:
   - Pages: source "GitHub Actions";
   - environment `pypi`: the owner as required reviewer, "Prevent self-review" off, only the tags
     `ezmtls-v*`, `ezcerts-v*` and `ezmtls-server-v*`;
   - environment `testpypi`: no rules;
   - environment `github-pages`: `main` and the same tags;
   - a tag ruleset so only the owner creates those tags;
   - private vulnerability reporting on (`docs/security.md` points to it);
   - run the Docs workflow by hand from `main`, so the links on the PyPI pages work from the start.
4. **TestPyPI rehearsal (user), done 2026-12-03,** one package at a time, in the order ezmtls, ezcerts, ezmtls-server: add the
   pending trusted publisher on test.pypi.org (owner `WinuxNomacs`, repository `ezmtls`, workflow
   `release.yml`, environment `testpypi`), run the Release workflow for that package, then the next. Claude
   installs the results and checks them. A version can be uploaded there only once.
5. **Publish (user), done 2026-12-03,** same order, all on one day (a pending publisher does not reserve the name): add the
   pending publisher on pypi.org (environment `pypi`), push the package's tag, approve the deployment, wait
   until the package is live, then the next.
6. **After, done 2026-12-03:** installed from PyPI in a scratch environment, the getting-started steps run;
   `-m docker` with the PyPI-installing Dockerfile (no `--wheel`) 13 passed; the docs site and its links work.

GitHub environments: tag rules must be added with "Ref type: Tag". They were first added as branch rules,
which refuse tags.

One pending publisher at a time, because PyPI allows only one per repository, workflow and environment
(unique constraint on `PendingGitHubPublisher` in pypi/warehouse `warehouse/oidc/models/github.py`, read
2026-12-03). Publishing turns it into a normal publisher, which frees the place for the next.

## One-command setup (2026-12-03)
`docs/oneshot.py`, run with `uv run <docs site>/oneshot.py`. One file, so that it is one command; the docs site
serves it, so it changes only with a release.

Decisions (user, 2026-12-03):
- Without Docker it stops and says what to install; the docs list Docker as a requirement up front.
- The root passphrase is typed, or read from `--root-passphrase-file` when that file exists, for unattended
  runs. The CA passphrase is generated and kept in the compose project's secrets, where the CA service reads it.

Claude's calls: the CA keeps running and a later run reuses it; each folder gets its own compose project; the
client's certificate lasts 10 days, because the CA service renews only in the last 10 and the script renews
once at the start to show it; every change to the CA is made while the CA service is stopped (the CA lock may
not cross Docker Desktop's VM).

What can fail: Docker missing or stopped (said, nothing is created); port 8443 taken (another is used); a setup
cut short (run it again: each step checks what exists, except a CA folder half made by `init`: delete it); the
client's certificate lost or expired (it registers under a new name); the server unreachable (printed, retried).

Measured on Windows with the base images present: first "pong" after about 20 s. Tests:
`tests/test_oneshot.py`, on Windows and on Linux (WSL).

## Open decisions
- **History cut (user, 2026-12-02):** the 27 commits before "Clean slate" (2021-2024: old scripts and the
  eleven test keys) are removed; "Clean slate" becomes the root commit and the 184 commits since are kept.
  Done before the Mac clone so no clone holds the old SHAs; `main` force-pushed once with the user's
  approval. A bundle of the old history was kept outside the repo. Old SHAs are still
  fetchable on GitHub by commit ID (checked 2026-12-03) and may stay so once the repository is public; the
  user chose to make it public anyway rather than recreate it.
- CA key protection beyond a passphrase (OS keyring, PKCS#11/HSM) - later, if wanted.
