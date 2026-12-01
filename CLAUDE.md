# CLAUDE.md (ezmtls)

Python package (PyPI-bound) that lets developers set up mTLS: a small CA, server/client certificates, client
`ssl.SSLContext` helpers, nginx config generation and a test receiving server. Plans and phases live in
`upcoming-changes.md`.

## Environment and commands
- uv for everything. Supports Python >= 3.12; develops on 3.14 (`.python-version`).
- Oldest supported version check: `uv run --isolated --python 3.12 pytest`.
- `uv sync` - install; `uv run pytest` - tests (`--cov` for coverage: use it to find untested behaviour, never
  write tests just to raise it); `uv run ruff check .`, `uv run ruff format --check .` - lint; `uv run pyright` -
  types (strict).
- `uv run prek install` once per clone: git pre-commit hook runs ruff and pyright (`.pre-commit-config.yaml`,
  local hooks using the locked tool versions). `uv run prek run --all-files` runs them by hand.
- CLI entry point: `ezmtls` -> `src/ezmtls/cli.py:main`.

## Structure
- `src/ezmtls/` - the package. The CLI is a thin layer over the library API; logic goes in the library.
  `ca.py` (CA), `tls.py` (client/server contexts, peer identity), `errors.py` (every exception),
  `_lock.py` (the CA folder lock), `service/` (CA service: Starlette + uvicorn, optional extra `server`;
  the dev group installs it), `service/_net.py` (socket binding shared with `echo`, which must not need
  the extra).
- `tests/` - pytest. Tests name behaviours as sentences. Service tests run the real service on 127.0.0.1
  random ports (`tests/service_harness.py`); never bind other interfaces in tests.

## Checks beyond pytest (skills)
- `uv run pytest -m docker` (skill `.claude/skills/check-nginx-e2e/`) - the generated compose project with
  real nginx and the CA service containers. Excluded from the default run (slow, needs Docker); run it after
  changing `deploy.py`, the `nginx` command, the CA service or anything nginx-facing, before merging.
- `.claude/skills/check-ca-service/` - runs the real `ezmtls serve` process against a throwaway CA and
  stops it by PID. Run it after changing the service, runner or `serve` command.
- `.claude/skills/check-systemd-unit/` - boots systemd in a throwaway container and runs the generated
  `ezmtls-ca.service` (sandboxing, credentials, enrollment). Run it after changing the systemd units.

## Rules specific to this repo
- **Every operation that changes a CA holds the CA folder lock** (`CALock`, via the `_locked` decorator in
  `ca.py`): the CLI and the service may work on one CA at once.
- **Never commit key material.** Tests generate throwaway CAs and certificates at runtime in temp dirs;
  `.gitignore` blocks `*.pem`, `*.key`, `*.crt` and friends.
- **Only dependency for crypto is pyca/cryptography.** No openssl/cfssl binaries at runtime.
- **Dependency pins:** runtime `dependencies` use lower bounds (a library must not pin its users' environment);
  `uv.lock` pins exact versions for development; dev tools are pinned exactly in `pyproject.toml`.
- **Secure defaults:** ECDSA P-256, TLS 1.3 minimum, strict EKUs (server = serverAuth, client = clientAuth),
  encrypted CA keys, 0600 key files. Durations are the developer's choice; defaults are short.
- **The service's CA object belongs to one thread:** every CA call in `service/` goes through
  `CAService.call` (SQLite connections are bound to the thread that opened them).
- **Containers mount folders, never single CA files:** the CA replaces files by rename, so a single-file
  bind mount would keep showing the old file. That is why `public/` exists.
- **Pinned container images** (nginx, python) are in `deploy.py` with their digests; re-check and update
  them deliberately, then run the docker tests.
- **uvicorn internals are relied on in one place:** `service/runner.py` `_PeerAwareH11` puts the client
  certificate into the request scope (uvicorn has no ASGI TLS extension) and enforces the request-head
  deadline (it hooks `connection_made`, `handle_events`, `on_response_complete`, `connection_lost` and
  reads `self.conn.their_state`). Re-check it whenever uvicorn is upgraded; the direct-mode, admin and
  head-deadline tests fail if it breaks.

## What a push publishes
- Pushing a branch publishes nothing and starts no workflow.
- Pushing a tag `v*` starts both workflows: `.github/workflows/release.yml` (tests, build, then publishes to
  PyPI through the `pypi` environment, which waits for the owner's approval) and `docs.yml` (builds the
  Zensical site and deploys it to GitHub Pages). The tag must name a commit on `main` and equal the package
  version, or the release fails before publishing.
- Running `release.yml` by hand publishes to TestPyPI (the rehearsal); running `docs.yml` by hand deploys the
  site when run from `main` (from another branch it only builds).
- Actions are pinned by commit SHA, uv by version (`setup-uv` `version:`, with its bundled checksum) and the
  build backend exactly (`uv_build==`); re-vet and update them deliberately, together with the local uv.

## Docs site
- `docs/` + `zensical.toml`; `uv run --group docs zensical serve` previews, `zensical build --strict` checks.
- `docs/reference/cli.md` and `api.md` are generated: `uv run python scripts/gen_reference.py` after changing
  CLI help or the public API (a test fails when they are stale). The public API is each module's `__all__`.
