# CLAUDE.md (icanhazmtls)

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
- CLI entry point: `icanhazmtls` -> `src/icanhazmtls/cli.py:main`.

## Structure
- `src/icanhazmtls/` - the package. The CLI is a thin layer over the library API; logic goes in the library.
  `ca.py` (CA), `tls.py` (client/server contexts, peer identity), `service/` (CA service: Starlette +
  uvicorn, optional extra `server`; the dev group installs it).
- `tests/` - pytest. Tests name behaviours as sentences. Service tests run the real service on 127.0.0.1
  random ports (`tests/service_harness.py`); never bind other interfaces in tests.

## Checks beyond pytest (skills)
- `uv run pytest -m docker` (skill `.claude/skills/check-nginx-e2e/`) - the generated compose project with
  real nginx and the CA service containers. Excluded from the default run (slow, needs Docker); run it after
  changing `deploy.py`, the `nginx` command, the CA service or anything nginx-facing, before merging.
- `.claude/skills/check-ca-service/` - runs the real `icanhazmtls serve` process against a throwaway CA and
  stops it by PID. Run it after changing the service, runner or `serve` command.

## Rules specific to this repo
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
  certificate into the request scope (uvicorn has no ASGI TLS extension). Re-check it whenever uvicorn
  is upgraded; the direct-mode and admin tests fail if it breaks.

## What a push publishes
Nothing yet: there are no GitHub Actions workflows. Publishing to PyPI will be a tag-triggered workflow (added
in the release phase); pushing a tag will then publish.
