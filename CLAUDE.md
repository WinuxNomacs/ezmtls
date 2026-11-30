# CLAUDE.md (icanhazmtls)

Python package (PyPI-bound) that lets developers set up mTLS: a small CA, server/client certificates, client
`ssl.SSLContext` helpers, nginx config generation and a test receiving server. Plans and phases live in
`upcoming-changes.md`.

## Environment and commands
- uv for everything. Supports Python >= 3.12; develops on 3.14 (`.python-version`).
- Oldest supported version check: `uv run --isolated --python 3.12 pytest`.
- `uv sync` - install; `uv run pytest` - tests; `uv run ruff check .` and `uv run ruff format --check .` - lint.
- CLI entry point: `icanhazmtls` -> `src/icanhazmtls/cli.py:main`.

## Structure
- `src/icanhazmtls/` - the package. The CLI is a thin layer over the library API; logic goes in the library.
- `tests/` - pytest. Tests name behaviours as sentences.

## Rules specific to this repo
- **Never commit key material.** Tests generate throwaway CAs and certificates at runtime in temp dirs;
  `.gitignore` blocks `*.pem`, `*.key`, `*.crt` and friends.
- **Only dependency for crypto is pyca/cryptography.** No openssl/cfssl binaries at runtime.
- **Dependency pins:** runtime `dependencies` use lower bounds (a library must not pin its users' environment);
  `uv.lock` pins exact versions for development; dev tools are pinned exactly in `pyproject.toml`.
- **Secure defaults:** ECDSA P-256, TLS 1.3 minimum, strict EKUs (server = serverAuth, client = clientAuth),
  encrypted CA keys, 0600 key files. Durations are the developer's choice; defaults are short.

## What a push publishes
Nothing yet: there are no GitHub Actions workflows. Publishing to PyPI will be a tag-triggered workflow (added
in the release phase); pushing a tag will then publish.
