---
name: check-macos
description: Set up a fresh macOS clone and run every check the release needs on a Mac (both Python versions, lint, types, docs, the real CA service, the Docker checks), then fix what fails. Use on the user's Mac before a release, or after changes that touch sockets, files, permissions, signals or paths.
---

# The macOS run before a release

The suite runs on Windows and Linux during development; macOS is checked by hand on the user's Mac
(no macOS runner on GitHub: it is billed at 10x). This is that run, start to finish.

## 1. Set up the clone

Tools (each is a system-wide install: state the command and wait for the user's confirmation first):

- Git: `xcode-select --install` (skip if `git --version` works).
- uv, the version the lock file and CI use (`version:` in `.github/workflows/release.yml`):
  `curl -LsSf https://astral.sh/uv/0.12.3/install.sh | sh`, or `brew install uv` and compare
  `uv --version`; a newer uv works but may rewrite `uv.lock` (don't commit that).
- Docker Desktop, for steps 4 and 5 only. The pinned images (`deploy.py`, `tests/test_nginx_docker.py`)
  are multi-platform and include `linux/arm64` (checked 2026-12-02).

Then, in the clone:

```
uv sync                 # downloads Python 3.14 (.python-version) and installs all three packages
uv run prek install     # the pre-commit hook (ruff, pyright)
```

## 2. The checks every change needs

```
uv run pytest
uv run --isolated --python 3.12 pytest
uv run ruff check . && uv run ruff format --check .
uv run pyright
uv run --group docs zensical build --strict
```

Reference results from 2026-12-02 (commit on `main` before the Mac run):

| Platform | 3.14 | 3.12 |
|---|---|---|
| Windows 11 | 508 passed, 4 skipped | 506 passed, 6 skipped |
| Linux (pinned python:3.14-slim container) | 512 passed, 0 skipped | not run |
| macOS 26 (Apple silicon), first run | 512 passed, 0 skipped | 510 passed, 2 skipped |

Counts from before the `macos-fixes` branch, which added 3 tests (and 1 docker test). The two 3.12 skips
are the docs reference tests, which need 3.14 on every platform.

`pyright` checks the branches of the platform it runs on: code that uses a Windows-only name
(`signal.SIGBREAK`, `subprocess.CREATE_NEW_PROCESS_GROUP`) must sit behind `sys.platform == "win32"`,
not `hasattr`, or pyright fails on macOS and Linux while passing on Windows.

On macOS the POSIX-only tests run too (file permissions, systemd unit paths), so expect the Linux count
(on 3.12 too), not the Windows one. A skip is fine only if its reason names Windows.

## 3. The real CA service

```
uv run python .claude/skills/check-ca-service/serve_check.py
```

Expected output is in `.claude/skills/check-ca-service/SKILL.md`. On macOS it stops the service with
SIGTERM and needs exit code 0.

## 4. nginx and the CA service in containers

```
uv run pytest -m docker
```

Docker Desktop must be running. 12 passed on Windows, 13 on macOS after the `macos-fixes` branch
(2026-12-02). The first run pulls and builds images
(several minutes); see `.claude/skills/check-nginx-e2e/SKILL.md`.

## 5. systemd (optional)

`uv run python .claude/skills/check-systemd-unit/systemd_check.py` needs a privileged container with
systemd as PID 1. It runs on Docker Desktop for Windows (WSL 2) and for Mac (passed 2026-12-02). If it
fails before the unit starts (cgroups, mounts), note it and move on: Linux covers it.

## What differs on macOS (look here first when something fails)

- **Open file limit:** the default `ulimit -n` in a macOS shell is often 256. A test that opens many
  connections can fail with "Too many open files"; check `ulimit -n` before suspecting the code.
- **Temporary folders** live under `/var/folders/...`, which is a symlink to `/private/var/...`: a path
  compared before and after `resolve()` differs.
- **Case-insensitive file system (APFS default):** the CA refuses names that differ only in case (R2-10);
  any new code that maps names to files must too.
- **Loopback:** only `127.0.0.1` (and `::1`) is configured; `127.0.0.2` and up do not exist on macOS.
  Tests must bind `127.0.0.1` only (never other interfaces).
- **The event loop** uses kqueue, and socket errors come with BSD wording and errno values; a test that
  matches an error message or errno from Linux may need to accept the macOS one.
- **Python and OpenSSL:** uv's Python brings its own OpenSSL, as on Linux; the system's LibreSSL is not
  involved.
- **Permissions:** `chmod 0600` is enforced (unlike Windows); the permission tests run here.
- **Docker Desktop's shared folders** can keep showing a container a stale copy of a file it holds open,
  or one rewritten in place (seen 2026-12-02): the CA service's SQLite connection missed host changes
  until it reopened the inventory per operation. Files the host changes for containers are replaced by
  rename, tests included.

## Fixing what fails

Follow the repo's rules (`CLAUDE.md` here and the user's global one):

1. Work on a branch (`macos-fixes`), never on `main`.
2. Reproduce the failure in a test first, see it fail, then fix. Keep a macOS-only branch in the code
   small and in one place (`sys.platform == "darwin"`), so the Windows and Linux runs cover the rest.
3. Run the affected tests, then the full step 2 again; a fix in a shared module (`_x509`, `_files`, `_net`,
   `_cli`) is checked against all three packages.
4. Commit each fix with what changed and why; merge into `main` with `--no-ff` when the run is clean.
5. Record the outcome in `upcoming-changes.md` (the release item in "Up next"): the counts from each step,
   what failed and how it was fixed, or that it passed unchanged.
6. The user pushes. On Windows, the next session pulls and runs the Windows and Linux suites again before
   the release branch.
