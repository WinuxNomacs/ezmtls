---
name: check-systemd-unit
description: Boot systemd in a throwaway container and run the generated ezcerts-ca.service for real (sandboxing, credentials, enrollment, umask, clean stop). Use after changing the systemd units in deploy.py, the serve command's options, or anything the service needs from its environment, before merging.
---

# Check the generated systemd unit under real systemd

`tests/test_deploy.py` only reads the unit's text. This check runs it: the sandboxing options
(`SystemCallFilter`, `CapabilityBoundingSet=`, `ProtectSystem=strict`...) can break Python or the
service in ways no text test sees.

## Run

```
uv run python .claude/skills/check-systemd-unit/systemd_check.py
```

Needs Docker. Takes about a minute (apt installs systemd into the pinned python image).

## What it does

1. Builds a wheel of the working tree and an image from `PYTHON_IMAGE` (`deploy.py`) with systemd,
   ezcerts installed root-owned in `/opt/ezcerts`, linked from `/usr/local/bin/ezcerts` (the default
   `--executable`), and a system user `ezcerts`.
2. Starts the container privileged with systemd as PID 1 and `--network none`; nothing is published.
3. `inside.sh` (in the container): makes `/` mount-shared (Docker makes it private; real systemd makes
   it shared at boot, and `LoadCredential` needs that), creates a CA as `ezcerts`, runs
   `ezcerts nginx` as root, installs the secrets in `/etc/ezcerts/` and the unit, starts it.
4. Checks `/health`, enrolls with a token through the proxy secret, checks that a folder the service
   created is 0700 (`UMask=0077`), no restarts, a clean stop, and prints the
   `systemd-analyze security` exposure and the service log.
5. Removes the container by its ID and the scratch folder.

## Expected output (end)

```
health: 200 ok
enroll: 201
new folder mode: 700
restarts: 0
active
stopped: success
exposure: → Overall exposure level for ezcerts-ca.service: 1.4 OK :-)
```

No "users other than root can change" warning should appear: the executable is root-owned.

## Gotchas

- From Git Bash, `docker run -v /sys/fs/cgroup:...` needs `MSYS_NO_PATHCONV=1`; the Python driver
  is not affected.
- `inside.sh` must keep LF line endings (bash reads `pipefail\r` otherwise).
