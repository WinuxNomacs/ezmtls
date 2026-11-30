---
name: check-ca-service
description: Run the real `icanhazmtls serve` process against a throwaway CA on loopback and check health, whoami over mTLS, token enrollment, the admin API and a graceful stop. Use after changing the CA service, the runner or the serve command, before merging.
---

# Check the CA service as a real process

The pytest suite runs the service in a thread. This check runs the installed `icanhazmtls serve`
command as its own process, as a user would, which also covers signal handling and logging.

## Run

```
uv run python .claude/skills/check-ca-service/serve_check.py
```

Optionally pass a scratch folder as the first argument (default: the system temp folder).

## What it does

1. Creates a throwaway CA with the CLI (`init`, server certs for the public and admin listeners,
   a client, an admin cert, an enrollment token). Passphrases are fixed scratch values.
2. Starts `icanhazmtls serve` with direct mTLS on a free 127.0.0.1 port and the admin API on
   another; nothing listens beyond loopback.
3. Checks `/health`, `/whoami` with the client certificate, `/enroll` with the token, and
   `GET /admin/certificates` with the admin certificate.
4. Stops the service by its own PID (Ctrl+Break on Windows, SIGTERM elsewhere) and requires exit
   code 0; if it does not stop within 20 seconds it is killed and the check fails.
5. Prints the last service log lines and deletes the scratch CA.

## Expected output

```
health: 200 ok
whoami: alice
enroll: 201 device-1
admin list: ['admin-api', 'alice', 'ca-service', 'device-1', 'ops']
stopped with exit code 0 after 0.2s
```
