---
name: check-nginx-e2e
description: Run the generated compose project (real nginx + the CA service in containers) end to end on 127.0.0.1 and check identity forwarding, rejection of bad clients, revocation through the CRL watcher, expired-CRL behaviour and enrollment. Use after changing deploy.py, the nginx command, the CA service or anything nginx-facing, before merging.
---

# Check the generated nginx/compose deployment end to end

## Run

```
uv run pytest -m docker
```

Needs Docker (Docker Desktop on Windows/macOS). The default `uv run pytest` skips these tests.

## What it does (tests/test_nginx_docker.py)

1. Creates a throwaway CA, server certificates for nginx's two server blocks, and builds a fresh
   ezmtls and ezcerts wheels (`uv build --all-packages`).
2. Generates the deployment with `write_deployment` (app upstream = the CA service's `/whoami`), copies
   the wheels in, writes the scratch passphrase secret, and runs `docker compose up -d --build --wait`
   under a unique project name and a random 10.89.X.0/29 subnet. Host ports are random, on 127.0.0.1.
3. Checks: a client's identity reaches the app through nginx; no certificate and another CA's
   certificate get 400; a revocation reaches nginx via the watcher (log line "ezcerts: reloaded
   nginx"); an expired CRL makes nginx refuse everyone until a fresh one is published; enrollment works
   through the CA block without a certificate; forged identity headers are overwritten; the CA service
   container sees an empty root key; the CA block accepts TLS 1.2 (the deployment uses
   `--ca-min-tls 1.2`) and the app block does not.
4. EST interop: builds globalsign/est's `estclient` (tag commit of v1.0.7, in the digest-pinned
   `golang:1.25-bookworm` image, since it needs cgo) and runs it on the compose network against
   `nginx:8443`: cacerts, csrattrs, enroll with a token, rekey with its certificate, serverkeygen.
   The estclient image is removed afterwards.
5. Removes the project with `docker compose down --volumes --rmi local` (containers, network, built
   image). The pinned base images (nginx, python) stay cached.

## When it fails

`compose up` failures print the compose logs. Check the pinned image digests in `deploy.py` (and the Go
image in `tests/test_nginx_docker.py`) still pull,
and that the subnet does not clash with an existing Docker network (`docker network ls`).
