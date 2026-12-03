# nginx in front of your app

In production, nginx terminates TLS, requires a valid client certificate from your CA, and passes the
verified identity to your application. `ezcerts nginx` generates that configuration, plus a compose project
and systemd units.

```
ezcerts issue server web --san api.internal
ezcerts issue server ca-service --san ca.internal          # optional: the CA service behind nginx
ezcerts nginx --out deploy \
    --app-cert web --app-name api.internal --app-upstream http://127.0.0.1:8000 \
    --ca-service-cert ca-service --ca-name ca.internal
```

To put only the CA service behind nginx, leave out the three `--app` options.

It writes:

| Folder | For | What |
|---|---|---|
| `deploy/nginx-host/` | nginx installed on the host | Server blocks reading the CA folder directly; include from `nginx.conf`. |
| `deploy/compose/` | Docker | `compose.yaml` with nginx and the CA service, the nginx config, the CRL watcher, the CA service `Dockerfile`. |
| `deploy/systemd/` | hosts without Docker | `ezcerts-ca.service` (the CA service) and units that reload nginx when the CRL changes. |
| `deploy/*/secrets/` | both | Fresh proxy secrets (owner-only files): the nginx includes that send them, and the raw values for your app (`app_proxy_secret`) and the CA service (`ca_proxy_secret`). Never commit them. |

On a host install, copy `nginx-host/secrets/*` to `/etc/ezcerts/` (mode 0600, owned by root): the server
blocks include `proxy-secret-*.conf` from there, and the CA service's unit loads `ca_proxy_secret`. Every
run of `ezcerts nginx` makes new secrets, so install them on both sides together. Generating on Windows?
The secret files are owner-only on Linux and macOS only: secure the `secrets` folders yourself
([Securing files on Windows](../security.md#securing-files-on-windows)).

## What the generated nginx does

- **Your app** (`--app-port`, 443): TLS 1.3, a valid client certificate from your CA is required (others
  get 400), CRLs of both CAs are checked, and the verified identity is passed to your app as
  `X-SSL-Client-Verify` / `X-SSL-Client-Cert`, always overwritten so a client cannot forge them. Read it
  with [`peer_identity_from_headers`](clients.md#checking-clients-in-a-python-server). Trust only these
  two headers (and `X-Forwarded-For`, which nginx sets to the client's own address): any other header
  reaches your app as the client sent it.
- **An `https://` upstream** (`--app-upstream https://...`) is verified: its certificate must come from
  this CA (issue it with `ezcerts issue server`), and must match the upstream's name.
- **Proxy secrets:** nginx also sends `X-Ezmtls-Proxy-Secret`, with one secret for your app and another
  for the CA service. Other processes on the host can reach the upstreams on loopback too; without the
  secret they cannot pose as nginx. The CA service requires it; have your app require it as well.
- **The CA service** (`--ca-port`, 8443, optional): client certificates optional, so devices can enroll
  with a token; renew and whoami still see the client's certificate. The admin API is never exposed.
- **Fresh CRLs:** nginx only reads CRLs when it reloads. In compose, a watcher in the nginx container
  reloads it when the CRL or its certificate changes (after `nginx -t` passes); with systemd, a path unit
  does the same, plus an hourly safety net. A reload that fails is retried, and if the watcher ever
  stops it restarts itself; the nginx container's healthcheck turns unhealthy if it goes quiet. If the
  CRL ever expires, nginx refuses every client (tested), so keep the CA service running.

- **No session resumption:** every server block turns TLS session tickets and the session cache off.
  A resumed session would skip the client certificate and CRL checks, letting a client revoked since
  its first connection back in.
- **TLS 1.2 for EST devices** (optional): `--ca-min-tls 1.2` lets the CA service's block also accept TLS
  1.2, with forward-secret AEAD ciphers only, for devices that cannot do TLS 1.3 (libest-based ones).
  Your app's block stays TLS 1.3.

## Running the compose project

```
cd deploy/compose
# The CA passphrase, readable only by you (compose hands it to the service as a secret):
printf '%s' "$EZCERTS_CA_PASSPHRASE" > secrets/ca_passphrase && chmod 600 secrets/ca_passphrase
docker compose up -d --build
```

- The CA folder's path may contain spaces for the compose project, but not for the files that nginx on the
  host and systemd read: leave those out with `--no-host --no-systemd`.
- Ports are published on 127.0.0.1 only unless you pass `--publish-all`. An app running on the host is
  `http://host.docker.internal:8000` from inside compose.
- Both containers run with `no-new-privileges` and a read-only filesystem; the CA service has no Linux
  capabilities, and nginx only those its root master process needs.
- nginx gets read-only access to the CA's `public/` folder and its own certificate folders only. The CA
  service gets the CA folder (so it can read every certificate's stored key: keep the host secure), with
  the root key hidden behind an empty file when it is there (keep it offline and there is nothing to
  hide); it trusts identity headers only from the nginx container's fixed address.
- The CA service image installs the same ezcerts version from PyPI. To test unreleased code, build the
  wheels (`uv build --all-packages`) and pass the ezmtls and ezcerts wheels with `--wheel` (repeat it).
- On Docker Desktop (Windows, macOS) the CA folder is shared into a Linux VM, and the CA folder lock may
  not work across it. The service reads the inventory afresh for every operation, so changes made with
  the CLI on the host do reach it (on macOS the shared folder otherwise kept showing the service the old
  file), but two writers at once are not protected. Make changes inside the container instead, where
  the lock works:

    ```
    docker compose exec ca-service ezcerts --home /var/lib/ezcerts token create device-1 --profile client
    docker compose exec ca-service ezcerts --home /var/lib/ezcerts revoke device-1
    ```

    Or stop the service while you use the CLI on the host.

## Running on a host with systemd

The CA service unit runs as the user `ezcerts`, holding the CA key, so the program it runs must be
writable only by root. Install ezcerts into a root-owned environment and point `/usr/local/bin/ezcerts` at
it (or pass that path with `--executable`):

```
sudo python3 -m venv /opt/ezcerts
sudo /opt/ezcerts/bin/pip install "ezcerts[server]"
sudo ln -s /opt/ezcerts/bin/ezcerts /usr/local/bin/ezcerts
```

`ezcerts nginx` warns when the executable it writes into the unit is one you could change (such as your own
virtual environment). The unit is sandboxed: no capabilities, a read-only system, write access to the CA
folder only, files created owner-only (`UMask=0077`), and the usual systemd protections.
