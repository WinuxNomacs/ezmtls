# Getting started

**Want it all running now?** [One command](#in-one-command) runs a script, [oneshot.py][script], that sets up
everything end to end. To learn each part instead, go [step by step](#step-by-step).

[script]: https://github.com/WinuxNomacs/ezmtls/blob/main/docs/oneshot.py

## In one command

!!! warning "Before you start"
    Install these two, and start Docker:

    - **[Docker](https://docs.docker.com/get-started/get-docker/)**, which runs the CA and nginx.
      Docker Desktop on Windows and macOS; Docker Engine with the Compose plugin on Linux.
    - **[uv](https://docs.astral.sh/uv/getting-started/installation/)**, which runs the script and
      installs Python and the ezmtls packages for it.

```
uv run https://winuxnomacs.github.io/ezmtls/oneshot.py
```

It takes about 30 seconds, and prints each step as it goes:

1. **Checks that Docker is running.**
2. **Creates your CA**, after asking you to choose a passphrase for its root key. It also issues certificates
   for the two servers: the CA service and the example server.
3. **Starts the CA behind nginx**, in Docker. The very first time, Docker also downloads about 75 MB.
4. **Registers the client**, which trades a one-time token for its own certificate and renews it from then on.
5. **Starts the server and the client.** The client sends "ping" and the server answers "pong":

```
server | ping   (from ping-client)
client | pong
```

??? example "Read the script"
    ``` { .python }
    --8<-- "docs/oneshot.py"
    ```

You now have:

- **A CA of your own**, behind nginx. It keeps running after you press Ctrl+C.
- **A client** that registered itself with a one-time token and renews its own certificate.
- **A server** that only accepts clients from your CA. It prints each "ping" and answers "pong".

Everything is in the new folder `ezmtls-oneshot`, and nothing can be reached from other computers. Run
the command again in the same place to use the same CA. Do that about once a month if you keep the CA,
because it also renews the servers' certificates.

**To run it without typing a passphrase,** put one of 16 characters or more in a file:

```
uv run https://winuxnomacs.github.io/ezmtls/oneshot.py --root-passphrase-file root-passphrase.txt
```

**To see a client being refused,** leave the script running and revoke it from a second terminal. The
server refuses it within seconds:

```
cd ezmtls-oneshot/deploy/compose
docker compose exec -e EZCERTS_CA_PASSPHRASE="$(cat secrets/ca_passphrase)" ca-service ezcerts --home /var/lib/ezcerts revoke ping-client
```

To let it back in, stop the script, delete `ezmtls-oneshot/ping-client.pem` and run the command again: the
client registers under a new name.

**To remove it all,** run `docker compose down` in `ezmtls-oneshot/deploy/compose`, then delete `ezmtls-oneshot`.

The server and the client in [the script][script] are short, and meant to be copied into your own programs.

Before you rely on this CA, read what to protect in the [security notes](security.md), and refresh the
root CRL once a year ([The CA](guides/ca.md)).

## Step by step

In ten minutes: create a CA, issue a server and a client certificate, run a server that requires client
certificates, and connect to it. Everything runs on your machine, on 127.0.0.1. This needs no Docker.

You need `pip install "ezcerts[server]"`, which also installs ezmtls and its `ezmtls connect` (see
[Install](install.md)).

### 1. Create the CA

```
export EZCERTS_HOME=~/my-ca          # the CA folder (or pass --home to every command)
ezcerts init "My Project"
```

`init` asks for two passphrases of at least 16 characters: one for the root key and one for the CA (intermediate) key. Use different
ones. The root key is only needed again to refresh the root CRL, so it can be kept offline.

On Windows PowerShell, set the folder with `$env:EZCERTS_HOME = "$HOME\my-ca"`, and make it private to you
first ([Securing files on Windows](security.md#securing-files-on-windows)): Windows does not make key files
owner-only by itself.

### 2. Issue certificates

```
ezcerts issue server demo-server --san 127.0.0.1 --san localhost
ezcerts issue client alice
```

Each command asks for the CA passphrase (or reads `EZCERTS_CA_PASSPHRASE`) and prints where the files are.
A server certificate can only be used by a server, and a client certificate only by a client.

### 3. Run a server that requires client certificates

The CA service has a `/whoami` endpoint that shows which client identity reached the application. In
development it can do mTLS itself:

```
ezcerts serve --listen 127.0.0.1:8443 --tls-cert demo-server
```

Leave it running and open a second terminal (set `EZCERTS_HOME` there too).

### 4. Connect as the client

Give the client its certificate bundle and the CA certificate it should trust:

```
ezcerts export alice --out alice.pem
ezmtls connect https://127.0.0.1:8443/whoami --cert alice.pem --ca ~/my-ca/root/ca.crt
```

`connect` prints the server's certificate, the TLS version, and the response: JSON naming `alice` as the
verified client. Without a valid client certificate the server refuses the connection, and `connect`
says so.

The same from Python, with httpx:

```python
import httpx

from ezmtls.tls import client_context

ctx = client_context("alice.pem", ca="/home/me/my-ca/root/ca.crt")
with httpx.Client(verify=ctx) as client:
    print(client.get("https://127.0.0.1:8443/whoami").json())
```

### 5. Revoke the client

```
ezcerts revoke alice
# a few seconds later:
ezmtls connect https://127.0.0.1:8443/whoami --cert alice.pem --ca ~/my-ca/root/ca.crt
```

The service notices the new CRL within 5 seconds, and from then on refuses alice's new connections.
Stop the server with Ctrl+C.

## Next

- [The CA](guides/ca.md): lifetimes, renewal, name constraints and the CRL schedule.
- [Clients](guides/clients.md): contexts for httpx, aiohttp, requests and asyncio, and checking clients in
  your own server.
- [Devices](guides/devices.md): devices that enroll with a one-time token, renew themselves, and check
  servers against the CA's CRLs.
- [Receiving mTLS directly](guides/server.md): ezmtls-server, when nothing can sit in front of your app.
- [nginx in front of your app](guides/nginx.md): the production setup.
