# Getting started

In ten minutes: create a CA, issue a server and a client certificate, run a server that requires client
certificates, and connect to it. Everything runs on your machine, on 127.0.0.1.

You need `pip install "ezcerts[server]"`, which also installs ezmtls and its `ezmtls connect` (see
[Install](install.md)).

## 1. Create the CA

```
export EZCERTS_HOME=~/my-ca          # the CA folder (or pass --home to every command)
ezcerts init "My Project"
```

`init` asks for two passphrases of at least 16 characters: one for the root key and one for the CA (intermediate) key. Use different
ones. The root key is only needed again to refresh the root CRL, so it can be kept offline.

On Windows PowerShell, set the folder with `$env:EZCERTS_HOME = "$HOME\my-ca"`, and make it private to you
first ([Securing files on Windows](security.md#securing-files-on-windows)): Windows does not make key files
owner-only by itself.

## 2. Issue certificates

```
ezcerts issue server demo-server --san 127.0.0.1 --san localhost
ezcerts issue client alice
```

Each command asks for the CA passphrase (or reads `EZCERTS_CA_PASSPHRASE`) and prints where the files are.
A server certificate can only be used by a server, and a client certificate only by a client.

## 3. Run a server that requires client certificates

The CA service has a `/whoami` endpoint that shows which client identity reached the application. In
development it can do mTLS itself:

```
ezcerts serve --listen 127.0.0.1:8443 --tls-cert demo-server
```

Leave it running and open a second terminal (set `EZCERTS_HOME` there too).

## 4. Connect as the client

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

## 5. Revoke the client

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
