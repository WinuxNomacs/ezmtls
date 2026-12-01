# Receiving mTLS directly (ezmtls-server)

ezmtls-server lets your Python program accept mutual TLS connections itself, for when nothing (such as
nginx) can sit in front of it. Clients must present a certificate from your CA; your code gets their
verified identity.

!!! note "When to use it"
    Use ezmtls-server on a trusted network or behind a firewall that limits who can reach the port. When
    you can put nginx in front of your application, prefer that: `ezcerts nginx` generates the
    configuration ([nginx in front of your app](nginx.md)). The CA service's API never belongs on an
    ezmtls-server port: keep it behind nginx, a firewall or on loopback.

```
pip install ezmtls-server
```

## Raw TLS handlers

For protocols other than HTTP. Write one `async` function; it gets each verified client's connection.

```python
from ezmtls_server import Connection, TLSServer

server = TLSServer(
    "fullchain.pem", "key.pem", ca="ca.crt", crl="crl-bundle.pem"
)  # with ezcerts: issued/<name>/fullchain.pem and key.pem, public/ca.crt and public/crl-bundle.pem


@server.handler
async def handle(conn: Connection) -> None:
    await conn.write(f"hello {conn.peer.name}\n".encode())
    while line := await conn.readline():
        await conn.write(line)


server.run("127.0.0.1:9443")  # Ctrl+C stops it
```

- `conn.peer` is the client's [`PeerIdentity`](../reference/api.md#peeridentity): `name` and `role`
  for ezcerts certificates, plus subject, serial, names and expiry.
- `conn.read()`, `conn.readline()`, `conn.readexactly(n)` and `conn.write(data)` each wait at most
  `idle_timeout` seconds, then raise `IdleTimeoutError`. A line over `max_line` bytes raises
  `LineTooLongError`. When the handler returns (or raises), the connection is closed.
- Inside your own event loop, use `await server.serve("127.0.0.1:9443")` and `server.stop()`.
- An encrypted server key takes `key_passphrase=`.

## What it does for you

| Protection | Default |
|---|---|
| TLS 1.3, a client certificate from your CA required, no session resumption | always |
| Handshake deadline (scanners and stalled clients are closed quietly) | `handshake_timeout=10` s |
| Deadline for each read and write | `idle_timeout=60` s |
| Longest line | `max_line=65536` bytes |
| Connections at once (more are refused, with a warning in the log) | `max_connections=256` |
| Longest a handler may run | `handler_timeout=None` (no limit) |
| Certificate, key and CRL reloaded when their files change | every `reload_interval=5` s |
| Warning before the CRL expires; an error once it has | `crl_warning=1 day` |
| Stopping: open connections get time to finish, then are cancelled (a second Ctrl+C: at once) | `stop_timeout=10` s |

A file that does not load at reload (a half-written key, a missing CRL) leaves the previous one in use and
logs an error. A handler that raises is logged and closes only its own connection. It listens on
127.0.0.1 unless you give another address.

## Testing clients: `ezmtls-server echo`

A ready-made raw TLS server: it greets each client with its verified identity as one JSON line, then
echoes every line back.

```
ezmtls-server echo --cert ~/my-ca/issued/web/fullchain.pem --key ~/my-ca/issued/web/key.pem \
    --ca ~/my-ca/public/ca.crt --crl ~/my-ca/public/crl-bundle.pem --listen 127.0.0.1:9443
```

An encrypted key's passphrase comes from `EZMTLS_KEY_PASSPHRASE`, or is prompted for.
