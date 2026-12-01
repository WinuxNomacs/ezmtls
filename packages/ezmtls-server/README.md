# ezmtls-server

Receive mutual TLS connections directly in Python, for when nothing such as nginx can sit in front of
your application. Part of the ezmtls family.

**Documentation: https://winuxnomacs.github.io/ezmtls/**

```
pip install ezmtls-server
```

Use it on a trusted network or behind a firewall. When you can put nginx in front of your app, prefer that
(`ezcerts nginx` generates the configuration).

HTTPS handlers, plain or `async` functions, with the client's verified identity in `req.peer`:

```python
from ezmtls_server import HTTPSServer, Request

server = HTTPSServer("fullchain.pem", "key.pem", ca="ca.crt", crl="crl-bundle.pem")


@server.post("/readings")
def store(req: Request) -> dict[str, object]:
    save(req.peer.name, req.json())  # your code
    return {"ok": True}


server.run("127.0.0.1:8443")
```

Raw TLS handlers, for protocols other than HTTP:

```python
from ezmtls_server import Connection, TLSServer

server = TLSServer("fullchain.pem", "key.pem", ca="ca.crt", crl="crl-bundle.pem")


@server.handler
async def handle(conn: Connection) -> None:
    await conn.write(f"hello {conn.peer.name}\n".encode())  # the client's verified identity
    while line := await conn.readline():
        await conn.write(line)


server.run("127.0.0.1:9443")
```

Built in: TLS 1.3 with client certificates required, deadlines for the handshake and every read and
write, a connection limit, certificate and CRL reloading, warnings before the CRL expires, and a
graceful stop on Ctrl+C. HTTPS answers every request, malformed or not, with a proper status.

`ezmtls-server echo` is a ready-made raw TLS test server: it greets each client with its identity and
echoes lines back.

```
ezmtls-server echo --cert fullchain.pem --key key.pem --ca ca.crt --crl crl-bundle.pem
```

Certificates come from [ezcerts](https://pypi.org/project/ezcerts/) (or any CA); clients connect with
[ezmtls](https://pypi.org/project/ezmtls/).

Python 3.12 or later, on Linux, macOS and Windows. MIT licence.
