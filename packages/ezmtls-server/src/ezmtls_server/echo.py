"""A raw TCP mTLS echo server, for testing applications that do not speak HTTP.

On connect it sends one JSON line with the verified client identity, then echoes every line it
receives. Built on TLSServer: its limits, reloads and stop behaviour apply.
"""

import json

from ezmtls_server._base import Passphrase, StrPath
from ezmtls_server.tls import Connection, TLSServer

MAX_LINE = 64 * 1024


def echo_server(
    cert: StrPath,
    key: StrPath | None = None,
    *,
    ca: StrPath,
    crl: StrPath | None = None,
    key_passphrase: Passphrase | None = None,
    idle_timeout: float = 60.0,
    reload_interval: float = 5.0,
) -> TLSServer:
    """A TLSServer that greets each client with its identity as JSON, then echoes its lines."""
    server = TLSServer(
        cert,
        key,
        ca=ca,
        crl=crl,
        key_passphrase=key_passphrase,
        idle_timeout=idle_timeout,
        max_line=MAX_LINE,
        reload_interval=reload_interval,
    )

    @server.handler
    async def echo(conn: Connection) -> None:
        who = conn.peer
        hello = {
            "name": who.name,
            "role": who.role,
            "subject": who.subject,
            "serial": f"{who.serial:x}",
        }
        await conn.write(json.dumps(hello).encode() + b"\n")
        while line := await conn.readline():
            await conn.write(line)

    return server
