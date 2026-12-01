"""A raw TCP mTLS echo server, for testing applications that do not speak HTTP.

On connect it sends one JSON line with the verified client identity, then echoes every line it
receives. Limits: lines up to 64 KiB, connections idle for `idle_timeout` seconds are closed.
The CRL is reloaded when its file changes, so revocations apply to new connections.
"""

import asyncio
import contextlib
import json
import logging
import socket
import ssl
from pathlib import Path

from cryptography import x509

from ezmtls.ca import CertificateAuthority
from ezmtls.errors import EzmtlsError
from ezmtls.tls import PeerIdentity, ReloadableServerContext

log = logging.getLogger(__name__)

MAX_LINE = 64 * 1024


class EchoServer:
    def __init__(
        self,
        home: Path,
        cert_name: str,
        *,
        idle_timeout: float = 60.0,
        crl_poll_interval: float = 30.0,
    ) -> None:
        with CertificateAuthority.open(home) as ca:
            cert = ca.get(cert_name)
            self._crl = ca.crl_bundle_path
            self.tls = ReloadableServerContext(
                cert.fullchain_path, cert.key_path, ca=ca.root_cert_path, crl=self._crl
            )
        self._idle = idle_timeout
        self._poll = crl_poll_interval
        self._crl_mtime = self._crl.stat().st_mtime_ns

    async def serve(
        self,
        host: str,
        port: int,
        started: asyncio.Event | None = None,
        *,
        sock: socket.socket | None = None,
    ) -> None:
        """Serve until cancelled; on `sock` (already bound, see `service._net.bind`) if given."""
        if sock is not None:
            server = await asyncio.start_server(
                self._handle, sock=sock, ssl=self.tls.context, limit=MAX_LINE
            )
        else:
            server = await asyncio.start_server(
                self._handle, host, port, ssl=self.tls.context, limit=MAX_LINE
            )
        self.port = int(server.sockets[0].getsockname()[1])
        watcher = asyncio.create_task(self._watch_crl())
        try:
            async with server:
                if started is not None:
                    started.set()
                await server.serve_forever()
        finally:
            watcher.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await watcher

    async def _watch_crl(self) -> None:
        while True:
            await asyncio.sleep(self._poll)
            try:
                mtime = self._crl.stat().st_mtime_ns
                if mtime != self._crl_mtime:
                    self.tls.reload()
                    self._crl_mtime = mtime
                    log.info("reloaded the CRL")
            except (OSError, ssl.SSLError, EzmtlsError) as exc:
                log.error("could not reload the CRL, keeping the previous one: %s", exc)
            except Exception:
                # Never let the watcher die quietly: the server would keep an old CRL for good.
                log.exception(
                    "unexpected error reloading the CRL; keeping the previous one, retrying"
                )

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            ssl_object: ssl.SSLObject | None = writer.get_extra_info("ssl_object")
            der = ssl_object.getpeercert(binary_form=True) if ssl_object else None
            if not der:
                return
            who = PeerIdentity.from_certificate(x509.load_der_x509_certificate(der))
            hello = {
                "name": who.name,
                "role": who.role,
                "subject": who.subject,
                "serial": f"{who.serial:x}",
            }
            writer.write(json.dumps(hello).encode() + b"\n")
            async with asyncio.timeout(self._idle):
                await writer.drain()
            while True:
                async with asyncio.timeout(self._idle):
                    line = await reader.readline()
                if not line:
                    break
                writer.write(line)
                async with asyncio.timeout(self._idle):  # a client that never reads
                    await writer.drain()
        except (TimeoutError, asyncio.LimitOverrunError, ValueError):
            pass  # idle too long, or a line over the limit: close the connection
        except (ConnectionError, ssl.SSLError) as exc:
            log.debug("connection ended: %s", exc)
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError, ssl.SSLError):
                await writer.wait_closed()
