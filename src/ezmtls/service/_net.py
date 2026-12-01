"""Binding listening sockets with clear errors (shared by the CA service and `echo`, which must not
need the `server` extra)."""

import ipaddress
import socket

from ezmtls.errors import EzmtlsError


def bind(host: str, port: int) -> socket.socket:
    """A listening socket on `host` (an IP address) and `port`, or an EzmtlsError saying why not."""
    try:
        family = socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET
    except ValueError as exc:
        raise EzmtlsError(f"listen address must be an IP address, not {host!r}") from exc
    if not 0 <= port <= 65535:
        raise EzmtlsError(f"listen port must be 0-65535, not {port}")
    try:
        return socket.create_server((host, port), family=family, backlog=128)
    except OSError as exc:
        raise EzmtlsError(f"cannot listen on {host}:{port}: {exc.strerror or exc}") from exc
