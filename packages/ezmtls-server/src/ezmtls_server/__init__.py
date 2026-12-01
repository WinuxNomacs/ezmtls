"""Receive mutual TLS connections directly in Python, for when nothing (such as nginx) can sit in
front of the application. Use it behind a firewall or on a trusted network."""

from importlib.metadata import version

from ezmtls_server.https import HTTPSServer, Request, Response
from ezmtls_server.tls import Connection, TLSServer

__version__ = version("ezmtls-server")

__all__ = ["Connection", "HTTPSServer", "Request", "Response", "TLSServer", "__version__"]
