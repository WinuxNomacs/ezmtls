"""Mutual TLS made easy, client side: SSL contexts with a client certificate, peer identities for
servers, and `ezmtls connect`. The CA is ezcerts; the ready-made server is ezmtls-server."""

from importlib.metadata import version

__version__ = version("ezmtls")

__all__ = ["__version__"]
