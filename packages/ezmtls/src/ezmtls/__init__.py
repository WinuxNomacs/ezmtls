"""Mutual TLS made easy, client side: SSL contexts with a client certificate, peer identities for
servers, and `ezmtls connect`. The CA is ezcerts; the ready-made server is ezmtls-server."""

from importlib.metadata import version

from ezmtls.tls import PeerIdentity, client_context, peer_identity, server_context

__version__ = version("ezmtls")

__all__ = ["PeerIdentity", "__version__", "client_context", "peer_identity", "server_context"]
