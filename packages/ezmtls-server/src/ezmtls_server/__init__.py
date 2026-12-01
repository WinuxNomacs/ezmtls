"""Receive mutual TLS connections directly in Python, for when nothing (such as nginx) can sit in
front of the application. Use it behind a firewall or on a trusted network."""

from importlib.metadata import version

__version__ = version("ezmtls-server")

__all__ = ["__version__"]
