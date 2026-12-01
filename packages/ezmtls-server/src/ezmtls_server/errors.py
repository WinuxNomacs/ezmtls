"""Exceptions raised by ezmtls-server. All derive from `ezmtls.errors.EzmtlsError`."""

from ezmtls.errors import EzmtlsError

__all__ = ["IdleTimeoutError", "LineTooLongError"]


class IdleTimeoutError(EzmtlsError, TimeoutError):
    """The client sent nothing (or did not read what was sent) within the idle timeout."""


class LineTooLongError(EzmtlsError):
    """The client sent a line longer than the server's `max_line`."""
