"""Exceptions raised by ezmtls-server. All derive from `ezmtls.errors.EzmtlsError`."""

from ezmtls.errors import EzmtlsError

__all__ = ["HTTPError", "IdleTimeoutError", "LineTooLongError"]


class IdleTimeoutError(EzmtlsError, TimeoutError):
    """The client sent nothing (or did not read what was sent) within the idle timeout."""


class LineTooLongError(EzmtlsError):
    """The client sent a line longer than the server's `max_line`."""


class HTTPError(EzmtlsError):
    """Raise it in an HTTPS handler to answer with `status` and `message` (as JSON
    `{"error": message}`)."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message
