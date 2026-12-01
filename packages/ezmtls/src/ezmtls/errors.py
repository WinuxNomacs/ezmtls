"""Exceptions raised by ezmtls. All derive from EzmtlsError, so callers can catch one type.

ezcerts and ezmtls-server derive their errors from EzmtlsError too.
"""

__all__ = [
    "BadPassphraseError",
    "CRLError",
    "ESTError",
    "EzmtlsError",
    "PassphraseRequiredError",
    "PeerNotVerifiedError",
    "ProbeError",
    "UntrustedProxyError",
]


class EzmtlsError(Exception):
    """Base class for every error the ezmtls packages raise on purpose."""


class PassphraseRequiredError(EzmtlsError):
    """An operation needs a passphrase (to encrypt or to unlock a key) and none was given."""


class BadPassphraseError(EzmtlsError):
    """A key could not be unlocked with the passphrase given."""


class PeerNotVerifiedError(EzmtlsError):
    """The peer did not present a verified client certificate."""


class UntrustedProxyError(EzmtlsError):
    """Identity headers came from an address that is not a trusted proxy (could be forged)."""


class ProbeError(EzmtlsError):
    """`connect`/`probe`: the connection or TLS handshake failed; the message says why."""


class ESTError(EzmtlsError):
    """An EST request failed: the server refused it (`status` is its HTTP status) or could not be
    reached (`status` is None)."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class CRLError(EzmtlsError):
    """The CRLs could not be fetched or are not acceptable, or the cached ones have expired."""
