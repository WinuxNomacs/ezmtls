"""Exceptions raised by ezmtls. All derive from EzmtlsError, so callers can catch one type."""

__all__ = [
    "BadPassphraseError",
    "CABusyError",
    "CAExistsError",
    "CAStorageError",
    "CANotFoundError",
    "EzmtlsError",
    "InvalidNameError",
    "NameInUseError",
    "NameNotPermittedError",
    "PassphraseRequiredError",
    "PeerNotVerifiedError",
    "ProbeError",
    "RenewalRefusedError",
    "TokenRejectedError",
    "UnknownCertificateError",
    "UntrustedProxyError",
]


class EzmtlsError(Exception):
    """Base class for every error this package raises on purpose."""


class CABusyError(EzmtlsError):
    """A CA operation did not finish in time (the CA service's worker is stuck): try again."""


class CAExistsError(EzmtlsError):
    """`init` was asked to create a CA where one (or other files) already exists."""


class CAStorageError(EzmtlsError):
    """The CA's files or inventory cannot be written right now (read-only, disk full)."""


class CANotFoundError(EzmtlsError):
    """The given home folder does not hold a CA."""


class PassphraseRequiredError(EzmtlsError):
    """An operation needs a passphrase (to encrypt or to unlock a key) and none was given."""


class BadPassphraseError(EzmtlsError):
    """A key could not be unlocked with the passphrase given."""


class InvalidNameError(EzmtlsError):
    """A certificate name is not allowed (it is also used as a folder name)."""


class NameInUseError(EzmtlsError):
    """A certificate with this name already exists; renew it instead."""


class UnknownCertificateError(EzmtlsError):
    """No certificate with this name (or serial) exists in the CA."""


class NameNotPermittedError(EzmtlsError):
    """A subject alternative name falls outside the CA's name constraints."""


class TokenRejectedError(EzmtlsError):
    """An enrollment token is unknown, already used or expired."""


class RenewalRefusedError(EzmtlsError):
    """A renewal request does not meet the renewal policy (window, revocation, key reuse...)."""


class PeerNotVerifiedError(EzmtlsError):
    """The peer did not present a verified client certificate."""


class UntrustedProxyError(EzmtlsError):
    """Identity headers came from an address that is not a trusted proxy (could be forged)."""


class ProbeError(EzmtlsError):
    """`connect`/`probe`: the connection or TLS handshake failed; the message says why."""
