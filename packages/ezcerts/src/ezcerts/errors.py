"""Exceptions raised by ezcerts. All derive from EzcertsError, itself an
`ezmtls.errors.EzmtlsError`, so callers can catch one type for every ezmtls package. Passphrase
errors come from `ezmtls.errors`.
"""

from ezmtls.errors import EzmtlsError

__all__ = [
    "CABusyError",
    "CAExistsError",
    "CANotFoundError",
    "CAStorageError",
    "EzcertsError",
    "InvalidNameError",
    "NameInUseError",
    "NameNotPermittedError",
    "RenewalRefusedError",
    "TokenRejectedError",
    "UnknownCertificateError",
]


class EzcertsError(EzmtlsError):
    """Base class for every error ezcerts raises on purpose."""


class CABusyError(EzcertsError):
    """A CA operation did not finish in time (the CA service's worker is stuck): try again."""


class CAExistsError(EzcertsError):
    """`init` was asked to create a CA where one (or other files) already exists."""


class CAStorageError(EzcertsError):
    """The CA's files or inventory cannot be written right now (read-only, disk full)."""


class CANotFoundError(EzcertsError):
    """The given home folder does not hold a CA."""


class InvalidNameError(EzcertsError):
    """A certificate name is not allowed (it is also used as a folder name)."""


class NameInUseError(EzcertsError):
    """A certificate with this name already exists; renew it instead."""


class UnknownCertificateError(EzcertsError):
    """No certificate with this name (or serial) exists in the CA."""


class NameNotPermittedError(EzcertsError):
    """A subject alternative name falls outside the CA's name constraints."""


class TokenRejectedError(EzcertsError):
    """An enrollment token is unknown, already used or expired."""


class RenewalRefusedError(EzcertsError):
    """A renewal request does not meet the renewal policy (window, revocation, key reuse...)."""
