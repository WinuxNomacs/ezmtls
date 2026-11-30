"""Exceptions raised by icanhazmtls. All derive from IcanhazError, so callers can catch one type."""


class IcanhazError(Exception):
    """Base class for every error this package raises on purpose."""


class CAExistsError(IcanhazError):
    """`init` was asked to create a CA where one (or other files) already exists."""


class CANotFoundError(IcanhazError):
    """The given home folder does not hold a CA."""


class PassphraseRequiredError(IcanhazError):
    """An operation needs a passphrase (to encrypt or to unlock a key) and none was given."""


class BadPassphraseError(IcanhazError):
    """A key could not be unlocked with the passphrase given."""


class InvalidNameError(IcanhazError):
    """A certificate name is not allowed (it is also used as a folder name)."""


class NameInUseError(IcanhazError):
    """A certificate with this name already exists; renew it instead."""


class UnknownCertificateError(IcanhazError):
    """No certificate with this name (or serial) exists in the CA."""


class NameNotPermittedError(IcanhazError):
    """A subject alternative name falls outside the CA's name constraints."""


class TokenRejectedError(IcanhazError):
    """An enrollment token is unknown, already used or expired."""


class RenewalRefusedError(IcanhazError):
    """A renewal request does not meet the renewal policy (window, revocation, key reuse...)."""
