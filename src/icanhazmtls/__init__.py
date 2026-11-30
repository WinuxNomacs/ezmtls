"""Mutual TLS made easy: a small CA, certificates, client SSL contexts and server-side helpers."""

from importlib.metadata import version

from icanhazmtls.ca import CertificateAuthority, IssuedCertificate, Profile, RevocationReason

__version__ = version("icanhazmtls")

__all__ = [
    "CertificateAuthority",
    "IssuedCertificate",
    "Profile",
    "RevocationReason",
    "__version__",
]
