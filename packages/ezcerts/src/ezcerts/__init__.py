"""A small two-tier certificate authority for mutual TLS: certificates, CRLs, the CA service
(enrollment, renewal, admin API) and nginx/compose/systemd generation. Clients use ezmtls."""

from importlib.metadata import version

from ezcerts.ca import CertificateAuthority, IssuedCertificate, Profile, RevocationReason

__version__ = version("ezcerts")

__all__ = [
    "CertificateAuthority",
    "IssuedCertificate",
    "Profile",
    "RevocationReason",
    "__version__",
]
