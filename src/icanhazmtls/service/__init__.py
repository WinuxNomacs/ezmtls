"""The CA service: CA certificates and CRLs over HTTP, enrollment, renewal, whoami, admin API.

Needs the optional dependencies: ``pip install icanhazmtls[server]``.
"""

from icanhazmtls.service.core import CAService, ServiceConfig

__all__ = ["CAService", "ServiceConfig"]
