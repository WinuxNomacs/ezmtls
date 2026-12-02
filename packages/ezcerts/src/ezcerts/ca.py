"""A small two-tier certificate authority kept in one folder (the CA home).

Layout of a CA home::

    .gitignore              "*": the folder is never committed by accident
    .ezcerts.lock            held by every operation that changes the CA (see `ezcerts._lock`)
    settings.json           choices made at `init` (the CRL base URL)
    inventory.sqlite3       every certificate issued, and which are revoked
    root/ca.crt             trust anchor: give this to clients and servers
    root/ca.key             encrypted with the root passphrase; can be kept offline
    root/crl.pem            revocations by the root (of intermediates)
    intermediate/ca.crt     signs all leaf certificates
    intermediate/ca.key     encrypted with the CA passphrase
    intermediate/chain.pem  intermediate then root certificate
    intermediate/crl.pem    revocations of leaf certificates
    crl-bundle.pem          intermediate CRL then root CRL, the form nginx's ssl_crl needs
    public/                 ca.crt, chain.pem, crl.pem, root-crl.pem, crl-bundle.pem: everything
                            servers and containers need, kept current; mount this folder
    issued/<name>/          cert.pem, key.pem, chain.pem, fullchain.pem; archive/<serial>.pem
"""

import datetime as dt
import functools
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
from collections.abc import Callable, Iterable, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Any, Concatenate, Literal, Self, cast, get_args

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.asymmetric.types import (
    CertificateIssuerPrivateKeyTypes,
    CertificatePublicKeyTypes,
    PrivateKeyTypes,
)
from cryptography.hazmat.primitives.serialization import (
    BestAvailableEncryption,
    Encoding,
    NoEncryption,
    pkcs12,
)

from ezcerts import _x509
from ezcerts._inventory import Inventory, Record, TokenRecord
from ezcerts._lock import CALock
from ezcerts._x509 import NameConstraints, Profile, Revocation
from ezcerts.errors import (
    CAExistsError,
    CANotFoundError,
    CAStorageError,
    EzcertsError,
    InvalidNameError,
    NameInUseError,
    RenewalRefusedError,
    TokenRejectedError,
    UnknownCertificateError,
)
from ezmtls._files import atomic_write, read_bytes
from ezmtls.errors import EzmtlsError, PassphraseRequiredError

log = logging.getLogger(__name__)

__all__ = ["CertificateAuthority", "IssuedCertificate", "Profile", "RevocationReason"]

DEFAULT_ROOT_DAYS = 3650
DEFAULT_CA_DAYS = 1825
DEFAULT_SERVER_DAYS = 90
DEFAULT_CLIENT_DAYS = 30
DEFAULT_CRL_DAYS = 30
DEFAULT_ROOT_CRL_DAYS = 365
MAX_TOKEN_HOURS = 24 * 365
MIN_CA_PASSPHRASE = _x509.MIN_CA_PASSPHRASE

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")

RevocationReason = Literal[
    "unspecified",
    "key_compromise",
    "affiliation_changed",
    "superseded",
    "cessation_of_operation",
    "privilege_withdrawn",
]

Passphrase = str | bytes

_PEM = Encoding.PEM
_PKCS12_KEY_TYPES = (
    rsa.RSAPrivateKey,
    ec.EllipticCurvePrivateKey,
    ed25519.Ed25519PrivateKey,
    ed448.Ed448PrivateKey,
)


# Windows maps these to devices, with or without an extension; refused everywhere so CA folders
# stay portable.
_WINDOWS_DEVICES = frozenset(
    ["con", "prn", "aux", "nul", "conin$", "conout$"]
    + [f"{kind}{n}" for kind in ("com", "lpt") for n in "123456789"]
)


def _names(sans: Sequence[str]) -> Sequence[str]:
    """`sans` as given, refusing a single string (which would be split into its characters)."""
    if isinstance(sans, str | bytes):
        raise EzcertsError(
            f"sans must be a list of DNS names or IP addresses, not a single string: [{sans!r}]"
        )
    return sans


def parse_profile(value: "Profile | str") -> "Profile":
    """`value` as a Profile, or an EzmtlsError naming the two that exist."""
    try:
        return Profile(value)
    except ValueError:
        raise EzcertsError(f"unknown profile {value!r}: use 'server' or 'client'") from None


def validate_name(name: str) -> str:
    """Certificate names become folder names, so only a safe set of characters is allowed."""
    if not _NAME.fullmatch(name) or name in {".", ".."}:
        raise InvalidNameError(
            f"invalid certificate name {name!r}: use 1-64 letters, digits, '.', '_' or '-',"
            " starting with a letter or digit"
        )
    if name.endswith("."):
        # Windows drops trailing dots: "web." would share the folder of "web".
        raise InvalidNameError(f"invalid certificate name {name!r}: it must not end with '.'")
    if name.split(".", 1)[0].lower() in _WINDOWS_DEVICES:
        raise InvalidNameError(
            f"invalid certificate name {name!r}: Windows reserves it for a device"
        )
    return name


@dataclass(frozen=True)
class IssuedCertificate:
    """A certificate the CA issued, as recorded in its inventory."""

    name: str
    serial: int
    profile: Profile
    sans: tuple[str, ...]
    not_before: dt.datetime
    not_after: dt.datetime
    current: bool
    revoked_at: dt.datetime | None
    folder: Path

    @property
    def revoked(self) -> bool:
        """Whether the certificate has been revoked."""
        return self.revoked_at is not None

    def expired(self, at: dt.datetime | None = None) -> bool:
        """Whether it is past its expiry, now or at `at` (a timezone-aware datetime)."""
        if at is not None and at.utcoffset() is None:
            raise ValueError("give a timezone-aware datetime, such as datetime.now(datetime.UTC)")
        return (at or _x509.now()) >= self.not_after

    @property
    def cert_path(self) -> Path:
        """This certificate alone (PEM)."""
        return self.folder / "cert.pem"

    @property
    def key_path(self) -> Path:
        """The private key; absent when the certificate was issued from a CSR."""
        return self.folder / "key.pem"

    @property
    def chain_path(self) -> Path:
        """The intermediate CA certificate, which peers need to build the chain."""
        return self.folder / "chain.pem"

    @property
    def fullchain_path(self) -> Path:
        """This certificate followed by the intermediate: what a TLS endpoint presents."""
        return self.folder / "fullchain.pem"


def _locked[**P, R](
    method: Callable[Concatenate["CertificateAuthority", P], R],
) -> Callable[Concatenate["CertificateAuthority", P], R]:
    """Run a CA operation holding the CA folder's lock (reentrant within one CA object)."""

    @functools.wraps(method)
    def wrapper(self: "CertificateAuthority", *args: P.args, **kwargs: P.kwargs) -> R:
        with self._lock:  # pyright: ignore[reportPrivateUsage]
            return method(self, *args, **kwargs)

    return wrapper


class CertificateAuthority:
    """Root and intermediate CA in one folder. Create with `init`, reopen with `open`.

    The CA passphrase unlocks the intermediate key, needed to issue, renew, revoke and publish
    CRLs. The root passphrase is only needed by `init` and to refresh the root CRL.
    """

    def __init__(self, home: Path, inventory: Inventory, ca_passphrase: Passphrase | None) -> None:
        self.home = home
        self._inventory = inventory
        self._ca_passphrase = ca_passphrase
        self._lock = CALock(home)
        self.root_cert = _load_ca_cert(self.root_cert_path)
        self.ca_cert = _load_ca_cert(self.ca_cert_path)
        self._ca_key: CertificateIssuerPrivateKeyTypes | None = None
        self.crl_base_url = _load_settings(home).get("crl_base_url")
        if ca_passphrase is not None:
            self._ca_key = self._load_ca_key()

    def locked(self) -> AbstractContextManager[None]:
        """Hold the CA folder's lock across several operations (`with ca.locked(): ...`).

        Every operation that changes the CA takes it anyway; other ezcerts processes using the same
        folder wait for it (see `ezcerts._lock`).
        """
        return self._lock

    @classmethod
    def _create(cls, home: Path, inventory: Inventory, ca_passphrase: Passphrase | None) -> Self:
        try:
            return cls(home, inventory, ca_passphrase)
        except BaseException:
            inventory.close()
            raise

    # ----- paths -------------------------------------------------------------------------------

    @property
    def root_cert_path(self) -> Path:
        """The root certificate: the trust anchor to give every client and server."""
        return self.home / "root" / "ca.crt"

    @property
    def root_key_path(self) -> Path:
        """The encrypted root key; only `init` and the root CRL need it: keep it offline."""
        return self.home / "root" / "ca.key"

    @property
    def root_crl_path(self) -> Path:
        """The root CRL (revoked intermediates)."""
        return self.home / "root" / "crl.pem"

    @property
    def ca_cert_path(self) -> Path:
        """The intermediate CA certificate, which signs every leaf certificate."""
        return self.home / "intermediate" / "ca.crt"

    @property
    def ca_key_path(self) -> Path:
        """The encrypted intermediate key (CA passphrase)."""
        return self.home / "intermediate" / "ca.key"

    @property
    def ca_crl_path(self) -> Path:
        """The intermediate CRL (revoked leaf certificates)."""
        return self.home / "intermediate" / "crl.pem"

    @property
    def crl_bundle_path(self) -> Path:
        """Both CRLs, nearest first: the file for nginx's `ssl_crl`."""
        return self.home / "crl-bundle.pem"

    @property
    def public_dir(self) -> Path:
        """ca.crt, chain.pem and the CRLs, kept current: safe to share and to mount read-only."""
        return self.home / "public"

    @property
    def inventory_path(self) -> Path:
        """The SQLite inventory of every certificate; rebuilt from the files if lost."""
        return self.home / "inventory.sqlite3"

    def _folder(self, name: str) -> Path:
        return self.home / "issued" / validate_name(name)

    # ----- lifecycle ---------------------------------------------------------------------------

    @classmethod
    def init(
        cls,
        home: str | Path,
        name: str,
        *,
        root_passphrase: Passphrase,
        ca_passphrase: Passphrase,
        organization: str | None = None,
        permitted_dns: Iterable[str] = (),
        permitted_ips: Iterable[str] = (),
        root_days: int = DEFAULT_ROOT_DAYS,
        ca_days: int = DEFAULT_CA_DAYS,
        crl_days: int = DEFAULT_CRL_DAYS,
        root_crl_days: int = DEFAULT_ROOT_CRL_DAYS,
        crl_url: str | None = None,
    ) -> Self:
        """Create a new CA in `home`, which must not exist or be an empty folder.

        With `crl_url` (a base URL such as http://ca.internal, normally the CA service), every
        certificate names where its CRL is published: leaves `<crl_url>/crl.pem`, the intermediate
        `<crl_url>/root-crl.pem`. It is fixed for the life of the CA.
        """
        home = Path(home)
        if home.exists() and (not home.is_dir() or any(home.iterdir())):
            raise CAExistsError(f"{home} already exists and is not an empty folder")
        _check_ca_name(name)
        for days in (root_days, ca_days):
            _x509.check_lifetime(days)
        for domain in permitted_dns:
            _check_permitted_dns(domain)
        if (
            _x509.to_passphrase(root_passphrase) is None
            or _x509.to_passphrase(ca_passphrase) is None
        ):
            raise PassphraseRequiredError("both a root and a CA passphrase are required")
        for label, value in (("root", root_passphrase), ("CA", ca_passphrase)):
            length = len(value) if isinstance(value, str) else len(value.decode(errors="replace"))
            if length < _x509.MIN_CA_PASSPHRASE:
                raise EzcertsError(
                    f"the {label} passphrase must be at least {_x509.MIN_CA_PASSPHRASE} characters:"
                    " it protects a key that can be attacked offline if the file is ever copied"
                )
        try:
            constraints = NameConstraints(
                dns=tuple(d.strip().lower() for d in permitted_dns),
                ips=tuple(ipaddress.ip_network(i.strip(), strict=True) for i in permitted_ips),
            )
        except ValueError as exc:
            raise EzcertsError(f"invalid permitted IP range: {exc}") from exc
        base_url = _x509.check_crl_base_url(crl_url) if crl_url else None

        at = _x509.now()
        root_key = _x509.generate_key()
        root_cert = _x509.build_root(root_key, f"{name} Root CA", organization, root_days, at)
        ca_key = _x509.generate_key()
        ca_cert = _x509.build_intermediate(
            ca_key,
            f"{name} Intermediate CA",
            organization,
            root_cert,
            root_key,
            constraints,
            ca_days,
            at,
            crl_url=f"{base_url}/root-crl.pem" if base_url else None,
        )

        home.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            home.chmod(0o700)  # the inventory and the folders follow the umask otherwise
        atomic_write(home / ".gitignore", b"# Private CA material: never commit.\n*\n")
        settings = {"crl_base_url": base_url}
        atomic_write(home / "settings.json", json.dumps(settings, indent=2).encode() + b"\n")
        atomic_write(
            home / "root" / "ca.key", _x509.ca_key_bytes(root_key, root_passphrase), private=True
        )
        atomic_write(home / "root" / "ca.crt", _x509.cert_pem(root_cert))
        atomic_write(
            home / "intermediate" / "ca.key",
            _x509.ca_key_bytes(ca_key, ca_passphrase),
            private=True,
        )
        atomic_write(home / "intermediate" / "ca.crt", _x509.cert_pem(ca_cert))
        atomic_write(
            home / "intermediate" / "chain.pem", _x509.cert_pem(ca_cert) + _x509.cert_pem(root_cert)
        )
        inventory, _ = Inventory.open(home / "inventory.sqlite3")
        ca = cls._create(home, inventory, ca_passphrase)
        try:
            ca._write_root_crl(root_key, root_crl_days, at)
            ca.crl(days=crl_days)
            inventory.mark_complete()
        except BaseException:
            ca.close()
            raise
        log.info("created CA %r in %s", name, home)
        return ca

    @classmethod
    def open(cls, home: str | Path, *, ca_passphrase: Passphrase | None = None) -> Self:
        """Open an existing CA. Without a CA passphrase it can list and export but not issue."""
        home = Path(home)
        for required in ("root/ca.crt", "intermediate/ca.crt", "intermediate/ca.key"):
            if not (home / required).is_file():
                raise CANotFoundError(f"{home} is not a CA home (missing {required})")
        # A missing inventory is rebuilt too: starting empty would un-revoke certificates.
        missing = not (home / "inventory.sqlite3").exists()
        inventory, set_aside = Inventory.open(home / "inventory.sqlite3")
        try:
            ca = cls._create(home, inventory, ca_passphrase)
        except BaseException:
            inventory.close()
            raise
        if missing or set_aside is not None or not inventory.is_complete():
            reason = (
                f"unreadable file moved to {set_aside}"
                if set_aside
                else "it was missing"
                if missing
                else "it was empty or never finished"
            )
            try:
                ca._rebuild_inventory()
            except BaseException:
                ca.close()
                raise
            log.warning("rebuilt the inventory from the certificates on disk (%s)", reason)
            ca.inventory_rebuilt = True
        else:
            try:
                ca._record_strays()
            except BaseException:
                ca.close()
                raise
        ca.recovered_inventory = set_aside
        return ca

    recovered_inventory: Path | None = None
    """When `open` found the inventory unreadable: where the old file was moved."""

    inventory_rebuilt: bool = False
    """True when `open` rebuilt a missing or unreadable inventory from the files on disk."""

    def close(self) -> None:
        """Close the inventory database. A `with` block calls this for you."""
        self._inventory.close()

    def _reopen_inventory(self) -> None:
        """Read the inventory afresh from the next operation on (see `Inventory.reopen`): for a
        long-running owner such as the CA service, before each operation."""
        self._inventory.reopen()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    # ----- keys --------------------------------------------------------------------------------

    def _load_ca_key(self) -> CertificateIssuerPrivateKeyTypes:
        return _x509.issuer_key(self.ca_key_path.read_bytes(), self._ca_passphrase, "CA key")

    def _build_leaf(
        self,
        public_key: CertificatePublicKeyTypes,
        common_name: str,
        profile: Profile,
        sans: Sequence[x509.GeneralName],
        ca_cert: x509.Certificate,
        ca_key: CertificateIssuerPrivateKeyTypes,
        days: int,
        at: dt.datetime,
    ) -> x509.Certificate:
        url = f"{self.crl_base_url}/crl.pem" if self.crl_base_url else None
        return _x509.build_leaf(
            public_key, common_name, profile, sans, ca_cert, ca_key, days, at, crl_url=url
        )

    def _signing_key(self) -> CertificateIssuerPrivateKeyTypes:
        if self._ca_key is None:
            raise PassphraseRequiredError("the CA passphrase is required for this operation")
        return self._ca_key

    # ----- issuing -----------------------------------------------------------------------------

    @_locked
    def issue_server(
        self,
        name: str,
        sans: Sequence[str],
        *,
        days: int = DEFAULT_SERVER_DAYS,
        key_passphrase: Passphrase | None = None,
    ) -> IssuedCertificate:
        """Issue a server certificate (TLS server use only) for the given DNS names and IPs."""
        self._require_new(name)
        general = [_x509.parse_san(s) for s in _names(sans)]
        return self._issue(name, Profile.SERVER, general, days, key_passphrase)

    @_locked
    def issue_client(
        self,
        name: str,
        *,
        sans: Sequence[str] = (),
        days: int = DEFAULT_CLIENT_DAYS,
        key_passphrase: Passphrase | None = None,
    ) -> IssuedCertificate:
        """Issue a client certificate (TLS client use only).

        It always carries the URI `urn:ezmtls:client:<name>` as its identity, plus any DNS
        names or IPs given.
        """
        self._require_new(name)
        general = [_x509.client_identity(name), *(_x509.parse_san(s) for s in _names(sans))]
        return self._issue(name, Profile.CLIENT, general, days, key_passphrase)

    @_locked
    def sign_csr(
        self,
        name: str,
        csr_pem: bytes,
        profile: Profile | str,
        *,
        days: int | None = None,
        replace: bool = False,
        revoke_old: bool = False,
    ) -> IssuedCertificate:
        """Issue a certificate for a key the requester keeps.

        DNS names and IPs come from the CSR; a CSR asking for any other kind of name (an email,
        a URI, an ezmtls identity) is refused. A client certificate always gets its own identity.

        With `replace=True` an existing certificate of that name is superseded (a renewal).
        """
        profile = parse_profile(profile)
        csr = _x509.load_csr(csr_pem)
        old = self._inventory.current(validate_name(name))
        if old is not None and not replace:
            raise NameInUseError(f"a certificate named {name!r} exists; pass replace=True to renew")
        if old is None:
            self._require_new(name)
        if old is not None and old.profile != profile.value:
            raise EzcertsError(f"{name!r} is a {old.profile} certificate, not {profile.value}")
        general = _requested_names(csr, name)
        if profile is Profile.CLIENT:
            general.insert(0, _x509.client_identity(name))
        if days is None:
            days = DEFAULT_SERVER_DAYS if profile is Profile.SERVER else DEFAULT_CLIENT_DAYS
        cert = self._build_leaf(
            csr.public_key(),
            name,
            profile,
            general,
            self.ca_cert,
            self._signing_key(),
            days,
            _x509.now(),
        )
        issued = self._store(name, profile, cert, key=None, key_passphrase=None, from_csr=True)
        if old is not None and revoke_old:
            self._revoke_serial(old.serial, "superseded")
        return issued

    @_locked
    def renew(
        self,
        name: str,
        *,
        days: int | None = None,
        revoke_old: bool = False,
        key_passphrase: Passphrase | None = None,
    ) -> IssuedCertificate:
        """Issue a replacement with a new key and the same names.

        The old certificate stays valid until it expires (so deployments can switch over) unless
        `revoke_old` is set. Certificates issued from a CSR are renewed with
        `sign_csr(replace=True)`.
        """
        old = self._current(name)
        if old.from_csr:
            raise EzcertsError(
                f"{name!r} was issued from a CSR; renew it by signing a new CSR with replace=True"
            )
        profile = Profile(old.profile)
        general = [_x509.general_name(s) for s in old.sans]
        lifetime = _lifetime_days(old) if days is None else days
        issued = self._issue(name, profile, general, lifetime, key_passphrase)
        if revoke_old:
            self._revoke_serial(old.serial, "superseded")
        return issued

    @_locked
    def issue_admin(
        self,
        name: str,
        *,
        days: int = DEFAULT_CLIENT_DAYS,
        key_passphrase: Passphrase | None = None,
    ) -> IssuedCertificate:
        """Issue an admin client certificate for the CA service's loopback admin API.

        It carries `urn:ezmtls:admin:<name>` instead of the client identity. Admin
        certificates are only issued and renewed here (the CLI), never through the service.
        """
        self._require_new(name)
        return self._issue(name, Profile.CLIENT, [_x509.admin_identity(name)], days, key_passphrase)

    # ----- enrollment tokens -------------------------------------------------------------------

    @_locked
    def create_token(
        self,
        name: str,
        profile: Profile | str,
        *,
        sans: Sequence[str] = (),
        days: int | None = None,
        valid_hours: float = 24,
    ) -> str:
        """A one-time token with which a new client or server can enroll through the service.

        The certificate's names are fixed here, not taken from the request: a server token must
        list them in `sans`. Only a hash of the token is stored; the token is shown once.
        """
        profile = parse_profile(profile)
        self._require_new(name)
        if self._inventory.open_token_for(name, _x509.now()):
            raise NameInUseError(f"an unused enrollment token for {name!r} already exists")
        if profile is Profile.SERVER and not sans:
            raise EzcertsError("a server enrollment token needs at least one DNS name or IP")
        if not (0 < valid_hours <= MAX_TOKEN_HOURS):  # also refuses NaN and infinity
            raise EzcertsError(
                f"a token's validity must be more than 0 and at most {MAX_TOKEN_HOURS} hours"
            )
        names = [_x509.san_to_str(_x509.parse_san(s)) for s in _names(sans)]
        if days is None:
            days = DEFAULT_SERVER_DAYS if profile is Profile.SERVER else DEFAULT_CLIENT_DAYS
        _x509.check_lifetime(days)
        if days < 1:
            raise EzcertsError("a certificate must be valid for at least 1 day")
        _x509.check_lifetime(days)  # refused now, not at enrollment
        constraints = _x509.name_constraints_of(self.ca_cert)
        _x509.check_constraints([_x509.parse_san(s) for s in names], constraints)
        token = "ezm_" + secrets.token_urlsafe(32)
        at = _x509.now()
        self._inventory.add_token(
            token_hash=_token_hash(token),
            name=name,
            profile=profile.value,
            sans=names,
            days=days,
            created_at=at,
            expires_at=at + dt.timedelta(hours=valid_hours),
        )
        return token

    @_locked
    def enroll(self, token: str, csr_pem: bytes, *, name: str | None = None) -> IssuedCertificate:
        """Issue the certificate a token was created for, for the key in the CSR (single use).
        With `name` (EST sends it with the token), a token created for another name is rejected
        and stays usable.

        Asked again with the same token and a CSR for the same key while the token has not
        expired (the first answer was lost), it returns the certificate already issued; any other
        key is rejected."""
        return self._enroll(token, lambda: _x509.load_csr(csr_pem).public_key(), name)

    @_locked
    def enroll_with_server_key(self, token: str, *, name: str | None = None) -> IssuedCertificate:
        """Like `enroll`, but the CA generates the key (EST serverkeygen, for devices that cannot).
        The key is stored unencrypted with the certificate, as for `issue_client`; hand it over
        (`IssuedCertificate.key_path`) over a protected channel only."""
        return self._enroll(token, None, name)

    def _enroll(
        self,
        token: str,
        public_key: Callable[[], CertificatePublicKeyTypes] | None,
        name: str | None,
    ) -> IssuedCertificate:
        self._signing_key()
        token_hash = _token_hash(token.strip())
        # The token first: a wrong token gets "rejected" (401), and no CSR work is done for it.
        record = self._inventory.take_token(token_hash, _x509.now())
        if record is None:
            again = self._enrollment_again(token_hash, public_key, name)
            if again is not None:
                return again
            raise TokenRejectedError("the enrollment token is unknown, already used or expired")
        if name is not None and name != record.name:
            self._inventory.release_token(token_hash)
            raise TokenRejectedError("the enrollment token is not for this name")
        try:
            return self._issue_for_token(record, public_key)
        except BaseException:
            # Issuing failed (a disk-full write, the name taken meanwhile): give the token back so
            # the device can retry. Safe: the CA lock is held for the whole enrollment.
            self._inventory.release_token(token_hash)
            raise

    def _enrollment_again(
        self,
        token_hash: str,
        public_key: Callable[[], CertificatePublicKeyTypes] | None,
        name: str | None,
    ) -> IssuedCertificate | None:
        """The certificate a used, unexpired token already produced, if the request is for its
        key: only the device holding that key can sign such a CSR. Not for CA-made keys."""
        if public_key is None:
            return None
        used = self._inventory.used_token(token_hash, _x509.now())
        if used is None or (name is not None and name != used.name):
            return None
        return self._answer_again(used.name, public_key(), "enrollment")

    def _answer_again(
        self, name: str, public_key: CertificatePublicKeyTypes, what: str
    ) -> IssuedCertificate | None:
        """The current certificate of `name` if it is valid and for `public_key`."""
        current = self._inventory.current(name)
        if current is None or current.revoked or _x509.now() >= current.not_after:
            return None
        try:
            cert = x509.load_pem_x509_certificate(
                self._folder(name).joinpath("cert.pem").read_bytes()
            )
        except (OSError, ValueError):
            return None
        if cert.serial_number != current.serial or cert.public_key() != public_key:
            return None
        log.info(
            "%s of %r asked again with the same key: answered with serial %x, already issued",
            what,
            name,
            current.serial,
        )
        return self._issued(current)

    def _issue_for_token(
        self, record: TokenRecord, public_key: Callable[[], CertificatePublicKeyTypes] | None
    ) -> IssuedCertificate:
        profile = Profile(record.profile)
        general = [_x509.parse_san(s) for s in record.sans]
        if profile is Profile.CLIENT:
            general.insert(0, _x509.client_identity(record.name))
        self._require_new(record.name)
        key: ec.EllipticCurvePrivateKey | None = None
        if public_key is None:
            key = _x509.generate_key()
            new_public: CertificatePublicKeyTypes = key.public_key()
        else:
            new_public = public_key()
        cert = self._build_leaf(
            new_public,
            record.name,
            profile,
            general,
            self.ca_cert,
            self._signing_key(),
            record.days,
            _x509.now(),
        )
        return self._store(
            record.name, profile, cert, key=key, key_passphrase=None, from_csr=key is None
        )

    @_locked
    def renew_with_csr(
        self,
        serial: int,
        csr_pem: bytes,
        *,
        fingerprint_sha256: str,
        window_days: float,
        revoke_old: bool = False,
        allow_same_key: bool = False,
    ) -> IssuedCertificate:
        """Renew the certificate with this serial for a new key, under the renewal policy.

        Used by the service for a client authenticated with its current certificate, whose SHA-256
        fingerprint (of the DER) must match the stored certificate: a serial alone is not proof.
        Refused unless the certificate is the current one of its name, unrevoked, unexpired, within
        `window_days` of expiry, not an admin certificate, and the CSR holds a different key
        (unless `allow_same_key`: for keys in hardware, RFC 7030's "renewal"). Names and lifetime
        are kept; the CSR's names are ignored.

        Asked again for a certificate already replaced (the first answer was lost), with the
        replaced certificate's fingerprint and a CSR for the key of the certificate that replaced
        it, it returns that certificate (if still valid): only the device holding that key can sign
        such a CSR. Any other key is refused.
        """
        csr = _x509.load_csr(csr_pem)
        return self._renew(
            serial,
            csr.public_key(),
            fingerprint_sha256,
            window_days,
            revoke_old=revoke_old,
            allow_same_key=allow_same_key,
        )

    @_locked
    def renew_with_server_key(
        self,
        serial: int,
        *,
        fingerprint_sha256: str,
        window_days: float,
        revoke_old: bool = False,
    ) -> IssuedCertificate:
        """Like `renew_with_csr`, but the CA generates the new key (EST serverkeygen), stored
        unencrypted with the certificate as for `issue_client`."""
        return self._renew(serial, None, fingerprint_sha256, window_days, revoke_old=revoke_old)

    def _renew(
        self,
        serial: int,
        public_key: CertificatePublicKeyTypes | None,
        fingerprint_sha256: str,
        window_days: float,
        *,
        revoke_old: bool,
        allow_same_key: bool = False,
    ) -> IssuedCertificate:
        self._signing_key()
        old = self._inventory.by_serial(serial)
        at = _x509.now()
        if old is None:
            raise RenewalRefusedError("this certificate was not issued by this CA")
        if not old.current:
            again = self._renewal_again(old, public_key, fingerprint_sha256, at)
            if again is not None:
                return again
        if old.revoked:
            raise RenewalRefusedError("this certificate is revoked")
        if not old.current:
            raise RenewalRefusedError("this certificate has already been replaced")
        if at >= old.not_after:
            raise RenewalRefusedError("this certificate has expired")
        if any(s.startswith(_x509.ADMIN_URN_PREFIX) for s in old.sans):
            raise RenewalRefusedError("admin certificates are renewed with the CLI only")
        if old.not_after - at > dt.timedelta(days=window_days):
            opens = old.not_after - dt.timedelta(days=window_days)
            raise RenewalRefusedError(f"renewal opens {opens:%Y-%m-%d %H:%M} UTC")
        try:
            current = x509.load_pem_x509_certificate(
                self._folder(old.name).joinpath("cert.pem").read_bytes()
            )
        except (OSError, ValueError) as exc:
            raise CAStorageError(f"the stored certificate of {old.name!r} cannot be read") from exc
        stored = hashlib.sha256(current.public_bytes(Encoding.DER)).hexdigest()
        if not hmac.compare_digest(stored, fingerprint_sha256.lower()):
            raise RenewalRefusedError("the presented certificate is not the current certificate")
        key: ec.EllipticCurvePrivateKey | None = None
        if public_key is None:
            key = _x509.generate_key()
            new_public: CertificatePublicKeyTypes = key.public_key()
        else:
            new_public = public_key
        if current.public_key() == new_public and not allow_same_key:
            raise RenewalRefusedError(
                "the renewal request must use a new key (this CA service does not allow renewing"
                " with the same key)"
            )
        profile = Profile(old.profile)
        general = [_x509.general_name(s) for s in old.sans]
        cert = self._build_leaf(
            new_public,
            old.name,
            profile,
            general,
            self.ca_cert,
            self._signing_key(),
            _lifetime_days(old),
            at,
        )
        issued = self._store(
            old.name, profile, cert, key=key, key_passphrase=None, from_csr=key is None
        )
        if revoke_old:
            self._revoke_serial(old.serial, "superseded")
        return issued

    def _renewal_again(
        self,
        old: Record,
        public_key: CertificatePublicKeyTypes | None,
        fingerprint_sha256: str,
        at: dt.datetime,
    ) -> IssuedCertificate | None:
        """The certificate that replaced `old`, for a renewal asked again (see `renew_with_csr`)."""
        if public_key is None or at >= old.not_after:
            return None
        if old.revoked and old.reason != "superseded":
            return None
        archived = self._folder(old.name) / "archive" / f"{old.serial:x}.pem"
        try:
            presented = x509.load_pem_x509_certificate(archived.read_bytes())
        except (OSError, ValueError):
            return None
        stored = hashlib.sha256(presented.public_bytes(Encoding.DER)).hexdigest()
        if not hmac.compare_digest(stored, fingerprint_sha256.lower()):
            return None
        return self._answer_again(old.name, public_key, "renewal")

    def _require_new(self, name: str) -> None:
        if self._inventory.name_exists(validate_name(name)):
            raise NameInUseError(f"a certificate named {name!r} already exists; renew it instead")
        other = self._inventory.name_ignoring_case(name)
        if other is not None:
            # Windows and macOS folders ignore case: "Bob" would overwrite the files of "bob".
            raise NameInUseError(
                f"a certificate named {other!r} exists; names may not differ only in case"
            )

    def _issue(
        self,
        name: str,
        profile: Profile,
        sans: list[x509.GeneralName],
        days: int,
        key_passphrase: Passphrase | None,
    ) -> IssuedCertificate:
        ca_key = self._signing_key()
        key = _x509.generate_key()
        cert = self._build_leaf(
            key.public_key(), name, profile, sans, self.ca_cert, ca_key, days, _x509.now()
        )
        return self._store(
            name, profile, cert, key=key, key_passphrase=key_passphrase, from_csr=False
        )

    def _store(
        self,
        name: str,
        profile: Profile,
        cert: x509.Certificate,
        *,
        key: PrivateKeyTypes | None,
        key_passphrase: Passphrase | None,
        from_csr: bool,
    ) -> IssuedCertificate:
        folder = self._folder(name)
        old_cert = folder / "cert.pem"
        if old_cert.is_file():
            previous = x509.load_pem_x509_certificate(old_cert.read_bytes())
            if self._inventory.by_serial(previous.serial_number) is not None:
                atomic_write(
                    folder / "archive" / f"{previous.serial_number:x}.pem", old_cert.read_bytes()
                )
        # Files first, then the inventory: a crash in between leaves an unrecorded certificate
        # that the next attempt simply overwrites.
        if key is not None:
            atomic_write(folder / "key.pem", _x509.key_to_pem(key, key_passphrase), private=True)
        else:
            (folder / "key.pem").unlink(missing_ok=True)
        cert_bytes = _x509.cert_pem(cert)
        chain = _x509.cert_pem(self.ca_cert)
        atomic_write(folder / "cert.pem", cert_bytes)
        atomic_write(folder / "chain.pem", chain)
        atomic_write(folder / "fullchain.pem", cert_bytes + chain)
        sans = [_x509.san_to_str(s) for s in _x509.sans_of(cert)]
        self._inventory.add(
            serial=cert.serial_number,
            name=name,
            profile=profile.value,
            subject=cert.subject.rfc4514_string(),
            sans=sans,
            not_before=cert.not_valid_before_utc,
            not_after=cert.not_valid_after_utc,
            from_csr=from_csr,
        )
        log.info("issued %s certificate %r serial %x", profile.value, name, cert.serial_number)
        return self._issued(self._inventory.require(cert.serial_number))

    # ----- queries -----------------------------------------------------------------------------

    def _issued(self, record: Record) -> IssuedCertificate:
        return IssuedCertificate(
            name=record.name,
            serial=record.serial,
            profile=Profile(record.profile),
            sans=record.sans,
            not_before=record.not_before,
            not_after=record.not_after,
            current=record.current,
            revoked_at=record.revoked_at,
            folder=self._folder(record.name),
        )

    def _current(self, name: str) -> Record:
        record = self._inventory.current(validate_name(name))
        if record is None:
            raise UnknownCertificateError(f"no certificate named {name!r}")
        return record

    def get(self, name: str) -> IssuedCertificate:
        """The current certificate of that name."""
        return self._issued(self._current(name))

    def list(self, *, include_superseded: bool = False) -> list[IssuedCertificate]:
        """Certificates in the inventory, oldest first within each name."""
        return [self._issued(r) for r in self._inventory.all() if r.current or include_superseded]

    # ----- revocation --------------------------------------------------------------------------

    @_locked
    def revoke(
        self, name: str, *, reason: RevocationReason = "unspecified", serial: int | None = None
    ) -> IssuedCertificate:
        """Revoke the current certificate of `name` (or one of its older ones, by serial).

        The intermediate CRL and the CRL bundle are rewritten straight away.
        """
        if serial is None:
            record = self._current(name)
        else:
            record = self._inventory.by_serial(serial)
            if record is None or record.name != name:
                raise UnknownCertificateError(f"no certificate of {name!r} with serial {serial:x}")
        self._signing_key()
        self._revoke_serial(record.serial, reason)
        return self._issued(self._inventory.require(record.serial))

    def _revoke_serial(self, serial: int, reason: RevocationReason) -> None:
        if reason not in get_args(RevocationReason):
            # Other CRL reason codes (remove_from_crl, certificate_hold) mean "not revoked" or
            # "on hold" to verifiers: a certificate revoked with them would still be accepted.
            allowed = ", ".join(get_args(RevocationReason))
            raise EzcertsError(f"unknown revocation reason {reason!r}: use one of {allowed}")
        if self._inventory.revoke(serial, _x509.now(), reason):
            log.info("revoked serial %x (%s)", serial, reason)
        try:
            self.crl(days=self._crl_days_in_use())
        except (OSError, EzmtlsError) as exc:
            raise EzcertsError(
                f"serial {serial:x} is revoked in the inventory, but publishing the CRL failed"
                f" ({exc}); run `ezcerts crl` to publish it (the CA service retries by itself)"
            ) from exc

    def _crl_days_in_use(self) -> int:
        """The lifetime of the published intermediate CRL (the CA service's --crl-days, say), so a
        revocation does not shorten or stretch it; the default when it cannot be read."""
        try:
            crl = x509.load_pem_x509_crl(read_bytes(self.ca_crl_path))
        except (OSError, ValueError):
            return DEFAULT_CRL_DAYS
        if crl.next_update_utc is None:
            return DEFAULT_CRL_DAYS
        return max(1, round((crl.next_update_utc - crl.last_update_utc) / dt.timedelta(days=1)))

    def unpublished_revocations(self) -> int:
        """How many revocations in the inventory the published intermediate CRL does not list
        (all of them when the CRL cannot be read): non-zero means a CRL must be published."""
        revoked = {r.serial for r in self._inventory.revoked() if r.revoked_at is not None}
        if not revoked:
            return 0
        try:
            crl = x509.load_pem_x509_crl(read_bytes(self.ca_crl_path))
        except (OSError, ValueError):
            return len(revoked)
        return len(revoked - {entry.serial_number for entry in crl})

    @_locked
    def crl(
        self,
        *,
        days: int = DEFAULT_CRL_DAYS,
        root_passphrase: Passphrase | None = None,
        root_days: int = DEFAULT_ROOT_CRL_DAYS,
    ) -> dt.datetime:
        """Publish a fresh intermediate CRL (and root CRL, when the root passphrase is given).

        Peers that check CRLs reject connections once a CRL is past its next-update time, so run
        this on a schedule well inside `days`. Returns when the intermediate CRL expires.
        """
        at = _x509.now()
        if root_passphrase is not None:
            root_key = _x509.issuer_key(
                self.root_key_path.read_bytes(), root_passphrase, "root key"
            )
            self._write_root_crl(root_key, root_days, at)
        revoked = [
            Revocation(r.serial, r.revoked_at, x509.ReasonFlags[r.reason or "unspecified"])
            for r in self._inventory.revoked()
            if r.revoked_at is not None
        ]
        # Revocation is never undone: entries of the genuine CRLs already published stay, even if
        # the inventory lost them (damaged, rebuilt without the certificate's file).
        listed = {r.serial for r in revoked}
        for old in self._genuine_crls():
            for entry in old:
                if entry.serial_number not in listed:
                    listed.add(entry.serial_number)
                    revoked.append(
                        Revocation(
                            entry.serial_number, entry.revocation_date_utc, _reason_of(entry)
                        )
                    )
        crl = _x509.build_crl(
            self.ca_cert, self._signing_key(), revoked, self._inventory.next_crl_number(), days, at
        )
        atomic_write(self.ca_crl_path, crl.public_bytes(_PEM))
        self._write_bundle()
        return _x509.next_update(crl)

    def _write_root_crl(
        self, root_key: CertificateIssuerPrivateKeyTypes, days: int, at: dt.datetime
    ) -> None:
        number = 1
        if self.root_crl_path.is_file():
            old = x509.load_pem_x509_crl(self.root_crl_path.read_bytes())
            number = old.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number + 1
            revoked = [
                Revocation(r.serial_number, r.revocation_date_utc, _reason_of(r)) for r in old
            ]
        else:
            revoked = []
        crl = _x509.build_crl(self.root_cert, root_key, revoked, number, days, at)
        atomic_write(self.root_crl_path, crl.public_bytes(_PEM))
        if self.ca_crl_path.is_file():
            self._write_bundle()

    def _write_bundle(self) -> None:
        # Nearest CA first, as nginx expects.
        bundle = self.ca_crl_path.read_bytes() + self._root_crl_bytes()
        atomic_write(self.crl_bundle_path, bundle)
        self._write_public(bundle)

    def _write_public(self, bundle: bytes) -> None:
        """Mirror everything public into public/, the one folder servers and containers mount.

        Containers must mount a folder, not single files: files here are replaced by rename, and a
        single-file bind mount would keep showing the old file.
        """
        public = self.public_dir
        root = self.root_cert_path.read_bytes()
        chain = self.ca_cert_path.read_bytes() + root
        atomic_write(public / "ca.crt", root)
        atomic_write(public / "chain.pem", chain)
        atomic_write(public / "crl.pem", self.ca_crl_path.read_bytes())
        atomic_write(public / "root-crl.pem", self.root_crl_path.read_bytes())
        atomic_write(public / "crl-bundle.pem", bundle)

    def crl_expiry(self) -> tuple[dt.datetime, dt.datetime]:
        """Next-update times of the intermediate and root CRLs."""
        try:
            ca_next = _x509.next_update(x509.load_pem_x509_crl(read_bytes(self.ca_crl_path)))
        except (OSError, ValueError) as exc:
            raise EzcertsError(
                f"{self.ca_crl_path} is missing or damaged: run `ezcerts crl` to publish a new one"
            ) from exc
        root_next = _x509.next_update(x509.load_pem_x509_crl(self._root_crl_bytes()))
        return ca_next, root_next

    def _root_crl_bytes(self) -> bytes:
        """The root CRL file, checked: only the root key can replace it, so say how."""
        try:
            data = read_bytes(self.root_crl_path)
            x509.load_pem_x509_crl(data)
        except (OSError, ValueError) as exc:
            raise EzcertsError(
                f"{self.root_crl_path} is missing or damaged: republish it where the root key is,"
                " with `ezcerts crl --with-root`"
            ) from exc
        return data

    # ----- export ------------------------------------------------------------------------------

    def export(
        self,
        name: str,
        fmt: Literal["pem", "pkcs12"] = "pem",
        *,
        key_passphrase: Passphrase | None = None,
        export_passphrase: Passphrase | None = None,
    ) -> bytes:
        """One file holding the private key, certificate and intermediate.

        "pem": key followed by the full chain (key re-encrypted with `export_passphrase` if given).
        "pkcs12": a .p12 bundle, encrypted with `export_passphrase` if given.
        `key_passphrase` unlocks the stored key if it was issued encrypted.
        """
        issued = self.get(name)
        if not issued.key_path.is_file():
            record = self._inventory.current(name)
            if record is not None and record.from_csr:
                raise EzcertsError(f"{name!r} was issued from a CSR: the CA does not hold its key")
            raise CAStorageError(f"the key file of {name!r} is missing: {issued.key_path}")
        key = _x509.load_key(issued.key_path.read_bytes(), key_passphrase, f"key of {name!r}")
        cert = x509.load_pem_x509_certificate(issued.cert_path.read_bytes())
        if fmt == "pem":
            return _x509.key_to_pem(key, export_passphrase) + issued.fullchain_path.read_bytes()
        if fmt == "pkcs12":
            password = _x509.to_passphrase(export_passphrase)
            encryption = BestAvailableEncryption(password) if password else NoEncryption()
            if not isinstance(key, _PKCS12_KEY_TYPES):
                raise EzcertsError(f"the key of {name!r} cannot be stored in PKCS#12")
            return pkcs12.serialize_key_and_certificates(
                name.encode(), key, cert, [self.ca_cert], encryption
            )
        raise EzcertsError(f"unknown export format {fmt!r}: use 'pem' or 'pkcs12'")

    # ----- recovery ----------------------------------------------------------------------------

    @_locked
    def _rebuild_inventory(self) -> None:
        """Recreate the inventory from issued/ and the intermediate's CRLs (with revocations).

        Only files signed by the intermediate count: certificates must be issued by it, and CRLs
        signed by it. Revocations are merged from every copy of the CRL the CA keeps and the CRL
        number never goes backwards, so restoring one old copy cannot un-revoke a certificate.
        """
        with self._inventory.rebuilding():
            self._rebuild_records()

    def _rebuild_records(self) -> None:
        revocations: dict[int, tuple[dt.datetime, str]] = {}
        for crl in self._genuine_crls():
            number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
            self._inventory.set_crl_number_at_least(number)
            for entry in crl:
                reason = _reason_of(entry)
                revocations.setdefault(
                    entry.serial_number,
                    (entry.revocation_date_utc, reason.name if reason else "unspecified"),
                )
        issued = self.home / "issued"
        folders = sorted(p for p in issued.iterdir() if p.is_dir()) if issued.is_dir() else []
        for folder in folders:
            try:
                name = validate_name(folder.name)
            except InvalidNameError:
                log.warning("skipping %s: not a valid certificate name", folder)
                continue
            files = [(p, False) for p in sorted((folder / "archive").glob("*.pem"))]
            files.append((folder / "cert.pem", True))
            for path, current in files:
                if not path.is_file():
                    continue
                try:
                    cert = x509.load_pem_x509_certificate(path.read_bytes())
                except (ValueError, OSError) as exc:
                    # Its revocation, if any, still reaches every new CRL (see `crl`).
                    log.warning("skipping %s: unreadable (%s)", path, exc)
                    continue
                try:
                    cert.verify_directly_issued_by(self.ca_cert)
                except (ValueError, TypeError, InvalidSignature):
                    log.warning("skipping %s: not issued by this CA's intermediate", path)
                    continue
                profile = _profile_of(cert)
                if profile is None or self._inventory.by_serial(cert.serial_number) is not None:
                    continue
                revoked_at, reason = revocations.get(cert.serial_number, (None, None))
                self._inventory.add(
                    serial=cert.serial_number,
                    name=name,
                    profile=profile.value,
                    subject=cert.subject.rfc4514_string(),
                    sans=[_x509.san_to_str(s) for s in _x509.sans_of(cert)],
                    not_before=cert.not_valid_before_utc,
                    not_after=cert.not_valid_after_utc,
                    from_csr=current and not (folder / "key.pem").is_file(),
                    current=current,
                    revoked_at=revoked_at,
                    reason=reason,
                )

    def _record_strays(self) -> None:
        """Record current certificates on disk that the inventory lacks: an operation interrupted
        between writing the files and recording them (a crash, a full disk). Otherwise such a
        certificate could never be revoked. Only files the intermediate signed count.

        A first look runs without the lock (the usual case finds nothing); if it finds any, the
        check runs again holding it, since another process may be recording those very files."""
        if self._find_strays():
            with self._lock:
                for path, cert, name, profile in self._find_strays():
                    self._record_stray(path, cert, name, profile)

    def _find_strays(self) -> Sequence[tuple[Path, x509.Certificate, str, Profile]]:
        issued = self.home / "issued"
        if not issued.is_dir():
            return []
        found: list[tuple[Path, x509.Certificate, str, Profile]] = []
        for path in sorted(issued.glob("*/cert.pem")):
            try:
                cert = x509.load_pem_x509_certificate(path.read_bytes())
            except (OSError, ValueError):
                continue
            if self._inventory.by_serial(cert.serial_number) is not None:
                continue
            try:
                cert.verify_directly_issued_by(self.ca_cert)
                name = validate_name(path.parent.name)
            except (ValueError, TypeError, InvalidSignature, InvalidNameError):
                continue
            profile = _profile_of(cert)
            if profile is not None:
                found.append((path, cert, name, profile))
        return found

    def _record_stray(
        self, path: Path, cert: x509.Certificate, name: str, profile: Profile
    ) -> None:
        self._inventory.add(
            serial=cert.serial_number,
            name=name,
            profile=profile.value,
            subject=cert.subject.rfc4514_string(),
            sans=[_x509.san_to_str(s) for s in _x509.sans_of(cert)],
            not_before=cert.not_valid_before_utc,
            not_after=cert.not_valid_after_utc,
            from_csr=not (path.parent / "key.pem").is_file(),
        )
        log.warning(
            "recorded certificate %r serial %x, left unrecorded by an interrupted operation",
            name,
            cert.serial_number,
        )

    def _genuine_crls(self) -> Sequence[x509.CertificateRevocationList]:
        """Every intermediate CRL in the CA folder that the intermediate really signed."""
        sources = [
            self.ca_crl_path,
            self.crl_bundle_path,
            self.public_dir / "crl.pem",
            self.public_dir / "crl-bundle.pem",
        ]
        found: list[x509.CertificateRevocationList] = []
        for path in sources:
            if not path.is_file():
                continue
            for block in _PEM_CRL.findall(path.read_bytes()):
                try:
                    crl = x509.load_pem_x509_crl(block)
                except ValueError:
                    log.warning("skipping an unreadable CRL in %s", path)
                    continue
                if crl.issuer != self.ca_cert.subject:
                    continue  # the root's CRL in a bundle
                if not crl.is_signature_valid(cast(Any, self.ca_cert.public_key())):
                    log.warning("skipping a CRL in %s: not signed by the intermediate", path)
                    continue
                found.append(crl)
        return found


_PEM_CRL = re.compile(rb"-----BEGIN X509 CRL-----.+?-----END X509 CRL-----", re.DOTALL)


# The subjects are "<name> Root CA" and "<name> Intermediate CA", at most 64 characters (X.509).
_MAX_CA_NAME = 64 - len(" Intermediate CA")


def _check_ca_name(name: str) -> None:
    if not name.strip():
        raise EzcertsError("the CA needs a name (it appears in its certificates)")
    if len(name) > _MAX_CA_NAME:
        raise EzcertsError(
            f"the CA name must be at most {_MAX_CA_NAME} characters, not {len(name)}"
        )


def _check_permitted_dns(domain: str) -> None:
    value = domain.strip()
    if not value:
        raise EzcertsError("a permitted DNS name must not be empty (it would permit everything)")
    if "*" in value:
        raise EzcertsError(
            f"a permitted DNS name has no wildcard: {value!r} (example.com already covers"
            " its subdomains)"
        )
    if not value.isascii():
        raise EzcertsError(
            f"permitted DNS names are written as A-labels (punycode, xn--...): {value!r}"
        )


def _load_ca_cert(path: Path) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(path.read_bytes())
    except ValueError as exc:
        raise EzcertsError(f"{path} is not a PEM certificate: the file is damaged") from exc


def _load_settings(home: Path) -> dict[str, Any]:
    path = home / "settings.json"
    if not path.is_file():
        return {}  # CAs created before settings existed
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise EzcertsError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise EzcertsError(f"{path} must hold a JSON object")
    return cast(dict[str, Any], data)


def _requested_names(csr: x509.CertificateSigningRequest, name: str) -> list[x509.GeneralName]:
    """The DNS names and IPs a CSR asks for. Anything else is refused, never copied: identities
    (the `urn:ezmtls:` URIs) are the CA's to assign. The requester's own client identity is
    tolerated (it is added anyway)."""
    own = _x509.client_identity(name)
    names: list[x509.GeneralName] = []
    for san in _x509.csr_sans(csr):
        if san == own:
            continue
        if not isinstance(san, x509.DNSName | x509.IPAddress):
            raise EzcertsError(
                f"the CSR asks for {_x509.san_to_str(san)!r}: only DNS names and IP addresses"
                " are taken from a CSR"
            )
        names.append(san)
    return names


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _lifetime_days(record: Record) -> int:
    span = record.not_after - record.not_before - _x509.CLOCK_SKEW
    return max(1, round(span.total_seconds() / 86400))


def _reason_of(entry: x509.RevokedCertificate) -> x509.ReasonFlags | None:
    try:
        return entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
    except x509.ExtensionNotFound:
        return None


def _profile_of(cert: x509.Certificate) -> Profile | None:
    try:
        usages = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return None
    if x509.oid.ExtendedKeyUsageOID.SERVER_AUTH in usages:
        return Profile.SERVER
    if x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH in usages:
        return Profile.CLIENT
    return None
