"""The authentication context shared by every resource client.

An :class:`AuthContext` holds one tenant (with its cloud), one set of credentials, one token
cache and (for user flows) one account. It creates MSAL applications on demand, one per client id,
because the Microsoft first-party client ids differ per resource. A managed identity context
holds no credential at all: the Azure host it runs on issues its tokens. An application can also
have the host's managed identity as its credential.

The context implements the Azure SDK ``TokenCredential`` protocol, and its :attr:`aio`
attribute implements ``AsyncTokenCredential``, so any ``azure-*`` SDK client accepts it as
``credential=``.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import importlib.util
import json
import logging
import sys
import threading
import time
import webbrowser
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import Future
from dataclasses import dataclass, replace
from pathlib import Path
from types import TracebackType
from typing import TYPE_CHECKING, Any, Self

import msal
import requests
from azure.core.credentials import AccessToken, AccessTokenInfo, TokenRequestOptions
from msal import BrowserInteractionTimeoutError, TokenCache
from msal.exceptions import MsalServiceError

# Not exported from msal. The only way to choose a browser per sign-in on Windows, where
# acquire_token_interactive always uses the default; see .local/DECISIONS.md.
from msal.oauth2cli.authcode import AuthCodeReceiver

from azure_auth.auth import cng, fallback
from azure_auth.auth import managed_identity as host_identity
from azure_auth.auth.cache import CacheKind, DiskTokenCache, build_cache
from azure_auth.auth.credentials import (
    AppCredential,
    CertStoreCredential,
    ManagedIdentityAssertionCredential,
    PemCertificateCredential,
    SecretCredential,
)
from azure_auth.auth.errors import (
    AccountSelectionRequired,
    AuthError,
    BrokerUnavailable,
    InteractionRequired,
    PartnerSignInInterrupted,
    broker_status,
    entra_error_codes,
    error_from_msal_result,
    with_entra_answer,
)
from azure_auth.auth.tenant import (
    DEFAULT_LOOKUP_TIMEOUT,
    MULTI_TENANT_AUTHORITIES,
    Tenant,
    UserRealm,
    as_guid,
    look_up_user_realm,
)
from azure_auth.clouds import Cloud, get_cloud
from azure_auth.constants import AZURE_POWERSHELL_CLIENT_ID
from azure_auth.errors import network_error

if TYPE_CHECKING:
    # The clients import this module, so these are imported where they are used.
    from azure_auth._sync.base import ResourceClient as SyncResourceClient
    from azure_auth.clients.base import ResourceClient

_LOGGER = logging.getLogger(__name__)

# A cached token is reused until it is this close to expiry.
_REFRESH_MARGIN_SECONDS = 300

# What every MSAL application tells Entra it can do. ``CP1`` means "I handle claims
# challenges": the clients answer a 401 that carries one by signing in again with its claims
# (clients/base.py). Without it no resource ever sends a challenge, and a token simply runs
# until it expires. With it, Graph and Exchange issue long-lived tokens and revoke them within
# minutes of an account being disabled, a password change or a forced sign-out: continuous
# access evaluation.
_CLIENT_CAPABILITIES = ["CP1"]

# How long a browser sign-in waits for the person before it is abandoned, unless the context
# is given ``browser_timeout``. Without a limit, a closed browser window leaves MSAL
# waiting for a redirect that never arrives.
_DEFAULT_BROWSER_TIMEOUT_SECONDS = 120

_TokenKey = tuple[str, frozenset[str]]

# What a customer context was made with, beyond its tenant and username: the cloud the
# customer tenant is in (as given, looked up or defaulted), the caller's before_browser_opens
# and retry_partner.
_CustomerSettings = tuple[Cloud, Callable[[], object] | None, bool]

# The client id a managed identity's tokens are remembered under. The identity endpoint takes
# no client id for a system-assigned identity, and a user-assigned identity's is fixed, so one
# key serves the flow.
_MANAGED_IDENTITY_KEY = "managed-identity"

# MSAL's ``token_source`` for a token Entra issued in that request, through a sign-in or the
# refresh token; the others are its cache and the Windows broker, which has a cache of its own.
_SOURCE_ENTRA = "identity_provider"

# The broker's status for a person who closed its sign-in window (seen live 2026-09-29).
_BROKER_CANCELLED_STATUS = "Status_UserCanceled"

# The names this process has registered browsers under with ``webbrowser``. Each registration
# appends to webbrowser's try order, so a command is registered once, not at every sign-in.
_registered_browsers: set[str] = set()


def _lookup_clouds(clouds: Iterable[Cloud | str] | None) -> tuple[Cloud, ...] | None:
    """Resolve ``lookup_clouds`` now, so a wrong name fails the constructor, not a lookup.

    Args:
        clouds: Clouds or cloud names, or ``None`` for the lookup's default.

    Returns:
        The clouds, or ``None`` for the lookup's default.

    Raises:
        ValueError: If ``clouds`` is empty or names an unknown cloud.
    """
    if clouds is None:
        return None
    resolved = tuple(get_cloud(cloud) for cloud in clouds)
    if not resolved:
        raise ValueError("lookup_clouds names no cloud whose sign-in host to ask")
    return resolved


def _browser_command(browser: str | Path | Sequence[str]) -> tuple[str, ...]:
    """Turn the ``browser`` argument into a program and its arguments.

    Args:
        browser: A program, as a name on ``PATH`` or a path, or a sequence of the program
            followed by its arguments.

    Returns:
        The program followed by its arguments.

    Raises:
        ValueError: If no program is named.
    """
    command = (str(browser),) if isinstance(browser, str | Path) else tuple(browser)
    if not command or not command[0]:
        raise ValueError("browser must name a program")
    return command


def _register_browser(command: tuple[str, ...]) -> str:
    """Register a browser command with ``webbrowser``, leaving the default browser alone.

    Args:
        command: The program followed by its arguments.

    Returns:
        The name the command is registered under, for MSAL's ``browser_name``. It never
        contains ``%s``, which ``webbrowser.get`` would read as a command line.
    """
    digest = hashlib.sha256("\0".join(command).encode()).hexdigest()[:16]
    name = f"azure-auth-{digest}"
    if name not in _registered_browsers:
        # Not preferred, so it goes to the end of the try order and the default stays first.
        # "%s" is where webbrowser puts the sign-in address.
        webbrowser.register(name, None, webbrowser.BackgroundBrowser([*command, "%s"]))
        _registered_browsers.add(name)
    return name


def _broker_installed() -> bool:
    """Report whether the Windows authentication broker runtime can be used.

    Returns:
        ``True`` on Windows with the ``broker`` extra installed.
    """
    return sys.platform == "win32" and importlib.util.find_spec("pymsalruntime") is not None


def _broker_failed(result: dict[str, Any]) -> bool:
    """Tell a broker that could not sign the person in from a person who said no.

    Args:
        result: What the broker's interactive sign-in returned.

    Returns:
        ``True`` when the broker failed, so the browser may take over. ``False`` for a token,
        for a cancel, which is the person's answer and must not open a browser, and for an
        error from Entra.
    """
    if result.get("error") != "broker_error":
        return False
    return broker_status(result) != _BROKER_CANCELLED_STATUS


def _as_text(value: str | bytes | None) -> str | None:
    """Decode PEM material given as bytes.

    Args:
        value: Text, bytes or ``None``.

    Returns:
        The value as text, or ``None``.
    """
    if isinstance(value, bytes):
        return value.decode("ascii")
    return value


def _build_credential(
    *,
    client_secret: str | None,
    certificate_thumbprint: str | None,
    certificate_store: cng.StoreLocation,
    certificate_pem: str | bytes | None,
    private_key_pem: str | bytes | None,
    certificate_pfx: bytes | str | Path | None,
    certificate_password: str | None,
    managed_identity_client_id: str | None,
) -> AppCredential | None:
    """Turn the constructor's credential arguments into one credential object.

    Args:
        client_secret: A client secret.
        certificate_thumbprint: SHA-1 thumbprint of a certificate in the Windows store.
        certificate_store: ``CurrentUser`` or ``LocalMachine``.
        certificate_pem: A certificate in PEM format.
        private_key_pem: The private key for ``certificate_pem``.
        certificate_pfx: A PKCS#12 archive, as bytes or a path.
        certificate_password: Password for ``private_key_pem`` or ``certificate_pfx``.
        managed_identity_client_id: The client id of a user-assigned identity of the host.

    Returns:
        The credential, or ``None`` when no credential was given (a user flow).

    Raises:
        ValueError: If more than one kind of credential was given, a PEM pair is
            incomplete, or ``managed_identity_client_id`` is not a GUID.
    """
    kinds = [
        client_secret is not None,
        certificate_thumbprint is not None,
        certificate_pem is not None or private_key_pem is not None,
        certificate_pfx is not None,
        managed_identity_client_id is not None,
    ]
    if sum(kinds) > 1:
        raise ValueError(
            "Give only one of client_secret, certificate_thumbprint, "
            "certificate_pem/private_key_pem, certificate_pfx or managed_identity_client_id"
        )
    if managed_identity_client_id is not None:
        identity_client_id = as_guid(managed_identity_client_id)
        if identity_client_id is None:
            raise ValueError(
                "managed_identity_client_id is the client id (a GUID) of a user-assigned "
                f"identity; got {managed_identity_client_id!r}"
            )
        return ManagedIdentityAssertionCredential(identity_client_id)
    if client_secret is not None:
        return SecretCredential(client_secret)
    if certificate_thumbprint is not None:
        return CertStoreCredential(certificate_thumbprint, certificate_store)
    if certificate_pfx is not None:
        return PemCertificateCredential.from_pfx(certificate_pfx, certificate_password)
    if certificate_pem is not None or private_key_pem is not None:
        certificate_text = _as_text(certificate_pem)
        private_key_text = _as_text(private_key_pem)
        if certificate_text is None or private_key_text is None:
            raise ValueError("certificate_pem and private_key_pem must be given together")
        return PemCertificateCredential(certificate_text, private_key_text, certificate_password)
    return None


def _resource_from_scopes(scopes: Sequence[str]) -> str:
    """Turn a token request's scopes into the resource the identity endpoint takes.

    Args:
        scopes: The scopes requested.

    Returns:
        The resource: the one scope without its ``/.default``. A trailing slash before it
        stays, so ``https://management.core.windows.net//.default`` gives the resource with
        the slash it is registered with.

    Raises:
        ValueError: If there is not exactly one scope, or it is not ``<resource>/.default``.
    """
    suffix = "/.default"
    if len(scopes) != 1 or not scopes[0].endswith(suffix) or len(scopes[0]) == len(suffix):
        raise ValueError(
            "A managed identity gets a token for one resource at a time, requested as "
            f"'<resource>/.default'; got {list(scopes)!r}"
        )
    return scopes[0][: -len(suffix)]


def _token_claims(token: str) -> dict[str, Any]:
    """Read the claims of an access token, without validating it.

    Args:
        token: A JWT access token.

    Returns:
        The payload's claims, or nothing when the token cannot be decoded.
    """
    parts = token.split(".")
    if len(parts) < 2:  # a JWT is header.payload[.signature]
        return {}
    try:
        payload = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (binascii.Error, ValueError):
        return {}
    return dict(payload) if isinstance(payload, dict) else {}


@dataclass(frozen=True)
class _Given:
    """What a context was built with, as the context uses it.

    The constructor's arguments, each in the form the rest of the context works with: the
    credential as an object, the cache built, the browser as a command. Frozen, so a context
    from :meth:`AuthContext.get_tenant_context` shares its parent's by reference: the child
    differs from the parent in its tenant and in whether it may prompt, in nothing it was
    given.

    Attributes:
        tenant: The tenant as given, a string to look up or a :class:`Tenant`; ``None`` for a
            managed identity given its cloud instead.
        cloud: The cloud as given, for a managed identity; else ``None``.
        managed_identity: Whether the context signs in as the host's managed identity.
        client_id: The client id, or ``None``.
        username: The user principal name of a user flow, or ``None``.
        credential: The app flow's credential, or ``None`` for a user flow.
        cache: The MSAL token cache every application of the context writes to.
        broker: Whether to use the Windows authentication broker.
        broker_fallback: Whether the browser may stand in for a broker that cannot be used.
        browser_timeout: Seconds a browser sign-in waits for the person.
        browser: The browser command, or ``None`` for the system default.
        before_browser_opens: Called right before each browser window opens, or ``None``.
        lookup_clouds: The clouds whose sign-in hosts lookups ask, or ``None`` for the
            lookup's default.
        lookup_timeout: Seconds each lookup request may take.
    """

    tenant: str | Tenant | None
    cloud: Cloud | None
    managed_identity: bool
    client_id: str | None
    username: str | None
    credential: AppCredential | None
    cache: Any
    broker: bool
    broker_fallback: bool
    browser_timeout: float
    browser: tuple[str, ...] | None
    before_browser_opens: Callable[[], object] | None
    lookup_clouds: tuple[Cloud, ...] | None
    lookup_timeout: float


class AuthContext:
    """Credentials, cache and account for one tenant.

    A context runs one of three flows: a *user flow* (``username`` given, no credential), an
    *app flow* (``client_id`` plus a secret, a certificate, or the host's managed identity as
    the application's credential), or a *managed identity flow* (``managed_identity=True``, on
    an Azure host, with no credential at all). Authentication is lazy: nothing happens until
    the first token is requested.

    Everything known about the tenant is in :attr:`tenant`, a :class:`Tenant`: its GUID, its
    cloud, a domain name and its OpenID Connect configuration. Given a GUID or domain name,
    the context looks the tenant up itself, so a tenant in any Microsoft cloud works without
    saying which. Given a :class:`Tenant`, it uses it as it is. A user flow given no tenant
    finds it from the username (:meth:`Tenant.lookup_user`). A managed identity can be
    given its cloud instead, and learns its tenant from its first token.

    Example:
        >>> auth = AuthContext(username="admin@contoso.com")  # doctest: +SKIP
        >>> token = auth.get_token("https://management.azure.com/.default")  # doctest: +SKIP
    """

    def __init__(
        self,
        tenant: str | Tenant | None = None,
        *,
        cloud: Cloud | str | None = None,
        managed_identity: bool = False,
        client_id: str | None = None,
        username: str | None = None,
        client_secret: str | None = None,
        certificate_thumbprint: str | None = None,
        certificate_store: cng.StoreLocation = "CurrentUser",
        certificate_pem: str | bytes | None = None,
        private_key_pem: str | bytes | None = None,
        certificate_pfx: bytes | str | Path | None = None,
        certificate_password: str | None = None,
        managed_identity_client_id: str | None = None,
        cache: CacheKind = "memory",
        cache_path: str | Path | None = None,
        cache_reminder: str | Path | None = None,
        keyring_unlock_prompt: bool = True,
        broker: bool = False,
        broker_fallback: bool = True,
        browser_timeout: float = _DEFAULT_BROWSER_TIMEOUT_SECONDS,
        browser: str | Path | Sequence[str] | None = None,
        before_browser_opens: Callable[[], object] | None = None,
        lookup_clouds: Iterable[Cloud | str] | None = None,
        lookup_timeout: float = DEFAULT_LOOKUP_TIMEOUT,
    ) -> None:
        """Configure the context, looking the tenant up when it is given as a string or not at all.

        The tenant lookup (:meth:`Tenant.lookup`) is one unauthenticated request to each public
        sign-in host, the commercial and US government ones unless ``lookup_clouds`` says
        otherwise, made at the same time. A user flow given no tenant runs the user lookup
        first (:meth:`Tenant.lookup_user`), to the same hosts: it gives the domain to look up.
        Nothing else touches the network until the first token is requested.

        Args:
            tenant: Tenant id (GUID) or verified domain name, to look up; or a
                :class:`Tenant`, used as it is. Build a :class:`Tenant` by hand, with the
                GUID and the cloud, to skip every lookup; a wrong cloud then fails when used:
                an app sign-in at once, a user's at the first request. Optional for a user
                flow: without it, the tenant is found from ``username``, which costs one more
                request than a domain name. A personal Microsoft account's address
                (``gmail.com``, ``outlook.com``) gives the personal-account tenant; give the
                tenant for a personal account used in another tenant. Required for an app
                flow, and for a managed identity unless ``cloud`` is given instead.
            cloud: For a managed identity only: the cloud, as a :class:`~azure_auth.Cloud`
                or its name, in place of ``tenant``. No lookup is made; the tenant's GUID is
                read from the first token. A managed identity has tokens for its own tenant
                only, so the GUID is never needed to get one; the clients need the cloud, for
                their hosts. Give ``tenant`` instead when in doubt: it works for every flow.
            managed_identity: Sign in as the managed identity of the Azure host this process
                runs on: a virtual machine, a Container Apps job, App Service, Functions,
                Azure Arc or Service Fabric. The host's identity endpoint issues the tokens;
                there is no credential to give and nothing is written to disk. ``client_id``
                names a user-assigned identity; without it, the host's system-assigned
                identity is used. Nothing is read from the environment to choose the
                identity. Tokens are requested for one resource at a time, as
                ``<resource>/.default``. Never falls back to another flow.
            client_id: Application (client) id. App flows need one, here or on the resource
                client. For user flows it overrides the first-party default of every
                resource client. For a managed identity, the client id of a user-assigned
                identity; leave it out for the system-assigned identity.
            username: User principal name. Required for user flows; selects the cached
                account, pre-fills the sign-in page, and gives the tenant when ``tenant`` is
                left out. Not allowed for app flows.
            client_secret: Client secret for an app flow.
            certificate_thumbprint: SHA-1 thumbprint of a certificate in the Windows
                certificate store (``My``). The private key may be non-exportable.
            certificate_store: ``CurrentUser`` (default) or ``LocalMachine``.
            certificate_pem: Certificate in PEM format, used with ``private_key_pem``.
            private_key_pem: Private key in PEM format.
            certificate_pfx: PKCS#12 archive as bytes or a path.
            certificate_password: Password for ``private_key_pem`` or ``certificate_pfx``.
            managed_identity_client_id: For an app flow on an Azure host: the client id of a
                user-assigned managed identity assigned to the host, as the application's
                credential. The application registration needs a federated credential that
                trusts the identity, in the same tenant. The identity's token for the cloud's
                token exchange audience is presented in place of a secret or certificate; it
                is kept in memory only, whatever ``cache`` is. ``client_id`` is the
                application's. Fails as :class:`ManagedIdentityUnavailable` off Azure, and
                never falls back. Reaches this tenant only: :meth:`get_tenant_context` refuses
                any other.
            cache: ``memory`` (default) or ``disk`` for an encrypted cache, written by
                :meth:`flush_cache` and when the process exits. On Windows the tokens are in
                the cache file, encrypted with DPAPI. On macOS they are in the Keychain. On
                Linux they are in the desktop's keyring, and ``disk`` needs the ``disk-cache``
                extra (``azure-auth[disk-cache]``).
            cache_path: Location of the disk cache. Defaults to the per-user cache directory.
            cache_reminder: Windows only, with ``cache="disk"``: where to put a shortcut that
                opens the folder holding the cache file, so the sign-in on disk is not
                forgotten. A path ending in ``.url`` is the shortcut's own file; any other
                path is a folder, and the shortcut goes in it as
                ``AZURE-AUTH_MSAL_CACHE_DELETEME.url``. ``~`` is expanded, missing folders are
                created, and the shortcut is written again each time a context is created.
                :func:`~azure_auth.delete_cache` deletes the cache.
            keyring_unlock_prompt: Linux only, with ``cache="disk"``: when the keyring holding
                the tokens is locked, True (default) shows the desktop's unlock prompt, and
                False raises :class:`KeyringLocked`, so the caller can handle it its own way.
                Checked when the context is created and each time the cache reads or writes the
                keyring. Contexts in one process naming the same cache file must give the same
                value. Ignored on Windows and macOS.
            broker: Use the Windows authentication broker (WAM) for user sign-in. Needs the
                ``broker`` extra. Turns on the broker's PII logging, for the whole process, so
                its errors carry Entra's reason. The broker's DEBUG log records (logger
                ``msal.broker``) then carry usernames, account ids and the account record;
                tokens stay masked. Error messages carry Entra's text, which may name the user.
            broker_fallback: When the broker cannot be used, fall back to the browser
                (default) instead of raising :class:`BrokerUnavailable`.
            browser_timeout: Seconds a browser sign-in waits for the person before it
                fails with :class:`AuthError` (default 120). A closed window would otherwise
                wait for ever.
            browser: The browser for this context's browser sign-ins, in place of the
                system default: a program, as a name on ``PATH`` or (recommended) an absolute
                path, or a list of the program followed by its arguments, such as
                ``[edge_path, "--profile-directory=Profile 2"]``. The sign-in
                address is added as the last argument. Other contexts keep the default.
            before_browser_opens: A function, taking no arguments, called right before each
                browser sign-in window opens, on the thread signing in. It is not called when
                the cache or the broker answers. Its return value is ignored; an exception it
                raises fails the sign-in, and no window opens.
            lookup_clouds: The clouds whose sign-in hosts the lookups ask, here and in
                :meth:`get_tenant_context`, as :class:`~azure_auth.Cloud` constants or
                names. Commercial and US government by default. Leave out a cloud no tenant
                of yours is in, so a host that does not answer costs no timeout.
            lookup_timeout: Seconds each lookup request may take to connect and to answer,
                here and in :meth:`get_tenant_context` (default 10, the lookups' own
                default). A sign-in host whose traffic the network drops costs this long.

        Raises:
            ValueError: If the arguments do not describe exactly one flow, ``browser`` or
                ``before_browser_opens`` is given for an app flow, ``browser`` names no
                program, ``lookup_clouds`` is empty or names an unknown cloud,
                ``lookup_timeout`` is not more than 0, ``tenant`` is empty, or is left out
                for an app flow, or ``username`` is not a username when the tenant is to be
                found from it, or ``tenant`` is a multi-tenant
                authority such as ``organizations``, which has nothing to
                look up: build its :class:`Tenant` by hand; or a managed identity is given
                neither ``tenant`` nor ``cloud``, or both, or any sign-in argument, or
                ``cloud`` is given for another flow, or ``managed_identity_client_id`` is not
                a GUID or is given with ``managed_identity=True``, or ``cache_reminder`` is
                given off Windows or with ``cache='memory'``, or, on Linux, another context in
                this process uses the same cache file with the other ``keyring_unlock_prompt``.
            FileExistsError: If a directory stands where ``cache_reminder``'s file would go.
            CacheEncryptionUnavailable: If ``cache='disk'`` cannot be encrypted here.
            KeyringLocked: On Linux, with ``cache='disk'``, if the keyring is locked and stays
                locked.
            CertificateUnavailable: If a PFX archive cannot be read.
            TenantNotFound: If the lookup finds no such tenant, or no sign-in host knows the
                username's domain.
            AmbiguousTenant: If the lookup finds a different tenant in each of two clouds;
                look it up with :meth:`Tenant.lookup` and the cloud of the one you mean.
            NetworkError: If a lookup finds nothing and a sign-in host that might know it
                could not be reached.
            AuthError: If a lookup gets an answer it cannot use.
        """
        if managed_identity:
            if managed_identity_client_id is not None:
                raise ValueError(
                    "managed_identity_client_id is an application's credential; to sign in as "
                    "the identity itself, give its client id as client_id"
                )
            if tenant is None and cloud is None:
                raise ValueError("A managed identity needs tenant= or cloud=")
            if tenant is not None and cloud is not None:
                raise ValueError("Give a managed identity tenant= or cloud=, not both")
            if any(
                value is not None
                for value in (
                    client_secret,
                    certificate_thumbprint,
                    certificate_pem,
                    private_key_pem,
                    certificate_pfx,
                )
            ):
                raise ValueError("A managed identity has no secret or certificate to give")
        elif cloud is not None:
            raise ValueError(
                "cloud= is only for managed_identity=True; a tenant's cloud is looked up"
            )
        if isinstance(tenant, str) and tenant.lower() in MULTI_TENANT_AUTHORITIES:
            raise ValueError(
                f"{tenant!r} names no single tenant to look up; pass Tenant({tenant!r}, cloud)"
            )
        credential = _build_credential(
            client_secret=client_secret,
            certificate_thumbprint=certificate_thumbprint,
            certificate_store=certificate_store,
            certificate_pem=certificate_pem,
            private_key_pem=private_key_pem,
            certificate_pfx=certificate_pfx,
            certificate_password=certificate_password,
            managed_identity_client_id=managed_identity_client_id,
        )
        if lookup_timeout <= 0:
            raise ValueError(f"lookup_timeout must be more than 0 seconds; got {lookup_timeout}")
        if tenant == "":
            if managed_identity:
                hint = "give the tenant, or give cloud= instead"
            elif credential is not None:
                hint = "an app flow needs its tenant"
            else:
                hint = "leave it out to find it from the username"
            raise ValueError(f"tenant is empty; {hint}")
        if managed_identity:
            if client_id is not None and as_guid(client_id) is None:
                raise ValueError(f"A managed identity's client id is a GUID; got {client_id!r}")
            for name, value in (
                ("username", username),
                ("broker", broker),
                ("browser", browser),
                ("before_browser_opens", before_browser_opens),
            ):
                if value:
                    raise ValueError(f"{name} is not used with a managed identity")
        elif credential is None and not username:
            raise ValueError("username is required for user flows")
        elif credential is not None:
            if tenant is None:
                raise ValueError(
                    "An app flow needs tenant=: it has no username to find the tenant from"
                )
            if username:
                raise ValueError("username is not used for app flows")
            if broker:
                raise ValueError("broker is only available for user flows")
            if browser is not None:
                raise ValueError("browser is only available for user flows")
            if before_browser_opens is not None:
                raise ValueError("before_browser_opens is only available for user flows")

        self._given = _Given(
            tenant=tenant,
            cloud=None if cloud is None else get_cloud(cloud),
            managed_identity=managed_identity,
            client_id=client_id,
            username=username,
            credential=credential,
            cache=build_cache(cache, cache_path, cache_reminder, keyring_unlock_prompt),
            broker=broker,
            broker_fallback=broker_fallback,
            browser_timeout=browser_timeout,
            browser=None if browser is None else _browser_command(browser),
            before_browser_opens=before_browser_opens,
            lookup_clouds=_lookup_clouds(lookup_clouds),
            lookup_timeout=lookup_timeout,
        )
        self._can_prompt = True
        self._home = self
        if isinstance(tenant, Tenant):
            self._tenant = tenant
        elif tenant is not None:
            self._tenant = Tenant.lookup(
                tenant, clouds=self._given.lookup_clouds, timeout=lookup_timeout
            )
        elif self._given.cloud is not None:
            self._tenant = Tenant(None, self._given.cloud)
        elif username:
            self._tenant = Tenant.lookup_user(
                username, clouds=self._given.lookup_clouds, timeout=lookup_timeout
            )
        else:  # pragma: no cover (refused above; for the type checker)
            raise ValueError("tenant is required")
        self._init_state()

    def _init_state(self) -> None:
        """Create the per-context mutable state."""
        # A system-assigned identity's client id, read from its first token.
        self._identity_client_id: str | None = None
        self._apps: dict[tuple[str, bool], Any] = {}
        self._locks: dict[_TokenKey, threading.Lock] = {}
        self._recent_tokens: dict[_TokenKey, AccessTokenInfo] = {}
        # Whether the token last returned for a key came from Entra, or from a cache.
        self._from_entra: dict[_TokenKey, bool] = {}
        self._tenant_contexts: dict[str, AuthContext] = {}
        # Customer contexts (get_tenant_context with username=), by tenant GUID and lowercased
        # username, with the settings each was made with.
        self._customer_contexts: dict[tuple[str, str], tuple[AuthContext, _CustomerSettings]] = {}
        # Tenants looked up by name, by lowercased name and the cloud asked (None: this one's).
        self._lookups: dict[tuple[str, Cloud | None], Tenant] = {}
        # User lookups of customer accounts, by lowercased username and the cloud asked.
        self._user_realms: dict[tuple[str, Cloud | None], UserRealm] = {}
        self._guard = threading.Lock()
        self._aio: AsyncAuthContext | None = None
        # On a home context: the interactive sign-ins that returned a token, per client id,
        # and the partner sign-ins running now, per client id and reauthenticate, for the
        # requests that wait for them (_sign_in_partner).
        self._sign_ins: dict[str, int] = {}
        self._signing_in: dict[tuple[str, bool], Future[None]] = {}
        # On a partner view (_partner_view): whether it may sign the partner in at the partner
        # tenant. None on every other context.
        self._partner_signs_in: bool | None = None
        # On a customer context (get_tenant_context with username=): the account each client
        # and client id uses. None on every other context.
        self._choices: fallback.Choices | None = None
        # On the customer account's context of one: run before each interactive sign-in,
        # broker or browser, to log why the customer account signs in. None on every other
        # context.
        self._before_sign_in: Callable[[], None] | None = None

    def __repr__(self) -> str:
        """Describe the context without revealing credentials.

        Returns:
            A short description.
        """
        if self._given.managed_identity:
            flow = "managed_identity"
        else:
            flow = "app" if self.is_app_flow else "user"
        return f"AuthContext(tenant={self._tenant!r}, flow={flow!r})"

    # ------------------------------------------------------------------ properties

    @property
    def tenant(self) -> Tenant:
        """The tenant this context signs in to: its GUID, cloud, domain and OIDC configuration.

        For a managed identity built with ``cloud=``, the GUID is ``None`` until the first
        token names it.
        """
        return self._tenant

    @property
    def client_id(self) -> str | None:
        """The client id given to this context, if any.

        For a system-assigned managed identity, the identity's client id once its first token
        has named it; ``None`` before.
        """
        return self._given.client_id or self._identity_client_id

    @property
    def username(self) -> str | None:
        """The user principal name of a user flow, or ``None`` for an app flow."""
        return self._given.username

    @property
    def is_app_flow(self) -> bool:
        """Whether this context authenticates as an application, not a person.

        ``True`` with a secret, a certificate or a managed identity as the credential, and for
        a managed identity: its tokens are app-only too, for ``<resource>/.default`` and never
        a first-party client id.
        """
        return self._given.credential is not None or self._given.managed_identity

    @property
    def is_managed_identity(self) -> bool:
        """Whether this context signs in as the Azure host's managed identity.

        ``False`` for an application whose credential is the identity: that is an app flow.
        """
        return self._given.managed_identity

    @property
    def home(self) -> AuthContext:
        """The context the user signed in on.

        For a context you built yourself, this is the context itself. For one from
        :meth:`get_tenant_context`, it points back to the context you built. Only that
        context can prompt, so ``auth.home is not auth`` tells you ``auth`` cannot sign
        anyone in, and that a sign-in has to happen on ``auth.home`` instead.
        """
        return self._home

    @property
    def authority(self) -> str:
        """The authority URL for this tenant.

        Raises:
            AuthError: If the tenant's GUID is not known yet (:attr:`Tenant.guid`).
        """
        return f"{self._tenant.cloud.authority_host.rstrip('/')}/{self._tenant.guid}"

    @property
    def token_endpoint(self) -> str:
        """The v2.0 token endpoint for this tenant."""
        return f"{self.authority}/oauth2/v2.0/token"

    @property
    def aio(self) -> AsyncAuthContext:
        """The asynchronous view of this context (an ``AsyncTokenCredential``)."""
        if self._aio is None:
            self._aio = AsyncAuthContext(self)
        return self._aio

    # ------------------------------------------------------------------ tenants

    def get_tenant_context(
        self,
        tenant: str | None = None,
        *,
        username: str | None = None,
        cloud: Cloud | str | None = None,
        before_browser_opens: Callable[[], object] | None = None,
        retry_partner: bool = True,
    ) -> AuthContext:
        """Return a context for another tenant that reuses this context's sign-in.

        The new context shares this context's credentials, cache, username and cloud, so a
        user with GDAP access obtains customer-tenant tokens from the one home-tenant sign-in.
        A GUID costs no network call; a domain name is looked up once, for its GUID, and
        remembered. The new context never opens a browser: when a token cannot be obtained
        silently it raises :class:`InteractionRequired` or :class:`ConsentRequired` carrying
        the tenant id. Its :attr:`home` is this context's :attr:`home`.

        With ``username``, an account in the customer tenant, the context falls back to that
        account where GDAP does not reach. Each client's first token is tried through this
        context's sign-in, as without ``username``. When this context has no sign-in for the
        client, or its sign-in is too old for the customer or no longer works, it signs in
        again at its own tenant, opening a window where needed. When Entra still refuses, the
        customer account signs in, with the
        same cache, client id, browser settings and broker settings as this context, opening a
        window in the customer tenant when it has no usable sign-in; for missing consent, on
        Entra's consent screen, where an administrator can consent for the whole tenant. A
        network error, a 5xx from Entra and a local error such as :class:`KeyringLocked` are
        raised instead. Each client then keeps the account its first token came from, and so
        does each client id for requests made on the context itself.
        :meth:`username_for` and :meth:`partner_error_for` say which account a client uses
        and why. Right before a customer window opens, the partner's error is logged at INFO
        (logger ``azure_auth.auth.fallback``). When both sign-ins fail, the customer's error
        is raised, with the partner's in :attr:`AuthError.partner_error`.

        Args:
            tenant: Tenant id (GUID) or verified domain name of the other tenant. Optional
                with ``username``: the tenant is then found from the username, by the user
                lookup (:func:`~azure_auth.auth.tenant.look_up_user_realm`) and the tenant
                lookup of the domain it gives, which ask the hosts a domain name's lookup asks.
            username: The user principal name of an account in that tenant to fall back to.
                Repeated calls with the same tenant and username (in any case) return the
                same object; another username gives another context. Contexts without
                ``username`` are kept apart and never prompt.
            cloud: With ``username``: the customer tenant's cloud, as a
                :class:`~azure_auth.Cloud` or its name, when it is not this context's. A
                domain name is then looked up in that cloud. In another cloud than this
                context's, the partner sign-in is never tried, and every client signs in with
                the customer account there. Clients take their hosts from the context's
                cloud when they are built, so it cannot be learned later.
            before_browser_opens: With ``username``: called right before each window of the
                customer account opens, on the thread signing in, as
                :class:`AuthContext`'s argument of that name. This context's own hook is not
                called for them.
            retry_partner: With ``username``: whether a client tries the partner sign-in
                after another client of the context has signed in with the customer account,
                for any reason (default). ``False`` sends every later client straight to the
                customer account, so no more partner windows open.

        Returns:
            The context for that tenant, or this context when the tenant is its own and no
            ``username`` is given. Repeated calls return the same object.

        Raises:
            ValueError: If this context is a managed identity, or an application whose
                credential is one, and ``tenant`` is not its own (:meth:`_own_tenant_only`);
                if ``username`` is given to an app flow or a managed identity; if ``cloud``,
                ``before_browser_opens`` or ``retry_partner`` is given without ``username``;
                or if the context for this tenant and username was made with another
                ``cloud``, ``before_browser_opens`` or ``retry_partner``; if neither
                ``tenant`` nor ``username`` is given; or if ``tenant`` is left out and
                ``username`` is a personal Microsoft account's, which GDAP cannot reach.
            TenantNotFound, NetworkError, AuthError: From looking a domain name or a username
                up, in this cloud or in ``cloud``.
        """
        customer_cloud = None if cloud is None else get_cloud(cloud)
        if username is None:
            for name, given in (
                ("cloud", cloud is not None),
                ("before_browser_opens", before_browser_opens is not None),
                ("retry_partner", not retry_partner),
            ):
                if given:
                    raise ValueError(f"{name} is only used with username=, a customer account")
        elif not username:
            raise ValueError("username must name an account in the customer tenant")
        elif self.is_app_flow:
            raise ValueError(
                "username= names a customer account to fall back to from a partner's user "
                "sign-in; GDAP roles do not apply to an application's or a managed identity's "
                "tokens"
            )
        if tenant is None:
            if username is None:
                raise ValueError(
                    "Give the customer tenant, a customer account (username=), or both"
                )
            realm = self._look_up_user(username, customer_cloud)
            if realm.consumer:
                raise ValueError(
                    f"{username!r} is a personal Microsoft account: GDAP cannot reach the "
                    "personal-account tenant, and the username does not name the tenant the "
                    "account is a guest in; give the customer tenant"
                )
            tenant = realm.domain
        guid = as_guid(tenant)
        if self._own_tenant_only():
            if guid is not None and guid == self._tenant.id:
                return self
            raise ValueError(
                f"{self._own_tenant_reason()} ({self._tenant}); it cannot sign in to {tenant!r}"
            )
        found = None
        if guid is None:
            found = self._look_up(tenant, customer_cloud)
            guid = found.guid
        if username is not None:
            customer_tenant = found or Tenant(guid, customer_cloud or self._tenant.cloud)
            settings: _CustomerSettings = (
                customer_tenant.cloud,
                before_browser_opens,
                retry_partner,
            )
            return self._customer_context(customer_tenant, username, settings)
        if guid == self._tenant.id:
            return self
        with self._guard:
            context = self._tenant_contexts.get(guid)
            if context is None:
                context = AuthContext.__new__(AuthContext)
                context._tenant = found or Tenant(guid, self._tenant.cloud)
                context._given = self._given
                context._can_prompt = False
                context._home = self._home
                context._init_state()
                self._tenant_contexts[guid] = context
            elif found is not None and context._tenant.oidc is None:
                # First addressed by GUID, now by name: keep what the name's lookup found.
                context._tenant = found
            return context

    def _look_up(self, name: str, cloud: Cloud | None) -> Tenant:
        """Look a tenant up by domain name, once for each name and cloud.

        Args:
            name: The domain name.
            cloud: The cloud to look in, or ``None`` for this context's, with its lookup clouds.

        Returns:
            The tenant.

        Raises:
            TenantNotFound, NetworkError, AuthError: From the lookup.
        """
        key = (name.lower(), cloud)
        found = self._lookups.get(key)
        if found is None:
            if cloud is None:
                found = Tenant.lookup(
                    name,
                    self._tenant.cloud,
                    clouds=self._given.lookup_clouds,
                    timeout=self._given.lookup_timeout,
                )
            else:
                found = Tenant.lookup(
                    name, cloud, clouds=(cloud,), timeout=self._given.lookup_timeout
                )
            self._lookups[key] = found
        return found

    def _look_up_user(self, username: str, cloud: Cloud | None) -> UserRealm:
        """Run the user lookup of a customer account, once for each username and cloud.

        The sign-in hosts asked are those :meth:`_look_up` asks for the same ``cloud``.

        Args:
            username: The customer account's username.
            cloud: The cloud to look in, or ``None`` for this context's, with its lookup clouds.

        Returns:
            What the user lookup says about the username's domain.

        Raises:
            ValueError, TenantNotFound, NetworkError, AuthError: From the user lookup.
        """
        key = (username.lower(), cloud)
        found = self._user_realms.get(key)
        if found is None:
            if cloud is None:
                found = look_up_user_realm(
                    username,
                    self._tenant.cloud,
                    clouds=self._given.lookup_clouds,
                    timeout=self._given.lookup_timeout,
                )
            else:
                found = look_up_user_realm(
                    username, cloud, clouds=(cloud,), timeout=self._given.lookup_timeout
                )
            self._user_realms[key] = found
        return found

    def _customer_context(
        self, tenant: Tenant, username: str, settings: _CustomerSettings
    ) -> AuthContext:
        """Return the context that falls back to a customer account, made once.

        The context is a GDAP context of this context's sign-in that never prompts itself:
        each request goes to the account chosen in its :class:`fallback.Choices`. Those hold
        a partner view that signs in (:meth:`_partner_view`), a quiet one, and a context for
        the customer account that copies this context's settings and may prompt.

        Args:
            tenant: The customer tenant, in its cloud.
            username: The customer account.
            settings: The customer's cloud, the caller's ``before_browser_opens`` and
                ``retry_partner``.

        Returns:
            The context.

        Raises:
            ValueError: If the context for the tenant and username was made with other
                settings.
        """
        key = (str(tenant.guid), username.lower())
        with self._guard:
            existing = self._customer_contexts.get(key)
            if existing is None:
                context = self._new_customer_context(tenant, username, settings)
                self._customer_contexts[key] = (context, settings)
                return context
        context, made_with = existing
        for name, asked, made in zip(
            ("cloud", "before_browser_opens", "retry_partner"), settings, made_with, strict=True
        ):
            if asked != made:
                raise ValueError(
                    f"The context for tenant {tenant} and {username} was made with another "
                    f"{name}; give the same, or use that context"
                )
        return context

    def _new_customer_context(
        self, tenant: Tenant, username: str, settings: _CustomerSettings
    ) -> AuthContext:
        """Build the context that falls back to a customer account (:meth:`_customer_context`).

        Args:
            tenant: The customer tenant, in its cloud.
            username: The customer account.
            settings: The customer's cloud, the caller's ``before_browser_opens`` and
                ``retry_partner``.

        Returns:
            The new context.
        """
        _cloud, before_browser_opens, retry_partner = settings
        customer = AuthContext.__new__(AuthContext)
        customer._given = replace(
            self._given,
            tenant=tenant,
            username=username,
            before_browser_opens=before_browser_opens,
        )
        customer._tenant = tenant
        customer._can_prompt = True
        customer._home = customer
        customer._init_state()
        customer._before_sign_in = fallback.customer_sign_in_hook(tenant, username)
        partner_cloud = self._home.tenant.cloud
        partner: AuthContext | None = None
        quiet: AuthContext | None = None
        skipped: AuthError | None = None
        if tenant.cloud == partner_cloud:
            partner = self._partner_view(tenant, signs_in=True)
            quiet = self._partner_view(tenant, signs_in=False)
        else:
            skipped = AuthError(
                f"Tenant {tenant} is in the {tenant.cloud.name} cloud, and the partner in the "
                f"{partner_cloud.name} cloud: the partner sign-in works only in the partner's "
                "cloud."
            )
        context = AuthContext.__new__(AuthContext)
        context._given = self._given
        context._tenant = tenant
        context._can_prompt = False
        context._home = self._home
        context._init_state()
        context._choices = fallback.Choices(
            partner=partner,
            quiet=quiet,
            customer=customer,
            retry_partner=retry_partner,
            skipped=skipped,
        )
        return context

    def _partner_view(self, tenant: Tenant, *, signs_in: bool) -> AuthContext:
        """Build a GDAP context for a customer tenant that renews the partner's sign-in.

        The view is built as :meth:`get_tenant_context` builds a context: it shares this
        context's settings and :attr:`home`, and never prompts in the customer tenant. When
        the customer tenant refuses a token, it signs the partner in at the partner tenant
        where that helps (:func:`fallback.through_partner`). It is not kept with the contexts
        :meth:`get_tenant_context` returns, so those never sign in.

        Args:
            tenant: The customer tenant.
            signs_in: Whether the view may sign the partner in. Without, the view only says
                in its errors whether the partner's saved sign-in still works.

        Returns:
            The new view.
        """
        view = AuthContext.__new__(AuthContext)
        view._tenant = tenant
        view._given = self._given
        view._can_prompt = False
        view._home = self._home
        view._init_state()
        view._partner_signs_in = signs_in
        return view

    # ------------------------------------------------------------------ which account

    def _context_for(self, client: object) -> AuthContext:
        """Return the context a client's requests go to now.

        Args:
            client: A resource client, or a client id for requests made on this context
                itself.

        Returns:
            This context, unless it falls back to a customer account. Then the context chosen
            for ``client``; before a choice, the partner view, or the customer account's
            context when the partner sign-in is never tried.
        """
        if self._choices is None:
            return self
        return self._choices.context_for(client) or self._choices.partner or self._choices.customer

    def username_for(self, client: ResourceClient | SyncResourceClient | str) -> str | None:
        """Say which account a client's tokens are issued to.

        On a context from :meth:`get_tenant_context` with ``username=``, a client uses the
        partner's account or the customer account, whichever gave its first token, so that a
        GDAP failure that an administrator must fix does not stay hidden behind a fallback
        that succeeded.

        Args:
            client: A resource client of this context, or a client id for requests made on
                the context itself (:meth:`acquire_token`, :meth:`login`).

        Returns:
            The username of the account, or ``None`` before the client's first token. On any
            other context, :attr:`username`.
        """
        if self._choices is None:
            return self.username
        chosen = self._choices.context_for(client)
        return None if chosen is None else chosen.username

    def partner_error_for(
        self, client: ResourceClient | SyncResourceClient | str
    ) -> AuthError | None:
        """Return the error that sent a client to the customer account.

        Args:
            client: A resource client of this context, or a client id for requests made on
                the context itself.

        Returns:
            The partner sign-in's error, for a client that uses the customer account because
            Entra refused the partner. With ``retry_partner=False``, a client that skipped the
            partner sign-in gets the error of the first client that fell back; when the
            customer is in another cloud, an error that says so. ``None`` for a client that
            uses the partner account, before the client's first token, for a client sent to
            the customer account by a ``login()`` option in the partner's cloud, and on a
            context created without ``username=``.
        """
        if self._choices is None:
            return None
        return self._choices.error_for(client)

    # ------------------------------------------------------------------ public token API

    def get_token(
        self,
        *scopes: str,
        claims: str | None = None,
        tenant_id: str | None = None,
        enable_cae: bool = False,
        **kwargs: Any,
    ) -> AccessToken:
        """Request an access token (Azure SDK ``TokenCredential`` protocol).

        Args:
            *scopes: Scopes to request, normally one ``<resource>/.default`` value.
            claims: Claims challenge returned by a resource, as a JSON string.
            tenant_id: Tenant to request the token from. A tenant other than this context's
                is served by :meth:`get_tenant_context`.
            enable_cae: Accepted for protocol compatibility. Every application declares
                continuous access evaluation, so the token is CAE-capable either way.
            **kwargs: Ignored.

        Returns:
            The token and its expiry time.

        Raises:
            AuthError: If this context is a managed identity, or an application whose
                credential is one, and ``tenant_id`` names another tenant.
        """
        context = self._context_for_sdk(tenant_id)
        info = context.acquire_token(scopes, claims=claims)
        self._check_requested_tenant(tenant_id)
        return AccessToken(info.token, info.expires_on)

    def get_token_info(
        self, *scopes: str, options: TokenRequestOptions | None = None
    ) -> AccessTokenInfo:
        """Request an access token (Azure SDK ``SupportsTokenInfo`` protocol).

        Args:
            *scopes: Scopes to request, normally one ``<resource>/.default`` value.
            options: ``claims`` and ``tenant_id`` are honoured. ``enable_cae`` changes
                nothing: every token is CAE-capable.

        Returns:
            The token with its expiry time and type.
        """
        options = options or {}
        context = self._context_for_sdk(options.get("tenant_id"))
        info = context.acquire_token(scopes, claims=options.get("claims"))
        self._check_requested_tenant(options.get("tenant_id"))
        return info

    def _context_for_sdk(self, tenant_id: str | None) -> AuthContext:
        """Pick the context that serves an Azure SDK client's token request.

        Args:
            tenant_id: The tenant the SDK asks for, if any: Key Vault's challenge names the
                vault's.

        Returns:
            :meth:`get_tenant_context` for ``tenant_id``; this context when it reaches its own
            tenant only (:meth:`_own_tenant_only`), and has no other tenant to offer: its
            answer is checked against the request afterwards (:meth:`_check_requested_tenant`).
        """
        if self._own_tenant_only() or not tenant_id:
            return self
        return self.get_tenant_context(tenant_id)

    def _check_requested_tenant(self, tenant_id: str | None) -> None:
        """Refuse an SDK client's request for a tenant this context cannot reach.

        Args:
            tenant_id: The tenant the SDK asked for, if any.

        Raises:
            AuthError: If this context reaches its own tenant only, and that is another.
        """
        if not (self._own_tenant_only() and tenant_id):
            return
        if as_guid(tenant_id) != self._tenant.id:
            raise AuthError(
                f"A token for tenant {tenant_id} was asked for, but this context is for tenant "
                f"{self._tenant.id}. {self._own_tenant_reason()}; the resource is in another "
                "tenant."
            )

    def _own_tenant_only(self) -> bool:
        """Say whether this context has tokens for its own tenant only.

        Returns:
            ``True`` for a managed identity, which has tokens for its own tenant only, and for
            an application whose credential is one, until multi-tenant applications are
            supported (:attr:`ManagedIdentityAssertionCredential.other_tenants`).
        """
        credential = self._given.credential
        if isinstance(credential, ManagedIdentityAssertionCredential):
            return not credential.other_tenants
        return self._given.managed_identity

    def _own_tenant_reason(self) -> str:
        """Say why this context reaches its own tenant only, for messages.

        Returns:
            The reason, as a sentence without its full stop.
        """
        if self._given.managed_identity:
            return "A managed identity has tokens for its own tenant only"
        return (
            "An application whose credential is a managed identity reaches its own tenant "
            "only; multi-tenant applications are not supported with it yet"
        )

    def acquire_token(
        self,
        scopes: Iterable[str],
        *,
        client_id: str | None = None,
        claims: str | None = None,
        force_refresh: bool = False,
    ) -> AccessTokenInfo:
        """Acquire a token, signing in first when that is needed and allowed.

        This is what resource clients call. Concurrent calls for the same client id and
        scopes are serialised, so a cold start opens one browser window, not many. On a context
        from :meth:`get_tenant_context` with ``username=``, the first request for a client id
        chooses its account, falling back to the customer account where Entra refuses the
        partner's, and later requests for that client id keep it.

        Args:
            scopes: Scopes to request.
            client_id: Client id to use. Defaults to the context's client id, then (user
                flows only) to the Azure PowerShell client id.
            claims: Claims challenge to satisfy, as a JSON string.
            force_refresh: Skip cached access tokens.

        Returns:
            The token with its expiry time and type.

        Raises:
            InteractionRequired: If the user must sign in and this context may not prompt.
            ConsentRequired: If consent is missing in the tenant.
            AuthError: For any other failure.
            NetworkError: If Entra ID could not be reached.
        """
        if self._choices is not None:
            return self._choices.acquire(
                scopes, self.resolve_client_id(client_id), claims, force_refresh
            )
        return self._acquire(scopes, client_id, claims, force_refresh, pick_account=False)

    def login(
        self,
        *,
        client_id: str | None,
        scopes: Iterable[str],
        pick_account: bool = False,
        reauthenticate: bool = False,
        consent: bool = False,
    ) -> None:
        """Sign in now instead of at the first request.

        Resource clients call this from their own ``login()`` with their client id and
        scopes. Calling it is optional, because the first token request signs in anyway. A
        managed identity gets its token; the other arguments mean nothing to it. On a context
        from :meth:`get_tenant_context` with ``username=``, ``pick_account``,
        ``reauthenticate`` and ``consent`` sign the customer account in and fix the client id
        to it: the partner account cannot open a window in a customer tenant.

        Args:
            client_id: Client id to sign in to; ``None`` only for a system-assigned managed
                identity.
            scopes: Scopes to request.
            pick_account: Show the account picker, even when a cached token or account
                exists or the broker or browser could sign in by itself. Someone other than
                the configured user is refused. Ignored by app flows.
            reauthenticate: Open the sign-in window and have Entra ask for the password again,
                and for multi-factor authentication where the tenant wants it, even when a
                cached token exists or a still signed-in browser could sign in by itself
                (OpenID Connect ``prompt=login``). Tokens from :meth:`get_tenant_context`
                contexts then carry the new sign-in's time, for a customer whose Conditional
                Access policy found the old one too old. Signs in in the browser even with
                ``broker``, which cannot be told to ask again (msal 1.39). Someone other than
                the configured user is refused. Ignored by app flows.
            consent: Open the sign-in window and have Entra show its consent screen for the
                scopes, even when they are consented already and a cached token or a still
                signed-in browser could sign in by itself (OpenID Connect ``prompt=consent``).
                An administrator sees "Consent on behalf of your organization" there, so a
                tenant where only the signed-in user has consented can get a tenant-wide grant.
                Signs in in the browser even with ``broker``, which ignores the request (msal
                1.39). Someone other than the configured user is refused. Ignored by app flows.

        Raises:
            ValueError: If more than one of ``pick_account``, ``reauthenticate`` and
                ``consent`` is set, or one is set on a context with ``username=`` for a client
                id that uses the partner account, which it would switch.
            InteractionRequired: If this context came from :meth:`get_tenant_context` and the
                user must sign in.
            NetworkError: If Entra ID could not be reached.
        """
        if self._choices is not None:
            self._choices.login(
                self.resolve_client_id(client_id), scopes, pick_account, reauthenticate, consent
            )
            return
        if pick_account + reauthenticate + consent > 1:
            raise ValueError("Only one of pick_account, reauthenticate and consent can be set")
        if self._given.managed_identity:
            # There is nobody to ask anything of; the token is simply got.
            pick_account = reauthenticate = consent = False
        self._acquire(
            scopes,
            client_id,
            None,
            pick_account or reauthenticate or consent,
            pick_account=pick_account,
            reauthenticate=reauthenticate,
            consent=consent,
        )

    def login_all(self, *clients: SyncResourceClient, silent: bool = False) -> None:
        """Sign every client in now, with one account for all of them.

        On a context from :meth:`get_tenant_context` with ``username=``, each client gets a new
        token from Entra through the partner sign-in, as ``client.login(fresh=True)`` does,
        signing the partner in again at its own tenant where that helps. A Graph client with
        ``grant_when_possible`` first tries to add its missing scopes through the partner. If
        every client succeeds, the context uses the partner account for every client. If Entra
        refuses any of them, every client signs in with the customer account instead; a client
        refused for missing consent does so on Entra's consent screen, where an administrator
        can consent for the whole tenant. Any other error is raised. Afterwards
        the context uses that one account for every client, including clients not passed here
        and requests on the context itself, and a later refusal is raised and switches nothing.
        :meth:`partner_error_for` then gives, for every client, the error of the client the
        partner sign-in failed for.

        With ``silent``, nothing opens a window: the partner is never signed in, and the call
        never falls back. A failure is raised, and the message of a refusal says whether the
        partner's saved sign-in still works. Call it again without ``silent`` where windows
        may open, which tries the partner sign-in again and falls back as above.

        On any other context, each client signs in as ``client.login(fresh=True)`` does.

        If a sign-in fails partway, its error is raised, no account is chosen for any client,
        and the call can be made again. Tokens already received stay in the cache.

        Args:
            *clients: Blocking clients (:mod:`azure_auth.sync`) of this context.
            silent: Never open a window. Refused on a context that may open one itself.

        Raises:
            TypeError: If a client is an async one; use :meth:`AsyncAuthContext.login_all`.
            ValueError: If no client is given; if a client is of another context; if this
                context has already chosen an account for a client or request, also while the
                call ran, which the call could switch; or with ``silent`` on a context that
                may open a window.
            AuthError: If a sign-in failed. When both sign-ins failed, the customer's error,
                carrying the partner's (:attr:`AuthError.partner_error`).
            NetworkError: If Entra ID could not be reached.
        """
        from azure_auth._sync.base import ResourceClient as Client

        self._check_login_all(clients, Client, silent=silent)
        choices = self._choices
        if choices is None:
            for client in clients:
                client.login(fresh=True)
            return
        partner_error = choices.straight_to_customer()
        refused: SyncResourceClient | None = None
        if partner_error is None:
            view = choices.quiet if silent else choices.partner
            assert view is not None  # noqa: S101 (no partner view: straight_to_customer says)
            for client in clients:
                try:
                    client._login_through(view)
                except AuthError as exc:
                    if not client._falls_back(exc):
                        raise
                    partner_error, refused = exc, client
                    break
        partner_error = fallback.after_partner_pass(choices, partner_error, silent=silent)
        if partner_error is None:
            return
        with fallback.customer_pass(choices, partner_error, refused) as consent_for:
            for client in clients:
                client._login_through(choices.customer, consent=client is consent_for)

    def _check_login_all(
        self,
        clients: Sequence[SyncResourceClient | ResourceClient],
        kind: type[SyncResourceClient | ResourceClient],
        *,
        silent: bool,
    ) -> None:
        """Refuse a ``login_all()`` call before it sends any request.

        Args:
            clients: The clients passed in.
            kind: The client base class the call takes: blocking or async.
            silent: Whether the call may not open a window.

        Raises:
            TypeError: If a client is not a ``kind``.
            ValueError: If no client is given, a client is of another context, an account is
                already chosen, or ``silent`` is given on a context that may open a window.
        """
        if not clients:
            raise ValueError("login_all() needs at least one client")
        for client in clients:
            if not isinstance(client, kind):
                raise TypeError(
                    f"login_all() got a {type(client).__name__} of the other kind: "
                    "AuthContext.login_all() takes the blocking clients of azure_auth.sync, "
                    "and AsyncAuthContext.login_all() the async clients of azure_auth"
                )
        for client in clients:
            if client.auth is not self:
                raise ValueError(
                    f"A {type(client).__name__} passed to login_all() uses another context; "
                    "pass only the clients of the context it is called on"
                )
        if self._choices is not None and self._choices.any_chosen():
            raise ValueError(fallback.ALREADY_CHOSEN)
        if silent and self._choices is None and self._can_prompt and not self.is_app_flow:
            raise ValueError(
                "login_all(silent=True) is for a context that opens no window itself, such as "
                "one from get_tenant_context(); this context may open one"
            )

    def flush_cache(self) -> None:
        """Write the disk cache's unwritten changes to its file.

        With ``cache="disk"``, the tokens MSAL stores and drops change the cache in memory. The
        file is written here, by :meth:`AsyncAuthContext.close`, and when the process exits,
        once for all the changes since the last write: writing means encrypting the whole
        file, and a run across many tenants changes the cache thousands of times. Call it once
        a sign-in is worth keeping should the process be killed, such as after a browser
        sign-in or after each batch of work. Contexts from :meth:`get_tenant_context` share the
        cache, so one call writes every tenant's tokens. With ``cache="memory"`` there is
        nothing to write.

        Raises:
            CacheFileEmpty: If the cache file is there but empty, which no process can decrypt.
            OSError: If the file could not be written. The changes stay for the next call.
        """
        if isinstance(self._given.cache, DiskTokenCache):
            self._given.cache.flush()

    def acquire_token_silently(
        self,
        scopes: Iterable[str],
        *,
        client_id: str | None = None,
        force_refresh: bool = False,
    ) -> AccessTokenInfo:
        """Acquire a token without ever prompting, even where this context may prompt.

        A token in the cache, or one the refresh token can get, is returned; when somebody
        would have to sign in, the request fails instead. Resource clients use it to look at
        what a tenant has granted before asking for more. On a context from
        :meth:`get_tenant_context` with ``username=``, it chooses no account: it uses the one
        the client id uses, or the partner's before a choice, and signs nobody in.

        Args:
            scopes: Scopes to request.
            client_id: Client id to use; defaults as for :meth:`acquire_token`.
            force_refresh: Skip cached access tokens and ask Entra, through the refresh token.
                A cached token carries the scopes it was issued with, so it can predate a
                change to the tenant's grant by up to its lifetime. The Windows broker answers
                from its own cache even so (msal 1.39 does not pass this on).

        Returns:
            The token with its expiry time and type.

        Raises:
            InteractionRequired: If the user would have to sign in.
            ConsentRequired: If consent is missing in the tenant.
            AuthError: For any other failure.
            NetworkError: If Entra ID could not be reached.
        """
        if self._choices is not None:
            # A silent request chooses nothing: it goes to the account the client id uses now.
            return self._context_for(self.resolve_client_id(client_id)).acquire_token_silently(
                scopes, client_id=client_id, force_refresh=force_refresh
            )
        return self._acquire(
            scopes, client_id, None, force_refresh, pick_account=False, silent_only=True
        )

    # ------------------------------------------------------------------ internals

    def resolve_client_id(self, client_id: str | None = None) -> str:
        """Apply the client id precedence rule for a bare token request.

        Args:
            client_id: Client id chosen by the caller, if any.

        Returns:
            ``client_id``, else the context's client id, else (user flows) the Azure
            PowerShell client id.

        Raises:
            ValueError: If an app flow has no client id, or a system-assigned managed
                identity's is not known yet.
        """
        resolved = client_id or self.client_id
        if resolved:
            return resolved
        if self._given.managed_identity:
            raise ValueError(
                "A system-assigned managed identity's client id is not known until its first token"
            )
        if self.is_app_flow:
            raise ValueError("App flows need a client_id; first-party client ids cannot be used")
        return AZURE_POWERSHELL_CLIENT_ID

    def _token_key(self, scopes: Iterable[str], client_id: str | None) -> _TokenKey:
        """Return the key a token request is remembered under.

        Args:
            scopes: Scopes the token is requested for.
            client_id: Client id the token is requested with.

        Returns:
            The resolved client id and the set of scopes. A managed identity's tokens are
            keyed by their scopes alone: the endpoint takes no client id for them.
        """
        if self._given.managed_identity:
            return (_MANAGED_IDENTITY_KEY, frozenset(scopes))
        return (self.resolve_client_id(client_id), frozenset(scopes))

    def _recent_token(self, scopes: Iterable[str], client_id: str | None) -> AccessTokenInfo | None:
        """Return a still-fresh token this context fetched recently, without locking.

        These tokens are kept in this context's memory, in front of the MSAL token cache,
        so a fresh token is returned without asking MSAL. A caller that returns it notes
        that the cache answered (:meth:`_issued_by_entra`).

        Args:
            scopes: Scopes the token was requested for.
            client_id: Client id the token was requested with.

        Returns:
            The token, or ``None`` when there is none or it is close to expiry.
        """
        info = self._recent_tokens.get(self._token_key(scopes, client_id))
        if info is not None and info.expires_on - time.time() > _REFRESH_MARGIN_SECONDS:
            return info
        return None

    def _issued_by_entra(self, scopes: Iterable[str], client_id: str | None) -> bool:
        """Say whether the token last returned for ``scopes`` came from Entra.

        MSAL reports where each token came from (``token_source``): Entra itself, through a
        sign-in or the refresh token, or a cache. A token this context returned from its
        own memory counts as cached too. A token Entra just issued proves the sign-in works
        now; only a cached one needs that proved separately (``login(fresh=True)`` on a
        client).

        Args:
            scopes: Scopes the token was requested for.
            client_id: Client id the token was requested with.

        Returns:
            ``True`` when Entra issued the token in the last request for it; ``False`` when
            a cache answered, or nothing was requested yet.
        """
        return self._from_entra.get(self._token_key(scopes, client_id), False)

    def _acquire(
        self,
        scopes: Iterable[str],
        client_id: str | None,
        claims: str | None,
        force_refresh: bool,
        *,
        pick_account: bool,
        reauthenticate: bool = False,
        consent: bool = False,
        silent_only: bool = False,
    ) -> AccessTokenInfo:
        """Acquire a token, through the partner's sign-in on a partner view.

        On a partner view (:meth:`_partner_view`), a request that may sign in, and asks for no
        window of its own, goes to :func:`fallback.through_partner`. Every other request is
        made once, as it is (:meth:`_acquire_once`).

        Args:
            scopes: Scopes to request.
            client_id: Client id chosen by the caller, if any.
            claims: Claims challenge to satisfy.
            force_refresh: Skip cached access tokens.
            pick_account: Show the account picker, even when a silent token is available.
            reauthenticate: Have Entra ask for the password again, even when a silent token
                is available.
            consent: Have Entra show its consent screen, even when a silent token is
                available.
            silent_only: Never prompt, even where this context may: fail instead.

        Returns:
            The token with its expiry time and type.
        """
        scope_list = list(scopes)
        if self._partner_signs_in is not None and not (
            silent_only or pick_account or reauthenticate or consent
        ):
            return fallback.through_partner(
                self, scope_list, self.resolve_client_id(client_id), claims, force_refresh
            )
        return self._acquire_once(
            scope_list,
            client_id,
            claims,
            force_refresh,
            pick_account=pick_account,
            reauthenticate=reauthenticate,
            consent=consent,
            silent_only=silent_only,
        )

    def _acquire_once(
        self,
        scopes: Iterable[str],
        client_id: str | None,
        claims: str | None,
        force_refresh: bool,
        *,
        pick_account: bool,
        reauthenticate: bool = False,
        consent: bool = False,
        silent_only: bool = False,
    ) -> AccessTokenInfo:
        """Acquire a token under the single-flight lock for its key.

        Args:
            scopes: Scopes to request.
            client_id: Client id chosen by the caller, if any.
            claims: Claims challenge to satisfy.
            force_refresh: Skip cached access tokens.
            pick_account: Show the account picker, even when a silent token is available.
            reauthenticate: Have Entra ask for the password again, even when a silent token
                is available.
            consent: Have Entra show its consent screen, even when a silent token is
                available.
            silent_only: Never prompt, even where this context may: fail instead.

        Returns:
            The token with its expiry time and type.
        """
        scope_list = list(dict.fromkeys(scopes))
        if not scope_list:
            raise ValueError("At least one scope is required")
        resolved = None if self._given.managed_identity else self.resolve_client_id(client_id)
        key = self._token_key(scope_list, resolved)
        with self._guard:
            lock = self._locks.setdefault(key, threading.Lock())
        with lock:
            if not (claims or force_refresh or pick_account or reauthenticate or consent):
                recent = self._recent_token(scope_list, resolved)
                if recent is not None:
                    self._from_entra[key] = False
                    return recent
            # MSAL sends its requests with ``requests`` and lets that library's exceptions
            # through: a failed connection, and an error status from Entra where MSAL has no
            # answer to read (a 5xx for a token, any for the tenant's configuration). An error
            # status MSAL holds back to throttle a retry is its own MsalServiceError (msal 1.39
            # ``oauth2.py``, ``authority.py``, ``throttled_http_client.py``).
            try:
                if resolved is None:
                    result = self._acquire_for_managed_identity(scope_list, claims, force_refresh)
                elif self.is_app_flow:
                    result = self._acquire_for_app(resolved, scope_list, claims, force_refresh)
                else:
                    result = self._acquire_for_user(
                        resolved,
                        scope_list,
                        claims,
                        force_refresh,
                        pick_account,
                        reauthenticate=reauthenticate,
                        consent=consent,
                        silent_only=silent_only,
                    )
            except (requests.HTTPError, MsalServiceError) as exc:
                raise AuthError(
                    f"Entra ID failed a token request for tenant {self._tenant}: {exc}"
                ) from exc
            except requests.RequestException as exc:
                raise network_error(f"A token request for tenant {self._tenant}", exc) from exc
            info = AccessTokenInfo(
                str(result["access_token"]),
                int(time.time()) + int(result.get("expires_in", 0)),
                token_type=str(result.get("token_type", "Bearer")),
            )
            self._recent_tokens[key] = info
            self._from_entra[key] = result.get("token_source") == _SOURCE_ENTRA
            return info

    def _sign_in_count(self, client_id: str) -> int:
        """Count the interactive sign-ins on this context that returned a token.

        A request the cache or the refresh token answered is not counted, and neither is a
        window that returned no token or signed in somebody else.

        Args:
            client_id: Client id the sign-ins were for.

        Returns:
            The number of such sign-ins for ``client_id``, whoever asked for them.
        """
        with self._guard:
            return self._sign_ins.get(client_id, 0)

    def _sign_in_partner(
        self, client_id: str, resource: str, *, reauthenticate: bool, seen: int
    ) -> None:
        """Sign the partner in for a client id, sharing one window between requests.

        Requests that want the partner signed in at the same moment would each open a window;
        this opens one. A sign-in newer than the one the caller saw does for the caller too.
        A sign-in already running for ``client_id`` and ``reauthenticate`` is waited for, and
        its outcome taken. Otherwise :meth:`login` runs for ``<resource>/.default``, which
        asks only for what the tenant has granted already. Its entry is removed once it ends,
        so a request after a failed sign-in opens a new window.

        Args:
            client_id: Client id to sign in to.
            resource: Resource the sign-in is for, such as ``https://graph.microsoft.com``.
            reauthenticate: Have Entra ask for the password again (``login(reauthenticate=)``).
            seen: :meth:`_sign_in_count` for ``client_id`` as the caller read it before its
                own request; a higher count now is a newer sign-in.

        Raises:
            AuthError: If the sign-in failed, here or in the request whose window was waited
                for: the same error for every request that waited. A sign-in interrupted by a
                non-``Exception``, such as ``KeyboardInterrupt``, raises that in the thread
                that opened the window, and :class:`PartnerSignInInterrupted` caused by it in
                the others.
            NetworkError: If Entra ID could not be reached.
        """
        key = (client_id, reauthenticate)
        future: Future[None] | None = None
        signed_in = False
        error: BaseException | None = None
        # Registering the sign-in and running it share one try, so the entry is removed and
        # its future resolved however it ends, even when KeyboardInterrupt lands in between.
        try:
            with self._guard:
                if self._sign_ins.get(client_id, 0) > seen:
                    return
                running = self._signing_in.get(key)
                # A finished future left behind is not a sign-in running now.
                if running is None or running.done():
                    future = Future()
                    self._signing_in[key] = future
            if running is not None and future is None:
                self._wait_for_partner_sign_in(running)
                return
            self.login(
                client_id=client_id,
                scopes=[f"{resource}/.default"],
                reauthenticate=reauthenticate,
            )
            signed_in = True
        except BaseException as exc:
            error = exc
            raise
        finally:
            if future is not None:
                self._end_partner_sign_in(key, future, signed_in=signed_in, error=error)

    @staticmethod
    def _wait_for_partner_sign_in(running: Future[None]) -> None:
        """Wait for a partner sign-in another request is running, and take its outcome.

        Args:
            running: The future of the running sign-in.

        Raises:
            AuthError: The sign-in's own error.
            PartnerSignInInterrupted: Caused by the non-``Exception``, such as
                ``KeyboardInterrupt``, that interrupted it.
            NetworkError: If the sign-in could not reach Entra ID.
        """
        try:
            running.result()
        except BaseException as exc:
            if isinstance(exc, Exception):
                raise  # The sign-in's own error, the same one its opener raised.
            # The interruption itself belongs to the thread that opened the window.
            raise PartnerSignInInterrupted(
                f"The partner sign-in was interrupted ({type(exc).__name__})"
            ) from exc

    def _end_partner_sign_in(
        self,
        key: tuple[str, bool],
        future: Future[None],
        *,
        signed_in: bool,
        error: BaseException | None,
    ) -> None:
        """Remove a finished partner sign-in, then give its outcome to the requests waiting.

        The entry goes first, so a request that comes after a failure opens a new window
        instead of taking the failure. The future is resolved even if removing the entry is
        interrupted, so no request waits for it forever.

        Args:
            key: The sign-in's client id and ``reauthenticate``.
            future: The future the waiting requests wait on.
            signed_in: Whether :meth:`login` returned.
            error: What the sign-in raised, or ``None`` when it succeeded or was interrupted
                before its error could be kept.
        """
        try:
            with self._guard:
                if self._signing_in.get(key) is future:
                    del self._signing_in[key]
        finally:
            if signed_in:
                future.set_result(None)
            else:
                future.set_exception(
                    error
                    if error is not None
                    else PartnerSignInInterrupted("The partner sign-in was interrupted")
                )

    def _app(self, client_id: str, *, use_broker: bool = False) -> Any:
        """Return the memoised MSAL application for a client id.

        Args:
            client_id: Client id of the application.
            use_broker: Whether the application should use the Windows broker.

        Returns:
            An ``msal.PublicClientApplication`` or ``msal.ConfidentialClientApplication``,
            declaring ``_CLIENT_CAPABILITIES``.
        """
        key = (client_id, use_broker)
        app = self._apps.get(key)
        if app is None:
            if self._given.credential is not None:
                app = msal.ConfidentialClientApplication(
                    client_id,
                    client_credential=self._given.credential.msal_client_credential(
                        client_id=client_id,
                        token_endpoint=self.token_endpoint,
                        cloud=self._tenant.cloud,
                    ),
                    authority=self.authority,
                    token_cache=self._given.cache,
                    client_capabilities=_CLIENT_CAPABILITIES,
                )
            elif use_broker:
                # Without PII logging the broker hides Entra's reason for a failure: one broker
                # error covers missing consent, Conditional Access and more (errors.py).
                app = msal.PublicClientApplication(
                    client_id,
                    authority=self.authority,
                    token_cache=self._given.cache,
                    client_capabilities=_CLIENT_CAPABILITIES,
                    enable_broker_on_windows=True,
                    enable_pii_log=True,
                )
            else:
                app = msal.PublicClientApplication(
                    client_id,
                    authority=self.authority,
                    token_cache=self._given.cache,
                    client_capabilities=_CLIENT_CAPABILITIES,
                )
            with self._guard:
                app = self._apps.setdefault(key, app)
        return app

    def _acquire_for_app(
        self, client_id: str, scopes: list[str], claims: str | None, force_refresh: bool
    ) -> dict[str, Any]:
        """Run the client credentials flow.

        Args:
            client_id: Client id of the application.
            scopes: Scopes to request; ``<resource>/.default`` for this flow.
            claims: Claims challenge to satisfy.
            force_refresh: Drop cached tokens for this client first.

        Returns:
            The successful MSAL result.
        """
        app = self._app(client_id)
        if force_refresh:
            app.remove_tokens_for_client()
        result = app.acquire_token_for_client(scopes, claims_challenge=claims)
        if "access_token" not in result:
            note = None
            credential = self._given.credential
            if isinstance(credential, ManagedIdentityAssertionCredential):
                # Entra's words say what was wrong with the assertion; this says whose it was.
                note = (
                    f"Application {client_id} presented the token of the user-assigned "
                    f"managed identity {credential.identity_client_id} as its credential."
                )
            raise error_from_msal_result(result, tenant=self._tenant, scopes=scopes, note=note)
        return dict(result)

    def _managed_identity_client(self) -> Any:
        """Return the memoised MSAL managed identity client.

        Returns:
            An ``msal.ManagedIdentityClient`` for the configured identity, on this context's
            cache, declaring ``_CLIENT_CAPABILITIES`` (msal 1.39 passes them on to Service
            Fabric only).
        """
        key = (_MANAGED_IDENTITY_KEY, False)
        app = self._apps.get(key)
        if app is None:
            app = host_identity.identity_client(
                self._given.client_id,
                token_cache=self._given.cache,
                client_capabilities=_CLIENT_CAPABILITIES,
            )
            with self._guard:
                app = self._apps.setdefault(key, app)
        return app

    def _acquire_for_managed_identity(
        self, scopes: list[str], claims: str | None, force_refresh: bool
    ) -> dict[str, Any]:
        """Get a token from the host's identity endpoint.

        Args:
            scopes: The one ``<resource>/.default`` scope.
            claims: Claims challenge to satisfy; msal then asks the endpoint again.
            force_refresh: Drop the cached token for the resource first.

        Returns:
            The successful MSAL result.

        Raises:
            ValueError: If the scopes are not one ``<resource>/.default``.
            ManagedIdentityUnavailable: If this host has no identity endpoint.
            NetworkError: If the host's endpoint could not be reached, or did not answer.
            AuthError: If the endpoint refused, or the token is for the wrong tenant.
        """
        resource = _resource_from_scopes(scopes)
        app = self._managed_identity_client()
        if force_refresh:
            self._forget_managed_identity_tokens(resource)
        result = host_identity.request_token(
            app, resource, client_id=self._given.client_id, claims=claims
        )
        self._learn_from_token(str(result["access_token"]))
        return result

    def _forget_managed_identity_tokens(self, resource: str) -> None:
        """Drop the cached managed identity tokens for a resource.

        Args:
            resource: The resource whose tokens are dropped.
        """
        cache = self._given.cache
        for entry in list(
            cache.search(
                TokenCache.CredentialType.ACCESS_TOKEN,
                target=[resource],
                query={"home_account_id": None},
            )
        ):
            cache.remove_at(entry)

    def _learn_from_token(self, token: str) -> None:
        """Take what a managed identity's token says about the identity and its tenant.

        Args:
            token: The access token.

        Raises:
            AuthError: If the token is for a tenant other than the one this context was built
                for.
        """
        claims = _token_claims(token)
        tenant_id = as_guid(str(claims.get("tid") or ""))
        if tenant_id is not None:
            if self._tenant.id is None:
                self._tenant = Tenant(tenant_id, self._tenant.cloud)
            elif self._tenant.id != tenant_id:
                raise AuthError(
                    f"This managed identity's tokens are for tenant {tenant_id}, but the "
                    f"context was built for tenant {self._tenant} ({self._tenant.id}). An "
                    "identity has tokens for its own tenant only."
                )
        app_id = as_guid(str(claims.get("appid") or ""))
        if app_id is not None and self._identity_client_id is None:
            self._identity_client_id = app_id

    def _broker_usable(self) -> bool:
        """Decide whether to use the Windows broker for this context.

        Returns:
            ``True`` when the broker was requested and can be used.

        Raises:
            BrokerUnavailable: If the broker was requested, cannot be used, and
                ``broker_fallback`` is off.
        """
        if not self._given.broker:
            return False
        if _broker_installed():
            return True
        if not self._given.broker_fallback:
            raise BrokerUnavailable(
                "The authentication broker needs Windows and pymsalruntime, which the 'broker' "
                "extra installs on the Python versions Microsoft builds it for "
                "(pip install azure-auth[broker])"
            )
        _LOGGER.warning("Authentication broker unavailable; falling back to the browser")
        return False

    def _accounts(self, app: Any) -> list[dict[str, Any]]:
        """Find the user's cached accounts, each described by its home-tenant entry.

        MSAL keeps one account entry per tenant the user has a token from, and
        ``get_accounts`` merges them, keeping the username and account id of whichever entry
        was saved last. Through the broker, a GDAP customer tenant's Exchange token is saved
        under the username ``user_<object id>@<home domain>`` and the account id
        ``<object id>.<home tenant>.<customer tenant>`` (measured 2026-10-16). MSAL's lookup by
        username then finds nobody, and every later silent request fails, in every tenant.
        The home-tenant entry keeps the real username, and its account id is the one the
        broker answers for in every tenant. An account with no home-tenant entry, such as a
        guest's, is left as MSAL describes it.

        Args:
            app: The MSAL application to look in.

        Returns:
            The accounts whose username is the context's, as ``acquire_token_silent`` takes
            them.
        """
        homes = {
            (entry.get("home_account_id"), entry.get("environment")): entry
            for entry in self._given.cache.search(TokenCache.CredentialType.ACCOUNT)
            if entry.get("realm") == str(entry.get("home_account_id") or "").rpartition(".")[2]
        }
        username = (self._given.username or "").lower()
        accounts = []
        for account in app.get_accounts():
            home = homes.get((account.get("home_account_id"), account.get("environment")))
            if home is not None:
                account = {key: home.get(key) for key in account}
            if str(account.get("username") or "").lower() == username:
                accounts.append(account)
        return accounts

    def _acquire_for_user(
        self,
        client_id: str,
        scopes: list[str],
        claims: str | None,
        force_refresh: bool,
        pick_account: bool,
        *,
        reauthenticate: bool = False,
        consent: bool = False,
        silent_only: bool = False,
    ) -> dict[str, Any]:
        """Get a user token: silently if possible, interactively if allowed.

        Args:
            client_id: Client id of the public client application.
            scopes: Scopes to request.
            claims: Claims challenge to satisfy.
            force_refresh: Skip cached access tokens.
            pick_account: Show the account picker, even when a silent token is available.
            reauthenticate: Have Entra ask for the password again, in the browser, even when
                a silent token is available.
            consent: Have Entra show its consent screen, in the browser, even when a silent
                token is available.
            silent_only: Never prompt, even where this context may: fail instead.

        Returns:
            The successful MSAL result.
        """
        # The broker cannot be told to ask for the password again, or to show the consent
        # screen: it takes select_account only (msal 1.39 broker.py).
        use_broker = not (reauthenticate or consent) and self._broker_usable()
        app = self._app(client_id, use_broker=use_broker)
        result: dict[str, Any] | None = None
        if not (pick_account or reauthenticate or consent):
            accounts = self._accounts(app)
            if len(accounts) > 1:
                raise AccountSelectionRequired(
                    f"{len(accounts)} cached accounts match {self._given.username!r}"
                )
            if accounts:
                result = app.acquire_token_silent_with_error(
                    scopes,
                    account=accounts[0],
                    claims_challenge=claims,
                    force_refresh=force_refresh,
                )
            if result and "access_token" in result:
                return dict(result)

        if silent_only and self._can_prompt:
            raise error_from_msal_result(result, tenant=self._tenant, scopes=scopes)
        if not self._can_prompt:
            error = error_from_msal_result(result, tenant=self._tenant, scopes=scopes)
            # When Entra gave a reason, the reason is the message. For Conditional Access or a
            # user not assigned to the application, the advice to sign in at home was wrong.
            if isinstance(error, InteractionRequired) and not entra_error_codes(result):
                advised = InteractionRequired(
                    f"{error} Contexts from get_tenant_context() never prompt; call login() on a "
                    "client of the home context (auth.home) first.",
                    tenant_id=self._tenant.guid,
                    scopes=scopes,
                )
                raise with_entra_answer(advised, result)
            raise error

        # Entra puts up its own consent screen when an application has not been granted the
        # scopes being asked for, so consent is handled by the ordinary sign-in; ``consent``
        # asks for the screen again on request only. An automatic retry with prompt=consent
        # was tried here and removed:
        # measured against a live tenant on 2026-09-20, a user who may not consent is shown
        # "Need admin approval" and leaving that page returns a bare access_denied, which no
        # retry can fix. Pressing Cancel on the consent screen returns consent_required with
        # AADSTS65004 (measured 2026-09-25), which is the user's decision. Reopening the
        # browser on either would be wrong, and the retry could never fire in the case it was
        # written for.
        result = self._interactive(
            client_id,
            scopes,
            claims,
            use_broker=use_broker,
            pick_account=pick_account,
            reauthenticate=reauthenticate,
            consent=consent,
        )
        if "access_token" not in result:
            raise error_from_msal_result(result, tenant=self._tenant, scopes=scopes)
        self._check_signed_in_user(result)
        # Only a context that may prompt gets this far.
        with self._guard:
            self._sign_ins[client_id] = self._sign_ins.get(client_id, 0) + 1
        return result

    def _interactive(
        self,
        client_id: str,
        scopes: list[str],
        claims: str | None,
        *,
        use_broker: bool,
        pick_account: bool = False,
        reauthenticate: bool = False,
        consent: bool = False,
    ) -> dict[str, Any]:
        """Prompt the user, through the broker when enabled, else in the browser.

        Without ``pick_account``, ``reauthenticate`` or ``consent`` the sign-in may still
        finish with nobody acting: the broker answers silently for an account it holds, and a
        browser that is still signed in completes the page by itself.

        Args:
            client_id: Client id of the public client application.
            scopes: Scopes to request.
            claims: Claims challenge to satisfy.
            use_broker: Whether to try the Windows broker first.
            pick_account: Show the account picker, so a person always chooses the account.
            reauthenticate: Have Entra ask for the password again, and for multi-factor
                authentication where the tenant wants it.
            consent: Have Entra show its consent screen for the scopes again.

        Returns:
            The MSAL result, successful or not.

        Raises:
            BrokerUnavailable: If the broker fails and ``broker_fallback`` is off.
        """
        if self._before_sign_in is not None:
            self._before_sign_in()
        # With select_account the broker skips its silent attempts and drops the login hint
        # (msal 1.39).
        prompt: str | None = None
        if consent:
            prompt = "consent"
        elif reauthenticate:
            prompt = "login"
        elif pick_account:
            prompt = "select_account"
        if use_broker:
            broker_app = self._app(client_id, use_broker=True)
            try:
                result = broker_app.acquire_token_interactive(
                    scopes,
                    prompt=prompt,
                    login_hint=self._given.username,
                    claims_challenge=claims,
                    parent_window_handle=broker_app.CONSOLE_WINDOW_HANDLE,
                )
            except Exception as exc:
                if not self._given.broker_fallback:
                    raise BrokerUnavailable(f"The authentication broker failed: {exc}") from exc
                _LOGGER.warning("Authentication broker failed (%s); using the browser", exc)
            else:
                if not _broker_failed(result):
                    return dict(result)
                if not self._given.broker_fallback:
                    raise BrokerUnavailable(
                        f"The authentication broker failed: {result.get('error_description')}"
                    )
                _LOGGER.warning("Authentication broker failed; using the browser")

        app = self._app(client_id, use_broker=False)
        if self._given.before_browser_opens is not None:
            self._given.before_browser_opens()
        if self._given.browser is not None:
            return self._browser_sign_in(app, scopes, claims, prompt, self._given.browser)
        try:
            result = app.acquire_token_interactive(
                scopes,
                prompt=prompt,
                login_hint=self._given.username,
                claims_challenge=claims,
                timeout=self._given.browser_timeout,
            )
        except BrowserInteractionTimeoutError as exc:
            raise self._browser_timeout_error() from exc
        return dict(result)

    def _browser_sign_in(
        self,
        app: Any,
        scopes: list[str],
        claims: str | None,
        prompt: str | None,
        browser: tuple[str, ...],
    ) -> dict[str, Any]:
        """Sign in in the chosen browser, as ``acquire_token_interactive`` would in the default.

        ``acquire_token_interactive`` cannot be told which browser to use on Windows (msal
        1.39), so this runs its steps itself: build the sign-in address, open it in the
        browser and wait for the answer, then redeem the code. The token cache is written as
        ``acquire_token_interactive`` writes it.

        Args:
            app: The MSAL public client application.
            scopes: Scopes to request.
            claims: Claims challenge to satisfy.
            prompt: The OIDC ``prompt``, or ``None``.
            browser: The program followed by its arguments.

        Returns:
            The MSAL result, successful or not.

        Raises:
            AuthError: If the sign-in is not completed within ``browser_timeout``.
        """
        name = _register_browser(browser)
        with AuthCodeReceiver(port=0) as receiver:
            flow = app.initiate_auth_code_flow(
                scopes,
                redirect_uri=f"http://localhost:{receiver.get_port()}",
                prompt=prompt,
                login_hint=self._given.username,
                claims_challenge=claims,
                response_mode="form_post",
            )
            response = receiver.get_auth_response(
                auth_uri=flow["auth_uri"],
                state=flow["state"],
                timeout=self._given.browser_timeout,
                browser_name=name,
            )
        if response is None:
            raise self._browser_timeout_error()
        return dict(app.acquire_token_by_auth_code_flow(flow, response, scopes=scopes))

    def _browser_timeout_error(self) -> AuthError:
        """Build the error for a browser sign-in nobody completed.

        Returns:
            The error, naming ``browser_timeout``.
        """
        return AuthError(
            f"The browser sign-in was not completed within {self._given.browser_timeout:g} "
            "seconds. The window was closed, nobody answered it, or the sign-in page stopped "
            "at an error that never returns to the application, such as a Conditional "
            "Access block."
        )

    def _check_signed_in_user(self, result: dict[str, Any]) -> None:
        """Make sure the person who signed in is the configured user.

        Args:
            result: A successful MSAL result.

        Raises:
            AuthError: If somebody else signed in. Their tokens would never be found again,
                because cached accounts are selected by username.
        """
        signed_in = (result.get("id_token_claims") or {}).get("preferred_username")
        expected = self._given.username
        if signed_in and expected and signed_in.lower() != expected.lower():
            raise AuthError(
                f"Signed in as {signed_in!r}, but this context is configured for {expected!r}"
            )


class AsyncAuthContext:
    """Asynchronous view of an :class:`AuthContext` (an ``AsyncTokenCredential``).

    MSAL is synchronous, so token requests run in a worker thread. Tokens that are still
    fresh are returned without leaving the event loop.
    """

    def __init__(self, sync_context: AuthContext) -> None:
        """Wrap a synchronous context.

        Args:
            sync_context: The context that does the work.
        """
        self._sync = sync_context

    @property
    def sync(self) -> AuthContext:
        """The synchronous context behind this view."""
        return self._sync

    @property
    def home(self) -> AsyncAuthContext:
        """The asynchronous view of :attr:`AuthContext.home`."""
        return self._sync.home.aio

    def get_tenant_context(
        self,
        tenant: str | None = None,
        *,
        username: str | None = None,
        cloud: Cloud | str | None = None,
        before_browser_opens: Callable[[], object] | None = None,
        retry_partner: bool = True,
    ) -> AsyncAuthContext:
        """Return the asynchronous view of :meth:`AuthContext.get_tenant_context`.

        Args:
            tenant: Tenant id (GUID) or verified domain name of the other tenant; optional
                with ``username``. See :meth:`AuthContext.get_tenant_context`.
            username: An account in that tenant to fall back to; see
                :meth:`AuthContext.get_tenant_context`.
            cloud: With ``username``: the customer tenant's cloud.
            before_browser_opens: With ``username``: called right before each window of the
                customer account opens.
            retry_partner: With ``username``: whether a client tries the partner sign-in
                after another client has used the customer account.

        Returns:
            The asynchronous view of the context for that tenant.
        """
        return self._sync.get_tenant_context(
            tenant,
            username=username,
            cloud=cloud,
            before_browser_opens=before_browser_opens,
            retry_partner=retry_partner,
        ).aio

    def username_for(self, client: ResourceClient | SyncResourceClient | str) -> str | None:
        """Say which account a client's tokens are issued to; see :meth:`AuthContext.username_for`.

        Args:
            client: A resource client of this context, or a client id.

        Returns:
            The username, or ``None`` before the client's first token.
        """
        return self._sync.username_for(client)

    def partner_error_for(
        self, client: ResourceClient | SyncResourceClient | str
    ) -> AuthError | None:
        """Return the error that sent a client to the customer account.

        See :meth:`AuthContext.partner_error_for`.

        Args:
            client: A resource client of this context, or a client id.

        Returns:
            The partner sign-in's error, or ``None``.
        """
        return self._sync.partner_error_for(client)

    async def get_token(
        self,
        *scopes: str,
        claims: str | None = None,
        tenant_id: str | None = None,
        enable_cae: bool = False,
        **kwargs: Any,
    ) -> AccessToken:
        """Request an access token (Azure SDK ``AsyncTokenCredential`` protocol).

        Args:
            *scopes: Scopes to request, normally one ``<resource>/.default`` value.
            claims: Claims challenge returned by a resource, as a JSON string.
            tenant_id: Tenant to request the token from.
            enable_cae: Accepted for protocol compatibility. Every application declares
                continuous access evaluation, so the token is CAE-capable either way.
            **kwargs: Ignored.

        Returns:
            The token and its expiry time.
        """
        context = self._sync._context_for_sdk(tenant_id).aio
        info = await context.acquire_token(scopes, claims=claims)
        self._sync._check_requested_tenant(tenant_id)
        return AccessToken(info.token, info.expires_on)

    async def get_token_info(
        self, *scopes: str, options: TokenRequestOptions | None = None
    ) -> AccessTokenInfo:
        """Request an access token (Azure SDK ``AsyncSupportsTokenInfo`` protocol).

        Args:
            *scopes: Scopes to request, normally one ``<resource>/.default`` value.
            options: ``claims`` and ``tenant_id`` are honoured. ``enable_cae`` changes
                nothing: every token is CAE-capable.

        Returns:
            The token with its expiry time and type.
        """
        options = options or {}
        context = self._sync._context_for_sdk(options.get("tenant_id")).aio
        info = await context.acquire_token(scopes, claims=options.get("claims"))
        self._sync._check_requested_tenant(options.get("tenant_id"))
        return info

    async def acquire_token(
        self,
        scopes: Sequence[str],
        *,
        client_id: str | None = None,
        claims: str | None = None,
        force_refresh: bool = False,
    ) -> AccessTokenInfo:
        """Acquire a token; see :meth:`AuthContext.acquire_token`.

        Args:
            scopes: Scopes to request.
            client_id: Client id to use.
            claims: Claims challenge to satisfy, as a JSON string.
            force_refresh: Skip cached access tokens.

        Returns:
            The token with its expiry time and type.
        """
        if not (claims or force_refresh):
            recent = self._sync._recent_token(scopes, client_id)
            if recent is not None:
                self._sync._from_entra[self._sync._token_key(scopes, client_id)] = False
                return recent
        return await asyncio.to_thread(
            self._sync.acquire_token,
            scopes,
            client_id=client_id,
            claims=claims,
            force_refresh=force_refresh,
        )

    async def acquire_token_silently(
        self,
        scopes: Sequence[str],
        *,
        client_id: str | None = None,
        force_refresh: bool = False,
    ) -> AccessTokenInfo:
        """Acquire a token without ever prompting; see :meth:`AuthContext.acquire_token_silently`.

        Args:
            scopes: Scopes to request.
            client_id: Client id to use.
            force_refresh: Skip cached access tokens and ask Entra.

        Returns:
            The token with its expiry time and type.
        """
        if not force_refresh:
            recent = self._sync._recent_token(scopes, client_id)
            if recent is not None:
                self._sync._from_entra[self._sync._token_key(scopes, client_id)] = False
                return recent
        return await asyncio.to_thread(
            self._sync.acquire_token_silently,
            scopes,
            client_id=client_id,
            force_refresh=force_refresh,
        )

    async def login(
        self,
        *,
        client_id: str | None,
        scopes: Sequence[str],
        pick_account: bool = False,
        reauthenticate: bool = False,
        consent: bool = False,
    ) -> None:
        """Sign in now; see :meth:`AuthContext.login`.

        Args:
            client_id: Client id to sign in to.
            scopes: Scopes to request.
            pick_account: Show the account picker; see :meth:`AuthContext.login`.
            reauthenticate: Have Entra ask for the password again; see
                :meth:`AuthContext.login`.
            consent: Have Entra show its consent screen again; see
                :meth:`AuthContext.login`.
        """
        await asyncio.to_thread(
            self._sync.login,
            client_id=client_id,
            scopes=scopes,
            pick_account=pick_account,
            reauthenticate=reauthenticate,
            consent=consent,
        )

    async def login_all(self, *clients: ResourceClient, silent: bool = False) -> None:
        """Sign every async client in now, with one account for all of them.

        See :meth:`AuthContext.login_all`. Every sign-in runs in a worker thread, so the event
        loop is never blocked.

        Args:
            *clients: Async clients (:mod:`azure_auth`) of this context.
            silent: Never open a window. Refused on a context that may open one itself.

        Raises:
            TypeError: If a client is a blocking one; use :meth:`AuthContext.login_all`.
            ValueError: If no client is given; if a client is of another context; if this
                context has already chosen an account for a client or request, also while the
                call ran; or with ``silent`` on a context that may open a window.
            AuthError: If a sign-in failed.
            NetworkError: If Entra ID could not be reached.
        """
        from azure_auth.clients.base import ResourceClient as Client

        self._sync._check_login_all(clients, Client, silent=silent)
        choices = self._sync._choices
        if choices is None:
            for client in clients:
                await client.login(fresh=True)
            return
        partner_error = choices.straight_to_customer()
        refused: ResourceClient | None = None
        if partner_error is None:
            view = choices.quiet if silent else choices.partner
            assert view is not None  # noqa: S101 (no partner view: straight_to_customer says)
            for client in clients:
                try:
                    await client._login_through(view)
                except AuthError as exc:
                    if not client._falls_back(exc):
                        raise
                    partner_error, refused = exc, client
                    break
        partner_error = fallback.after_partner_pass(choices, partner_error, silent=silent)
        if partner_error is None:
            return
        with fallback.customer_pass(choices, partner_error, refused) as consent_for:
            for client in clients:
                await client._login_through(choices.customer, consent=client is consent_for)

    async def flush_cache(self) -> None:
        """Write the disk cache's unwritten changes to its file.

        See :meth:`AuthContext.flush_cache`.
        """
        await asyncio.to_thread(self._sync.flush_cache)

    async def close(self) -> None:
        """Write the disk cache's unwritten changes to its file (:meth:`flush_cache`).

        Also what the ``AsyncTokenCredential`` protocol asks for.
        """
        await self.flush_cache()

    async def __aenter__(self) -> Self:
        """Enter the context manager.

        Returns:
            This object.
        """
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None = None,
        exc_value: BaseException | None = None,
        traceback: TracebackType | None = None,
    ) -> None:
        """Leave the context manager."""
        await self.close()
