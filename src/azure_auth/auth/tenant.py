"""The tenant a context signs in to, and the lookup that finds it.

A :class:`Tenant` is everything this package knows about one tenant: its GUID, its cloud, a
domain name when one is known, and its OpenID Connect configuration when it was looked up.

The lookup is unauthenticated: ``https://<login host>/<tenant>/v2.0/.well-known/
openid-configuration`` describes any tenant to anybody. Each sign-in host answers for these
tenants, by GUID and by domain name (measured 2026-12-18):

* The commercial host answers for commercial, US government and China tenants. In
  September 2026 it did not answer for a China domain name.
* The US government host answers for US government and commercial tenants, not China.
* The China host answers for China tenants, and falls back to the worldwide directory for
  a name it does not hold, so it answers for commercial tenants too.

Whichever answers, the configuration describes the tenant's own cloud (the issuer is on the
tenant's sign-in host, ``msgraph_host`` is its Graph), and the cloud is read from it rather
than from the host that was asked.

The lookup merges two answers when they are the same tenant in the same cloud. When the
hosts answer with different tenants, it raises :class:`AmbiguousTenant`. This is rare: the
known cases are names that Microsoft and 21Vianet operate.

By default the commercial and US government hosts are asked. The China host is asked only
when the caller names China, in ``cloud`` or ``clouds``. Many networks cannot reach the China
host, and each lookup would then wait for the full timeout. The commercial host still finds
a China tenant by GUID or by domain name.

The hosts are asked at the same time, so a lookup takes as long as the slowest answer. A
host that cannot be reached (a network that blocks it, or a timeout) is skipped with a
warning, and the lookup answers from the hosts that did. A caller that knows a cloud is out
of the question can leave its host out, with ``clouds=``, and save even that wait.

The user lookup finds the tenant from a username. ``https://<login host>/common/userrealm/
<username>?api-version=2.1`` answers, for any username and without signing in, with a domain
that the account's tenant has verified (``DomainName``) and whether the address is a personal
Microsoft account (``ConsumerDomain``). Microsoft does not document this endpoint; MSAL calls
it internally. Measured 2026-12-18:

* Every host answers for every username. Only the host of the account's own cloud gives the
  domain the tenant verified and ``ConsumerDomain``. A host outside it answers
  ``"NameSpaceType": "CloudFederated"`` with the username's domain as typed, and a host that
  does not know the domain answers ``"Unknown"``: the China host does for a US government
  account.
* For a user principal name, ``DomainName`` is the text after the ``@``. For an address in an
  unverified subdomain it is the verified parent: ``nobody@foo.microsoft.com`` gives
  ``microsoft.com``, whose tenant lookup finds the tenant where ``foo.microsoft.com`` does not.
* For a personal address (``gmail.com``, ``outlook.com``) it gives ``live.com`` and
  ``"ConsumerDomain": true``. A personal account signs in at the personal-account tenant
  (:data:`PERSONAL_ACCOUNT_TENANT`), not at the tenant a lookup of ``live.com`` finds.

The user lookup asks the same sign-in hosts as the tenant lookup, at the same time, and takes
the first reply from the account's own cloud, without waiting for the other hosts. When none
of the hosts asked is in the account's cloud, and every host answered, it takes a
``CloudFederated`` reply's domain.
"""

from __future__ import annotations

import logging
import re
import uuid
from collections.abc import Iterable, Mapping
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx2

from azure_auth.auth.errors import AmbiguousTenant, AuthError, TenantNotFound
from azure_auth.clouds import CLOUDS, COMMERCIAL, US_GOV, Cloud, get_cloud
from azure_auth.errors import NetworkError

_LOGGER = logging.getLogger(__name__)

# Tenant ids and domain names; anything else would change the URL's path.
_TENANT_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*")

# The part of a username before the "@": any character that keeps the URL's path as it is.
_LOCAL_PART_PATTERN = re.compile(r"[^\s/?#%\\@]+")

# The NameSpaceType of a reply from a host outside the account's cloud. Its DomainName is the
# username's domain as typed, and it never sets ConsumerDomain.
_OTHER_CLOUD = "CloudFederated"

# Seconds each lookup request may take to connect and to answer. Each sign-in host answered
# both lookups in under 0.7 seconds (measured 2026-12-18); a host whose traffic the network
# drops costs this long.
DEFAULT_LOOKUP_TIMEOUT = 10.0

# Microsoft's tenant for personal Microsoft accounts, the one the "consumers" address names.
PERSONAL_ACCOUNT_TENANT = "9188040d-6c67-4c5b-b112-36a304b66dad"

# Authorities that name no single tenant, so they have no GUID and nothing to look up.
MULTI_TENANT_AUTHORITIES = frozenset({"common", "organizations", "consumers"})

# The sign-in hosts asked unless the caller chooses; GCC High and DoD share US_GOV's. China is
# left out: see the module docstring.
_LOOKUP_CLOUDS: tuple[Cloud, ...] = (COMMERCIAL, US_GOV)


def as_guid(value: str) -> str | None:
    """Return a tenant id in its one canonical spelling, or ``None`` for anything else.

    Args:
        value: A tenant id (GUID) or a domain name.

    Returns:
        The GUID, lower-case and hyphenated, or ``None`` when ``value`` is not one.
    """
    try:
        return str(uuid.UUID(value))
    except ValueError:
        return None


@dataclass
class Tenant:
    """One tenant: its GUID, its cloud, and what else is known about it.

    Build one by hand, with the GUID and the cloud, to use them as given with no request.
    :meth:`lookup` builds one from a GUID or domain name, and is what
    :class:`~azure_auth.AuthContext` runs when it is given a string.

    Attributes:
        id: The tenant's GUID. A multi-tenant authority (``common``, ``organizations``,
            ``consumers``) is the one exception, accepted only when built by hand. ``None``
            for a tenant whose cloud is known and whose GUID is not yet: a managed identity
            context built with ``cloud=`` has one until its first token names the tenant.
        cloud: The cloud the tenant lives in.
        domain: A domain name of the tenant: the one it was looked up by, or the one found
            when a client needed it. ``None`` until either.
        oidc: The tenant's OpenID Connect configuration, from the lookup; ``None`` when the
            tenant was built by hand.
    """

    id: str | None
    cloud: Cloud
    domain: str | None = None
    oidc: Mapping[str, Any] | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        """Hold the id in its canonical spelling, and refuse anything that is not one.

        Raises:
            ValueError: If ``id`` is neither a GUID nor a multi-tenant authority.
        """
        if self.id is None:
            return
        guid = as_guid(self.id)
        if guid is not None:
            self.id = guid
        elif self.id.lower() in MULTI_TENANT_AUTHORITIES:
            self.id = self.id.lower()
        else:
            raise ValueError(
                f"Tenant id {self.id!r} is not a GUID; use Tenant.lookup() for a domain name"
            )

    def __eq__(self, other: object) -> bool:
        """Tell whether two objects are the same tenant: the same id in the same cloud.

        Args:
            other: The object to compare with.

        Returns:
            ``True`` for the same tenant, whatever else either knows about it.
        """
        if not isinstance(other, Tenant):
            return NotImplemented
        return (self.id, self.cloud) == (other.id, other.cloud)

    def __hash__(self) -> int:
        """Hash the tenant by what makes it the same tenant.

        Returns:
            The hash of the id and the cloud.
        """
        return hash((self.id, self.cloud))

    def __repr__(self) -> str:
        """Describe the tenant by its id, cloud name and domain.

        Returns:
            A short description.
        """
        return f"Tenant(id={self.id!r}, cloud={self.cloud.name!r}, domain={self.domain!r})"

    def __str__(self) -> str:
        """Name the tenant for messages: its domain when known, else its id.

        Returns:
            The domain name or the id; for a tenant with neither yet, its cloud.
        """
        return self.domain or self.id or f"<tenant not yet known, in {self.cloud.name}>"

    @property
    def guid(self) -> str:
        """The tenant's id, for the places that need one.

        Returns:
            :attr:`id`.

        Raises:
            AuthError: If the id is not known yet: a managed identity context built with
                ``cloud=`` learns it from its first token.
        """
        if self.id is None:
            raise AuthError(
                f"The tenant's id is not known yet ({self}): a managed identity learns it "
                "from its first token"
            )
        return self.id

    @property
    def region_scope(self) -> str | None:
        """The tenant's region, from ``tenant_region_scope`` in its OIDC configuration.

        A continent code such as ``NA`` or ``EU`` in the commercial and China clouds,
        ``USGov`` in both US government clouds; ``None`` without a lookup.
        """
        return self.oidc.get("tenant_region_scope") if self.oidc else None

    @property
    def region_sub_scope(self) -> str | None:
        """The tenant's sub-region, from ``tenant_region_sub_scope`` in its OIDC configuration.

        ``GCC`` for a GCC tenant, ``DODCON`` for GCC High, ``DOD`` for DoD, and ``None`` for
        most others and without a lookup.
        """
        return self.oidc.get("tenant_region_sub_scope") if self.oidc else None

    @classmethod
    def from_oidc(cls, oidc: Mapping[str, Any], *, domain: str | None = None) -> Tenant:
        """Read a tenant's id and cloud out of its OpenID Connect configuration.

        The cloud is the one whose sign-in hosts include the issuer's host and whose Graph
        host is the configuration's ``msgraph_host``. Both are needed: GCC High and DoD share
        a sign-in host and differ only in Graph. The region fields are not used to decide.

        Args:
            oidc: The parsed configuration.
            domain: The domain name the tenant was looked up by, if any.

        Returns:
            The tenant.

        Raises:
            AuthError: If the issuer holds no tenant GUID, or the configuration matches no
                known cloud.
        """
        issuer = urlsplit(str(oidc.get("issuer", "")))
        tenant_id = as_guid(issuer.path.strip("/").split("/")[0])
        if tenant_id is None:
            raise AuthError(
                f"The OpenID configuration's issuer {issuer.geturl()!r} names no tenant"
            )
        issuer_host = (issuer.hostname or "").lower()
        graph_host = str(oidc.get("msgraph_host", "")).lower()
        for cloud in CLOUDS:
            if issuer_host in cloud.login_hosts and graph_host == cloud.graph_host:
                return cls(tenant_id, cloud, domain=domain, oidc=dict(oidc))
        raise AuthError(
            f"Tenant {tenant_id} signs in at {issuer_host} and uses Graph at {graph_host}, "
            "which matches no known cloud. Build the Tenant by hand with a Cloud of your own."
        )

    @classmethod
    def lookup(
        cls,
        name: str,
        cloud: Cloud | None = None,
        *,
        clouds: Iterable[Cloud | str] | None = None,
        timeout: float = DEFAULT_LOOKUP_TIMEOUT,
        transport: httpx2.BaseTransport | None = None,
    ) -> Tenant:
        """Look up any tenant by GUID or domain name, without signing in.

        Answers, for a tenant anywhere: its GUID, which Microsoft cloud it lives in, whether
        it is a GCC tenant, and its whole OpenID Connect configuration. Only public endpoints
        are asked, so no account, credential or permission is needed, and the tenant can be
        anybody's.

        The commercial and US government sign-in hosts are asked by default, one request
        each and all at once. The China host is asked only when ``cloud`` or ``clouds``
        names China. A host that cannot be reached, or does not answer within ``timeout``,
        is skipped with a warning (logger ``azure_auth.auth.tenant``) and the others decide.
        A cloud the tenant cannot be in is left out with ``clouds``, so a host that does not
        answer costs no timeout.

        Example:
            >>> tenant = Tenant.lookup("contoso.com")  # doctest: +SKIP
            >>> tenant.id, tenant.cloud.name, tenant.region_sub_scope  # doctest: +SKIP
            ('00000000-0000-0000-0000-000000000000', 'Commercial', None)

        Args:
            name: Tenant id (GUID) or any verified domain name.
            cloud: The cloud to find the tenant in. Only a tenant in this cloud is returned.
                GCC High and DoD share one directory, so either finds the tenant there.
                Without ``clouds``, this cloud's host is asked along with the default ones.
            clouds: The clouds whose sign-in hosts are asked, as :class:`~azure_auth.Cloud`
                constants or names (``Commercial``, ``USGov``, ``USGovDoD``, ``China``), in
                the order to ask them. Commercial and US government by default. A tenant in
                a cloud left out is found only if another cloud's host happens to know it.
            timeout: Timeout for each request, in seconds (default 10).
            transport: Custom ``httpx2`` transport, mainly for tests.

        Returns:
            The tenant, with ``domain`` set when ``name`` is a domain name.

        Raises:
            ValueError: If ``name`` is not a tenant id or domain name, or ``clouds`` is empty
                or names a cloud that is not a known one.
            TenantNotFound: If no tenant has that id or name, in ``cloud`` when given, by
                the word of the hosts that answered.
            AmbiguousTenant: If the id or name is a different tenant in each of two clouds
                and ``cloud`` does not say which.
            NetworkError: If no tenant was found and a host that might know it could not be
                reached.
            AuthError: If a sign-in host answers something unexpected, or the tenant's cloud
                is not a known one.
        """
        if not _TENANT_PATTERN.fullmatch(name):
            raise ValueError(f"Not a tenant id or domain name: {name!r}")
        asked = _lookup_clouds(clouds, cloud)
        domain = None if as_guid(name) else name.lower()
        found: list[Tenant] = []
        unreached: dict[Cloud, httpx2.TransportError] = {}
        with (
            httpx2.Client(timeout=timeout, transport=transport) as client,
            ThreadPoolExecutor(len(asked), thread_name_prefix="tenant-lookup") as pool,
        ):
            answers = [pool.submit(_fetch, client, known, name, domain) for known in asked]
            for known, answer in zip(asked, answers, strict=True):
                try:
                    tenant = answer.result()
                except httpx2.TransportError as error:
                    _LOGGER.warning(
                        "The %s sign-in host did not answer the lookup of %s (%s: %s); "
                        "going on without it",
                        known.name,
                        name,
                        type(error).__name__,
                        error,
                    )
                    unreached[known] = error
                    continue
                if tenant is not None:
                    found.append(tenant)
        tenants = list({(t.id, t.cloud.name): t for t in found}.values())
        if cloud is not None:
            tenants = [t for t in tenants if t.cloud.authority_host == cloud.authority_host]
            # A cloud's own host always answers for its own tenants, so when it did, the
            # other hosts have nothing to add.
            unreached = {
                c: e for c, e in unreached.items() if c.authority_host == cloud.authority_host
            }
        if not tenants:
            where = f"the {cloud.name} cloud" if cloud is not None else _describe(asked)
            message = f"No tenant {name!r} was found in {where}"
            if unreached:
                silent = "; ".join(
                    f"{c.name} ({urlsplit(c.authority_host).hostname}): {e}"
                    for c, e in unreached.items()
                )
                raise NetworkError(
                    f"{message} by the sign-in hosts that answered, and the rest could not be "
                    f"reached: {silent}"
                ) from next(reversed(unreached.values()))
            raise TenantNotFound(message, name=name)
        if len(tenants) > 1:
            listed = "; ".join(f"{t.id} in {t.cloud.name}" for t in tenants)
            raise AmbiguousTenant(
                f"{name!r} names a different tenant in each cloud: {listed}. Look it up with "
                "the cloud of the one you mean.",
                name=name,
                candidates=tenants,
            )
        return tenants[0]

    @classmethod
    def lookup_user(
        cls,
        username: str,
        cloud: Cloud | None = None,
        *,
        clouds: Iterable[Cloud | str] | None = None,
        timeout: float = DEFAULT_LOOKUP_TIMEOUT,
        transport: httpx2.BaseTransport | None = None,
    ) -> Tenant:
        """Look up the tenant of an account by its username, without signing in.

        Runs the user lookup (:func:`look_up_user_realm`), which gives a domain the account's
        tenant has verified, then the tenant lookup of that domain (:meth:`lookup`), with the
        same ``cloud`` and ``clouds``. For a personal Microsoft account, the user lookup says
        so, and the tenant is the personal-account tenant (:data:`PERSONAL_ACCOUNT_TENANT`, in
        the commercial cloud), with no tenant lookup.

        A personal account at a domain that a company's tenant has verified, and that
        Microsoft does not list as a consumer domain, is given the company's tenant: nothing
        tells the two apart before sign-in. Give such an account's tenant by hand, for example
        ``Tenant("consumers", COMMERCIAL)``.

        Example:
            >>> Tenant.lookup_user("admin@contoso.com").cloud.name  # doctest: +SKIP
            'Commercial'

        Args:
            username: The account's user principal name or email address.
            cloud: The cloud to find the tenant in; see :meth:`lookup`.
            clouds: The clouds whose sign-in hosts both lookups ask; see :meth:`lookup`.
            timeout: Timeout for each request, in seconds (default 10).
            transport: Custom ``httpx2`` transport, mainly for tests.

        Returns:
            The tenant, with ``domain`` set to the domain the user lookup gave, except for the
            personal-account tenant.

        Raises:
            ValueError: If ``username`` is not a username, or ``clouds`` is empty or names a
                cloud that is not a known one.
            TenantNotFound: If no sign-in host knows the username's domain, or no tenant has
                the domain the user lookup gave, or ``cloud`` is not the commercial cloud and
                the username is a personal account's.
            AmbiguousTenant: See :meth:`lookup`.
            NetworkError: If either lookup finds nothing and a sign-in host that might have
                answered could not be reached.
            AuthError: If a sign-in host answers something unexpected.
        """
        realm = look_up_user_realm(
            username, cloud, clouds=clouds, timeout=timeout, transport=transport
        )
        if realm.consumer:
            if cloud is not None and cloud.authority_host != COMMERCIAL.authority_host:
                raise TenantNotFound(
                    f"{username!r} is a personal Microsoft account, and personal accounts are "
                    f"in the Commercial cloud only, not the {cloud.name} cloud",
                    name=username,
                )
            return cls(PERSONAL_ACCOUNT_TENANT, COMMERCIAL)
        return cls.lookup(realm.domain, cloud, clouds=clouds, timeout=timeout, transport=transport)


@dataclass(frozen=True)
class UserRealm:
    """What the user lookup says about a username's domain.

    Attributes:
        domain: A domain that the account's tenant has verified, in lower case. For a personal
            Microsoft account, the domain of Microsoft's personal-account service.
        consumer: Whether the address is a personal Microsoft account's
            (``"ConsumerDomain": true``).
    """

    domain: str
    consumer: bool


def look_up_user_realm(
    username: str,
    cloud: Cloud | None = None,
    *,
    clouds: Iterable[Cloud | str] | None = None,
    timeout: float = DEFAULT_LOOKUP_TIMEOUT,
    transport: httpx2.BaseTransport | None = None,
) -> UserRealm:
    """Ask the sign-in hosts which domain a username belongs to, without signing in.

    Sends ``/common/userrealm/<username>`` to the sign-in hosts the tenant lookup would ask
    (:meth:`Tenant.lookup` with the same ``cloud`` and ``clouds``), all at once, and returns the
    first reply from the host of the account's own cloud. It does not wait for the other hosts.
    When every host answered and none is in the account's cloud, it returns the domain as a
    host outside that cloud gives it (``CloudFederated``): the username's domain as typed, never
    personal. When a host failed, that host may be the account's, so it raises instead. A host
    that cannot be reached is skipped with a warning (logger ``azure_auth.auth.tenant``) that
    names the username's domain, not the username.

    Args:
        username: The account's user principal name or email address.
        cloud: The cloud the tenant lookup will look in, or ``None``; see :meth:`Tenant.lookup`.
        clouds: The clouds whose sign-in hosts are asked; commercial and US government by
            default.
        timeout: Timeout for each request, in seconds (default 10).
        transport: Custom ``httpx2`` transport, mainly for tests.

    Returns:
        The domain, and whether the address is a personal account's.

    Raises:
        ValueError: If ``username`` is not one name, an ``@`` and a domain name, or ``clouds``
            is empty or names a cloud that is not a known one.
        TenantNotFound: If every host that answered does not know the username's domain.
        NetworkError: If no host named a domain and one could not be reached.
        AuthError: If no host named a domain and one answered something unexpected.
    """
    local, at, domain = username.rpartition("@")
    if not (at and _LOCAL_PART_PATTERN.fullmatch(local) and _TENANT_PATTERN.fullmatch(domain)):
        raise ValueError(f"Not a username (a name, an @ and a domain name): {username!r}")
    asked = _lookup_clouds(clouds, cloud)
    unexpected: list[str] = []
    unreached: dict[Cloud, httpx2.TransportError] = {}
    # The first reply from a host outside the account's cloud, used only if no other host
    # gives one from the account's own cloud.
    other_cloud: dict[str, Any] | None = None
    # Not a "with" block: leaving one waits for every request, and a host that does not
    # answer would hold the sign-in up to the timeout.
    pool = ThreadPoolExecutor(len(asked), thread_name_prefix="user-lookup")
    try:
        answers: dict[Future[dict[str, Any] | None], Cloud] = {
            pool.submit(_fetch_realm, known, username, timeout, transport): known for known in asked
        }
        for answer in as_completed(answers):
            known = answers[answer]
            try:
                reply = answer.result()
            except httpx2.TransportError as error:
                _LOGGER.warning(
                    "The %s sign-in host did not answer the user lookup for a user in %s "
                    "(%s: %s); going on without it",
                    known.name,
                    domain.lower(),
                    type(error).__name__,
                    error,
                )
                unreached[known] = error
                continue
            except AuthError as error:
                unexpected.append(str(error))
                continue
            if reply is None:
                continue
            if reply.get("NameSpaceType") != _OTHER_CLOUD:
                return _realm(reply)
            other_cloud = other_cloud or reply
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    # Every host answers for every username, so the reply from another cloud stands in only
    # when every host answered: none of them is the account's. A host that failed may be.
    if other_cloud is not None and not unreached and not unexpected:
        return _realm(other_cloud)
    where = _describe(asked)
    if unexpected:
        raise AuthError(
            f"The user lookup of {username!r} got an answer it cannot use: "
            f"{'; '.join(unexpected)}. Give tenant= to sign in."
        )
    if unreached:
        silent = "; ".join(
            f"{c.name} ({urlsplit(c.authority_host).hostname}): {e}" for c, e in unreached.items()
        )
        raise NetworkError(
            f"No tenant was found for {username!r} in {where} by the sign-in hosts that "
            f"answered, and the rest could not be reached: {silent}. Give tenant= to sign in."
        ) from next(reversed(unreached.values()))
    raise TenantNotFound(
        f"No tenant was found for {username!r} in {where}; give tenant= to sign in",
        name=username,
    )


def _realm(reply: Mapping[str, Any]) -> UserRealm:
    """Read what the user lookup needs out of a reply that names a domain.

    Args:
        reply: The reply, from :func:`_fetch_realm`.

    Returns:
        The domain, in lower case, and whether the address is a personal account's.
    """
    return UserRealm(
        domain=str(reply["DomainName"]).lower(), consumer=reply.get("ConsumerDomain") is True
    )


def _fetch_realm(
    cloud: Cloud,
    username: str,
    timeout: float,
    transport: httpx2.BaseTransport | None,
) -> dict[str, Any] | None:
    """Ask one cloud's sign-in host for a username's realm.

    Each request has its own client: the lookup returns before slower requests end, and a
    shared client would be closed under them.

    Args:
        cloud: The cloud whose sign-in host is asked.
        username: The username.
        timeout: Timeout for the request, in seconds.
        transport: Custom ``httpx2`` transport, or ``None``.

    Returns:
        The reply when it names a domain; ``None`` when the host does not know the domain.

    Raises:
        AuthError: If the host answers anything but a realm.
        httpx2.TransportError: If the host cannot be reached or does not answer in time.
    """
    url = f"{cloud.authority_host.rstrip('/')}/common/userrealm/{username}"
    with httpx2.Client(timeout=timeout, transport=transport) as client:
        try:
            response = client.get(url, params={"api-version": "2.1"})
        except httpx2.DecodingError as exc:
            raise AuthError(f"{cloud.name} answered a body that cannot be decoded: {exc}") from exc
    try:
        reply = response.json() if response.status_code == httpx2.codes.OK else None
    except ValueError:
        reply = None
    if not isinstance(reply, dict):
        raise AuthError(f"{cloud.name} answered {response.status_code}: {response.text[:300]!r}")
    if reply.get("NameSpaceType") == "Unknown":
        return None
    if not isinstance(reply.get("DomainName"), str) or not reply["DomainName"]:
        raise AuthError(f"{cloud.name} answered a realm with no domain: {response.text[:300]!r}")
    return reply


def _lookup_clouds(clouds: Iterable[Cloud | str] | None, cloud: Cloud | None) -> tuple[Cloud, ...]:
    """Resolve the clouds a lookup asks to one per sign-in host, in the order given.

    Args:
        clouds: Clouds or cloud names, or ``None`` for the default ones.
        cloud: The cloud the lookup is to find the tenant in, or ``None``. With the default
            clouds, its host is added when none of them has it.

    Returns:
        The clouds whose hosts are asked; of clouds sharing a host, the first named.

    Raises:
        ValueError: If ``clouds`` is empty or names an unknown cloud.
    """
    if clouds is None:
        hosts = {known.authority_host for known in _LOOKUP_CLOUDS}
        if cloud is None or cloud.authority_host in hosts:
            return _LOOKUP_CLOUDS
        return (*_LOOKUP_CLOUDS, cloud)
    by_host: dict[str, Cloud] = {}
    for given in clouds:
        known = get_cloud(given)
        by_host.setdefault(known.authority_host, known)
    if not by_host:
        raise ValueError("clouds names no cloud whose sign-in host to ask")
    return tuple(by_host.values())


def _describe(asked: tuple[Cloud, ...]) -> str:
    """Name the clouds a lookup asked, for a "not found" message.

    Args:
        asked: The clouds, from :func:`_lookup_clouds`.

    Returns:
        The clouds by name.
    """
    names = " or ".join(cloud.name for cloud in asked)
    return f"the {names} cloud" if len(asked) == 1 else f"the {names} clouds"


def _fetch(client: httpx2.Client, cloud: Cloud, name: str, domain: str | None) -> Tenant | None:
    """Ask one cloud's sign-in host for a tenant's OpenID Connect configuration.

    Args:
        client: The HTTP client.
        cloud: The cloud whose sign-in host is asked.
        name: Tenant id or domain name.
        domain: ``name`` when it is a domain name, for the tenant found.

    Returns:
        The tenant, or ``None`` when that host does not know it.

    Raises:
        AuthError: If the host answers anything but the configuration or "no such tenant".
        httpx2.TransportError: If the host cannot be reached or does not answer in time.
    """
    url = f"{cloud.authority_host.rstrip('/')}/{name}/v2.0/.well-known/openid-configuration"
    try:
        response = client.get(url)
    except httpx2.DecodingError as exc:
        raise AuthError(
            f"Lookup of {name} at {url} answered with a body that cannot be decoded: {exc}"
        ) from exc
    if response.status_code == httpx2.codes.OK:
        return Tenant.from_oidc(response.json(), domain=domain)
    try:
        error = response.json().get("error")
    except ValueError:
        error = None
    # Entra answers 400 invalid_tenant for a name it does not hold (AADSTS90002) and for a
    # GUID it does not know (AADSTS900021).
    if response.status_code == httpx2.codes.BAD_REQUEST and error == "invalid_tenant":
        return None
    raise AuthError(
        f"Lookup of {name} at {url} answered {response.status_code}: {response.text[:300]}"
    )
