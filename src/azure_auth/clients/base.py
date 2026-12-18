"""Shared behaviour of every resource client: tokens, retries and errors."""

from __future__ import annotations

import asyncio
import base64
import binascii
import datetime
import email.utils
import re
from collections.abc import Mapping, Sequence
from types import TracebackType
from typing import Any, ClassVar, Self

import httpx2
from azure.core.credentials import AccessTokenInfo

from azure_auth.auth.context import AuthContext
from azure_auth.auth.errors import AuthError, ConsentRequired, refused_by_entra
from azure_auth.clients.errors import ResourceError
from azure_auth.errors import network_error

_RESERVED_SCOPES = frozenset({"openid", "profile", "offline_access"})
_RETRY_STATUSES = frozenset({429, 503})
_CLAIMS_PATTERN = re.compile(r'claims="([^"]+)"')
_REQUEST_ID_HEADERS = ("request-id", "x-ms-request-id", "client-request-id")
_MAX_BACKOFF_SECONDS = 30.0


def claims_from_challenge(header: str | None) -> str | None:
    """Extract the claims challenge from a ``WWW-Authenticate`` header.

    Resources that support continuous access evaluation answer 401 with a base64-encoded
    claims value. MSAL wants it decoded.

    Args:
        header: The ``WWW-Authenticate`` header value, if any.

    Returns:
        The claims as a JSON string, or ``None`` when the header carries no usable claims.
    """
    match = _CLAIMS_PATTERN.search(header or "")
    if match is None:
        return None
    encoded = match.group(1)
    try:
        decoded = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        return decoded.decode("utf-8") or None
    except (binascii.Error, UnicodeDecodeError):
        return None


def retry_delay(response: httpx2.Response, attempt: int, max_wait: float) -> float:
    """Decide how long to wait before retrying a throttled request.

    Args:
        response: The throttled response; its ``Retry-After`` header wins when present.
        attempt: Number of the retry about to be made, starting at 1.
        max_wait: Upper bound for the delay, in seconds.

    Returns:
        The delay in seconds.
    """
    header = response.headers.get("Retry-After", "").strip()
    delay = min(2.0**attempt, _MAX_BACKOFF_SECONDS)
    if header:
        try:
            delay = float(header)
        except ValueError:
            try:
                when = email.utils.parsedate_to_datetime(header)
            except ValueError:
                pass
            else:
                if when.tzinfo is None:  # "-0000" parses as a naive UTC time
                    when = when.replace(tzinfo=datetime.UTC)
                delay = (when - datetime.datetime.now(datetime.UTC)).total_seconds()
    return max(0.0, min(delay, max_wait))


class ResourceClient:
    """Base class: an authenticated HTTP client for one resource.

    Subclasses set the class attributes, pick their resource from the context's cloud, and
    add resource-specific verbs.

    Attributes:
        DEFAULT_CLIENT_ID: First-party client id used for user flows when neither the client
            nor the context names one.
        ERROR_CLASS: Exception type raised for error responses.
    """

    DEFAULT_CLIENT_ID: ClassVar[str]
    ERROR_CLASS: ClassVar[type[ResourceError]] = ResourceError

    def __init__(
        self,
        auth: AuthContext,
        *,
        resource: str,
        base_url: str,
        client_id: str | None = None,
        scopes: Sequence[str] | None = None,
        timeout: float = 100.0,
        max_retries: int = 3,
        max_retry_wait: float = 120.0,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        """Create the client. No network call is made.

        Args:
            auth: The authentication context to get tokens from.
            resource: Resource identifier in the context's cloud; ``<resource>/.default`` is
                the default scope.
            base_url: Base URL that relative request paths are joined to.
            client_id: Client id for this client. Defaults to the context's client id, then
                (user flows only) to ``DEFAULT_CLIENT_ID``. A managed identity needs none:
                the host's identity endpoint knows which identity it is.
            scopes: Delegated scopes to request in a user flow; short names are qualified
                with the resource. Defaults to ``<resource>/.default``. App flows always use
                ``.default``.
            timeout: Timeout for each HTTP request, in seconds.
            max_retries: How often a throttled request (429, 503) is retried.
            max_retry_wait: Longest wait before one retry, in seconds.
            transport: Custom ``httpx2`` transport, mainly for tests.

        Raises:
            ValueError: If an app flow has no client id, or is given delegated scopes.
        """
        self._auth = auth
        self._credential = auth.aio
        self._resource = resource.rstrip("/")
        self._client_id = self._resolve_client_id(client_id)
        self._scopes = self._resolve_scopes(scopes)
        self._base_url = httpx2.URL(base_url.rstrip("/") + "/")
        self._max_retries = max_retries
        self._max_retry_wait = max_retry_wait
        self._http = httpx2.AsyncClient(timeout=timeout, transport=transport)
        # Held while this client chooses its account, on a context with a customer account.
        self._choosing = asyncio.Lock()
        # Whether this client's first token came from Entra's consent screen, after its own
        # partner sign-in was refused for missing consent (_customer_token).
        self._consented_at_fallback = False

    # ------------------------------------------------------------------ configuration

    @property
    def auth(self) -> AuthContext:
        """The authentication context behind this client."""
        return self._auth

    @property
    def resource(self) -> str:
        """The resource this client's tokens are issued for, in the context's cloud."""
        return self._resource

    @property
    def client_id(self) -> str | None:
        """The client id this client requests tokens with.

        ``None`` for a system-assigned managed identity whose first token has not yet named
        it; the context's :attr:`~azure_auth.AuthContext.client_id` has it afterwards.
        """
        return self._client_id or self._auth.client_id

    @property
    def scopes(self) -> tuple[str, ...]:
        """The scopes this client requests."""
        return tuple(self._scopes)

    @property
    def base_url(self) -> str:
        """The base URL that relative request paths are joined to."""
        return str(self._base_url).rstrip("/")

    def _resolve_client_id(self, client_id: str | None) -> str | None:
        """Apply the client id precedence rule.

        Args:
            client_id: Client id given to this client, if any.

        Returns:
            The client's id, else the context's, else (user flows) the resource default.

        Raises:
            ValueError: If an app flow has no client id, or the resource default is not
                published in the context's cloud.
        """
        resolved = client_id or self._auth.client_id
        if resolved:
            return resolved
        if self._auth.is_managed_identity:
            return None
        if self._auth.is_app_flow:
            raise ValueError(
                "App flows need a client_id on the AuthContext or on the client; "
                "first-party client ids cannot be used with a secret or certificate"
            )
        cloud = self._auth.tenant.cloud
        if self.DEFAULT_CLIENT_ID not in cloud.first_party_client_ids:
            raise ValueError(
                f"{type(self).__name__}'s default client id {self.DEFAULT_CLIENT_ID} is not "
                f"published in the {cloud.name} cloud; pass client_id= of your own application"
            )
        return self.DEFAULT_CLIENT_ID

    def _resolve_scopes(self, scopes: Sequence[str] | None) -> list[str]:
        """Work out which scopes to request.

        Args:
            scopes: Scopes given to this client, if any.

        Returns:
            Fully qualified scopes.
        """
        default = [f"{self._resource}/.default"]
        # MSAL adds the OpenID Connect scopes itself and rejects them when they are passed in.
        wanted = [scope for scope in scopes or () if scope not in _RESERVED_SCOPES]
        if not wanted:
            return default
        qualified = [
            scope if "://" in scope or scope == "email" else f"{self._resource}/{scope}"
            for scope in wanted
        ]
        if self._auth.is_app_flow and qualified != default:
            raise ValueError(f"App flows always request {default[0]}; do not pass scopes")
        return qualified

    # ------------------------------------------------------------------ lifecycle

    async def login(
        self,
        *,
        pick_account: bool = False,
        reauthenticate: bool = False,
        consent: bool = False,
        fresh: bool = False,
    ) -> None:
        """Sign in now instead of at the first request.

        On a context from :meth:`~azure_auth.AuthContext.get_tenant_context` with
        ``username=``, a login without ``pick_account``, ``reauthenticate`` or ``consent`` is
        this client's first token, and chooses its account as the first request would.
        ``pick_account``, ``reauthenticate`` and ``consent`` open a window in the customer
        tenant, which only the customer account can, so they sign the customer account in and
        keep this client on it. ``fresh`` proves the account the client uses.

        Args:
            pick_account: Show the account picker, even when a cached token or account
                exists or the broker or browser could sign in by itself. Someone other than
                the configured user is refused.
            reauthenticate: Open the sign-in window and have Entra ask for the password
                again, and for multi-factor authentication where the tenant wants it, even
                when a cached token exists or a still signed-in browser could sign in by
                itself. Contexts from :meth:`~azure_auth.AuthContext.get_tenant_context` then
                carry the new sign-in's time, for a customer whose Conditional Access policy
                found the old one too old; see :meth:`azure_auth.AuthContext.login`.
            consent: Open the sign-in window and have Entra show its consent screen for the
                client's scopes, even when they are consented already and a cached token or a
                still signed-in browser could sign in by itself. An administrator sees
                "Consent on behalf of your organization" there, for a tenant where only the
                signed-in user has consented; see :meth:`azure_auth.AuthContext.login`.
            fresh: Ask Entra for a new token when a cached one answered the sign-in. That
                proves the sign-in works now, not when the cached token was issued: a
                Conditional Access policy may have started refusing the refresh token
                since. A token Entra issued in this sign-in, through the window or the
                refresh token, is that proof already and is not asked for again: Entra can
                refuse a refresh for a second or two after a consent it has just taken. A
                context that may prompt opens the sign-in window if Entra refuses; one from
                :meth:`~azure_auth.AuthContext.get_tenant_context` raises the refusal. For
                checking sign-ins ahead of the work, when the token is used later.

        Raises:
            ValueError: If more than one of ``pick_account``, ``reauthenticate`` and
                ``consent`` is set, or one is set for a client that uses the partner account
                in a context with ``username=``, which it would switch.
        """
        choices = self._auth._choices
        if choices is None:
            await self._credential.login(
                client_id=self._client_id,
                scopes=self._scopes,
                pick_account=pick_account,
                reauthenticate=reauthenticate,
                consent=consent,
            )
        elif pick_account or reauthenticate or consent:
            async with self._choosing:
                chosen = choices.context_for(self)
                if chosen is not None and chosen is not choices.customer:
                    raise ValueError(
                        "This client uses the partner account; pick_account, reauthenticate "
                        f"and consent sign in the customer account {choices.customer.username}, "
                        "and would switch it."
                    )
                auth = choices.customer
                await auth.aio.login(
                    client_id=self._client_id,
                    scopes=self._scopes,
                    pick_account=pick_account,
                    reauthenticate=reauthenticate,
                    consent=consent,
                )
                if chosen is None:
                    choices.choose(self, auth, choices.skipped)
        else:
            chosen = choices.context_for(self)
            await self._token()
            if chosen is None and self._consented_at_fallback:
                # The fallback has just signed the customer in on the consent screen. Entra
                # issued that token, and can refuse a refresh for a second or two after it.
                # This relies on _customer_token taking the token the consent sign-in left in
                # the customer context's memory, which marks it as cached (_issued_by_entra
                # false), so the check below would ask Entra again.
                return
        used = self._auth._context_for(self)
        if fresh and not used._issued_by_entra(self._scopes, self._client_id):
            await self._token(force_refresh=True)

    async def _login_through(self, auth: AuthContext, *, consent: bool = False) -> None:
        """Get a token from Entra through one account, as ``login(fresh=True)`` does.

        No account is chosen for this client: the caller decides which account it keeps.

        Args:
            auth: The context to sign in through: the partner view or the customer account's
                context of a context with ``username=``.
            consent: Open Entra's consent screen for this client's scopes first. Its token
                comes from Entra, so nothing more is asked.
        """
        if consent:
            await auth.aio.login(client_id=self._client_id, scopes=self._scopes, consent=True)
        else:
            await self._token_from(auth)
        if not auth._issued_by_entra(self._scopes, self._client_id):
            await self._token_from(auth, force_refresh=True)

    async def aclose(self) -> None:
        """Close the underlying HTTP connections."""
        await self._http.aclose()

    async def __aenter__(self) -> Self:
        """Enter the context manager.

        Returns:
            This client.
        """
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None = None,
        exc_value: BaseException | None = None,
        traceback: TracebackType | None = None,
    ) -> None:
        """Close the client when leaving the context manager."""
        await self.aclose()

    # ------------------------------------------------------------------ requests

    async def _token(
        self, *, claims: str | None = None, force_refresh: bool = False
    ) -> AccessTokenInfo:
        """Acquire the token this client sends.

        The one place every token this client needs comes through, so a subclass can add
        behaviour around it; :class:`~azure_auth.clients.graph.GraphClient` does.

        On a context from :meth:`~azure_auth.AuthContext.get_tenant_context` with
        ``username=``, the first token chooses the account this client keeps for its life.
        The partner sign-in is tried first, signing the partner in again at the partner tenant
        where that helps. When Entra refuses it, the customer account signs in, on Entra's
        consent screen when consent was missing. A client sent straight to the customer
        account (:meth:`~azure_auth.auth.fallback.Choices.straight_to_customer`) tries no
        partner sign-in, so shows no consent screen. Any other error is raised and chooses
        nothing. Each client chooses for itself, one request at a time.

        Args:
            claims: Claims challenge to satisfy, as a JSON string.
            force_refresh: Skip cached access tokens.

        Returns:
            The token with its expiry time and type.

        Raises:
            AuthError: A partner error that is not Entra's refusal, such as a local error or a
                5xx; a later refusal of the account chosen; or the customer's error, carrying
                the partner's (:attr:`~azure_auth.AuthError.partner_error`).
            NetworkError: If Entra ID could not be reached.
        """
        choices = self._auth._choices
        if choices is None:
            return await self._token_from(self._auth, claims=claims, force_refresh=force_refresh)
        chosen = choices.context_for(self)
        if chosen is not None:
            return await self._token_from(chosen, claims=claims, force_refresh=force_refresh)
        async with self._choosing:
            chosen = choices.context_for(self)
            if chosen is not None:  # chosen by another request of this client meanwhile
                return await self._token_from(chosen, claims=claims, force_refresh=force_refresh)
            partner_error = choices.straight_to_customer()
            tried = False
            if partner_error is None:
                # Without a partner view, skipped is set, and straight_to_customer() returned it.
                partner = choices.partner
                assert partner is not None  # noqa: S101
                try:
                    token = await self._token_from(
                        partner, claims=claims, force_refresh=force_refresh
                    )
                except AuthError as exc:
                    if not self._falls_back(exc):
                        raise
                    partner_error, tried = exc, True
                else:
                    choices.choose(self, partner, None)
                    return token
            return await self._customer_token(
                partner_error, tried=tried, claims=claims, force_refresh=force_refresh
            )

    def _falls_back(self, error: AuthError) -> bool:
        """Tell whether the partner's error sends this client to the customer account.

        Args:
            error: What the partner sign-in raised, at this client's first token.

        Returns:
            ``True`` when Entra refused the partner (:func:`refused_by_entra`).
        """
        return refused_by_entra(error)

    async def _token_from(
        self, auth: AuthContext, *, claims: str | None = None, force_refresh: bool = False
    ) -> AccessTokenInfo:
        """Acquire this client's token through one context, choosing no account.

        Args:
            auth: The context: this client's own, or on a context with ``username=`` one of
                its accounts.
            claims: Claims challenge to satisfy, as a JSON string.
            force_refresh: Skip cached access tokens.

        Returns:
            The token with its expiry time and type.
        """
        return await auth.aio.acquire_token(
            self._scopes, client_id=self._client_id, claims=claims, force_refresh=force_refresh
        )

    async def _customer_token(
        self, error: AuthError, *, tried: bool, claims: str | None, force_refresh: bool
    ) -> AccessTokenInfo:
        """Sign the customer account in for this client, after the partner's error.

        A customer window opened here is preceded by the partner's error at INFO. When this
        client's own partner sign-in was refused with :class:`ConsentRequired`, the customer
        account signs in on Entra's consent screen first, so an administrator can consent for
        the whole tenant. On success, this client keeps the customer account.

        Args:
            error: The partner's error, or the reason the partner sign-in was not tried.
            tried: Whether this client tried the partner sign-in itself. ``False`` for an
                error from :meth:`~azure_auth.auth.fallback.Choices.straight_to_customer`.
            claims: Claims challenge to satisfy, as a JSON string.
            force_refresh: Skip cached access tokens.

        Returns:
            The token with its expiry time and type.

        Raises:
            AuthError: The customer's error, carrying ``error``
                (:attr:`~azure_auth.AuthError.partner_error`).
            NetworkError: If Entra ID could not be reached.
        """
        choices = self._auth._choices
        assert choices is not None  # noqa: S101 (only called on a context with choices)
        auth = choices.customer
        # The partner's error is set in the current context, where the customer context's
        # sign-in hook reads it; the async view's worker threads get a copy (asyncio.to_thread).
        with choices.signing_in_customer(error, tried=tried):
            consent = tried and isinstance(error, ConsentRequired)
            if consent:
                await auth.aio.login(client_id=self._client_id, scopes=self._scopes, consent=True)
            # The consent screen's token is fresh, and Entra can refuse a refresh for a
            # second or two after a consent: take that token, as the sign-in left it.
            token = await self._token_from(
                auth, claims=claims, force_refresh=force_refresh and not consent
            )
        choices.choose(self, auth, error)
        self._consented_at_fallback = consent
        return token

    def _url(self, url: str) -> httpx2.URL:
        """Resolve a request URL and make sure the token may be sent to it.

        Args:
            url: A path relative to the base URL, or an absolute URL such as a next link.

        Returns:
            The absolute URL.

        Raises:
            ValueError: If the URL is not a valid one, or points at a host this client does
                not trust.
        """
        try:
            target = self._base_url.join(url.lstrip("/") if "://" not in url else url)
        except httpx2.InvalidURL as exc:
            raise ValueError(f"Not a valid URL: {url!r} ({exc})") from exc
        trusted = target.scheme == "https" and self._is_trusted_host(target.host)
        # Credentials in the URL would make httpx2 replace the bearer token with basic auth.
        if not trusted or target.userinfo:
            raise ValueError(f"Refusing to send a token for {self._resource} to {target}")
        return target

    def _is_trusted_host(self, host: str) -> bool:
        """Decide whether a host may receive this client's token.

        Args:
            host: Host name of the request URL.

        Returns:
            ``True`` when the host is the base URL's host.
        """
        return host.lower() == self._base_url.host.lower()

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        json: Any = None,
        headers: Mapping[str, str] | None = None,
    ) -> httpx2.Response:
        """Send an authenticated request and return the successful response.

        Throttled requests (429, 503) are retried, honouring ``Retry-After``. A 401 is
        retried once: with the claims from the challenge when the resource sent one, else
        with a freshly acquired token.

        Args:
            method: HTTP method.
            url: Path relative to the base URL, or an absolute URL on the same host.
            params: Query parameters.
            json: Request body, serialised as JSON.
            headers: Extra request headers.

        Returns:
            The response, whose status is below 400.

        Raises:
            ResourceError: (the subclass in ``ERROR_CLASS``) for an error response.
            NetworkError: If the host cannot be reached, or the connection fails or times
                out before the whole response has arrived.
            ValueError: If the URL is not a valid one, or points at another host.
        """
        target = self._url(url)
        retries = 0
        challenged = False
        claims: str | None = None
        force_refresh = False
        while True:
            token = await self._token(claims=claims, force_refresh=force_refresh)
            claims, force_refresh = None, False
            request = self._http.build_request(
                method,
                target,
                params=params,
                json=json,
                headers={**(headers or {}), "Authorization": f"Bearer {token.token}"},
            )
            try:
                response = await self._http.send(request, stream=True)
            except httpx2.TransportError as exc:
                raise network_error(f"{method} {target}", exc) from exc
            try:
                await response.aread()
            except httpx2.DecodingError as exc:
                # Exchange answers an unknown cmdlet with a 403 whose body is declared gzip
                # but is not (measured 2026-09-25). httpx2 cannot decode that, and without this
                # the caller would get a transport error in place of the status that was
                # actually sent. The status and headers are in hand; only the body is lost.
                raise self._error(response, undecodable=exc) from exc
            except httpx2.TransportError as exc:
                raise network_error(f"{method} {target}", exc) from exc
            finally:
                await response.aclose()
            if response.status_code == httpx2.codes.UNAUTHORIZED and not challenged:
                challenged = True
                claims = claims_from_challenge(response.headers.get("WWW-Authenticate"))
                force_refresh = claims is None
                continue
            if response.status_code in _RETRY_STATUSES and retries < self._max_retries:
                retries += 1
                await asyncio.sleep(retry_delay(response, retries, self._max_retry_wait))
                continue
            if response.status_code >= httpx2.codes.BAD_REQUEST:
                raise self._error(response)
            return response

    def _error(
        self, response: httpx2.Response, *, undecodable: Exception | None = None
    ) -> ResourceError:
        """Build the exception for an error response.

        Args:
            response: The error response.
            undecodable: The decoding error, when the body could not be read at all: the
                service declared a content encoding its body does not have. The exception
                then carries no body and says so.

        Returns:
            An instance of ``ERROR_CLASS``.
        """
        body: Any
        if undecodable is not None:
            body = None
        else:
            try:
                body = response.json()
            except ValueError:
                body = response.text
        error = body.get("error") if isinstance(body, dict) else None
        code = message = None
        if isinstance(error, dict):
            code, message = error.get("code"), error.get("message")
        elif isinstance(error, str):
            code, message = error, body.get("error_description")
        request_id = next(
            (response.headers[name] for name in _REQUEST_ID_HEADERS if name in response.headers),
            None,
        )
        summary = f"{response.request.method} {response.request.url} -> {response.status_code}"
        detail = ": ".join(str(part) for part in (code, message) if part)
        if undecodable is not None:
            detail = f"the response body could not be decoded ({undecodable})"
        return self.ERROR_CLASS(
            f"{summary} {detail}".rstrip(),
            status=response.status_code,
            code=str(code) if code else None,
            request_id=request_id,
            body=body,
        )

    @staticmethod
    def _json(response: httpx2.Response) -> Any:
        """Decode a response body.

        Args:
            response: A successful response.

        Returns:
            The parsed JSON, or ``None`` when the response has no body.
        """
        return response.json() if response.content else None
