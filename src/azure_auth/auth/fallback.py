"""The GDAP fallback: a partner sign-in that is renewed, and a customer account behind it.

A *partner view* is a GDAP context for a customer tenant (:meth:`AuthContext._partner_view`).
When the customer tenant refuses its token, :func:`through_partner` works out why and, where a
new partner sign-in at the partner tenant would help, signs the partner in there and tries
once more. A *quiet* partner view never signs in; its error says whether the partner's saved
sign-in still works.

A customer context, from ``get_tenant_context(tenant, username=...)``, holds a
:class:`Choices`: the partner view, the quiet view and a context for the customer account. It
remembers which of them serves each client and each client id, and makes that choice for the
requests made on the context itself. ``login_all()`` makes one choice for every client, with
:func:`after_partner_pass`.
"""

from __future__ import annotations

import contextlib
import contextvars
import logging
import threading
import weakref
from collections.abc import Callable, Iterable, Iterator
from typing import TYPE_CHECKING, TypeVar

import requests
from msal.exceptions import MsalServiceError

from azure_auth.auth.errors import (
    LOCAL_ERRORS,
    AuthError,
    ConsentRequired,
    InteractionRequired,
    refused_by_entra,
    with_partner_error,
)

if TYPE_CHECKING:
    from azure.core.credentials import AccessTokenInfo

    from azure_auth.auth.context import AuthContext
    from azure_auth.auth.tenant import Tenant
    from azure_auth.clouds import Cloud

_LOGGER = logging.getLogger(__name__)

_T = TypeVar("_T")

# The partner error a customer sign-in is running for, on this thread or task, and whether the
# partner sign-in was tried, so that the customer context's sign-in hook can log it
# (Choices.announce, customer_sign_in_hook).
_ANNOUNCED: contextvars.ContextVar[tuple[AuthError, bool] | None] = contextvars.ContextVar(
    "azure_auth_partner_error", default=None
)

# Why login_all() is refused once a client or request has an account chosen.
ALREADY_CHOSEN = (
    "login_all() must come before any request of this context: an account is already chosen "
    "for a client or request, and the call could switch it"
)

# AADSTS codes for a Conditional Access policy that finds the partner's sign-in too old: the
# multi-factor authentication (50078) or the sign-in itself (70043). Renewing a token keeps the
# time of the first sign-in, so only asking for the password again helps.
_TOO_OLD_CODES = frozenset({50078, 70043})


def _resource(scopes: list[str], cloud: Cloud) -> str:
    """Name the resource a token request is for, from its first scope with a resource URL.

    A scope with no resource URL, such as ``email`` (which clients pass as it is) or
    ``User.Read`` given straight to ``acquire_token``, names none, so it is skipped. When no
    scope has a URL, the resource is the cloud's Microsoft Graph: Entra reads a scope with no
    URL as a Graph scope.

    Args:
        scopes: The scopes requested.
        cloud: The cloud of the context the request is for.

    Returns:
        The scope without its last path segment: ``https://graph.microsoft.com`` for
        ``https://graph.microsoft.com/User.Read``. Never empty, so the partner tenant is never
        asked for ``/.default``.
    """
    for scope in scopes:
        if "://" in scope:
            return scope.rpartition("/")[0]
    return cloud.graph


def _with_sentence(error: AuthError, sentence: str) -> AuthError:
    """Add a sentence to an error's message.

    Args:
        error: The error.
        sentence: The sentence, with its full stop.

    Returns:
        The same error, for raising.
    """
    error.args = (f"{str(error).rstrip('. ')}. {sentence}",)
    return error


def _raised_as_is(error: AuthError) -> bool:
    """Tell an error that no sign-in can fix from a failed or refused sign-in.

    Args:
        error: What a partner sign-in raised.

    Returns:
        ``True`` for a local error, and for Entra failing the request itself, such as a 5xx,
        which the context reports with the HTTP library's error as ``__cause__``.
    """
    return isinstance(error, LOCAL_ERRORS) or isinstance(
        error.__cause__, requests.HTTPError | MsalServiceError
    )


def _home_refusal(view: AuthContext, resource: str, client_id: str) -> AuthError | None:
    """Ask the partner tenant for a new token, to learn whether the saved sign-in still works.

    Args:
        view: The partner view.
        resource: The resource of the refused request.
        client_id: The client id of the refused request.

    Returns:
        Entra's refusal, or ``None`` when it issued the token.

    Raises:
        AuthError: If the request failed in a way that is not Entra's refusal, such as a local
            error or a 5xx.
        NetworkError: If Entra ID could not be reached.
    """
    try:
        view.home.acquire_token_silently(
            [f"{resource}/.default"], client_id=client_id, force_refresh=True
        )
    except AuthError as exc:
        if refused_by_entra(exc):
            return exc
        raise
    return None


def _quiet_refusal(
    view: AuthContext, refused: InteractionRequired, resource: str, client_id: str
) -> AuthError:
    """Say, in a quiet view's refusal, what a partner sign-in would have had to fix.

    Args:
        view: The quiet partner view.
        refused: The customer tenant's refusal.
        resource: The resource of the refused request.
        client_id: The client id of the refused request.

    Returns:
        ``refused``, for raising, with one sentence added: the partner has no saved sign-in
        for the client id, or, from a silent request to the partner tenant, whether the saved
        sign-in still works there.

    Raises:
        AuthError: If the request to the partner tenant failed in a way that is not Entra's
            refusal, such as a local error or a 5xx.
        NetworkError: If Entra ID could not be reached.
    """
    if refused.error is None:  # MSAL found nothing: no sign-in for this client id
        return _with_sentence(refused, "The partner has no saved sign-in for this application.")
    home_refusal = _home_refusal(view, resource, client_id)
    if home_refusal is None:
        return _with_sentence(
            refused, "The partner's saved sign-in still works; the customer tenant refused it."
        )
    reason = str(home_refusal).rstrip(". ")
    return _with_sentence(refused, f"The partner's saved sign-in no longer works: {reason}.")


def _sign_in_partner(
    view: AuthContext,
    refused: InteractionRequired,
    resource: str,
    client_id: str,
    *,
    reauthenticate: bool,
    seen: int,
) -> None:
    """Sign the partner in at the partner tenant, for the request the customer refused.

    Args:
        view: The partner view.
        refused: The customer tenant's refusal.
        resource: The resource of the refused request.
        client_id: The client id of the refused request.
        reauthenticate: Have Entra ask for the password again.
        seen: The home context's sign-in count before the refused request.

    Raises:
        InteractionRequired: ``refused``, caused by the sign-in's error, when the window was
            closed, cancelled or timed out, or Entra refused the sign-in.
        AuthError: A local error, or Entra failing the request itself, as it is.
        NetworkError: If Entra ID could not be reached.
    """
    try:
        view.home._sign_in_partner(client_id, resource, reauthenticate=reauthenticate, seen=seen)
    except AuthError as exc:
        if _raised_as_is(exc):
            raise
        raise refused from exc


def through_partner(
    view: AuthContext,
    scopes: list[str],
    client_id: str,
    claims: str | None,
    force_refresh: bool,
) -> AccessTokenInfo:
    """Get a token through a partner view, signing the partner in again where that helps.

    The request is tried as in any GDAP context. When the customer tenant refuses it with
    :class:`InteractionRequired`:

    - The partner has no sign-in for the client id: the partner signs in at the partner
      tenant, and the request is tried once more.
    - AADSTS 50078 or 70043, a sign-in the customer finds too old: the partner signs in again
      and enters the password, and the request is tried once more.
    - Any other refusal: the partner tenant is asked for a new token. If it refuses too, the
      partner's saved sign-in no longer works: the partner signs in again and enters the
      password, and the request is tried once more. If it issues the token, the customer
      tenant refused, and its refusal is raised.

    A partner sign-in newer than the one the request started with is used without a window
    (:meth:`AuthContext._sign_in_partner`). A quiet view (``_partner_signs_in`` false) never
    signs in: it raises the refusal, with a sentence saying what a partner sign-in would have
    had to fix (:func:`_quiet_refusal`).

    Args:
        view: The partner view.
        scopes: Scopes to request.
        client_id: The resolved client id.
        claims: Claims challenge to satisfy.
        force_refresh: Skip cached access tokens.

    Returns:
        The token with its expiry time and type.

    Raises:
        InteractionRequired: The customer tenant's refusal, when no sign-in helps, a quiet view
            would have to sign in, or the partner's window was closed, cancelled or timed out
            (then caused by the sign-in's error).
        ConsentRequired: If consent is missing in the customer tenant.
        AuthError: For any other failure, including a local error or a 5xx in the sign-in.
        NetworkError: If Entra ID could not be reached.
    """
    seen = view.home._sign_in_count(client_id)
    try:
        return view._acquire_once(scopes, client_id, claims, force_refresh, pick_account=False)
    except InteractionRequired as exc:
        refused = exc
    resource = _resource(scopes, view.tenant.cloud)
    if not view._partner_signs_in:
        raise _quiet_refusal(view, refused, resource, client_id)
    if refused.error is None:  # MSAL found nothing: no sign-in for this client id
        reauthenticate = False
    elif refused.error_codes & _TOO_OLD_CODES:
        reauthenticate = True
    else:
        home_refusal = _home_refusal(view, resource, client_id)
        if home_refusal is None:
            raise refused  # The partner tenant issues tokens: the customer tenant refused.
        # The saved sign-in no longer works. A plain sign-in could be answered by an access
        # token still cached at home, with no window; asking for the password cannot.
        reauthenticate = True
    _sign_in_partner(view, refused, resource, client_id, reauthenticate=reauthenticate, seen=seen)
    return view._acquire_once(scopes, client_id, claims, force_refresh, pick_account=False)


def customer_sign_in_hook(tenant: Tenant, username: str) -> Callable[[], None]:
    """Build the hook the customer account's context runs before each interactive sign-in.

    The context runs it before the broker or the browser is asked to sign in
    (:meth:`AuthContext._interactive`), so nothing is logged when the cache answers.

    Args:
        tenant: The customer tenant.
        username: The customer account.

    Returns:
        A hook that, during a fallback (:meth:`Choices.announce`), logs the partner's error at
        INFO, saying whether the partner sign-in failed or was not tried.
    """

    def before_customer_sign_in() -> None:
        """Log why the customer account signs in."""
        announced = _ANNOUNCED.get()
        if announced is None:
            return
        partner_error, tried = announced
        if tried:
            _LOGGER.info(
                "The partner sign-in to tenant %s failed (%s); signing in as %s",
                tenant,
                partner_error,
                username,
            )
        else:
            _LOGGER.info(
                "The partner sign-in to tenant %s was not tried (%s); signing in as %s",
                tenant,
                str(partner_error).rstrip(". "),
                username,
            )

    return before_customer_sign_in


class Choices:
    """The account each client and each client id of a customer context uses.

    A customer context tries the partner sign-in first, through :attr:`partner`, and signs in
    with the customer account, through :attr:`customer`, when Entra refuses it. Once a client
    or client id has a token from one of them, it keeps that one. Requests made on the context
    itself, not through a client, are keyed by their resolved client id (:meth:`acquire`,
    :meth:`login`).

    Attributes:
        partner: The partner view that may sign the partner in, or ``None`` when the customer
            is in another cloud than the partner.
        quiet: The partner view that never signs in, or ``None`` as for ``partner``.
        customer: The context for the customer account, which may prompt.
        retry_partner: Whether a client tries the partner sign-in after another client of the
            context has used the customer account.
        skipped: When the customer is in another cloud: the error that says so, which stands
            for the partner's. Else ``None``.
    """

    def __init__(
        self,
        *,
        partner: AuthContext | None,
        quiet: AuthContext | None,
        customer: AuthContext,
        retry_partner: bool,
        skipped: AuthError | None,
    ) -> None:
        """Hold the three contexts, with no account chosen yet.

        Args:
            partner: The partner view that may sign in, or ``None``.
            quiet: The partner view that never signs in, or ``None``.
            customer: The context for the customer account.
            retry_partner: Whether later clients try the partner after a fallback.
            skipped: The error that stands for the partner's when it is never tried.
        """
        self.partner = partner
        self.quiet = quiet
        self.customer = customer
        self.retry_partner = retry_partner
        self.skipped = skipped
        self._lock = threading.Lock()
        self._by_client: weakref.WeakKeyDictionary[object, tuple[AuthContext, AuthError | None]] = (
            weakref.WeakKeyDictionary()
        )
        self._by_client_id: dict[str, tuple[AuthContext, AuthError | None]] = {}
        self._for_all: tuple[AuthContext, AuthError | None] | None = None
        # The partner error of the first fallback, for retry_partner=False.
        self._first_fallback: AuthError | None = None
        # One lock per client id, held while a request on the context itself chooses.
        self._client_id_locks: dict[str, threading.Lock] = {}

    # ------------------------------------------------------------------ the choices

    def _chosen(self, key: object) -> tuple[AuthContext, AuthError | None] | None:
        """Read the choice for a client or client id; the caller holds the lock.

        Args:
            key: A client, or a client id.

        Returns:
            The context and partner error chosen, the choice for every client, or ``None``.
        """
        if isinstance(key, str):
            return self._by_client_id.get(key) or self._for_all
        return self._by_client.get(key) or self._for_all

    def context_for(self, key: object) -> AuthContext | None:
        """Return the context chosen for a client or a client id.

        Args:
            key: A client, or a client id for requests made on the context itself.

        Returns:
            The context, or ``None`` before the first token.
        """
        with self._lock:
            chosen = self._chosen(key)
        return None if chosen is None else chosen[0]

    def error_for(self, key: object) -> AuthError | None:
        """Return the partner error that sent a client or client id to the customer account.

        Args:
            key: A client, or a client id.

        Returns:
            The error, or ``None`` for one that uses the partner account, has no token yet, or
            was sent to the customer account by a login option in the partner's cloud.
        """
        with self._lock:
            chosen = self._chosen(key)
        return None if chosen is None else chosen[1]

    def _note_fallback(self, context: AuthContext, error: AuthError | None) -> None:
        """Remember the first fallback to the customer account; the caller holds the lock.

        Args:
            context: The context chosen.
            error: The partner error that sent it there, or ``None``.
        """
        if context is not self.customer or self._first_fallback is not None:
            return
        self._first_fallback = error or AuthError(
            "An earlier sign-in in this context used the customer account "
            f"{self.customer.username}, and retry_partner is False."
        )

    def choose(self, key: object, context: AuthContext, error: AuthError | None) -> None:
        """Fix the context a client or client id uses.

        Args:
            key: A client, held weakly, or a client id.
            context: :attr:`partner` or :attr:`customer`.
            error: The partner error that sent it to the customer account, or ``None``.
        """
        with self._lock:
            if isinstance(key, str):
                self._by_client_id[key] = (context, error)
            else:
                self._by_client[key] = (context, error)
            self._note_fallback(context, error)

    def choose_all(self, context: AuthContext, error: AuthError | None) -> None:
        """Fix one context for every client and client id, before any has a choice of its own.

        Args:
            context: :attr:`partner` or :attr:`customer`.
            error: The partner error that sent every client to the customer account, or
                ``None``.

        Raises:
            ValueError: :data:`ALREADY_CHOSEN`, if anything was chosen meanwhile: a client's
                own first request, or another ``login_all()``, made while this one ran.
        """
        with self._lock:
            if self._any_chosen():
                raise ValueError(ALREADY_CHOSEN)
            self._for_all = (context, error)
            self._note_fallback(context, error)

    def _any_chosen(self) -> bool:
        """Say whether anything has a context chosen; the caller holds the lock.

        Returns:
            ``True`` once anything was chosen.
        """
        return bool(self._by_client_id or len(self._by_client) or self._for_all)

    def any_chosen(self) -> bool:
        """Say whether any client or client id has a context chosen.

        Returns:
            ``True`` once anything was chosen.
        """
        with self._lock:
            return self._any_chosen()

    def straight_to_customer(self) -> AuthError | None:
        """Say whether a new client skips the partner sign-in, and why.

        A client sent to the customer account by this error did not try the partner sign-in
        itself: its customer sign-in runs with ``tried=False`` (:meth:`signing_in_customer`),
        and shows no consent screen.

        Returns:
            :attr:`skipped`; or, with ``retry_partner=False`` after the first fallback, the
            partner error of that fallback, or an error saying a ``login()`` option made it;
            else ``None``, and the partner is tried.
        """
        if self.skipped is not None:
            return self.skipped
        if self.retry_partner:
            return None
        with self._lock:
            return self._first_fallback

    # ------------------------------------------------------------------ the customer sign-in

    @contextlib.contextmanager
    def announce(self, error: AuthError, *, tried: bool) -> Iterator[None]:
        """Have a customer window opened in this block log the partner's error first.

        The sign-in hook of :attr:`customer` (:func:`customer_sign_in_hook`) reads it, on the
        thread that signs in, so nothing is logged when the cache answers.

        Args:
            error: The partner's error, or the reason the partner sign-in was not tried.
            tried: Whether this request tried the partner sign-in itself. When not, the line
                says the partner sign-in was not tried.

        Yields:
            Nothing.
        """
        token = _ANNOUNCED.set((error, tried))
        try:
            yield
        finally:
            _ANNOUNCED.reset(token)

    @contextlib.contextmanager
    def signing_in_customer(self, error: AuthError, *, tried: bool) -> Iterator[None]:
        """Run the customer sign-ins in this block as ones that the partner's error led to.

        A customer window opened in the block logs ``error`` first (:meth:`announce`).

        Args:
            error: The partner's error, or the reason the partner sign-in was not tried.
            tried: Whether this request tried the partner sign-in itself. ``False`` for an
                error from :meth:`straight_to_customer`.

        Yields:
            Nothing.

        Raises:
            AuthError: The customer's error, carrying ``error`` (:func:`with_partner_error`);
                its message says the partner sign-in was not tried unless ``tried``.
        """
        with self.announce(error, tried=tried):
            try:
                yield
            except AuthError as exc:
                with_partner_error(exc, error, tried=tried)
                raise

    def customer_sign_in(self, error: AuthError, sign_in: Callable[[], _T], *, tried: bool) -> _T:
        """Run a customer sign-in that the partner's error led to (:meth:`signing_in_customer`).

        Args:
            error: The partner's error, or the reason the partner sign-in was not tried.
            sign_in: The request through :attr:`customer`.
            tried: Whether this request tried the partner sign-in itself.

        Returns:
            What ``sign_in`` returned.

        Raises:
            AuthError: The customer's error, carrying ``error``.
            NetworkError: If Entra ID could not be reached.
        """
        with self.signing_in_customer(error, tried=tried):
            return sign_in()

    # ------------------------------------------------------------------ requests on the context

    def _client_id_lock(self, client_id: str) -> threading.Lock:
        """Return the lock a request on the context itself holds while it chooses.

        Args:
            client_id: The resolved client id.

        Returns:
            The lock for ``client_id``.
        """
        with self._lock:
            return self._client_id_locks.setdefault(client_id, threading.Lock())

    def acquire(
        self,
        scopes: Iterable[str],
        client_id: str,
        claims: str | None,
        force_refresh: bool,
    ) -> AccessTokenInfo:
        """Get a token for a request made on the context itself, choosing its account first.

        A client id with an account chosen uses it. Otherwise the partner sign-in is tried,
        through :attr:`partner`, and when Entra refuses it (:func:`refused_by_entra`) the
        customer account signs in, on Entra's consent screen when that refusal was
        :class:`ConsentRequired`. A request sent straight to the customer account
        (:meth:`straight_to_customer`) tried no partner sign-in, so shows no consent screen.
        The account that gave the token is kept for the client id.

        Args:
            scopes: Scopes to request.
            client_id: The resolved client id.
            claims: Claims challenge to satisfy.
            force_refresh: Skip cached access tokens.

        Returns:
            The token with its expiry time and type.

        Raises:
            AuthError: A partner error that is not Entra's refusal, such as a local error or a
                5xx; a later refusal of the account chosen; or the customer's error, carrying
                the partner's (:attr:`AuthError.partner_error`).
            NetworkError: If Entra ID could not be reached.
        """
        scope_list = list(scopes)
        # Checked before the lock: once an account is chosen, requests for the client id run
        # side by side, as on any context, and do not wait on one another's network round
        # trips or a partner sign-in window.
        chosen = self.context_for(client_id)
        if chosen is not None:
            return chosen.acquire_token(
                scope_list, client_id=client_id, claims=claims, force_refresh=force_refresh
            )
        with self._client_id_lock(client_id):
            chosen = self.context_for(client_id)
            if chosen is not None:  # chosen by another request for the client id meanwhile
                return chosen.acquire_token(
                    scope_list, client_id=client_id, claims=claims, force_refresh=force_refresh
                )
            partner_error = self.straight_to_customer()
            tried = False
            if partner_error is None and self.partner is not None:
                try:
                    token = self.partner.acquire_token(
                        scope_list, client_id=client_id, claims=claims, force_refresh=force_refresh
                    )
                except AuthError as exc:
                    if not refused_by_entra(exc):
                        raise
                    partner_error, tried = exc, True
                else:
                    self.choose(client_id, self.partner, None)
                    return token
            # Without a partner view, skipped is set, and straight_to_customer() returned it.
            assert partner_error is not None  # noqa: S101
            # Only this request's own refusal for missing consent shows the consent screen.
            consent = tried and isinstance(partner_error, ConsentRequired)
            token = self.customer_sign_in(
                partner_error,
                lambda: self.customer._acquire(
                    scope_list,
                    client_id,
                    claims,
                    force_refresh or consent,
                    pick_account=False,
                    consent=consent,
                ),
                tried=tried,
            )
            self.choose(client_id, self.customer, partner_error)
            return token

    def login(
        self,
        client_id: str,
        scopes: Iterable[str],
        pick_account: bool,
        reauthenticate: bool,
        consent: bool,
    ) -> None:
        """Sign in now, for a request made on the context itself.

        Without an option, the client id gets its token as at a first request (:meth:`acquire`).
        ``pick_account``, ``reauthenticate`` and ``consent`` open a window in the customer
        tenant, which only the customer account can: they sign it in and fix the client id to
        it.

        Args:
            client_id: The resolved client id.
            scopes: Scopes to request.
            pick_account: Show the account picker.
            reauthenticate: Have Entra ask for the password again.
            consent: Have Entra show its consent screen.

        Raises:
            ValueError: If more than one option is set, or one is set for a client id that
                uses the partner account, which it would switch.
            AuthError: If the sign-in failed.
            NetworkError: If Entra ID could not be reached.
        """
        if pick_account + reauthenticate + consent > 1:
            raise ValueError("Only one of pick_account, reauthenticate and consent can be set")
        if not (pick_account or reauthenticate or consent):
            self.acquire(scopes, client_id, None, False)
            return
        with self._client_id_lock(client_id):
            chosen = self.context_for(client_id)
            if chosen is not None and chosen is not self.customer:
                raise ValueError(
                    f"Client id {client_id} uses the partner account in this context; "
                    "pick_account, reauthenticate and consent sign in the customer account "
                    f"{self.customer.username}, and would switch it."
                )
            self.customer.login(
                client_id=client_id,
                scopes=scopes,
                pick_account=pick_account,
                reauthenticate=reauthenticate,
                consent=consent,
            )
            if chosen is None:
                self.choose(client_id, self.customer, self.skipped)


def after_partner_pass(
    choices: Choices, partner_error: AuthError | None, *, silent: bool
) -> AuthError | None:
    """Decide which account ``login_all()`` gives every client, after its partner pass.

    The partner pass signs each client in through the partner, until the first refusal that
    sends a client to the customer account. Both drivers, :meth:`AuthContext.login_all` and
    :meth:`AsyncAuthContext.login_all`, call this between that pass and the customer pass.

    Args:
        choices: The choices of the customer context.
        partner_error: The refusal the partner pass stopped at; the reason it was not run
            (:meth:`Choices.straight_to_customer`); or ``None`` when every client got its
            token through the partner.
        silent: Whether the call may not open a window, so never falls back.

    Returns:
        ``None`` when every client got its token through the partner, which now serves every
        client and client id. Otherwise ``partner_error``: every client signs in with the
        customer account, and then keeps it.

    Raises:
        AuthError: ``partner_error``, when ``silent``. Nothing is chosen.
    """
    if partner_error is None:
        # The partner pass ran, so the customer is in the partner's cloud.
        assert choices.partner is not None  # noqa: S101
        choices.choose_all(choices.partner, None)
        return None
    if silent:
        raise partner_error
    return partner_error


@contextlib.contextmanager
def customer_pass(
    choices: Choices, partner_error: AuthError, refused: object
) -> Iterator[object | None]:
    """Run ``login_all()``'s customer pass, and give every client the customer account after it.

    The customer sign-ins in the block run as ones the partner's error led to
    (:meth:`Choices.signing_in_customer`), and as ones that did not try the partner sign-in when
    the partner pass did not run. When the block ends without an error, the customer account
    serves every client and client id, with ``partner_error`` as their partner error.

    Args:
        choices: The choices of the customer context.
        partner_error: What :func:`after_partner_pass` returned.
        refused: The client the partner pass stopped at, or ``None`` when it did not run.

    Yields:
        The client that signs in on Entra's consent screen: ``refused`` when its partner
        failure was :class:`ConsentRequired`, else ``None``.

    Raises:
        AuthError: The customer's error, carrying ``partner_error``. Nothing is chosen.
        ValueError: :data:`ALREADY_CHOSEN`, if something was chosen while the call ran.
    """
    with choices.signing_in_customer(partner_error, tried=refused is not None):
        yield refused if isinstance(partner_error, ConsentRequired) else None
    choices.choose_all(choices.customer, partner_error)
