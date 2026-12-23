"""Tests for the GDAP fallback: its helpers, the partner sign-in, and the customer context."""

from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import Callable
from concurrent.futures import Future
from typing import Any

import pytest
import requests
from msal import BrowserInteractionTimeoutError

from azure_auth import AuthContext, Tenant, sync
from azure_auth.auth import fallback
from azure_auth.auth.errors import (
    AccountSelectionRequired,
    AuthError,
    BrokerUnavailable,
    CacheEncryptionUnavailable,
    CacheFileEmpty,
    CertificateUnavailable,
    ConsentRequired,
    InteractionRequired,
    KeyringLocked,
    PartnerSignInInterrupted,
    refused_by_entra,
    with_partner_error,
)
from azure_auth.auth.fallback import after_partner_pass
from azure_auth.clients import ArmClient
from azure_auth.clouds import COMMERCIAL, US_GOV
from azure_auth.constants import AZURE_POWERSHELL_CLIENT_ID
from azure_auth.errors import NetworkError
from tests.fakes import (
    Call,
    FakeLookup,
    FakeMsal,
    FakeUserLookup,
    Result,
    error_result,
    tenant_guid,
    token_result,
)
from tests.fallback_fakes import (
    CUSTOMER,
    CUSTOMER_GUID,
    CUSTOMER_USER,
    PARTNER_USER,
    Routes,
    accounts_used,
    install,
    interactive_calls,
    refusal,
    refuse_the_partner,
)

pytestmark = pytest.mark.unit


def entra_answer(error: AuthError, *, error_name: str) -> AuthError:
    """Set the field an Entra answer fills on an error, as ``with_entra_answer`` does.

    Args:
        error: The error.
        error_name: The OAuth error to record.

    Returns:
        The same error.
    """
    error.error = error_name
    return error


def test_a_combined_error_keeps_its_class_and_holds_the_partner_error() -> None:
    """The customer error is raised as it is, with the partner's error attached."""
    partner = ConsentRequired("no consent", tenant_id="t")
    customer = InteractionRequired("closed", tenant_id="t")
    combined = with_partner_error(customer, partner)
    assert combined is customer
    assert combined.partner_error is partner
    assert str(combined) == "partner: no consent; customer: closed"


def test_errors_without_a_fallback_have_no_partner_error() -> None:
    """A plain error has no partner error."""
    assert AuthError("x").partner_error is None


@pytest.mark.parametrize(
    ("error", "refused"),
    [
        (InteractionRequired("x", tenant_id="t"), True),
        (ConsentRequired("x", tenant_id="t"), True),
        (entra_answer(AuthError("x"), error_name="invalid_grant"), True),
        (AuthError("Entra ID failed a token request: 503"), False),
        (KeyringLocked("x"), False),
        (CacheEncryptionUnavailable("x"), False),
        (BrokerUnavailable("x"), False),
        (AccountSelectionRequired("x"), False),
        # A local error stays local even with an OAuth error set.
        (entra_answer(CacheFileEmpty("x", path="cache.bin"), error_name="invalid_grant"), False),
        (entra_answer(CertificateUnavailable("x"), error_name="invalid_client"), False),
        (NetworkError("x"), False),
    ],
)
def test_only_entras_refusals_lead_to_the_fallback(error: Exception, refused: bool) -> None:
    """Entra's refusals lead to the fallback; local and network errors are raised."""
    assert refused_by_entra(error) is refused


# ---------------------------------------------------------------- shared partner sign-in

USER = "admin@partner.com"
TENANT = "partner-tenant"
ACCOUNT = {"username": USER, "home_account_id": "uid.utid"}
ARM_SCOPE = "https://management.azure.com/.default"
RESOURCE = "https://management.azure.com"
# How long a test waits for another thread before it fails instead of hanging.
WAIT = 5.0


def user_context() -> AuthContext:
    """Build a home context for a user flow.

    Returns:
        The context.
    """
    return AuthContext(TENANT, username=USER)


class WatchedFuture(Future[None]):
    """A future that counts the threads waiting for its result, so a test can wait for them."""

    waiting = threading.Semaphore(0)

    def result(self, timeout: float | None = None) -> None:
        """Count this waiter, then wait for the result.

        Args:
            timeout: Seconds to wait, or ``None`` for no limit.

        Returns:
            ``None``, the shared sign-in's result.
        """
        WatchedFuture.waiting.release()
        return super().result(timeout)


@pytest.fixture
def waiters(monkeypatch: pytest.MonkeyPatch) -> Callable[[int], None]:
    """Watch the futures of shared sign-ins; return a wait for ``n`` threads to be waiting.

    Args:
        monkeypatch: Replaces the future class the context builds.

    Returns:
        A function that returns once ``n`` threads wait for a shared sign-in, and fails the
        test if they do not within ``WAIT`` seconds.
    """
    WatchedFuture.waiting = threading.Semaphore(0)
    monkeypatch.setattr("azure_auth.auth.context.Future", WatchedFuture)

    def wait_for(count: int) -> None:
        """Wait until ``count`` threads wait for a shared sign-in."""
        for _ in range(count):
            assert WatchedFuture.waiting.acquire(timeout=WAIT), "a waiter never joined"

    return wait_for


def run_threads(count: int, target: Callable[[], None]) -> None:
    """Run ``target`` on ``count`` threads and wait for all of them.

    Args:
        count: Number of threads.
        target: What each thread runs.
    """
    threads = [threading.Thread(target=target) for _ in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(WAIT)
        assert not thread.is_alive(), "a thread is still waiting"


def test_a_sign_in_that_opens_a_window_is_counted(fake_msal: FakeMsal) -> None:
    """An interactive sign-in that returns a token counts, for its own client id only."""
    home = user_context()
    home.login(client_id="app", scopes=[ARM_SCOPE])
    assert home._sign_in_count("app") == 1
    assert home._sign_in_count("other") == 0


def test_a_cached_sign_in_is_not_counted(fake_msal: FakeMsal) -> None:
    """A login() the cache answers opens no window and does not count."""
    fake_msal.accounts = [ACCOUNT]
    fake_msal.silent = lambda call: token_result("silent")
    home = user_context()
    home.login(client_id="app", scopes=[ARM_SCOPE])
    assert fake_msal.methods() == ["silent"]
    assert home._sign_in_count("app") == 0


def test_a_failed_sign_in_is_not_counted(fake_msal: FakeMsal) -> None:
    """A window that returns no token does not count."""
    fake_msal.interactive = lambda call: error_result("access_denied")
    home = user_context()
    with pytest.raises(AuthError):
        home.login(client_id="app", scopes=[ARM_SCOPE])
    assert home._sign_in_count("app") == 0


def test_partner_sign_ins_running_at_once_share_one_window(
    fake_msal: FakeMsal, waiters: Callable[[int], None]
) -> None:
    """Five requests at once open one window, and all of them return once it has signed in."""
    opened = threading.Event()

    def interactive(call: Call) -> Result:
        """Open the one window, and keep it open until the other four wait."""
        opened.set()
        waiters(4)
        return token_result("partner")

    fake_msal.interactive = interactive
    home = user_context()
    done: list[None] = []

    def sign_in() -> None:
        """Ask for the partner sign-in, and note that it returned."""
        home._sign_in_partner("app", RESOURCE, reauthenticate=True, seen=0)
        done.append(None)

    run_threads(5, sign_in)

    assert opened.is_set()
    assert fake_msal.methods().count("interactive") == 1
    assert fake_msal.calls[0].scopes == [f"{RESOURCE}/.default"]
    assert fake_msal.calls[0].kwargs["prompt"] == "login"
    assert len(done) == 5
    assert home._sign_in_count("app") == 1


def test_waiters_get_the_failure_of_the_shared_sign_in(
    fake_msal: FakeMsal, waiters: Callable[[int], None]
) -> None:
    """When the shared window fails, every request that waited for it raises its error."""

    def interactive(call: Call) -> Result:
        """Fail the shared window once the other four wait for it."""
        waiters(4)
        return error_result("access_denied")

    fake_msal.interactive = interactive
    home = user_context()
    errors: list[Exception] = []

    def sign_in() -> None:
        """Ask for the partner sign-in, and keep the error it raises."""
        try:
            home._sign_in_partner("app", RESOURCE, reauthenticate=False, seen=0)
        except AuthError as exc:
            errors.append(exc)

    run_threads(5, sign_in)

    assert fake_msal.methods().count("interactive") == 1
    assert len(errors) == 5
    assert len({id(error) for error in errors}) == 1


def test_a_sign_in_after_a_failed_one_opens_a_new_window(fake_msal: FakeMsal) -> None:
    """A failed sign-in is not remembered: the next request opens a window again."""
    fake_msal.interactive = lambda call: error_result("access_denied")
    home = user_context()
    for _ in range(2):
        with pytest.raises(AuthError):
            home._sign_in_partner("app", RESOURCE, reauthenticate=False, seen=0)
    assert fake_msal.methods().count("interactive") == 2


def test_a_newer_sign_in_than_the_one_seen_opens_no_window(fake_msal: FakeMsal) -> None:
    """A sign-in newer than the one the caller saw is taken as the caller's own."""
    home = user_context()
    home.login(client_id="app", scopes=[ARM_SCOPE])
    home._sign_in_partner("app", RESOURCE, reauthenticate=True, seen=0)
    assert fake_msal.methods().count("interactive") == 1


def test_a_sign_in_no_newer_than_the_one_seen_opens_a_window(fake_msal: FakeMsal) -> None:
    """The sign-in the caller already saw is not taken again."""
    home = user_context()
    home.login(client_id="app", scopes=[ARM_SCOPE])
    home._sign_in_partner("app", RESOURCE, reauthenticate=True, seen=1)
    assert fake_msal.methods().count("interactive") == 2
    assert home._sign_in_count("app") == 2


def test_an_interrupted_sign_in_does_not_leave_waiters_waiting(
    fake_msal: FakeMsal, waiters: Callable[[int], None]
) -> None:
    """KeyboardInterrupt reaches the thread holding the window; its waiters raise at once."""
    home = user_context()
    errors: list[AuthError] = []

    def wait_for_the_sign_in() -> None:
        """Wait for the sign-in the main thread holds, and keep its error."""
        try:
            home._sign_in_partner("app", RESOURCE, reauthenticate=False, seen=0)
        except AuthError as exc:
            errors.append(exc)

    waiter = threading.Thread(target=wait_for_the_sign_in)

    def interactive(call: Call) -> Result:
        """Start the waiter, then interrupt the sign-in once it waits."""
        waiter.start()
        waiters(1)
        raise KeyboardInterrupt

    fake_msal.interactive = interactive
    with pytest.raises(KeyboardInterrupt):
        home._sign_in_partner("app", RESOURCE, reauthenticate=False, seen=0)
    waiter.join(WAIT)

    assert not waiter.is_alive()
    assert len(errors) == 1
    assert isinstance(errors[0].__cause__, KeyboardInterrupt)

    fake_msal.interactive = lambda call: token_result("partner")
    home._sign_in_partner("app", RESOURCE, reauthenticate=False, seen=0)
    assert fake_msal.methods().count("interactive") == 2


@pytest.mark.regression
def test_an_interrupted_sign_in_is_not_taken_for_entras_refusal(
    fake_msal: FakeMsal, waiters: Callable[[int], None]
) -> None:
    """A waiter of a sign-in stopped by Ctrl-C raises the interruption, not the refusal.

    Taken for the customer tenant's refusal, it would send the waiting request to the
    customer account, though Entra refused nothing.
    """
    home = user_context()
    view = partner_view(home)
    refused = InteractionRequired("refused", tenant_id=CUSTOMER_GUID)
    errors: list[BaseException] = []

    def wait_for_the_sign_in() -> None:
        """Wait, through the fallback, for the sign-in the main thread holds."""
        try:
            fallback._sign_in_partner(view, refused, RESOURCE, "app", reauthenticate=False, seen=0)
        except AuthError as exc:
            errors.append(exc)

    waiter = threading.Thread(target=wait_for_the_sign_in)

    def interactive(call: Call) -> Result:
        """Start the waiter, then interrupt the sign-in once it waits."""
        waiter.start()
        waiters(1)
        raise KeyboardInterrupt

    fake_msal.interactive = interactive
    with pytest.raises(KeyboardInterrupt):
        home._sign_in_partner("app", RESOURCE, reauthenticate=False, seen=0)
    waiter.join(WAIT)

    assert len(errors) == 1
    assert isinstance(errors[0], PartnerSignInInterrupted)
    assert isinstance(errors[0].__cause__, KeyboardInterrupt)
    assert not refused_by_entra(errors[0])


def test_a_finished_sign_in_left_behind_is_not_waited_for(fake_msal: FakeMsal) -> None:
    """A finished sign-in still registered, as an interruption can leave it, opens a new window."""
    home = user_context()
    left: Future[None] = Future()
    left.set_exception(AuthError("old failure"))
    home._signing_in[("app", False)] = left
    home._sign_in_partner("app", RESOURCE, reauthenticate=False, seen=0)
    assert fake_msal.methods().count("interactive") == 1
    assert home._signing_in == {}


# ---------------------------------------------------------------- the partner view

TENANT_GUID = tenant_guid(TENANT)
GRAPH_SCOPE = "https://graph.microsoft.com/User.Read"


def signed_in(call: Call) -> bool:
    """Say whether a window opened before ``call``, as a test's script asks to answer it.

    Args:
        call: The request being answered.

    Returns:
        ``True`` once any interactive sign-in has been recorded.
    """
    return any(made.method == "interactive" for made in call.app.module.calls)


@pytest.fixture
def routes(fake_msal: FakeMsal) -> Routes:
    """Route the fake's calls by account and tenant; nobody has a sign-in until a test says.

    Args:
        fake_msal: The fake ``msal`` module.

    Returns:
        The scripts, for the test to set.
    """
    scripted = Routes()
    install(fake_msal, scripted)
    return scripted


def partner_view(home: AuthContext | None = None, *, signs_in: bool = True) -> AuthContext:
    """Build a partner view of the customer tenant.

    Args:
        home: The partner's home context; a new one when ``None``.
        signs_in: Whether the view may sign the partner in at the partner tenant.

    Returns:
        The view.
    """
    home = home or AuthContext(TENANT, username=PARTNER_USER)
    return home._partner_view(Tenant(CUSTOMER_GUID, COMMERCIAL), signs_in=signs_in)


def test_a_partner_view_is_a_gdap_context_kept_apart(fake_msal: FakeMsal) -> None:
    """The view shares the home's settings and cannot prompt; no other context changes."""
    home = AuthContext(TENANT, username=PARTNER_USER)
    view = partner_view(home)
    assert view._given is home._given
    assert view.home is home
    assert view.tenant.guid == CUSTOMER_GUID
    assert view._can_prompt is False
    assert view._partner_signs_in is True
    assert home._tenant_contexts == {}
    assert home._partner_signs_in is None
    assert home.get_tenant_context(CUSTOMER_GUID) is not view
    assert home.get_tenant_context(CUSTOMER_GUID)._partner_signs_in is None


def test_a_partner_without_a_sign_in_signs_in_at_home_and_tries_again(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """No sign-in for the client id: the partner signs in at home, then the request is retried."""
    routes.partner_here = lambda call: token_result("partner-token") if signed_in(call) else None
    view = partner_view()
    assert view.acquire_token([ARM_SCOPE], client_id="app").token == "partner-token"
    assert interactive_calls(fake_msal) == [(TENANT_GUID, None)]
    assert fake_msal.methods() == ["silent", "silent", "interactive", "silent"]
    assert fake_msal.calls[2].scopes == [ARM_SCOPE]


def test_the_partner_signs_in_for_the_resource_of_the_first_scope(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """The partner signs in for ``<resource>/.default``, the resource of the first scope."""
    routes.partner_here = lambda call: token_result("partner-token") if signed_in(call) else None
    partner_view().acquire_token([GRAPH_SCOPE], client_id="app")
    assert [call.scopes for call in fake_msal.calls if call.method == "interactive"] == [
        ["https://graph.microsoft.com/.default"]
    ]


@pytest.mark.parametrize("code", [50078, 70043])
def test_a_too_old_sign_in_asks_for_the_password_again(
    fake_msal: FakeMsal, routes: Routes, code: int
) -> None:
    """A sign-in the customer finds too old: the partner enters the password again."""
    routes.partner_here = lambda call: (
        token_result("partner-token") if signed_in(call) else refusal(code)
    )
    view = partner_view()
    assert view.acquire_token([ARM_SCOPE], client_id="app").token == "partner-token"
    assert interactive_calls(fake_msal) == [(TENANT_GUID, "login")]
    assert fake_msal.methods() == ["silent", "interactive", "silent"]


def test_a_newer_sign_in_by_another_request_is_used_without_a_window(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """The partner signed in again while this request ran: it tries that sign-in, no window."""
    home = AuthContext(TENANT, username=PARTNER_USER)

    def partner_here(call: Call) -> Result | None:
        """Refuse the first request, after another request signs the partner in."""
        if signed_in(call):
            return token_result("partner-token")
        # Another request signs the partner in again before this one is refused.
        home.login(client_id="app", scopes=[ARM_SCOPE], reauthenticate=True)
        return refusal(50078)

    routes.partner_here = partner_here
    view = partner_view(home)
    assert view.acquire_token([ARM_SCOPE], client_id="app").token == "partner-token"
    assert fake_msal.methods() == ["silent", "interactive", "silent"]


def test_a_saved_sign_in_that_stopped_working_signs_the_partner_in_again(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """Refused at the partner tenant too (AADSTS700082): the partner enters the password again."""
    routes.partner_here = lambda call: (
        token_result("partner-token") if signed_in(call) else refusal(700082)
    )
    routes.partner_home = lambda call: refusal(700082)
    view = partner_view()
    assert view.acquire_token([ARM_SCOPE], client_id="app").token == "partner-token"
    assert interactive_calls(fake_msal) == [(TENANT_GUID, "login")]
    # The check at home, then the window.
    assert fake_msal.methods() == ["silent", "silent", "interactive", "silent"]
    check = fake_msal.calls[1]
    assert (check.scopes, check.kwargs["force_refresh"]) == ([ARM_SCOPE], True)
    assert check.app.authority.endswith(TENANT_GUID)


def test_a_token_still_cached_at_home_does_not_stand_in_for_the_new_sign_in(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """The password changed (AADSTS50173) within a cached token's life: a window still opens."""
    routes.partner_here = lambda call: (
        token_result("partner-token") if signed_in(call) else refusal(50173)
    )
    # The cache still holds a valid token at home; only a new one from Entra is refused.
    routes.partner_home = lambda call: (
        refusal(50173) if call.kwargs["force_refresh"] else token_result("cached-home-token")
    )
    view = partner_view()
    assert view.acquire_token([ARM_SCOPE], client_id="app").token == "partner-token"
    assert interactive_calls(fake_msal) == [(TENANT_GUID, "login")]
    assert fake_msal.methods() == ["silent", "silent", "interactive", "silent"]


@pytest.mark.regression
@pytest.mark.parametrize(
    "scopes",
    [["email", "https://graph.microsoft.com/User.Read"], ["User.Read"]],
    ids=["email-first", "no-url"],
)
def test_the_partner_tenant_is_asked_about_the_resource_of_a_scope_with_a_url(
    fake_msal: FakeMsal, routes: Routes, scopes: list[str]
) -> None:
    """A first scope with no URL names no resource: it is skipped, and Graph has the rest.

    Asking the partner tenant for ``/.default`` would be refused as an invalid scope, taken for
    a saved sign-in that stopped working, and open a password window for nothing.
    """
    routes.partner_here = lambda call: refusal(50020)
    routes.partner_home = lambda call: token_result("home-token")

    with pytest.raises(InteractionRequired):
        partner_view().acquire_token(scopes, client_id="app")

    assert interactive_calls(fake_msal) == []
    check = fake_msal.calls[1]
    assert check.scopes == ["https://graph.microsoft.com/.default"]
    assert check.app.authority.endswith(TENANT_GUID)


def test_a_refusal_the_partner_tenant_does_not_share_is_raised_without_a_window(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """The partner tenant still issues tokens: the customer tenant refused, so it is raised."""
    routes.partner_here = lambda call: refusal(50020)
    routes.partner_home = lambda call: token_result("home-token")
    with pytest.raises(InteractionRequired) as caught:
        partner_view().acquire_token([ARM_SCOPE], client_id="app")
    assert caught.value.error_codes == {50020}
    assert fake_msal.methods() == ["silent", "silent"]


def time_out(call: Call) -> Result:
    """Stand in for a browser window nobody answered.

    Args:
        call: The sign-in.

    Raises:
        BrowserInteractionTimeoutError: Always.
    """
    raise BrowserInteractionTimeoutError("timed out")


@pytest.mark.parametrize(
    "sign_in",
    [lambda call: error_result("access_denied"), time_out],
    ids=["closed", "timed-out"],
)
def test_a_closed_partner_window_raises_the_original_refusal(
    fake_msal: FakeMsal, routes: Routes, sign_in: Callable[[Call], Result]
) -> None:
    """A partner window closed or left unanswered: the customer's refusal is raised."""
    routes.partner_here = lambda call: refusal(50078)
    routes.sign_in = sign_in
    with pytest.raises(InteractionRequired) as caught:
        partner_view().acquire_token([ARM_SCOPE], client_id="app")
    assert caught.value.error_codes == {50078}
    assert type(caught.value.__cause__) is AuthError
    assert fake_msal.methods() == ["silent", "interactive"]


def unreachable(call: Call) -> Result:
    """Stand in for a sign-in whose request to Entra found no network.

    Args:
        call: The sign-in.

    Raises:
        requests.ConnectionError: Always.
    """
    raise requests.ConnectionError("no route to host")


def server_error(call: Call) -> Result:
    """Stand in for a sign-in Entra answered with a 5xx.

    Args:
        call: The sign-in.

    Raises:
        requests.HTTPError: Always.
    """
    raise requests.HTTPError("503 Server Error")


def locked(call: Call) -> Result:
    """Stand in for a sign-in whose token could not be written to a locked keyring.

    Args:
        call: The sign-in.

    Raises:
        KeyringLocked: Always.
    """
    raise KeyringLocked("the keyring is locked")


def emptied(call: Call) -> Result:
    """Stand in for a sign-in whose cache file is there but empty.

    Args:
        call: The sign-in.

    Raises:
        CacheFileEmpty: Always.
    """
    raise CacheFileEmpty("the cache file is empty", path="cache.bin")


@pytest.mark.parametrize(
    ("sign_in", "raised"),
    [
        (unreachable, NetworkError),
        (server_error, AuthError),
        (locked, KeyringLocked),
        (emptied, CacheFileEmpty),
    ],
    ids=["network", "server-error", "keyring", "empty-cache-file"],
)
def test_a_network_error_in_the_partner_sign_in_is_raised(
    fake_msal: FakeMsal,
    routes: Routes,
    sign_in: Callable[[Call], Result],
    raised: type[Exception],
) -> None:
    """A network, server or local error in the partner sign-in is raised as it is."""
    routes.partner_here = lambda call: refusal(50078)
    routes.sign_in = sign_in
    with pytest.raises(raised) as caught:
        partner_view().acquire_token([ARM_SCOPE], client_id="app")
    assert type(caught.value) is raised


def test_a_silent_request_never_signs_the_partner_in(fake_msal: FakeMsal, routes: Routes) -> None:
    """A silent request through the view is refused as in any GDAP context, with no window."""
    view = partner_view()
    with pytest.raises(InteractionRequired):
        view.acquire_token_silently([ARM_SCOPE], client_id="app")
    assert fake_msal.methods() == ["silent"]


@pytest.mark.parametrize("option", ["pick_account", "reauthenticate", "consent"])
def test_login_options_on_the_view_never_sign_the_partner_in(
    fake_msal: FakeMsal, routes: Routes, option: str
) -> None:
    """A window in the customer tenant is never the partner's: the view refuses it as is."""
    with pytest.raises(InteractionRequired):
        partner_view().login(client_id="app", scopes=[ARM_SCOPE], **{option: True})
    assert fake_msal.methods() == []


@pytest.mark.parametrize(
    ("home", "sentence"),
    [
        (
            lambda call: token_result("home-token"),
            "The partner's saved sign-in still works; the customer tenant refused it.",
        ),
        (
            lambda call: refusal(50173),
            "The partner's saved sign-in no longer works: invalid_grant: AADSTS50173: refused.",
        ),
    ],
    ids=["works", "stopped"],
)
def test_the_quiet_view_says_whether_the_saved_sign_in_still_works(
    fake_msal: FakeMsal,
    routes: Routes,
    home: Callable[[Call], Result],
    sentence: str,
) -> None:
    """The quiet view never signs in; its error says what the partner tenant answered."""
    routes.partner_here = lambda call: refusal(50078)
    routes.partner_home = home
    with pytest.raises(InteractionRequired) as caught:
        partner_view(signs_in=False).acquire_token([ARM_SCOPE], client_id="app")
    assert caught.value.error_codes == {50078}
    assert str(caught.value) == f"invalid_grant: AADSTS50078: refused. {sentence}"
    assert fake_msal.methods() == ["silent", "silent"]
    assert fake_msal.calls[1].kwargs["force_refresh"] is True


def test_a_still_refused_partner_after_a_new_sign_in_is_raised(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """The partner signs in again once; a refusal after that is raised."""
    routes.partner_here = lambda call: refusal(50078)
    with pytest.raises(InteractionRequired) as caught:
        partner_view().acquire_token([ARM_SCOPE], client_id="app")
    assert caught.value.error_codes == {50078}
    assert fake_msal.methods() == ["silent", "interactive", "silent"]


@pytest.mark.parametrize(
    ("home", "raised"),
    [(unreachable, NetworkError), (server_error, AuthError)],
    ids=["network", "server-error"],
)
def test_a_failed_check_at_the_partner_tenant_is_raised(
    fake_msal: FakeMsal,
    routes: Routes,
    home: Callable[[Call], Result],
    raised: type[Exception],
) -> None:
    """The check at the partner tenant failing, not refused, is raised; nobody signs in."""
    routes.partner_here = lambda call: refusal(700082)
    routes.partner_home = home
    with pytest.raises(raised) as caught:
        partner_view().acquire_token([ARM_SCOPE], client_id="app")
    assert type(caught.value) is raised
    assert fake_msal.methods() == ["silent", "silent"]


def test_the_quiet_view_says_when_the_partner_has_no_saved_sign_in(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """No sign-in for the client id: the quiet view says so, and asks the partner tenant nothing."""
    with pytest.raises(InteractionRequired) as caught:
        partner_view(signs_in=False).acquire_token([ARM_SCOPE], client_id="app")
    assert caught.value.error is None
    assert str(caught.value).endswith(
        "first. The partner has no saved sign-in for this application."
    )
    assert fake_msal.methods() == ["silent"]


# ---------------------------------------------------------------- the customer context

# The client id a request on the context itself resolves to when it names none.
ARM_CLIENT = AZURE_POWERSHELL_CLIENT_ID


def partner_home() -> AuthContext:
    """Build the partner's home context.

    Returns:
        The context.
    """
    return AuthContext(TENANT, username=PARTNER_USER)


def customer_context(home: AuthContext | None = None, **settings: Any) -> AuthContext:
    """Build a customer context that falls back to the customer account.

    Args:
        home: The partner's home context; a new one when ``None``.
        **settings: More arguments for ``get_tenant_context()``.

    Returns:
        The context.
    """
    home = home or partner_home()
    return home.get_tenant_context(CUSTOMER_GUID, username=CUSTOMER_USER, **settings)


@pytest.mark.parametrize(
    "partner",
    [
        lambda: AuthContext(TENANT, client_id="app", client_secret="secret"),
        lambda: AuthContext(TENANT, managed_identity=True),
    ],
    ids=["app-flow", "managed-identity"],
)
def test_username_on_an_app_flow_or_a_managed_identity_is_refused(
    fake_msal: FakeMsal, partner: Callable[[], AuthContext]
) -> None:
    """GDAP roles do not apply to application tokens: there is no partner sign-in to try."""
    with pytest.raises(ValueError, match="username"):
        partner().get_tenant_context(CUSTOMER_GUID, username=CUSTOMER_USER)


def test_the_same_tenant_and_username_give_the_same_context(fake_msal: FakeMsal) -> None:
    """By GUID or by name, in any case of the username, naming the partner's cloud or not."""
    home = partner_home()
    auth = customer_context(home)
    assert home.get_tenant_context(CUSTOMER_GUID, username=CUSTOMER_USER.upper()) is auth
    assert home.get_tenant_context(CUSTOMER, username=CUSTOMER_USER) is auth
    assert customer_context(home, cloud="Commercial") is auth


def test_another_username_gives_another_context(fake_msal: FakeMsal) -> None:
    """Each customer account has its own context, and the plain context is apart from both."""
    home = partner_home()
    auth = customer_context(home)
    other = home.get_tenant_context(CUSTOMER_GUID, username="other@fabrikam.com")
    assert other is not auth
    assert other._choices is not None
    assert other._choices.customer.username == "other@fabrikam.com"
    assert home.get_tenant_context(CUSTOMER_GUID) not in (auth, other)


@pytest.mark.parametrize(
    "settings",
    [{"cloud": "USGov"}, {"before_browser_opens": lambda: None}, {"retry_partner": False}],
    ids=["cloud", "before_browser_opens", "retry_partner"],
)
def test_the_same_tenant_and_username_with_other_settings_are_refused(
    fake_msal: FakeMsal, settings: dict[str, Any]
) -> None:
    """The context already made for the account would not do what the call asks."""
    home = partner_home()
    customer_context(home)
    with pytest.raises(ValueError, match=next(iter(settings))):
        customer_context(home, **settings)


@pytest.mark.parametrize(
    "settings",
    [{"cloud": "USGov"}, {"before_browser_opens": lambda: None}, {"retry_partner": False}],
    ids=["cloud", "before_browser_opens", "retry_partner"],
)
def test_settings_without_a_username_are_refused(
    fake_msal: FakeMsal, settings: dict[str, Any]
) -> None:
    """These settings are about the customer sign-in, which needs a customer account."""
    with pytest.raises(ValueError, match="username"):
        partner_home().get_tenant_context(CUSTOMER_GUID, **settings)


def test_the_cloud_a_lookup_found_is_the_contexts_cloud(
    fake_msal: FakeMsal, fake_lookup: FakeLookup
) -> None:
    """A name found in another cloud: naming that cloud later returns the same context."""
    home = AuthContext(Tenant(TENANT_GUID, COMMERCIAL), username=PARTNER_USER)
    fake_lookup.cloud = US_GOV
    auth = home.get_tenant_context(CUSTOMER, username=CUSTOMER_USER)
    assert auth.tenant.cloud is US_GOV
    assert home.get_tenant_context(CUSTOMER, username=CUSTOMER_USER, cloud="USGov") is auth
    assert customer_context(home, cloud="USGov") is auth
    with pytest.raises(ValueError, match="cloud"):
        customer_context(home)


def test_an_empty_username_is_refused(fake_msal: FakeMsal) -> None:
    """An empty username names no account to fall back to."""
    with pytest.raises(ValueError, match="username"):
        partner_home().get_tenant_context(CUSTOMER_GUID, username="")


def test_the_customer_context_copies_the_partners_settings(fake_msal: FakeMsal) -> None:
    """The customer sign-in shares the partner's cache and settings; only its account differs."""
    home = AuthContext(
        TENANT,
        username=PARTNER_USER,
        client_id="app",
        browser="firefox",
        browser_timeout=30,
        lookup_clouds=["Commercial"],
        before_browser_opens=lambda: None,
    )
    called: list[str] = []
    auth = customer_context(home, before_browser_opens=lambda: called.append("customer"))
    assert auth._choices is not None
    customer = auth._choices.customer
    given, partner = customer._given, home._given
    assert given.cache is partner.cache
    assert (given.client_id, given.browser, given.browser_timeout, given.lookup_clouds) == (
        partner.client_id,
        partner.browser,
        partner.browser_timeout,
        partner.lookup_clouds,
    )
    assert (given.broker, given.broker_fallback) == (partner.broker, partner.broker_fallback)
    assert customer.username == CUSTOMER_USER
    assert customer.tenant.guid == CUSTOMER_GUID
    assert customer._can_prompt is True
    assert customer.home is customer
    # The window hook is the caller's, not the partner's.
    assert given.before_browser_opens is not None
    given.before_browser_opens()
    assert called == ["customer"]
    # The context returned is a GDAP context of the partner's.
    assert auth.tenant.guid == CUSTOMER_GUID
    assert auth._can_prompt is False
    assert auth.home is home
    assert auth._given is home._given
    assert home._choices is None


def test_a_plain_context_for_the_same_tenant_still_never_prompts(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """A plain GDAP context beside one with a fallback keeps today's behavior and no choice."""
    refuse_the_partner(routes)
    home = partner_home()
    auth = customer_context(home)
    auth.acquire_token([ARM_SCOPE], client_id="app")
    assert auth.username_for("app") == CUSTOMER_USER

    plain = home.get_tenant_context(CUSTOMER_GUID)
    windows = len(interactive_calls(fake_msal))
    with pytest.raises(InteractionRequired):
        plain.acquire_token([ARM_SCOPE], client_id="app")
    assert len(interactive_calls(fake_msal)) == windows
    assert plain._choices is None
    assert plain.username_for("app") == PARTNER_USER
    assert plain.partner_error_for("app") is None


def test_a_request_the_partner_can_serve_uses_the_partner_account(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """The partner sign-in works: the client id uses the partner account, and nothing else."""
    routes.partner_here = lambda call: token_result("partner-token")
    auth = customer_context()
    assert auth.username_for(ARM_CLIENT) is None
    assert auth.acquire_token([ARM_SCOPE]).token == "partner-token"
    assert auth.username_for(ARM_CLIENT) == PARTNER_USER
    assert auth.partner_error_for(ARM_CLIENT) is None
    assert accounts_used(fake_msal) == [PARTNER_USER]


def test_requests_for_a_chosen_client_id_do_not_wait_on_one_another(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """Once the client id has an account, a slow request holds up no other.

    The lock that keeps two requests from choosing at once is taken only while nothing is
    chosen. Held for every request, it made one slow token request, or a partner sign-in
    window, hold up every other request for the client id, whatever its scopes.
    """
    entered = threading.Event()
    release = threading.Event()

    def partner_here(call: Call) -> Result:
        """Answer at once, except a Graph request, which waits until released."""
        if call.scopes == [GRAPH_SCOPE]:
            entered.set()
            assert release.wait(WAIT), "the slow request was never released"
        return token_result("partner-token")

    routes.partner_here = partner_here
    auth = customer_context()
    auth.acquire_token([ARM_SCOPE], client_id="app")  # chooses the partner account

    slow = threading.Thread(target=lambda: auth.acquire_token([GRAPH_SCOPE], client_id="app"))
    slow.start()
    try:
        assert entered.wait(WAIT)
        quick = threading.Thread(
            target=lambda: auth.acquire_token([ARM_SCOPE], client_id="app", force_refresh=True)
        )
        quick.start()
        quick.join(WAIT)
        assert not quick.is_alive(), "the request waited for the slow one"
    finally:
        release.set()
        slow.join(WAIT)


def test_a_refused_partner_falls_back_to_the_customer_account(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """Entra refuses the partner (invalid_grant, AADSTS50020): the customer account signs in."""
    refuse_the_partner(routes)
    routes.customer = lambda call: token_result("customer-token")
    auth = customer_context()
    assert auth.acquire_token([ARM_SCOPE], client_id="app").token == "customer-token"
    assert auth.username_for("app") == CUSTOMER_USER
    partner_error = auth.partner_error_for("app")
    assert partner_error is not None
    assert partner_error.error == "invalid_grant"
    assert partner_error.error_codes == {50020}
    assert accounts_used(fake_msal) == [PARTNER_USER, PARTNER_USER, CUSTOMER_USER]


def test_missing_consent_opens_the_consent_screen_for_the_customer(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """The partner lacks consent: the customer account signs in on Entra's consent screen."""
    routes.partner_here = lambda call: refusal(65001)
    auth = customer_context()
    auth.acquire_token([ARM_SCOPE], client_id="app")
    assert interactive_calls(fake_msal)[-1] == (CUSTOMER_GUID, "consent")
    assert isinstance(auth.partner_error_for("app"), ConsentRequired)
    assert auth.username_for("app") == CUSTOMER_USER


@pytest.mark.parametrize(
    ("answer", "raised"),
    [(unreachable, NetworkError), (server_error, AuthError)],
    ids=["network", "server-error"],
)
def test_a_network_error_or_a_server_error_is_raised_without_a_fallback(
    fake_msal: FakeMsal,
    routes: Routes,
    answer: Callable[[Call], Result],
    raised: type[Exception],
) -> None:
    """A failure that says nothing about GDAP is raised, and no account is chosen."""
    routes.partner_here = answer
    auth = customer_context()
    with pytest.raises(raised) as caught:
        auth.acquire_token([ARM_SCOPE], client_id="app")
    assert type(caught.value) is raised
    assert CUSTOMER_USER not in accounts_used(fake_msal)
    assert auth.username_for("app") is None


def test_a_locked_keyring_is_raised_without_a_fallback(fake_msal: FakeMsal, routes: Routes) -> None:
    """A local error is raised: the customer sign-in would use the same cache."""
    routes.partner_here = locked
    auth = customer_context()
    with pytest.raises(KeyringLocked):
        auth.acquire_token([ARM_SCOPE], client_id="app")
    assert CUSTOMER_USER not in accounts_used(fake_msal)
    assert auth.username_for("app") is None


def test_a_client_id_keeps_the_account_that_worked(fake_msal: FakeMsal, routes: Routes) -> None:
    """After the fallback, the next request for the client id asks the partner nothing."""
    refuse_the_partner(routes)
    routes.customer = lambda call: token_result("customer-token")
    auth = customer_context()
    auth.acquire_token([ARM_SCOPE], client_id="app")
    calls = len(fake_msal.calls)
    auth.acquire_token([GRAPH_SCOPE], client_id="app")
    assert accounts_used(fake_msal)[calls:] == [CUSTOMER_USER]


def test_a_later_refusal_is_raised_and_does_not_switch_accounts(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """A client id that uses the partner keeps it; a later refusal is raised, not answered."""
    routes.partner_here = lambda call: token_result("partner-token")
    routes.partner_home = lambda call: token_result("home-token")
    auth = customer_context()
    auth.acquire_token([ARM_SCOPE], client_id="app")
    routes.partner_here = lambda call: refusal(50020)
    with pytest.raises(InteractionRequired):
        auth.acquire_token([GRAPH_SCOPE], client_id="app")
    assert CUSTOMER_USER not in accounts_used(fake_msal)
    assert auth.username_for("app") == PARTNER_USER


def test_both_sign_ins_failing_raise_the_customer_error_with_the_partner_error(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """The customer's error is raised, and carries the partner's."""
    refuse_the_partner(routes)
    routes.sign_in = lambda call: error_result("access_denied")
    auth = customer_context()
    with pytest.raises(AuthError) as caught:
        auth.acquire_token([ARM_SCOPE], client_id="app")
    assert str(caught.value).startswith("partner: ")
    assert caught.value.partner_error is not None
    assert caught.value.partner_error.error_codes == {50020}
    assert "; customer: access_denied" in str(caught.value)
    assert auth.username_for("app") is None


def test_the_partner_error_is_logged_before_the_customer_window(
    fake_msal: FakeMsal, routes: Routes, caplog: pytest.LogCaptureFixture
) -> None:
    """Right before the customer window, the partner's error is logged with the customer account."""
    caplog.set_level(logging.INFO, logger="azure_auth.auth.fallback")
    refuse_the_partner(routes)
    logged_at_window: list[bool] = []
    hooked: list[bool] = []

    def sign_in(call: Call) -> Result:
        """Note whether the line was logged by the time the window opened."""
        logged_at_window.append("invalid_grant" in caplog.text)
        return token_result("customer-token")

    routes.sign_in = sign_in
    auth = customer_context(
        before_browser_opens=lambda: hooked.append("invalid_grant" in caplog.text)
    )
    auth.acquire_token([ARM_SCOPE], client_id="app")
    assert CUSTOMER_USER in caplog.text
    assert "invalid_grant" in caplog.text
    assert CUSTOMER_GUID in caplog.text
    assert logged_at_window == [True]
    assert hooked == [True]
    assert [record.levelno for record in caplog.records] == [logging.INFO]
    assert "failed (" in caplog.text


def test_the_partner_error_is_logged_before_a_broker_sign_in(
    fake_msal: FakeMsal,
    routes: Routes,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The line comes before the broker's window too; the caller's browser hook does not run."""
    monkeypatch.setattr("azure_auth.auth.context._broker_installed", lambda: True)
    caplog.set_level(logging.INFO, logger="azure_auth.auth.fallback")
    refuse_the_partner(routes)
    logged_at_window: list[bool] = []
    hooked: list[str] = []

    def sign_in(call: Call) -> Result:
        """Note whether the line was logged by the time the broker was asked."""
        logged_at_window.append(call.app.broker and "invalid_grant" in caplog.text)
        return token_result("customer-token")

    routes.sign_in = sign_in
    home = AuthContext(TENANT, username=PARTNER_USER, broker=True)
    auth = customer_context(home, before_browser_opens=lambda: hooked.append("browser"))
    auth.acquire_token([ARM_SCOPE], client_id="app")
    assert logged_at_window == [True]
    assert hooked == []
    assert len(caplog.records) == 1
    assert CUSTOMER_USER in caplog.text


def test_a_plain_context_logs_nothing_before_its_sign_in(
    fake_msal: FakeMsal, caplog: pytest.LogCaptureFixture
) -> None:
    """Only the customer account's context of a customer context has the sign-in hook."""
    caplog.set_level(logging.INFO, logger="azure_auth.auth.fallback")
    home = partner_home()
    home.login(client_id="app", scopes=[ARM_SCOPE])
    assert home._before_sign_in is None
    assert caplog.records == []


def test_no_line_is_logged_when_the_cache_answers_the_customer(
    fake_msal: FakeMsal, routes: Routes, caplog: pytest.LogCaptureFixture
) -> None:
    """A cached customer token answers the fallback with no window, and nothing is logged."""
    caplog.set_level(logging.INFO, logger="azure_auth.auth.fallback")
    refuse_the_partner(routes)
    routes.customer = lambda call: token_result("customer-token")
    auth = customer_context()
    assert auth.acquire_token([ARM_SCOPE], client_id="app").token == "customer-token"
    assert interactive_calls(fake_msal) == []
    assert caplog.records == []


def test_without_retry_partner_later_requests_go_straight_to_the_customer(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """After the first fallback, other client ids skip the partner and carry its error."""
    refuse_the_partner(routes)
    routes.customer = lambda call: token_result("customer-token")
    auth = customer_context(retry_partner=False)
    auth.acquire_token([ARM_SCOPE], client_id="app")
    calls = len(fake_msal.calls)
    auth.acquire_token([ARM_SCOPE], client_id="other")
    assert accounts_used(fake_msal)[calls:] == [CUSTOMER_USER]
    assert auth.username_for("other") == CUSTOMER_USER
    assert auth.partner_error_for("other") is auth.partner_error_for("app")


def test_without_retry_partner_a_login_option_also_skips_the_partner_later(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """A login option that chose the customer counts as the first fallback too."""
    routes.partner_here = lambda call: token_result("partner-token")
    routes.customer = lambda call: token_result("customer-token")
    auth = customer_context(retry_partner=False)
    auth.login(client_id="app", scopes=[ARM_SCOPE], reauthenticate=True)
    calls = len(fake_msal.calls)
    auth.acquire_token([ARM_SCOPE], client_id="other")
    assert accounts_used(fake_msal)[calls:] == [CUSTOMER_USER]
    assert auth.username_for("other") == CUSTOMER_USER
    assert "retry_partner" in str(auth.partner_error_for("other"))


def test_without_retry_partner_a_later_client_id_opens_no_consent_screen(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """Only the request refused for missing consent shows it; a later one signs in plainly."""
    routes.partner_here = lambda call: refusal(65001)
    auth = customer_context(retry_partner=False)
    auth.acquire_token([ARM_SCOPE], client_id="app")
    auth.acquire_token([GRAPH_SCOPE], client_id="other")
    assert interactive_calls(fake_msal) == [(CUSTOMER_GUID, "consent"), (CUSTOMER_GUID, None)]
    assert isinstance(auth.partner_error_for("other"), ConsentRequired)


def first_fallback_by_refusal(auth: AuthContext, routes: Routes) -> None:
    """Send client id ``app`` to the customer account: Entra refuses the partner.

    Args:
        auth: The customer context.
        routes: The scripts.
    """
    refuse_the_partner(routes)
    auth.acquire_token([ARM_SCOPE], client_id="app")


def first_fallback_by_login_option(auth: AuthContext, routes: Routes) -> None:
    """Send client id ``app`` to the customer account: a login option signs it in.

    Args:
        auth: The customer context.
        routes: The scripts.
    """
    auth.login(client_id="app", scopes=[ARM_SCOPE], reauthenticate=True)


@pytest.mark.parametrize(
    ("first_fallback", "reason"),
    [
        (first_fallback_by_refusal, "invalid_grant: "),
        (first_fallback_by_login_option, "An earlier sign-in in this context used "),
    ],
    ids=["refusal", "login-option"],
)
def test_without_retry_partner_a_later_sign_in_is_logged_as_not_tried(
    fake_msal: FakeMsal,
    routes: Routes,
    caplog: pytest.LogCaptureFixture,
    first_fallback: Callable[[AuthContext, Routes], None],
    reason: str,
) -> None:
    """A later client id skipped the partner: its line says not tried, and not failed."""
    caplog.set_level(logging.INFO, logger="azure_auth.auth.fallback")
    auth = customer_context(retry_partner=False)
    first_fallback(auth, routes)
    caplog.clear()
    auth.acquire_token([GRAPH_SCOPE], client_id="other")
    (record,) = caplog.records
    message = record.getMessage()
    assert message.startswith(
        f"The partner sign-in to tenant {auth.tenant} was not tried ({reason}"
    )
    assert "failed" not in message
    assert message.count("not tried") == 1


def test_without_retry_partner_both_sign_ins_failing_say_the_partner_was_not_tried(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """After a login option, a later failure says the partner sign-in was not tried, once."""
    auth = customer_context(retry_partner=False)
    auth.login(client_id="app", scopes=[ARM_SCOPE], reauthenticate=True)
    routes.sign_in = lambda call: error_result("access_denied")
    with pytest.raises(AuthError) as caught:
        auth.acquire_token([ARM_SCOPE], client_id="other")
    message = str(caught.value)
    assert message.startswith("partner: not tried (An earlier sign-in in this context used ")
    assert "retry_partner is False); customer: access_denied" in message
    assert message.count("not tried") == 1
    assert "retry_partner" in str(caught.value.partner_error)


def test_a_customer_in_another_cloud_never_tries_the_partner(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """A customer in another cloud than the partner's uses the customer sign-in there."""
    routes.customer = lambda call: token_result("customer-token")
    auth = customer_context(cloud="USGov")
    assert auth.tenant.cloud is US_GOV
    assert auth._choices is not None
    assert auth._choices.partner is None
    assert auth._choices.quiet is None
    assert auth.acquire_token([US_GOV.arm + "/.default"], client_id="app").token == (
        "customer-token"
    )
    assert accounts_used(fake_msal) == [CUSTOMER_USER]
    assert fake_msal.calls[0].app.authority.startswith(US_GOV.authority_host.rstrip("/"))
    assert auth.username_for("app") == CUSTOMER_USER
    assert "cloud" in str(auth.partner_error_for("app"))


def test_a_customer_in_another_cloud_is_logged_as_not_tried(
    fake_msal: FakeMsal, routes: Routes, caplog: pytest.LogCaptureFixture
) -> None:
    """The partner sign-in was never tried: the line says so, and not that it failed."""
    caplog.set_level(logging.INFO, logger="azure_auth.auth.fallback")
    auth = customer_context(cloud="USGov")
    auth.acquire_token([US_GOV.arm + "/.default"], client_id="app")
    assert len(caplog.records) == 1
    message = caplog.records[0].getMessage()
    assert message.startswith(f"The partner sign-in to tenant {auth.tenant} was not tried (Tenant ")
    assert message.endswith(f"cloud); signing in as {CUSTOMER_USER}")
    assert "failed" not in message


def test_both_sign_ins_failing_in_another_cloud_say_the_partner_was_not_tried(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """The combined error says the partner sign-in was not tried, and gives the reason."""
    routes.sign_in = lambda call: error_result("access_denied")
    auth = customer_context(cloud="USGov")
    with pytest.raises(AuthError) as caught:
        auth.acquire_token([US_GOV.arm + "/.default"], client_id="app")
    assert str(caught.value).startswith("partner: not tried (Tenant ")
    assert "cloud); customer: access_denied" in str(caught.value)
    assert caught.value.partner_error is not None
    assert "failed" not in str(caught.value).partition("; customer: ")[0]


def test_a_silent_request_before_any_choice_uses_the_partner_and_chooses_nothing(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """A silent request goes to the partner account, opens nothing, and fixes no account."""
    routes.partner_here = lambda call: token_result("partner-token")
    auth = customer_context()
    assert auth.acquire_token_silently([ARM_SCOPE], client_id="app").token == "partner-token"
    assert auth.username_for("app") is None

    refuse_the_partner(routes)
    with pytest.raises(InteractionRequired):
        auth.acquire_token_silently([GRAPH_SCOPE], client_id="app", force_refresh=True)
    assert accounts_used(fake_msal) == [PARTNER_USER, PARTNER_USER]
    assert interactive_calls(fake_msal) == []
    assert auth.username_for("app") is None


@pytest.mark.parametrize(
    ("option", "prompt"),
    [("pick_account", "select_account"), ("reauthenticate", "login"), ("consent", "consent")],
)
def test_login_options_go_to_the_customer_account(
    fake_msal: FakeMsal, routes: Routes, option: str, prompt: str
) -> None:
    """A window in the customer tenant is the customer account's, and fixes the client id to it."""
    auth = customer_context()
    auth.login(client_id="app", scopes=[ARM_SCOPE], **{option: True})
    assert interactive_calls(fake_msal) == [(CUSTOMER_GUID, prompt)]
    assert PARTNER_USER not in accounts_used(fake_msal)
    assert auth.username_for("app") == CUSTOMER_USER
    assert auth.partner_error_for("app") is None


def test_login_options_after_the_partner_was_chosen_are_refused(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """A client id that uses the partner account cannot be switched by a login option."""
    routes.partner_here = lambda call: token_result("partner-token")
    auth = customer_context()
    auth.login(client_id="app", scopes=[ARM_SCOPE])
    assert auth.username_for("app") == PARTNER_USER
    with pytest.raises(ValueError, match="partner account"):
        auth.login(client_id="app", scopes=[ARM_SCOPE], consent=True)
    assert interactive_calls(fake_msal) == []
    assert auth.username_for("app") == PARTNER_USER


@pytest.mark.anyio
async def test_the_async_view_answers_the_same(fake_msal: FakeMsal, routes: Routes) -> None:
    """The async view builds the same context and reads the same choices."""
    refuse_the_partner(routes)
    routes.customer = lambda call: token_result("customer-token")
    home = partner_home()
    aio = home.aio.get_tenant_context(CUSTOMER_GUID, username=CUSTOMER_USER)
    assert aio is customer_context(home).aio
    assert aio.username_for("app") is None
    assert (await aio.acquire_token([ARM_SCOPE], client_id="app")).token == "customer-token"
    assert aio.username_for("app") == CUSTOMER_USER
    assert aio.partner_error_for("app") is aio.sync.partner_error_for("app")
    assert aio.partner_error_for("app") is not None


# ---------------------------------------------------------------- clients starting at once


def partner_signs_in_once(routes: Routes, waiters: Callable[[int], None], count: int) -> None:
    """Script a partner without a sign-in, whose one window stays open until others wait for it.

    Args:
        routes: The scripts.
        waiters: The wait for threads waiting on a shared sign-in.
        count: How many other requests must wait before the window returns.
    """
    signed_in_at_home: list[bool] = []

    def sign_in(call: Call) -> Result:
        """Keep the window open until the others wait, then sign the partner in."""
        waiters(count)
        signed_in_at_home.append(True)
        return token_result("home-token")

    routes.sign_in = sign_in
    routes.partner_here = lambda call: token_result("partner-token") if signed_in_at_home else None


def test_sync_clients_starting_at_once_share_one_partner_window(
    fake_msal: FakeMsal, routes: Routes, waiters: Callable[[int], None]
) -> None:
    """Two clients on two threads need the partner signed in: one window serves both."""
    partner_signs_in_once(routes, waiters, 1)
    auth = customer_context()
    clients = [sync.ArmClient(auth), sync.ArmClient(auth)]
    pending = list(clients)

    run_threads(2, lambda: pending.pop().login())

    assert fake_msal.methods().count("interactive") == 1
    assert [auth.username_for(client) for client in clients] == [PARTNER_USER, PARTNER_USER]


@pytest.mark.anyio
async def test_async_clients_starting_at_once_share_one_partner_window(
    fake_msal: FakeMsal, routes: Routes, waiters: Callable[[int], None]
) -> None:
    """Two clients' first requests at once, on one event loop: one window serves both."""
    partner_signs_in_once(routes, waiters, 1)
    auth = customer_context()
    first, second = ArmClient(auth), ArmClient(auth)

    await asyncio.wait_for(asyncio.gather(first.login(), second.login()), WAIT)

    assert fake_msal.methods().count("interactive") == 1
    assert auth.username_for(first) == auth.username_for(second) == PARTNER_USER


@pytest.mark.anyio
async def test_one_client_requesting_twice_at_once_chooses_once(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """The second request waits for the first one's choice and asks the partner nothing."""
    refuse_the_partner(routes)
    routes.customer = lambda call: token_result("customer-token")
    auth = customer_context()
    arm = ArmClient(auth)

    tokens = await asyncio.gather(arm._token(), arm._token())

    assert [token.token for token in tokens] == ["customer-token", "customer-token"]
    assert accounts_used(fake_msal) == [PARTNER_USER, PARTNER_USER, CUSTOMER_USER]
    assert auth.username_for(arm) == CUSTOMER_USER


# ---------------------------------------------------------------- login_all()


def test_a_partner_pass_that_worked_puts_every_client_on_the_partner(fake_msal: FakeMsal) -> None:
    """Every client got its token through the partner: the partner serves every client id."""
    auth = customer_context()
    assert auth._choices is not None

    assert after_partner_pass(auth._choices, None, silent=False) is None

    assert auth.username_for("app") == PARTNER_USER
    assert auth.partner_error_for("app") is None
    assert fake_msal.calls == []


def test_a_partner_refusal_sends_every_client_to_the_customer_account(
    fake_msal: FakeMsal,
) -> None:
    """The refusal is returned for the customer pass, and nothing is chosen before it."""
    auth = customer_context()
    assert auth._choices is not None
    refused = InteractionRequired("refused", tenant_id=CUSTOMER_GUID)

    assert after_partner_pass(auth._choices, refused, silent=False) is refused

    assert auth._choices.any_chosen() is False


def test_a_silent_partner_pass_raises_the_refusal(fake_msal: FakeMsal) -> None:
    """A silent call never falls back: the partner's error is raised, and nothing chosen."""
    auth = customer_context()
    assert auth._choices is not None
    refused = InteractionRequired("refused", tenant_id=CUSTOMER_GUID)

    with pytest.raises(InteractionRequired) as caught:
        after_partner_pass(auth._choices, refused, silent=True)

    assert caught.value is refused
    assert auth._choices.any_chosen() is False


def test_silent_login_all_on_an_app_flow_is_accepted(fake_msal: FakeMsal) -> None:
    """An application never opens a window, so it can promise a call without one."""
    auth = AuthContext(TENANT, client_id="app", client_secret="secret")
    arm = sync.ArmClient(auth)

    auth.login_all(arm, silent=True)

    assert "for_client" in fake_msal.methods()
    assert interactive_calls(fake_msal) == []


@pytest.mark.parametrize("first", ["client id", "every client"])
def test_choosing_for_every_client_after_another_choice_is_refused(
    fake_msal: FakeMsal, first: str
) -> None:
    """A choice made while login_all() ran, or by a second call, is never overridden."""
    auth = customer_context()
    choices = auth._choices
    assert choices is not None
    assert choices.partner is not None
    if first == "client id":
        choices.choose("app", choices.partner, None)
    else:
        choices.choose_all(choices.partner, None)

    with pytest.raises(ValueError, match="already chosen"):
        choices.choose_all(choices.customer, None)

    assert auth.username_for("app") == PARTNER_USER
    assert auth.username_for("other") == (PARTNER_USER if first == "every client" else None)


def test_login_all_without_clients_is_refused_on_any_context(fake_msal: FakeMsal) -> None:
    """A plain context refuses an empty call too."""
    with pytest.raises(ValueError, match="at least one client"):
        partner_home().login_all()


# ---------------------------------------------------------------- a customer account alone


def test_a_customer_context_from_the_customer_account_alone(
    fake_msal: FakeMsal, fake_lookup: FakeLookup
) -> None:
    """The customer tenant is found from the customer account's username."""
    home = partner_home()

    auth = home.get_tenant_context(username=CUSTOMER_USER)

    assert fake_lookup.names[-1] == CUSTOMER
    assert auth is customer_context(home)


def test_the_customer_user_lookup_is_made_once_in_any_case(
    fake_msal: FakeMsal, fake_user_lookup: FakeUserLookup
) -> None:
    home = partner_home()
    first = home.get_tenant_context(username=CUSTOMER_USER)
    second = home.get_tenant_context(username=CUSTOMER_USER.upper())
    assert first is second
    assert len(fake_user_lookup.calls) == 1


def test_the_customer_user_lookup_asks_the_tenant_lookups_hosts(
    fake_msal: FakeMsal, fake_user_lookup: FakeUserLookup
) -> None:
    """The same host choice as the customer tenant's lookup by domain name."""
    home = AuthContext(TENANT, username=PARTNER_USER, lookup_clouds=["Commercial"])
    home.get_tenant_context(username=CUSTOMER_USER)
    assert fake_user_lookup.calls[-1] == (CUSTOMER_USER, COMMERCIAL, (COMMERCIAL,))
    home.get_tenant_context(username="admin@contoso.us", cloud="USGov")
    assert fake_user_lookup.calls[-1] == ("admin@contoso.us", US_GOV, (US_GOV,))


def test_a_personal_customer_account_with_no_tenant_is_refused(
    fake_msal: FakeMsal, fake_user_lookup: FakeUserLookup
) -> None:
    home = partner_home()
    fake_user_lookup.consumer = True
    with pytest.raises(ValueError, match="give the customer tenant"):
        home.get_tenant_context(username="someone@gmail.com")


def test_neither_tenant_nor_username_is_refused(fake_msal: FakeMsal) -> None:
    with pytest.raises(ValueError, match="username="):
        partner_home().get_tenant_context()


def test_the_async_view_takes_the_customer_account_alone(fake_msal: FakeMsal) -> None:
    home = partner_home()
    view = home.aio.get_tenant_context(username=CUSTOMER_USER)
    assert view.sync is customer_context(home)
