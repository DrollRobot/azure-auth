"""Tests for the GDAP fallback: its error helpers, the shared partner sign-in, the partner view."""

from __future__ import annotations

import threading
from collections.abc import Callable
from concurrent.futures import Future

import pytest
import requests
from msal import BrowserInteractionTimeoutError

from azure_auth import AuthContext, Tenant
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
    refused_by_entra,
    with_partner_error,
)
from azure_auth.clouds import COMMERCIAL
from azure_auth.errors import NetworkError
from tests.fakes import Call, FakeMsal, Result, error_result, tenant_guid, token_result
from tests.fallback_fakes import CUSTOMER_GUID, PARTNER_USER, Routes, install, interactive_calls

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


def refusal(code: int, error: str = "invalid_grant") -> Result:
    """Build Entra's refusal of a token request, with one AADSTS code.

    Args:
        code: The AADSTS code.
        error: The OAuth error.

    Returns:
        The failed MSAL result.
    """
    return error_result(error, f"AADSTS{code}: refused.", error_codes=[code])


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
