"""Tests for the GDAP fallback: its error helpers, and the shared partner sign-in."""

from __future__ import annotations

import threading
from collections.abc import Callable
from concurrent.futures import Future

import pytest

from azure_auth import AuthContext
from azure_auth.auth.errors import (
    AccountSelectionRequired,
    AuthError,
    BrokerUnavailable,
    CacheEncryptionUnavailable,
    ConsentRequired,
    InteractionRequired,
    KeyringLocked,
    refused_by_entra,
    with_partner_error,
)
from azure_auth.errors import NetworkError
from tests.fakes import Call, FakeMsal, Result, error_result, token_result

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
        opened.set()
        waiters(4)
        return token_result("partner")

    fake_msal.interactive = interactive
    home = user_context()
    done: list[None] = []

    def sign_in() -> None:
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
        waiters(4)
        return error_result("access_denied")

    fake_msal.interactive = interactive
    home = user_context()
    errors: list[Exception] = []

    def sign_in() -> None:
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
        try:
            home._sign_in_partner("app", RESOURCE, reauthenticate=False, seen=0)
        except AuthError as exc:
            errors.append(exc)

    waiter = threading.Thread(target=wait_for_the_sign_in)

    def interactive(call: Call) -> Result:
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
