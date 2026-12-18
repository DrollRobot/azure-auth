"""Tests for the account each resource client of a customer context chooses at its first token.

A customer context, from ``get_tenant_context(tenant, username=...)``, tries the partner sign-in
first and falls back to the customer account. Each client makes that choice for itself, at its
first token, and keeps the account for its life.
"""

from __future__ import annotations

import logging
from collections.abc import Callable

import pytest
import requests

from azure_auth import AuthContext
from azure_auth.auth.errors import AuthError
from azure_auth.clients import ArmClient, ExchangeClient, GraphClient
from azure_auth.clients.invoke_command import SYSTEM_MAILBOX
from azure_auth.clouds import US_GOV
from azure_auth.errors import NetworkError
from tests.fake_http import Recorder, ok
from tests.fakes import IDP, Call, FakeMsal, Result, error_result, tenant_guid, token_result
from tests.fallback_fakes import (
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

pytestmark = [pytest.mark.unit, pytest.mark.anyio]

PARTNER_TENANT = "partner-tenant"
PARTNER_GUID = tenant_guid(PARTNER_TENANT)
API_VERSION = "2022-12-01"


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


@pytest.fixture
def auth(routes: Routes) -> AuthContext:
    """Build a customer context that falls back to the customer account.

    Args:
        routes: The scripts, installed first.

    Returns:
        The context.
    """
    home = AuthContext(PARTNER_TENANT, username=PARTNER_USER)
    return home.get_tenant_context(CUSTOMER_GUID, username=CUSTOMER_USER)


def answered() -> Recorder:
    """Build a transport recorder that answers every request with an empty success.

    Returns:
        The recorder.
    """
    return Recorder(lambda request: ok({"value": []}))


def for_graph(call: Call) -> bool:
    """Say whether a token request is for Microsoft Graph.

    Args:
        call: The request.

    Returns:
        ``True`` when its first scope is a Graph scope.
    """
    return call.scopes[0].startswith("https://graph.microsoft.com/")


def bearer_tokens(recorder: Recorder) -> list[str]:
    """List the token each recorded request carried.

    Args:
        recorder: The transport recorder.

    Returns:
        The ``Authorization`` header of each request, without ``Bearer``.
    """
    return [
        request.headers["Authorization"].removeprefix("Bearer ") for request in recorder.requests
    ]


def windows_with(prompt: str) -> Callable[[Call], bool]:
    """Build a check for whether a window with a given prompt has opened.

    Args:
        prompt: The OpenID Connect prompt, such as ``login``.

    Returns:
        A check that takes the request being answered.
    """

    def opened(call: Call) -> bool:
        """Say whether such a window opened before ``call``."""
        return any(made.kwargs.get("prompt") == prompt for made in call.app.module.calls)

    return opened


async def test_two_clients_choose_separately(auth: AuthContext, routes: Routes) -> None:
    """Graph's token comes through the partner; ARM's is refused there and falls back."""
    routes.partner_here = lambda call: (
        token_result("partner-token") if for_graph(call) else refusal(50020)
    )
    routes.partner_home = lambda call: token_result("home-token")
    routes.customer = lambda call: token_result("customer-token")
    recorder = answered()
    graph = GraphClient(auth, transport=recorder.transport)
    arm = ArmClient(auth, transport=recorder.transport)

    await graph.get("/organization")
    await arm.get("/subscriptions", api_version=API_VERSION)

    assert auth.username_for(graph) == PARTNER_USER
    assert auth.username_for(arm) == CUSTOMER_USER
    assert auth.partner_error_for(graph) is None
    partner_error = auth.partner_error_for(arm)
    assert partner_error is not None
    assert partner_error.error_codes == {50020}
    assert bearer_tokens(recorder) == ["partner-token", "customer-token"]


async def test_two_clients_with_one_client_id_choose_twice(
    auth: AuthContext, routes: Routes
) -> None:
    """A second client with the same client id tries the partner again, and keeps its answer."""
    refuse_the_partner(routes)
    routes.customer = lambda call: token_result("customer-token")
    first = ArmClient(auth, transport=answered().transport)
    await first.get("/subscriptions", api_version=API_VERSION)

    routes.partner_here = lambda call: token_result("partner-token")
    second = ArmClient(auth, transport=answered().transport)
    await second.get("/subscriptions", api_version=API_VERSION)

    assert first.client_id == second.client_id
    assert auth.username_for(first) == CUSTOMER_USER
    assert auth.username_for(second) == PARTNER_USER
    # A client's choice is its own, not its client id's.
    assert auth.username_for(str(first.client_id)) is None


async def test_a_client_keeps_its_account_for_its_life(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """Once on the customer account, a client asks the partner nothing, even when it would work."""
    refuse_the_partner(routes)
    routes.customer = lambda call: token_result("customer-token")
    # The second request is answered 401 first, so the client asks for a new token.
    recorder = Recorder([ok({}), ok(status=401), ok({})])
    arm = ArmClient(auth, transport=recorder.transport)
    await arm.get("/subscriptions", api_version=API_VERSION)

    routes.partner_here = lambda call: token_result("partner-token")
    calls = len(fake_msal.calls)
    await arm.get("/subscriptions", api_version=API_VERSION)

    assert accounts_used(fake_msal)[calls:] == [CUSTOMER_USER]
    assert fake_msal.calls[-1].kwargs["force_refresh"] is True
    assert bearer_tokens(recorder) == ["customer-token"] * 3
    assert auth.username_for(arm) == CUSTOMER_USER


async def test_a_closed_partner_window_falls_back_and_the_next_client_tries_again(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """The first partner window is closed: that client falls back; the next opens a new one."""
    partner_windows: list[Call] = []

    def sign_in(call: Call) -> Result:
        """Sign the customer in; close the first partner window and sign the partner in next."""
        if call.app.authority.endswith(CUSTOMER_GUID):
            return token_result("customer-token")
        partner_windows.append(call)
        if len(partner_windows) == 1:
            return error_result("access_denied")
        return token_result("home-token")

    routes.sign_in = sign_in
    routes.partner_here = lambda call: (
        token_result("partner-token") if len(partner_windows) > 1 else None
    )
    first = ArmClient(auth, transport=answered().transport)
    await first.get("/subscriptions", api_version=API_VERSION)
    second = ArmClient(auth, transport=answered().transport)
    await second.get("/subscriptions", api_version=API_VERSION)

    assert interactive_calls(fake_msal) == [
        (PARTNER_GUID, None),
        (CUSTOMER_GUID, None),
        (PARTNER_GUID, None),
    ]
    assert auth.username_for(first) == CUSTOMER_USER
    assert auth.username_for(second) == PARTNER_USER


async def test_a_client_on_the_partner_signs_the_partner_in_again_later(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """An hour later the customer finds the partner's sign-in too old (50078): it is renewed."""
    routes.partner_here = lambda call: token_result("partner-token")
    recorder = Recorder([ok({}), ok(status=401), ok({})])
    arm = ArmClient(auth, transport=recorder.transport)
    await arm.get("/subscriptions", api_version=API_VERSION)

    reauthenticated = windows_with("login")
    routes.partner_here = lambda call: (
        token_result("renewed-token") if reauthenticated(call) else refusal(50078)
    )
    await arm.get("/subscriptions", api_version=API_VERSION)

    assert auth.username_for(arm) == PARTNER_USER  # no switch
    assert interactive_calls(fake_msal) == [(PARTNER_GUID, "login")]
    assert CUSTOMER_USER not in accounts_used(fake_msal)
    assert bearer_tokens(recorder)[-1] == "renewed-token"


async def test_exchange_names_the_customer_account_after_a_fallback(
    auth: AuthContext, routes: Routes
) -> None:
    """A client on the customer account routes as that account, as a plain context would."""
    refuse_the_partner(routes)
    routes.customer = lambda call: token_result("customer-token")
    recorder = Recorder([ok({"value": []})])
    exchange = ExchangeClient(auth, transport=recorder.transport)

    await exchange.run("Get-Mailbox")

    assert recorder.requests[0].headers["X-AnchorMailbox"] == f"UPN:{CUSTOMER_USER}"
    assert f"/adminapi/beta/{CUSTOMER_GUID}/InvokeCommand" in str(recorder.requests[0].url)
    assert auth.username_for(exchange) == CUSTOMER_USER
    # The tenant lookup is the client's own token, not a request on the context itself.
    assert auth.username_for(str(exchange.client_id)) is None


async def test_exchange_names_the_system_mailbox_through_the_partner(
    auth: AuthContext, routes: Routes
) -> None:
    """A client on the partner account routes through the customer's system mailbox (GDAP)."""
    routes.partner_here = lambda call: token_result("partner-token")
    recorder = Recorder([ok({"value": []})])
    exchange = ExchangeClient(auth, transport=recorder.transport)

    await exchange.run("Get-Mailbox")

    anchor = recorder.requests[0].headers["X-AnchorMailbox"]
    assert anchor == f"APP:{SYSTEM_MAILBOX}@{CUSTOMER_GUID}"
    assert auth.username_for(exchange) == PARTNER_USER


async def test_consent_login_on_a_client_goes_to_the_customer_account(
    auth: AuthContext, fake_msal: FakeMsal
) -> None:
    """The consent screen in a customer tenant is the customer account's, and fixes the client."""
    arm = ArmClient(auth)

    await arm.login(consent=True)

    assert interactive_calls(fake_msal) == [(CUSTOMER_GUID, "consent")]
    assert PARTNER_USER not in accounts_used(fake_msal)
    assert auth.username_for(arm) == CUSTOMER_USER
    assert auth.partner_error_for(arm) is None


@pytest.mark.parametrize("option", ["pick_account", "reauthenticate", "consent"])
async def test_login_options_on_a_client_using_the_partner_are_refused(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal, option: str
) -> None:
    """A client on the partner account cannot be switched by a login option."""
    routes.partner_here = lambda call: token_result("partner-token")
    arm = ArmClient(auth)
    await arm.login()
    assert auth.username_for(arm) == PARTNER_USER

    with pytest.raises(ValueError, match="partner account"):
        await arm.login(**{option: True})

    assert interactive_calls(fake_msal) == []
    assert auth.username_for(arm) == PARTNER_USER


@pytest.mark.parametrize(
    ("source", "force_refreshes"),
    [("cache", [False, True]), (IDP, [False])],
    ids=["cached", "from-entra"],
)
@pytest.mark.parametrize("client_class", [ArmClient, GraphClient], ids=["arm", "graph"])
async def test_fresh_login_proves_the_account_the_client_uses(
    auth: AuthContext,
    routes: Routes,
    fake_msal: FakeMsal,
    source: str,
    force_refreshes: list[bool],
    client_class: type[ArmClient | GraphClient],
) -> None:
    """A cached partner token is proved by a new one; one Entra just issued is proof already."""
    routes.partner_here = lambda call: token_result("partner-token", token_source=source)
    client = client_class(auth)

    await client.login(fresh=True)

    assert fake_msal.methods() == ["silent"] * len(force_refreshes)
    assert [call.kwargs["force_refresh"] for call in fake_msal.calls] == force_refreshes
    assert auth.username_for(client) == PARTNER_USER


async def test_a_fresh_login_after_a_consent_fallback_asks_entra_nothing_more(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """The consent screen's token came from Entra: no refresh follows it, which Entra may refuse."""
    routes.partner_here = lambda call: refusal(65001)
    arm = ArmClient(auth)

    await arm.login(fresh=True)

    assert interactive_calls(fake_msal) == [(CUSTOMER_GUID, "consent")]
    assert fake_msal.methods()[-1] == "interactive"
    assert auth.username_for(arm) == CUSTOMER_USER


async def test_a_network_error_is_raised_without_choosing(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """A failure that says nothing about GDAP is raised, and the client has no account yet."""

    def unreachable(call: Call) -> Result:
        """Stand in for a request to Entra that found no network."""
        raise requests.ConnectionError("no route to host")

    routes.partner_here = unreachable
    arm = ArmClient(auth)

    with pytest.raises(NetworkError):
        await arm.login()

    assert CUSTOMER_USER not in accounts_used(fake_msal)
    assert auth.username_for(arm) is None


async def test_both_sign_ins_failing_raise_the_customer_error_with_the_partner_error(
    auth: AuthContext, routes: Routes
) -> None:
    """The customer's error is raised from the client, carrying the partner's."""
    refuse_the_partner(routes)
    routes.sign_in = lambda call: error_result("access_denied")
    arm = ArmClient(auth)

    with pytest.raises(AuthError) as caught:
        await arm.login()

    assert str(caught.value).startswith("partner: ")
    assert "; customer: access_denied" in str(caught.value)
    assert caught.value.partner_error is not None
    assert caught.value.partner_error.error_codes == {50020}
    assert auth.username_for(arm) is None


async def test_the_partner_error_is_logged_before_the_customer_window_of_a_client(
    auth: AuthContext, routes: Routes, caplog: pytest.LogCaptureFixture
) -> None:
    """The INFO line comes before the window the client's fallback opens."""
    caplog.set_level(logging.INFO, logger="azure_auth.auth.fallback")
    refuse_the_partner(routes)
    logged_at_window: list[bool] = []

    def sign_in(call: Call) -> Result:
        """Note whether the line was logged by the time the window opened."""
        logged_at_window.append(CUSTOMER_USER in caplog.text)
        return token_result("customer-token")

    routes.sign_in = sign_in
    await ArmClient(auth).login()

    assert logged_at_window == [True]
    assert len(caplog.records) == 1
    assert "invalid_grant" in caplog.records[0].getMessage()


async def test_login_through_gets_a_new_token_and_chooses_nothing(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """A token through one account, proved by Entra, leaves the client without a choice."""
    routes.partner_here = lambda call: token_result("partner-token")
    arm = ArmClient(auth)
    assert auth._choices is not None
    assert auth._choices.partner is not None

    await arm._login_through(auth._choices.partner)

    assert [call.kwargs["force_refresh"] for call in fake_msal.calls] == [False, True]
    assert auth.username_for(arm) is None


async def test_login_through_with_consent_opens_the_consent_screen_only(
    auth: AuthContext, fake_msal: FakeMsal
) -> None:
    """The consent screen's token came from Entra; nothing more is asked, and nothing chosen."""
    arm = ArmClient(auth)
    assert auth._choices is not None

    await arm._login_through(auth._choices.customer, consent=True)

    assert interactive_calls(fake_msal) == [(CUSTOMER_GUID, "consent")]
    assert fake_msal.methods() == ["interactive"]
    assert auth.username_for(arm) is None


async def test_a_first_token_with_a_forced_refresh_asks_nothing_after_the_consent_screen(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """The consent screen's token is fresh: no refresh follows it, which Entra may refuse."""
    routes.partner_here = lambda call: refusal(65001)
    arm = ArmClient(auth)

    await arm._token(force_refresh=True)

    assert interactive_calls(fake_msal) == [(CUSTOMER_GUID, "consent")]
    assert fake_msal.methods()[-1] == "interactive"
    assert auth.username_for(arm) == CUSTOMER_USER


async def test_without_retry_partner_a_later_client_goes_straight_to_the_customer(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """After the first fallback, a later client opens no partner window and skips the partner."""

    def sign_in(call: Call) -> Result:
        """Leave every partner window unanswered by closing it."""
        return error_result("access_denied")

    routes.sign_in = sign_in
    routes.customer = lambda call: token_result("customer-token")
    home = AuthContext(PARTNER_TENANT, username=PARTNER_USER)
    auth = home.get_tenant_context(CUSTOMER_GUID, username=CUSTOMER_USER, retry_partner=False)
    first = ArmClient(auth)
    await first.login()
    calls = len(fake_msal.calls)

    later = GraphClient(auth)
    await later.login()

    assert interactive_calls(fake_msal) == [(PARTNER_GUID, None)]
    assert accounts_used(fake_msal)[calls:] == [CUSTOMER_USER]
    assert auth.username_for(later) == CUSTOMER_USER
    assert auth.partner_error_for(later) is auth.partner_error_for(first)
    assert auth.partner_error_for(later) is not None


async def test_a_client_of_a_customer_in_another_cloud_never_tries_the_partner(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """In another cloud than the partner's, a client uses the customer sign-in there."""
    routes.customer = lambda call: token_result("customer-token")
    home = AuthContext(PARTNER_TENANT, username=PARTNER_USER)
    auth = home.get_tenant_context(CUSTOMER_GUID, username=CUSTOMER_USER, cloud="USGov")
    arm = ArmClient(auth, client_id="app")

    await arm.login()

    assert accounts_used(fake_msal) == [CUSTOMER_USER]
    assert fake_msal.calls[0].app.authority.startswith(US_GOV.authority_host.rstrip("/"))
    assert auth.username_for(arm) == CUSTOMER_USER
    assert "cloud" in str(auth.partner_error_for(arm))
