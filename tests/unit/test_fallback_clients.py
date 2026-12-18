"""Tests for the account each resource client of a customer context chooses at its first token.

A customer context, from ``get_tenant_context(tenant, username=...)``, tries the partner sign-in
first and falls back to the customer account. Each client makes that choice for itself, at its
first token, and keeps the account for its life.
"""

from __future__ import annotations

import importlib
import logging
from collections.abc import Callable

import httpx2
import pytest
import requests

from azure_auth import AuthContext
from azure_auth.auth.errors import AuthError, ConsentRequired, InteractionRequired
from azure_auth.clients import ArmClient, ExchangeClient, GraphClient
from azure_auth.clients.invoke_command import SYSTEM_MAILBOX
from azure_auth.clouds import US_GOV
from azure_auth.constants import GRAPH_APP_ID
from azure_auth.errors import NetworkError
from tests.fake_http import Recorder, fake_jwt, ok
from tests.fakes import IDP, Call, FakeMsal, Result, error_result, tenant_guid, token_result
from tests.fallback_fakes import (
    CUSTOMER_GUID,
    CUSTOMER_USER,
    PARTNER_USER,
    Routes,
    Script,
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


def without_retry_partner() -> AuthContext:
    """Build a customer context with ``retry_partner=False``.

    Returns:
        The context.
    """
    home = AuthContext(PARTNER_TENANT, username=PARTNER_USER)
    return home.get_tenant_context(CUSTOMER_GUID, username=CUSTOMER_USER, retry_partner=False)


async def test_without_retry_partner_a_later_client_opens_no_consent_screen(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """Only the client refused for missing consent shows it; a later one signs in plainly."""
    routes.partner_here = lambda call: refusal(65001)
    auth = without_retry_partner()
    await ArmClient(auth).login()

    later = GraphClient(auth)
    await later.login()

    assert interactive_calls(fake_msal) == [(CUSTOMER_GUID, "consent"), (CUSTOMER_GUID, None)]
    assert auth.username_for(later) == CUSTOMER_USER
    assert isinstance(auth.partner_error_for(later), ConsentRequired)


async def test_without_retry_partner_a_later_fresh_login_proves_a_cached_token(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """A later client showed no consent screen, so its cached customer token is proved."""
    routes.partner_here = lambda call: refusal(65001)
    auth = without_retry_partner()
    await ArmClient(auth).login()
    routes.customer = lambda call: token_result("customer-token")
    calls = len(fake_msal.calls)

    await GraphClient(auth).login(fresh=True)

    later_calls = fake_msal.calls[calls:]
    assert [call.method for call in later_calls] == ["silent", "silent"]
    assert [call.kwargs["force_refresh"] for call in later_calls] == [False, True]


async def test_without_retry_partner_a_later_client_is_logged_as_not_tried(
    fake_msal: FakeMsal, routes: Routes, caplog: pytest.LogCaptureFixture
) -> None:
    """The first client's line says the partner failed; a later client's that it was not tried."""
    caplog.set_level(logging.INFO, logger="azure_auth.auth.fallback")
    refuse_the_partner(routes)
    auth = without_retry_partner()
    await ArmClient(auth).login()
    await GraphClient(auth).login()

    first, later = (record.getMessage() for record in caplog.records)
    assert f"{auth.tenant} failed (invalid_grant" in first
    assert f"{auth.tenant} was not tried (invalid_grant" in later
    assert "failed" not in later


async def test_without_retry_partner_a_later_client_failing_says_the_partner_was_not_tried(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """After a login option chose the customer, a later client's error says not tried, once."""
    auth = without_retry_partner()
    await ArmClient(auth).login(reauthenticate=True)
    routes.sign_in = lambda call: error_result("access_denied")

    with pytest.raises(AuthError) as caught:
        await GraphClient(auth).login()

    message = str(caught.value)
    assert message.startswith("partner: not tried (An earlier sign-in in this context used ")
    assert "retry_partner is False); customer: access_denied" in message
    assert message.count("not tried") == 1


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


# ---------------------------------------------------------------------- Graph's scope check

GRAPH_DEFAULT = "https://graph.microsoft.com/.default"
GRANT_SCOPE = "DelegatedPermissionGrant.ReadWrite.All"


def holding(*scopes: str) -> Result:
    """Build a ``.default`` token result whose token names ``scopes`` in ``scp``.

    Args:
        scopes: Short scope names.

    Returns:
        The successful MSAL result.
    """
    return token_result(fake_jwt(scp=" ".join(scopes)))


class CustomerGraph:
    """Graph in the customer tenant: the lookups and the PATCH of the grant, and ``/me``.

    Attributes:
        patched: Whether the application's tenant-wide grant has been changed.
        recorder: The transport recorder, for the clients' ``transport``.
    """

    def __init__(self, *, lookup_status: int = 200) -> None:
        """Script the tenant.

        Args:
            lookup_status: Status of the service principal lookups; 403 refuses them.
        """
        self.patched = False
        self._lookup_status = lookup_status
        self.recorder = Recorder(self.handle)

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        """Answer a Graph request the way the tenant would.

        Args:
            request: The request.

        Returns:
            The response.
        """
        path = request.url.path
        if path.endswith("/servicePrincipals"):
            if self._lookup_status != 200:
                denied = {"error": {"code": "Authorization_RequestDenied", "message": "no"}}
                return ok(denied, status=self._lookup_status)
            graphs_own = GRAPH_APP_ID in request.url.params["$filter"]
            return ok({"value": [{"id": "graph-sp" if graphs_own else "app-sp"}]})
        if path.endswith("/oauth2PermissionGrants") and request.method == "GET":
            grant = {
                "id": "grant-1",
                "consentType": "AllPrincipals",
                "resourceId": "graph-sp",
                "scope": "User.Read",
            }
            return ok({"value": [grant]})
        if path.endswith("/oauth2PermissionGrants/grant-1") and request.method == "PATCH":
            self.patched = True
            return ok(status=204)
        if path.endswith("/me"):
            return ok({"id": "me"})
        raise AssertionError(f"unexpected request {request.method} {request.url}")

    @property
    def patches(self) -> list[httpx2.Request]:
        """The PATCH requests sent so far."""
        return [request for request in self.recorder.requests if request.method == "PATCH"]


def partner_graph(tenant: CustomerGraph, *held: str, honours_grant: bool = True) -> Script:
    """Script the partner at the customer tenant for Graph.

    Args:
        tenant: The customer tenant's Graph, which says whether the grant was changed.
        held: The scopes the application's ``.default`` token carries there.
        honours_grant: Whether Entra issues ``User.Read.All`` once the grant was changed.
            Without, it keeps refusing it (AADSTS65001), as just after a grant.

    Returns:
        The script for :attr:`Routes.partner_here`.
    """

    def silent(call: Call) -> Result:
        """Answer ``.default`` with ``held``; ``User.Read.All`` once it is granted."""
        if call.scopes == [GRAPH_DEFAULT]:
            return holding(*held)
        if tenant.patched and honours_grant:
            return token_result("partner-token")
        return refusal(65001)

    return silent


def graph_client(
    tenant: CustomerGraph, auth: AuthContext, *, grant_when_possible: bool = False
) -> GraphClient:
    """Build a Graph client for ``User.Read.All`` on the customer context, without a wait.

    Args:
        tenant: The customer tenant's Graph.
        auth: The customer context.
        grant_when_possible: Whether the client adds missing scopes to the grant.

    Returns:
        The client. After a grant it requests the token once (``wait_for_grant=False``).
    """
    return GraphClient(
        auth,
        scopes=["User.Read.All"],
        transport=tenant.recorder.transport,
        grant_when_possible=grant_when_possible,
        wait_for_grant=False,
    )


async def test_a_scope_the_customer_never_granted_falls_back_to_the_customer_account(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """Graph's own refusal of a missing scope counts as the partner's failure."""
    tenant = CustomerGraph()
    routes.partner_here = partner_graph(tenant, "User.Read")
    graph = graph_client(tenant, auth)

    await graph.get("/me")

    assert auth.username_for(graph) == CUSTOMER_USER
    partner_error = auth.partner_error_for(graph)
    assert isinstance(partner_error, ConsentRequired)
    assert partner_error.missing == ("User.Read.All",)
    # The customer account signs in on the consent screen, as for Entra's own refusal.
    assert interactive_calls(fake_msal) == [(CUSTOMER_GUID, "consent")]
    assert bearer_tokens(tenant.recorder) == ["signed-in"]


async def test_the_grant_is_tried_through_the_partner_first(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """With grant_when_possible, the partner adds the scope, and the client keeps the partner."""
    tenant = CustomerGraph()
    routes.partner_here = partner_graph(tenant, "User.Read", GRANT_SCOPE)
    graph = graph_client(tenant, auth, grant_when_possible=True)

    await graph.get("/me")

    assert len(tenant.patches) == 1
    assert auth.username_for(graph) == PARTNER_USER
    assert CUSTOMER_USER not in accounts_used(fake_msal)
    assert bearer_tokens(tenant.recorder)[-1] == "partner-token"


async def test_a_grant_that_cannot_be_made_falls_back(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """The grant cannot be read through the partner: the customer account signs in."""
    tenant = CustomerGraph(lookup_status=403)
    routes.partner_here = partner_graph(tenant, "User.Read", GRANT_SCOPE)
    graph = graph_client(tenant, auth, grant_when_possible=True)

    await graph.get("/me")

    assert tenant.patches == []
    assert auth.username_for(graph) == CUSTOMER_USER
    partner_error = auth.partner_error_for(graph)
    assert isinstance(partner_error, ConsentRequired)
    assert partner_error.missing == ("User.Read.All",)
    assert interactive_calls(fake_msal) == [(CUSTOMER_GUID, "consent")]


async def test_a_grant_still_taking_effect_is_raised_without_a_fallback(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """The grant was made and no token carries it yet: a later partner request will succeed."""
    tenant = CustomerGraph()
    routes.partner_here = partner_graph(tenant, "User.Read", GRANT_SCOPE, honours_grant=False)
    graph = graph_client(tenant, auth, grant_when_possible=True)

    with pytest.raises(ConsentRequired, match="wait_for_grant=False"):
        await graph.get("/me")

    assert len(tenant.patches) == 1
    assert auth.username_for(graph) is None
    assert CUSTOMER_USER not in accounts_used(fake_msal)
    assert interactive_calls(fake_msal) == []


async def test_a_partner_without_a_sign_in_signs_in_before_the_grant(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """The scope check finds no partner sign-in: the partner signs in at home, then grants."""
    tenant = CustomerGraph()
    signed_in: list[Call] = []

    def sign_in(call: Call) -> Result:
        """Sign the partner in at the partner tenant."""
        signed_in.append(call)
        return token_result("home-token")

    granting = partner_graph(tenant, "User.Read", GRANT_SCOPE)
    routes.sign_in = sign_in
    routes.partner_here = lambda call: granting(call) if signed_in else None
    graph = graph_client(tenant, auth, grant_when_possible=True)

    await graph.get("/me")

    assert interactive_calls(fake_msal) == [(PARTNER_GUID, None)]
    assert len(tenant.patches) == 1
    assert auth.username_for(graph) == PARTNER_USER


async def test_the_grant_requests_choose_no_account(
    auth: AuthContext, routes: Routes, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The requests that read and change the grant go through the partner, choosing nothing."""
    tenant = CustomerGraph()
    routes.partner_here = partner_graph(tenant, "User.Read", GRANT_SCOPE)
    choices = auth._choices
    assert choices is not None
    chosen: list[object] = []
    choose = choices.choose

    def recorded(key: object, context: AuthContext, error: AuthError | None) -> None:
        """Note what is chosen for, and choose."""
        chosen.append(key)
        choose(key, context, error)

    monkeypatch.setattr(choices, "choose", recorded)
    graph = graph_client(tenant, auth, grant_when_possible=True)

    await graph.get("/me")

    assert chosen == [graph]
    # Every request but the last read or changed the grant, with the partner's .default token.
    partner_default = holding("User.Read", GRANT_SCOPE)["access_token"]
    assert set(bearer_tokens(tenant.recorder)[:-1]) == {partner_default}


async def test_granted_scopes_before_any_choice_asks_the_partner_silently(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """The silent check goes to the partner, and fixes no account for the client."""
    routes.partner_here = lambda call: holding("User.Read", "openid")
    graph = GraphClient(auth, scopes=["User.Read.All"])

    assert await graph.granted_scopes() == frozenset({"User.Read"})

    assert fake_msal.methods() == ["silent"]
    assert fake_msal.calls[0].kwargs["force_refresh"] is True
    assert accounts_used(fake_msal) == [PARTNER_USER]
    assert auth.username_for(graph) is None


@pytest.mark.parametrize(
    "answer",
    [lambda call: None, lambda call: refusal(50020)],
    ids=["no-sign-in", "refused"],
)
async def test_granted_scopes_raises_the_partners_refusal_without_a_fallback(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal, answer: Script
) -> None:
    """A silent check signs nobody in: neither the partner at home nor the customer account."""
    routes.partner_here = answer
    routes.partner_home = lambda call: token_result("home-token")
    graph = GraphClient(auth, scopes=["User.Read.All"])

    with pytest.raises(AuthError):
        await graph.granted_scopes()

    assert interactive_calls(fake_msal) == []
    assert CUSTOMER_USER not in accounts_used(fake_msal)
    assert auth.username_for(graph) is None


# ---------------------------------------------------------------------- login_all()

ARM_SCOPE = "https://management.azure.com/.default"


def fresh_logins(fake_msal: FakeMsal) -> list[bool]:
    """List the ``force_refresh`` of each silent request, as a fresh login makes them.

    Args:
        fake_msal: The fake ``msal`` module.

    Returns:
        ``force_refresh`` of each silent request, in order.
    """
    return [call.kwargs["force_refresh"] for call in fake_msal.calls if call.method == "silent"]


async def test_login_all_keeps_every_client_on_the_partner_when_all_succeed(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """Each client gets a new token through the partner; then every client uses the partner."""
    routes.partner_here = lambda call: token_result("partner-token")
    graph, exchange, other_client = GraphClient(auth), ExchangeClient(auth), ArmClient(auth)

    await auth.aio.login_all(graph, exchange)

    # A cached token, then a new one from Entra, for each client: login(fresh=True).
    assert fresh_logins(fake_msal) == [False, True, False, True]
    assert accounts_used(fake_msal) == [PARTNER_USER] * 4
    assert {auth.username_for(c) for c in (graph, exchange, other_client)} == {PARTNER_USER}
    assert auth.partner_error_for(graph) is None
    assert interactive_calls(fake_msal) == []


async def test_one_refusal_moves_every_client_to_the_customer_account(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """Graph works through the partner and Exchange does not: both sign in as the customer."""
    routes.partner_here = lambda call: (
        token_result("partner-token") if for_graph(call) else refusal(50020)
    )
    routes.partner_home = lambda call: token_result("home-token")
    routes.customer = lambda call: token_result("customer-token")
    graph, exchange, other_client = GraphClient(auth), ExchangeClient(auth), ArmClient(auth)

    await auth.aio.login_all(graph, exchange)

    assert {auth.username_for(c) for c in (graph, exchange, other_client)} == {CUSTOMER_USER}
    partner_error = auth.partner_error_for(exchange)
    assert partner_error is not None
    assert partner_error.error_codes == {50020}
    assert auth.partner_error_for(graph) is auth.partner_error_for(exchange)
    assert auth.partner_error_for(other_client) is partner_error
    # The customer pass gets each client a new token too.
    assert accounts_used(fake_msal)[-4:] == [CUSTOMER_USER] * 4
    assert fresh_logins(fake_msal)[-4:] == [False, True, False, True]


async def test_login_all_shows_the_consent_screen_to_the_client_that_lacked_consent(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """The client whose partner failure was missing consent gets the consent screen; no other."""
    routes.partner_here = lambda call: (
        token_result("partner-token") if for_graph(call) else refusal(65001)
    )
    routes.customer = lambda call: token_result("customer-token")
    graph, arm = GraphClient(auth), ArmClient(auth)

    await auth.aio.login_all(graph, arm)

    assert interactive_calls(fake_msal) == [(CUSTOMER_GUID, "consent")]
    (window,) = [call for call in fake_msal.calls if call.kwargs.get("prompt") == "consent"]
    assert window.scopes == [ARM_SCOPE]
    assert isinstance(auth.partner_error_for(graph), ConsentRequired)
    assert auth.username_for(graph) == auth.username_for(arm) == CUSTOMER_USER


async def test_after_login_all_requests_on_the_context_use_the_same_account(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """A request on the context itself, for a client id no client has, uses the account too."""
    refuse_the_partner(routes)
    routes.customer = lambda call: token_result("customer-token")
    await auth.aio.login_all(ArmClient(auth))
    calls = len(fake_msal.calls)

    token = await auth.aio.acquire_token([ARM_SCOPE], client_id="app")

    assert token.token == "customer-token"
    assert accounts_used(fake_msal)[calls:] == [CUSTOMER_USER]
    assert auth.username_for("app") == CUSTOMER_USER


async def test_a_refusal_after_login_all_is_raised_and_does_not_switch_accounts(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """Every client uses the partner; a later refusal is raised, not answered by the customer."""
    routes.partner_here = lambda call: token_result("partner-token")
    routes.partner_home = lambda call: token_result("home-token")
    await auth.aio.login_all(ArmClient(auth))
    refuse_the_partner(routes)

    with pytest.raises(AuthError):
        await GraphClient(auth, transport=answered().transport).get("/organization")

    assert CUSTOMER_USER not in accounts_used(fake_msal)


async def test_login_all_after_a_choice_is_refused(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """An account chosen for one client could otherwise be switched under it."""
    routes.partner_here = lambda call: token_result("partner-token")
    arm = ArmClient(auth)
    await arm.login()
    calls = len(fake_msal.calls)

    with pytest.raises(ValueError, match="already"):
        await auth.aio.login_all(GraphClient(auth))

    assert len(fake_msal.calls) == calls
    assert auth.username_for(arm) == PARTNER_USER


async def test_login_all_with_a_client_of_another_context_is_refused(
    auth: AuthContext, fake_msal: FakeMsal
) -> None:
    """Every client passed in must use the context the call is made on."""
    other = auth.home.get_tenant_context(CUSTOMER_GUID, username="other@fabrikam.com")

    with pytest.raises(ValueError, match="another context"):
        await auth.aio.login_all(ArmClient(auth), GraphClient(other))

    assert fake_msal.calls == []


async def test_login_all_with_a_client_of_the_other_kind_is_refused(
    auth: AuthContext, fake_msal: FakeMsal
) -> None:
    """The blocking call takes blocking clients, and the async call async ones."""
    kinds = [
        importlib.import_module(package).ArmClient
        for package in ("azure_auth.clients", "azure_auth._sync")
    ]
    other_kind = next(kind for kind in kinds if kind is not ArmClient)

    with pytest.raises(TypeError, match="login_all"):
        await auth.aio.login_all(ArmClient(auth), other_kind(auth))

    assert fake_msal.calls == []


async def test_a_failure_partway_leaves_no_account_chosen(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """Graph's customer sign-in succeeds and Exchange's fails: nothing is chosen; try again."""
    refuse_the_partner(routes)
    routes.customer = lambda call: token_result("customer-token") if for_graph(call) else None
    routes.sign_in = lambda call: error_result("access_denied")
    graph, exchange = GraphClient(auth), ExchangeClient(auth)

    with pytest.raises(AuthError) as caught:
        await auth.aio.login_all(graph, exchange)

    assert caught.value.partner_error is not None
    assert caught.value.partner_error.error_codes == {50020}
    assert "; customer: access_denied" in str(caught.value)
    assert auth.username_for(graph) is None
    assert auth.username_for(exchange) is None

    routes.sign_in = lambda call: token_result("signed-in")
    await auth.aio.login_all(graph, exchange)

    assert auth.username_for(graph) == auth.username_for(exchange) == CUSTOMER_USER


async def test_login_all_raises_a_network_error_without_a_fallback(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """A failure that says nothing about GDAP is raised, and no account is chosen."""

    def unreachable(call: Call) -> Result:
        """Stand in for a request to Entra that found no network."""
        raise requests.ConnectionError("no route to host")

    routes.partner_here = unreachable
    arm = ArmClient(auth)

    with pytest.raises(NetworkError):
        await auth.aio.login_all(arm)

    assert CUSTOMER_USER not in accounts_used(fake_msal)
    assert auth.username_for(arm) is None


async def test_login_all_raises_a_grant_still_taking_effect(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """The partner added the scope and no token carries it yet: no fallback, nothing chosen."""
    tenant = CustomerGraph()
    routes.partner_here = partner_graph(tenant, "User.Read", GRANT_SCOPE, honours_grant=False)
    graph = graph_client(tenant, auth, grant_when_possible=True)

    with pytest.raises(ConsentRequired, match="wait_for_grant=False"):
        await auth.aio.login_all(graph)

    assert len(tenant.patches) == 1
    assert CUSTOMER_USER not in accounts_used(fake_msal)
    assert auth.username_for(graph) is None


async def test_login_all_in_another_cloud_signs_every_client_in_as_the_customer(
    fake_msal: FakeMsal, routes: Routes
) -> None:
    """The partner sign-in works only in its own cloud: the customer account signs in there."""
    routes.customer = lambda call: token_result("customer-token")
    home = AuthContext(PARTNER_TENANT, username=PARTNER_USER)
    auth = home.get_tenant_context(CUSTOMER_GUID, username=CUSTOMER_USER, cloud="USGov")
    arm = ArmClient(auth, client_id="app")
    with pytest.raises(AuthError, match="cloud"):  # a silent call never falls back
        await auth.aio.login_all(arm, silent=True)
    assert fake_msal.calls == []

    await auth.aio.login_all(arm)

    assert set(accounts_used(fake_msal)) == {CUSTOMER_USER}
    assert auth.username_for(arm) == CUSTOMER_USER
    assert "cloud" in str(auth.partner_error_for(arm))


@pytest.mark.parametrize(
    "answer",
    [lambda call: None, lambda call: refusal(50020)],
    ids=["no-sign-in", "refused"],
)
async def test_silent_login_all_opens_no_window_and_never_falls_back(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal, answer: Script
) -> None:
    """Without a usable partner sign-in, the partner's error is raised: nobody signs in."""
    routes.partner_here = answer
    routes.partner_home = lambda call: token_result("home-token")
    routes.customer = lambda call: token_result("customer-token")
    arm = ArmClient(auth)

    with pytest.raises(InteractionRequired):
        await auth.aio.login_all(arm, silent=True)

    assert interactive_calls(fake_msal) == []
    assert CUSTOMER_USER not in accounts_used(fake_msal)
    assert auth.username_for(arm) is None


async def test_silent_login_all_keeps_every_client_on_the_partner_when_all_succeed(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """A partner sign-in that works without a window serves every client, as without silent."""
    routes.partner_here = lambda call: token_result("partner-token")
    graph, arm = GraphClient(auth), ArmClient(auth)

    await auth.aio.login_all(graph, arm, silent=True)

    assert fresh_logins(fake_msal) == [False, True, False, True]
    assert auth.username_for(graph) == auth.username_for(arm) == PARTNER_USER


@pytest.mark.parametrize(
    ("home", "sentence"),
    [
        (lambda call: token_result("home-token"), "still works; the customer tenant refused it."),
        (lambda call: refusal(50173), "no longer works: "),
    ],
    ids=["still-works", "no-longer-works"],
)
@pytest.mark.parametrize(
    "make_client",
    [ArmClient, GraphClient, lambda auth: GraphClient(auth, scopes=["User.Read.All"])],
    ids=["arm", "graph", "graph-scopes"],
)
async def test_silent_login_all_says_whether_the_saved_sign_in_still_works(
    auth: AuthContext,
    routes: Routes,
    fake_msal: FakeMsal,
    home: Script,
    sentence: str,
    make_client: Callable[[AuthContext], ArmClient | GraphClient],
) -> None:
    """The silent request to the partner tenant is made, and its answer is in the message.

    A Graph client that names scopes is refused at its scope check, which says it too.
    """
    routes.partner_here = lambda call: refusal(50173)
    routes.partner_home = home

    with pytest.raises(InteractionRequired) as caught:
        await auth.aio.login_all(make_client(auth), silent=True)

    assert sentence in str(caught.value)
    assert interactive_calls(fake_msal) == []
    assert CUSTOMER_USER not in accounts_used(fake_msal)


async def test_granted_scopes_after_the_partner_was_chosen_says_whether_the_sign_in_works(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """A client on the partner is refused silently: the message says why, and nobody signs in."""
    routes.partner_here = lambda call: holding("User.Read.All")
    graph = GraphClient(auth, scopes=["User.Read.All"])
    await graph.login()
    assert auth.username_for(graph) == PARTNER_USER
    routes.partner_here = lambda call: refusal(50173)
    routes.partner_home = lambda call: token_result("home-token")

    with pytest.raises(InteractionRequired, match="still works; the customer tenant refused it"):
        await graph.granted_scopes()

    assert interactive_calls(fake_msal) == []
    assert CUSTOMER_USER not in accounts_used(fake_msal)
    assert auth.username_for(graph) == PARTNER_USER


async def test_silent_login_all_then_login_all_falls_back(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """The caller calls again without silent where windows may open: the partner is tried again."""
    refuse_the_partner(routes)
    routes.customer = lambda call: token_result("customer-token")
    arm = ArmClient(auth)
    with pytest.raises(InteractionRequired):
        await auth.aio.login_all(arm, silent=True)
    calls = len(fake_msal.calls)

    await auth.aio.login_all(arm)

    assert accounts_used(fake_msal)[calls] == PARTNER_USER
    assert auth.username_for(arm) == CUSTOMER_USER
    partner_error = auth.partner_error_for(arm)
    assert partner_error is not None
    assert partner_error.error_codes == {50020}


@pytest.mark.parametrize("silent", [False, True], ids=["default", "silent"])
async def test_login_all_without_username_gets_fresh_tokens(
    routes: Routes, fake_msal: FakeMsal, silent: bool
) -> None:
    """On a plain GDAP context, each client signs in as ``login(fresh=True)`` does."""
    routes.partner_here = lambda call: token_result("partner-token")
    auth = AuthContext(PARTNER_TENANT, username=PARTNER_USER).get_tenant_context(CUSTOMER_GUID)
    arm, graph = ArmClient(auth), GraphClient(auth)

    await auth.aio.login_all(arm, graph, silent=silent)

    assert fresh_logins(fake_msal) == [False, True, False, True]
    assert interactive_calls(fake_msal) == []
    assert auth.username_for(arm) == PARTNER_USER


async def test_silent_login_all_on_a_context_that_may_prompt_is_refused(
    fake_msal: FakeMsal,
) -> None:
    """A context that opens windows itself cannot promise a call without one."""
    auth = AuthContext(PARTNER_TENANT, username=PARTNER_USER)

    with pytest.raises(ValueError, match="silent"):
        await auth.aio.login_all(ArmClient(auth), silent=True)

    assert fake_msal.calls == []


async def test_login_all_without_clients_is_refused(auth: AuthContext, fake_msal: FakeMsal) -> None:
    """An empty call would fix the partner for every client without asking Entra anything."""
    with pytest.raises(ValueError, match="at least one client"):
        await auth.aio.login_all()

    assert fake_msal.calls == []
    assert auth.username_for("app") is None


async def test_a_choice_made_while_login_all_runs_is_not_overridden(
    auth: AuthContext, routes: Routes
) -> None:
    """A request on the context chooses during the partner pass: the call raises, unchanged."""
    raced: list[bool] = []

    def partner_here(call: Call) -> Result:
        """Make a request on the context itself during the first partner request, then answer."""
        if not raced:
            raced.append(True)
            auth.acquire_token([ARM_SCOPE], client_id="other-app")
        return token_result("partner-token")

    routes.partner_here = partner_here
    arm = ArmClient(auth)

    with pytest.raises(ValueError, match="already"):
        await auth.aio.login_all(arm)

    assert auth.username_for("other-app") == PARTNER_USER
    assert auth.username_for(arm) is None


async def test_the_partner_pass_stops_at_the_first_refusal(
    auth: AuthContext, routes: Routes, fake_msal: FakeMsal
) -> None:
    """ARM is refused before Exchange's turn: Exchange gets no partner request at all."""
    graph, arm, exchange = GraphClient(auth), ArmClient(auth), ExchangeClient(auth)
    routes.partner_here = lambda call: (
        refusal(50020) if call.scopes[0].startswith(arm.resource) else token_result("partner")
    )
    routes.partner_home = lambda call: token_result("home-token")
    routes.customer = lambda call: token_result("customer-token")

    await auth.aio.login_all(graph, arm, exchange)

    partner_resources = {
        call.scopes[0].rpartition("/")[0]
        for call in fake_msal.calls
        if call.kwargs.get("account", {}).get("username") == PARTNER_USER
    }
    assert exchange.resource not in partner_resources
    assert {graph.resource, arm.resource} <= partner_resources
    assert auth.username_for(exchange) == CUSTOMER_USER


async def test_login_all_logs_the_partner_error_before_the_consent_screen(
    auth: AuthContext, routes: Routes, caplog: pytest.LogCaptureFixture
) -> None:
    """The INFO line comes before the customer window that the missing consent opens."""
    caplog.set_level(logging.INFO, logger="azure_auth.auth.fallback")
    routes.partner_here = lambda call: refusal(65001)
    routes.customer = lambda call: token_result("customer-token")
    logged_at_window: list[bool] = []

    def sign_in(call: Call) -> Result:
        """Note whether the line was logged by the time the window opened."""
        logged_at_window.append(CUSTOMER_USER in caplog.text)
        return token_result("customer-token")

    routes.sign_in = sign_in
    await auth.aio.login_all(ArmClient(auth))

    assert logged_at_window == [True]
    assert len(caplog.records) == 1
    assert "AADSTS65001" in caplog.records[0].getMessage()
