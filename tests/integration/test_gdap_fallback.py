"""A GDAP context with a customer account, through the real Graph and Exchange clients.

``get_tenant_context(tenant, username=...)`` gives each client the partner account or the
customer account, at its first token or for all of them at once with ``login_all()``. These
tests run the real clients, asynchronous and blocking, on one such context, over a mock
``httpx2`` transport and a fake ``msal``. The fake's applications write every token they hand
out into the token cache they were given, as MSAL does, so the tests can see where each token
went. The customer tenant refuses the partner for one of the two clients.
"""

from __future__ import annotations

import base64
import json
from typing import Any

import httpx2
import pytest
from msal import TokenCache

from azure_auth import AuthContext, ExchangeClient, GraphClient, Tenant
from azure_auth.clients import ResourceClient
from azure_auth.clients.invoke_command import SYSTEM_MAILBOX
from azure_auth.clouds import COMMERCIAL
from azure_auth.sync import ExchangeClient as BlockingExchangeClient
from azure_auth.sync import GraphClient as BlockingGraphClient
from azure_auth.sync import ResourceClient as BlockingResourceClient
from tests.fake_http import Recorder, ok
from tests.fakes import Call, FakeApp, FakeMsal, Result, token_result
from tests.fallback_fakes import (
    CUSTOMER_GUID,
    CUSTOMER_USER,
    PARTNER_USER,
    Routes,
    install,
    interactive_calls,
    refusal,
)

pytestmark = [pytest.mark.integration, pytest.mark.functional]

PARTNER_GUID = "11111111-2222-3333-4444-555555555555"
GRAPH_HOST = "graph.microsoft.com"
EXCHANGE_HOST = "outlook.office365.com"

# The object id and home tenant each account's tokens are issued to, as Entra's client_info
# names them; MSAL keys the cache by them.
HOMES = {
    PARTNER_USER.lower(): ("partner-object-id", PARTNER_GUID),
    CUSTOMER_USER.lower(): ("customer-object-id", CUSTOMER_GUID),
}


def home_account_id(username: str) -> str:
    """Return the cache's account key for one of the two accounts.

    Args:
        username: The partner account or the customer account.

    Returns:
        ``<object id>.<home tenant>``, as MSAL builds it from ``client_info``.
    """
    object_id, tenant = HOMES[username.lower()]
    return f"{object_id}.{tenant}"


class CachingApp(FakeApp):
    """A fake MSAL application that keeps every token it hands out in its token cache."""

    def acquire_token_silent_with_error(
        self, scopes: list[str], account: dict[str, Any], **kwargs: Any
    ) -> Result | None:
        """Answer as scripted, and keep the token for the account asked about.

        Args:
            scopes: The scopes requested.
            account: The account the request is for.
            **kwargs: The request's other arguments.

        Returns:
            The scripted result.
        """
        result = super().acquire_token_silent_with_error(scopes, account, **kwargs)
        self._keep(scopes, str(account["username"]), result)
        return result

    def acquire_token_interactive(self, scopes: list[str], **kwargs: Any) -> Result:
        """Answer as scripted, and keep the token for the account that signed in.

        Args:
            scopes: The scopes requested.
            **kwargs: The sign-in's other arguments; ``login_hint`` names the account.

        Returns:
            The scripted result.
        """
        result = super().acquire_token_interactive(scopes, **kwargs)
        self._keep(scopes, str(kwargs["login_hint"]), result)
        return result

    def _keep(self, scopes: list[str], username: str, result: Result | None) -> None:
        """Write a successful result into the token cache, as MSAL does.

        Args:
            scopes: The scopes requested.
            username: The account the token is for.
            result: The result handed out.
        """
        if not result or "access_token" not in result:
            return
        object_id, tenant = HOMES[username.lower()]
        client_info = json.dumps({"uid": object_id, "utid": tenant}).encode()
        cache = self.token_cache
        assert isinstance(cache, TokenCache)
        cache.add(
            {
                "client_id": self.client_id,
                "scope": scopes,
                "token_endpoint": f"{self.authority}/oauth2/v2.0/token",
                "response": {
                    **result,
                    "client_info": base64.urlsafe_b64encode(client_info).decode(),
                },
                "skip_account_creation": True,
                "data": {},
            }
        )


class CachingMsal(FakeMsal):
    """The fake ``msal`` module, building :class:`CachingApp` applications."""

    def _new_app(self, kind: str, client_id: str, kwargs: dict[str, Any]) -> FakeApp:
        """Build a caching application.

        Args:
            kind: ``public`` or ``confidential``.
            client_id: The application's client id.
            kwargs: What the application was constructed with.

        Returns:
            The application.
        """
        app = CachingApp(self, kind, client_id, kwargs)
        self.apps.append(app)
        return app


def resource_of(call: Call) -> str:
    """Name the resource a token request is for.

    Args:
        call: The request.

    Returns:
        ``graph`` or ``exchange``.
    """
    return "graph" if GRAPH_HOST in call.scopes[0] else "exchange"


@pytest.fixture
def fake_msal(monkeypatch: pytest.MonkeyPatch) -> CachingMsal:
    """Replace the ``msal`` module the contexts use with one that writes the token cache.

    Args:
        monkeypatch: Pytest's monkeypatch fixture.

    Returns:
        The fake.
    """
    fake = CachingMsal()
    monkeypatch.setattr("azure_auth.auth.context.msal", fake)
    return fake


def refusing(fake_msal: CachingMsal, refused: str) -> None:
    """Script the customer tenant to refuse the partner for one resource only.

    The partner's own tenant still issues tokens, so the refusal is the customer tenant's.
    The customer account has no sign-in until its window opens for a client id.

    Args:
        fake_msal: The fake ``msal`` module.
        refused: The resource the partner is refused for: ``graph`` or ``exchange``.
    """
    signed_in: set[str] = set()

    def partner_here(call: Call) -> Result:
        """The partner at the customer tenant (GDAP)."""
        if resource_of(call) == refused:
            return refusal(50020)
        return token_result(f"partner-{resource_of(call)}-token")

    def customer(call: Call) -> Result | None:
        """The customer account: a token once it has signed in for the client id."""
        if call.app.client_id not in signed_in:
            return None
        return token_result(f"customer-{resource_of(call)}-token")

    def sign_in(call: Call) -> Result:
        """Only the customer account opens a window."""
        assert call.kwargs["login_hint"] == CUSTOMER_USER
        signed_in.add(call.app.client_id)
        return token_result(f"customer-{resource_of(call)}-token")

    install(
        fake_msal,
        Routes(
            partner_here=partner_here,
            partner_home=lambda call: token_result("partner-home-token"),
            customer=customer,
            sign_in=sign_in,
        ),
    )


@pytest.fixture
def partner(fake_msal: CachingMsal) -> AuthContext:
    """The partner's context, in its own tenant; its GUID and cloud need no lookup.

    Args:
        fake_msal: The fake ``msal`` module, installed first.

    Returns:
        The context.
    """
    return AuthContext(Tenant(PARTNER_GUID, COMMERCIAL), username=PARTNER_USER)


@pytest.fixture
def recorder() -> Recorder:
    """A transport recorder that answers every Graph and Exchange request with an empty list.

    Returns:
        The recorder.
    """
    return Recorder(lambda request: ok({"value": []}))


def sent(recorder: Recorder, host: str) -> list[httpx2.Request]:
    """List the requests sent to one host.

    Args:
        recorder: The transport recorder.
        host: The host.

    Returns:
        The requests, in order.
    """
    return [request for request in recorder.requests if request.url.host == host]


def bearer(request: httpx2.Request) -> str:
    """Return the token a request carried.

    Args:
        request: The request.

    Returns:
        The ``Authorization`` header without ``Bearer``.
    """
    return request.headers["Authorization"].removeprefix("Bearer ")


def cached_tokens(partner: AuthContext) -> set[tuple[str, str, str]]:
    """List the access tokens in the partner context's token cache.

    Args:
        partner: The partner's context, whose cache every context made from it shares.

    Returns:
        The account key, the tenant and the token of each cached access token.
    """
    cache = partner._given.cache
    return {
        (entry["home_account_id"], entry["realm"], entry["secret"])
        for entry in cache.search(TokenCache.CredentialType.ACCESS_TOKEN)
    }


def assert_one_shared_cache(fake_msal: CachingMsal, partner: AuthContext) -> None:
    """Check that every MSAL application, of either account, was given the partner's cache.

    Args:
        fake_msal: The fake ``msal`` module.
        partner: The partner's context.
    """
    assert fake_msal.apps
    assert all(app.token_cache is partner._given.cache for app in fake_msal.apps)


def expected_use(refused: str) -> dict[str, tuple[str, str]]:
    """Say which account and which token each client ends up with, per client.

    Args:
        refused: The resource the customer tenant refuses the partner for.

    Returns:
        For ``graph`` and ``exchange``: the username its tokens are issued to, and the token
        its requests carry.
    """
    return {
        resource: (
            (CUSTOMER_USER, f"customer-{resource}-token")
            if resource == refused
            else (PARTNER_USER, f"partner-{resource}-token")
        )
        for resource in ("graph", "exchange")
    }


def expected_anchor(refused: str) -> str:
    """Return the Exchange routing header for the account the Exchange client uses.

    Args:
        refused: The resource the customer tenant refuses the partner for.

    Returns:
        The customer account itself, or under GDAP the customer tenant's system mailbox.
    """
    if refused == "exchange":
        return f"UPN:{CUSTOMER_USER}"
    return f"APP:{SYSTEM_MAILBOX}@{CUSTOMER_GUID}"


def check_each_client(
    customer: AuthContext,
    clients: dict[str, ResourceClient | BlockingResourceClient],
    recorder: Recorder,
    refused: str,
) -> None:
    """Check the account, the token and the routing header of each client.

    Args:
        customer: The context with the customer account.
        clients: The Graph and Exchange clients, by resource.
        recorder: The transport recorder both clients sent through.
        refused: The resource the customer tenant refuses the partner for.
    """
    use = expected_use(refused)
    for resource, client in clients.items():
        assert customer.username_for(client) == use[resource][0]
        error = customer.partner_error_for(client)
        if resource == refused:
            assert error is not None
            assert error.error_codes == {50020}
        else:
            assert error is None
    graph_requests = sent(recorder, GRAPH_HOST)
    exchange_requests = sent(recorder, EXCHANGE_HOST)
    assert [bearer(request) for request in graph_requests] == [use["graph"][1]]
    assert [bearer(request) for request in exchange_requests] == [use["exchange"][1]]
    assert exchange_requests[0].headers["X-AnchorMailbox"] == expected_anchor(refused)
    assert f"/adminapi/beta/{CUSTOMER_GUID}/InvokeCommand" in str(exchange_requests[0].url)


def check_cache(fake_msal: CachingMsal, partner: AuthContext, refused: str) -> None:
    """Check that the partner's token and the customer's are in the one shared cache.

    Args:
        fake_msal: The fake ``msal`` module.
        partner: The partner's context.
        refused: The resource the customer tenant refuses the partner for.
    """
    assert_one_shared_cache(fake_msal, partner)
    accepted = "exchange" if refused == "graph" else "graph"
    assert {
        (home_account_id(PARTNER_USER), CUSTOMER_GUID, f"partner-{accepted}-token"),
        (home_account_id(CUSTOMER_USER), CUSTOMER_GUID, f"customer-{refused}-token"),
    } <= cached_tokens(partner)


each_refusal = pytest.mark.parametrize("refused", ["graph", "exchange"])


@pytest.mark.anyio
@each_refusal
async def test_each_async_client_keeps_the_account_that_gave_its_first_token(
    fake_msal: CachingMsal, partner: AuthContext, recorder: Recorder, refused: str
) -> None:
    """One client falls back to the customer account, the other stays on the partner's."""
    refusing(fake_msal, refused)
    customer = partner.get_tenant_context(CUSTOMER_GUID, username=CUSTOMER_USER)

    async with (
        GraphClient(customer, transport=recorder.transport) as graph,
        ExchangeClient(customer, transport=recorder.transport) as exchange,
    ):
        await graph.get("/organization")
        await exchange.run("Get-OrganizationConfig")

    check_each_client(customer, {"graph": graph, "exchange": exchange}, recorder, refused)
    assert interactive_calls(fake_msal) == [(CUSTOMER_GUID, None)]
    check_cache(fake_msal, partner, refused)


@each_refusal
def test_each_blocking_client_keeps_the_account_that_gave_its_first_token(
    fake_msal: CachingMsal, partner: AuthContext, recorder: Recorder, refused: str
) -> None:
    """The generated blocking clients choose their accounts as the asynchronous ones do."""
    refusing(fake_msal, refused)
    customer = partner.get_tenant_context(CUSTOMER_GUID, username=CUSTOMER_USER)

    with (
        BlockingGraphClient(customer, transport=recorder.transport) as graph,
        BlockingExchangeClient(customer, transport=recorder.transport) as exchange,
    ):
        graph.get("/organization")
        exchange.run("Get-OrganizationConfig")

    check_each_client(customer, {"graph": graph, "exchange": exchange}, recorder, refused)
    assert interactive_calls(fake_msal) == [(CUSTOMER_GUID, None)]
    check_cache(fake_msal, partner, refused)


def check_all_on_the_customer(
    customer: AuthContext,
    clients: dict[str, ResourceClient | BlockingResourceClient],
    recorder: Recorder,
) -> None:
    """Check that ``login_all()`` moved both clients to the customer account together.

    Args:
        customer: The context with the customer account.
        clients: The Graph and Exchange clients, by resource.
        recorder: The transport recorder both clients sent through.
    """
    for client in clients.values():
        assert customer.username_for(client) == CUSTOMER_USER
        error = customer.partner_error_for(client)
        assert error is not None
        assert error.error_codes == {50020}  # Exchange's refusal, for both
    graph_requests = sent(recorder, GRAPH_HOST)
    exchange_requests = sent(recorder, EXCHANGE_HOST)
    assert [bearer(request) for request in graph_requests] == ["customer-graph-token"]
    assert [bearer(request) for request in exchange_requests] == ["customer-exchange-token"]
    assert exchange_requests[0].headers["X-AnchorMailbox"] == f"UPN:{CUSTOMER_USER}"


@pytest.mark.anyio
async def test_login_all_moves_every_async_client_to_the_customer_account(
    fake_msal: CachingMsal, partner: AuthContext, recorder: Recorder
) -> None:
    """Graph works through the partner, Exchange does not: both sign in as the customer."""
    refusing(fake_msal, "exchange")
    customer = partner.get_tenant_context(CUSTOMER_GUID, username=CUSTOMER_USER)

    async with (
        GraphClient(customer, transport=recorder.transport) as graph,
        ExchangeClient(customer, transport=recorder.transport) as exchange,
    ):
        await customer.aio.login_all(graph, exchange)
        await graph.get("/organization")
        await exchange.run("Get-OrganizationConfig")

    check_all_on_the_customer(customer, {"graph": graph, "exchange": exchange}, recorder)
    assert interactive_calls(fake_msal) == [(CUSTOMER_GUID, None), (CUSTOMER_GUID, None)]
    assert_one_shared_cache(fake_msal, partner)
    # The partner's Graph token from the partner pass stays in the cache beside the customer's.
    assert {
        (home_account_id(PARTNER_USER), CUSTOMER_GUID, "partner-graph-token"),
        (home_account_id(CUSTOMER_USER), CUSTOMER_GUID, "customer-graph-token"),
        (home_account_id(CUSTOMER_USER), CUSTOMER_GUID, "customer-exchange-token"),
    } <= cached_tokens(partner)


def test_login_all_moves_every_blocking_client_to_the_customer_account(
    fake_msal: CachingMsal, partner: AuthContext, recorder: Recorder
) -> None:
    """The blocking ``login_all()`` moves the generated clients together, as the async one does."""
    refusing(fake_msal, "exchange")
    customer = partner.get_tenant_context(CUSTOMER_GUID, username=CUSTOMER_USER)

    with (
        BlockingGraphClient(customer, transport=recorder.transport) as graph,
        BlockingExchangeClient(customer, transport=recorder.transport) as exchange,
    ):
        customer.login_all(graph, exchange)
        graph.get("/organization")
        exchange.run("Get-OrganizationConfig")

    check_all_on_the_customer(customer, {"graph": graph, "exchange": exchange}, recorder)
    assert interactive_calls(fake_msal) == [(CUSTOMER_GUID, None), (CUSTOMER_GUID, None)]
    assert_one_shared_cache(fake_msal, partner)
