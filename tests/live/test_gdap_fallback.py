"""A GDAP context with a customer account, in a customer tenant that GDAP cannot reach.

``get_tenant_context(tenant, username=...)`` tries the partner's sign-in first. In the
tenant named by ``AZURE_AUTH_TEST_GDAP_FALLBACK_TENANT``, Entra refuses it, and the account
named by ``AZURE_AUTH_TEST_GDAP_FALLBACK_USERNAME`` signs in through the browser instead. Its
tokens go to the shared disk cache, so a later run may find them there and open no window.

Every test here only reads: Graph reads the organization record, and the Exchange client
sends every request through :class:`~tests.live.support.ReadOnlyCmdlets`. The partner signs in
at home first, through :func:`~tests.live.support.ensure_sign_in`, so the only window a test
itself can open is the customer account's.
"""

from __future__ import annotations

import pytest

from azure_auth import AuthContext, AuthError, ExchangeClient, GraphClient, Tenant
from tests.live.support import (
    GDAP_FALLBACK_TENANT,
    GDAP_FALLBACK_USERNAME,
    ReadOnlyCmdlets,
    ensure_sign_in,
    needs_exchange_sign_in,
    needs_gdap_fallback,
    needs_graph,
    needs_user,
    sign_in_step,
    walkthrough_if_waiting,
)

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.live,
    pytest.mark.interactive,
    pytest.mark.anyio,
    needs_user,
    needs_graph,
    needs_gdap_fallback,
]

ORGANIZATION_ID = {"$select": "id"}


def customer_context(user_auth: AuthContext) -> AuthContext:
    """Return the context for the fallback tenant, with the customer account to fall back to.

    Args:
        user_auth: The partner's context, in its home tenant.

    Returns:
        The customer context.
    """
    return user_auth.get_tenant_context(GDAP_FALLBACK_TENANT, username=GDAP_FALLBACK_USERNAME)


async def test_a_graph_client_falls_back_to_the_customer_account(user_auth: AuthContext) -> None:
    """Entra refuses the partner in the customer tenant; the customer account reads Graph.

    The client asks for nothing it is not granted, so no consent screen is expected. Which
    account the client uses, and why, is read back from the context: the fallback itself
    raises nothing.
    """
    async with GraphClient(user_auth) as home:
        ensure_sign_in(home)
    customer = customer_context(user_auth)

    async with GraphClient(customer) as graph:
        with walkthrough_if_waiting(sign_in_step("browser", GDAP_FALLBACK_USERNAME)):
            organization = await graph.get_all("/organization", params=ORGANIZATION_ID)
    user_auth.flush_cache()

    partner_error = customer.partner_error_for(graph)
    print(f"GDAP fallback {GDAP_FALLBACK_TENANT}: the partner was refused: {partner_error}")
    assert customer.username_for(graph) == GDAP_FALLBACK_USERNAME
    assert isinstance(partner_error, AuthError)
    assert organization[0]["id"] == customer.tenant.id


@pytest.mark.regression
async def test_a_first_scope_with_no_url_does_not_sign_the_partner_in_again(
    user_auth: AuthContext, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``email`` first names no resource: the partner tenant is asked about Graph's.

    When the customer tenant refuses, the partner tenant is asked for a new token for the
    same resource, to learn whether the partner's saved sign-in still works. Asked for
    ``/.default`` instead, it refused the scope, and the partner was sent to sign in again
    for nothing. Here the partner's sign-in works, so the customer tenant's refusal stands and
    the customer account reads Graph, with no new partner sign-in.
    """
    async with GraphClient(user_auth) as home:
        ensure_sign_in(home)
    partner_sign_ins: list[str] = []
    real_sign_in = user_auth._sign_in_partner

    def counting_sign_in(client_id: str, resource: str, **kwargs: object) -> object:
        partner_sign_ins.append(resource)
        return real_sign_in(client_id, resource, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(user_auth, "_sign_in_partner", counting_sign_in)
    customer = customer_context(user_auth)

    async with GraphClient(customer, scopes=["email", "User.Read"]) as graph:
        with walkthrough_if_waiting(sign_in_step("browser", GDAP_FALLBACK_USERNAME)):
            organization = await graph.get_all("/organization", params=ORGANIZATION_ID)
    user_auth.flush_cache()

    assert partner_sign_ins == []
    assert customer.username_for(graph) == GDAP_FALLBACK_USERNAME
    assert organization[0]["id"] == customer.tenant.id


@needs_exchange_sign_in
async def test_login_all_moves_graph_and_exchange_to_the_customer_account(
    user_auth: AuthContext,
) -> None:
    """``login_all()`` signs both clients in with the customer account, before any request.

    The partner pass stops at the first client Entra refuses, and then each client signs in
    with the customer account, one window for each client id when the cache holds no sign-in.
    Both clients then use that account, with the same partner error, and Exchange routes its
    requests as the customer account.
    """
    async with GraphClient(user_auth) as home_graph, ExchangeClient(user_auth) as home_exchange:
        ensure_sign_in(home_graph)
        ensure_sign_in(home_exchange)
    customer = customer_context(user_auth)

    guard = ReadOnlyCmdlets()
    async with (
        GraphClient(customer) as graph,
        ExchangeClient(customer, transport=guard) as exchange,
    ):
        step = sign_in_step("browser", GDAP_FALLBACK_USERNAME)
        with walkthrough_if_waiting(step, step):
            await customer.aio.login_all(graph, exchange)
        organization = await graph.get_all("/organization", params=ORGANIZATION_ID)
        config = await exchange.run("Get-OrganizationConfig")
    user_auth.flush_cache()

    partner_errors = [customer.partner_error_for(graph), customer.partner_error_for(exchange)]
    print(f"GDAP fallback {GDAP_FALLBACK_TENANT}: the partner was refused: {partner_errors[0]}")
    assert customer.username_for(graph) == GDAP_FALLBACK_USERNAME
    assert customer.username_for(exchange) == GDAP_FALLBACK_USERNAME
    assert isinstance(partner_errors[0], AuthError)
    assert partner_errors[1] is partner_errors[0]
    assert guard.requests[0].headers["X-AnchorMailbox"] == f"UPN:{GDAP_FALLBACK_USERNAME}"
    assert organization[0]["id"] == customer.tenant.id
    assert len(config) == 1


async def test_the_customer_account_alone_finds_the_customer_tenant_and_reads_graph(
    user_auth: AuthContext,
) -> None:
    """With no customer tenant given, the customer account's username finds it.

    The context made from the username alone is the context for the fallback tenant: Entra
    refuses the partner there, and the customer account reads Graph, as in
    :func:`test_a_graph_client_falls_back_to_the_customer_account`.
    """
    async with GraphClient(user_auth) as home:
        ensure_sign_in(home)
    customer = user_auth.get_tenant_context(username=GDAP_FALLBACK_USERNAME)

    async with GraphClient(customer) as graph:
        with walkthrough_if_waiting(sign_in_step("browser", GDAP_FALLBACK_USERNAME)):
            organization = await graph.get_all("/organization", params=ORGANIZATION_ID)
    user_auth.flush_cache()

    assert customer.tenant == Tenant.lookup(GDAP_FALLBACK_TENANT)
    assert customer.username_for(graph) == GDAP_FALLBACK_USERNAME
    assert organization[0]["id"] == customer.tenant.id


async def test_the_async_view_finds_the_customer_tenant_from_the_customer_account(
    user_auth: AuthContext,
) -> None:
    """The asynchronous view's ``get_tenant_context(username=...)`` signs in the same way."""
    async with GraphClient(user_auth) as home:
        ensure_sign_in(home)
    customer = user_auth.aio.get_tenant_context(username=GDAP_FALLBACK_USERNAME)

    async with GraphClient(customer.sync) as graph:
        with walkthrough_if_waiting(sign_in_step("browser", GDAP_FALLBACK_USERNAME)):
            await customer.login_all(graph)
        organization = await graph.get_all("/organization", params=ORGANIZATION_ID)
    user_auth.flush_cache()

    assert customer.sync.tenant == Tenant.lookup(GDAP_FALLBACK_TENANT)
    assert customer.username_for(graph) == GDAP_FALLBACK_USERNAME
    assert organization[0]["id"] == customer.sync.tenant.id
