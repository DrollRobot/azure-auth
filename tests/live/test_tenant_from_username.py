"""Signing in, and making customer contexts, from a username alone, against the real services.

The lookups need no account: the usernames at public domains below are never signed in, only
looked up. They were checked on 2026-12-18; if one ever moves, pick another public domain in
the same cloud. The sign-in tests use the configured accounts: a work account (the test user,
or the non-administrator when the test user is a personal account) and a personal account
(the test user, when it is one).
"""

from __future__ import annotations

import pytest

from azure_auth import AuthContext, GraphClient, NetworkError, Tenant
from azure_auth.auth.tenant import PERSONAL_ACCOUNT_TENANT, look_up_user_realm
from azure_auth.clouds import COMMERCIAL, US_GOV_DOD, Cloud
from tests.live.support import (
    NONADMIN,
    SIGN_IN_BROWSER,
    SIGN_IN_TIMEOUT_SECONDS,
    TENANT,
    USERNAME,
    needs_graph,
    sign_in_step,
    walkthrough,
)

pytestmark = [pytest.mark.e2e, pytest.mark.live]

# Public tenants: (username, tenant GUID, cloud).
ADOBE = ("nobody@adobe.com", "fa7b1b5a-7b34-4387-94ae-d2c178decee1", COMMERCIAL)
SALESFORCE = ("nobody@salesforce.com", "690b6114-8fb7-4554-b29b-acc18e6fc5cd", COMMERCIAL)
ARMY = ("nobody@army.mil", "fae6d70f-954b-4811-92b6-0530d6f84c43", US_GOV_DOD)
PERSONAL = "nobody@gmail.com"

# Far too short for any sign-in host to connect in.
UNREACHABLE_TIMEOUT = 0.001


def is_personal(username: str) -> bool:
    """Whether the username is a personal Microsoft account's, as the user lookup says.

    Args:
        username: The username to look up.

    Returns:
        ``True`` for a personal account.
    """
    return look_up_user_realm(username).consumer


def work_account() -> str:
    """The configured work account: the test user, or the non-administrator when it is not one.

    Both are accounts in the configured tenant.

    Returns:
        The username. The test skips when no tenant or no work account is configured.
    """
    if not TENANT:
        pytest.skip("set AZURE_AUTH_TEST_TENANT_ID")
    if USERNAME and not is_personal(USERNAME):
        return USERNAME
    if NONADMIN:
        return NONADMIN
    pytest.skip(
        "set AZURE_AUTH_TEST_USERNAME to a work account, or AZURE_AUTH_TEST_NONADMIN_USERNAME"
    )


def browser_context(username: str) -> AuthContext:
    """A context with only a username, signing in through the test browser.

    Its token cache is in memory, so the sign-in always opens a window.

    Args:
        username: The account to sign in with.

    Returns:
        The context.
    """
    return AuthContext(
        username=username, browser_timeout=SIGN_IN_TIMEOUT_SECONDS, browser=SIGN_IN_BROWSER
    )


# ---------------------------------------------------------------------------- the context's lookups


def test_a_context_finds_its_tenant_from_the_username() -> None:
    username, guid, cloud = ADOBE
    tenant = AuthContext(username=username).tenant
    assert (tenant.id, tenant.cloud) == (guid, cloud)


@pytest.mark.parametrize(
    ("lookup_cloud", "account"),
    [("Commercial", ADOBE), ("USGov", ARMY)],
    ids=["commercial", "us-gov"],
)
def test_a_context_asking_one_cloud_finds_its_tenant_from_the_username(
    lookup_cloud: str, account: tuple[str, str, Cloud]
) -> None:
    username, guid, cloud = account
    tenant = AuthContext(username=username, lookup_clouds=[lookup_cloud]).tenant
    assert (tenant.id, tenant.cloud) == (guid, cloud)


def test_a_context_finds_its_tenant_within_its_lookup_timeout() -> None:
    username, guid, _ = ADOBE
    assert AuthContext(username=username, lookup_timeout=5).tenant.id == guid


def test_a_lookup_timeout_too_short_to_connect_raises_network_error() -> None:
    with pytest.raises(NetworkError):
        AuthContext(username=ADOBE[0], lookup_timeout=UNREACHABLE_TIMEOUT)


# ---------------------------------------------------------------------------- customer contexts


def test_a_customer_context_is_made_from_the_customer_account_alone() -> None:
    username, guid, cloud = SALESFORCE
    customer = AuthContext(username=ADOBE[0]).get_tenant_context(username=username)
    assert (customer.tenant.id, customer.tenant.cloud) == (guid, cloud)


def test_an_async_customer_context_is_made_from_the_customer_account_alone() -> None:
    username, guid, _ = SALESFORCE
    customer = AuthContext(username=ADOBE[0]).aio.get_tenant_context(username=username)
    assert customer.sync.tenant.id == guid


def test_a_customer_account_in_another_cloud_needs_its_cloud() -> None:
    username, guid, cloud = ARMY
    customer = AuthContext(username=ADOBE[0]).get_tenant_context(
        username=username, cloud=cloud.name
    )
    assert (customer.tenant.id, customer.tenant.cloud) == (guid, cloud)


def test_a_customer_context_is_refused_for_a_personal_account() -> None:
    with pytest.raises(ValueError, match="personal Microsoft account"):
        AuthContext(username=ADOBE[0]).get_tenant_context(username=PERSONAL)


def test_a_customer_context_lookup_uses_the_contexts_lookup_timeout() -> None:
    home = AuthContext(
        Tenant.lookup("adobe.com"), username=ADOBE[0], lookup_timeout=UNREACHABLE_TIMEOUT
    )
    with pytest.raises(NetworkError):
        home.get_tenant_context(username=SALESFORCE[0])


# ---------------------------------------------------------------------------- signing in


@needs_graph
@pytest.mark.interactive
@pytest.mark.anyio
async def test_a_work_account_signs_in_with_only_its_username() -> None:
    username = work_account()
    walkthrough(sign_in_step("browser", username))
    auth = browser_context(username)
    async with GraphClient(auth, scopes=["User.Read"]) as graph:
        await graph.login(pick_account=True)
        me = await graph.get("/me", params={"$select": "userPrincipalName"})

    assert auth.tenant == Tenant.lookup(TENANT)
    assert me["userPrincipalName"].lower() == username.lower()


@needs_graph
@pytest.mark.interactive
@pytest.mark.anyio
async def test_a_personal_account_signs_in_with_only_its_username() -> None:
    """A personal account signs in at the personal-account tenant and reads its own profile."""
    if not (USERNAME and is_personal(USERNAME)):
        pytest.skip("set AZURE_AUTH_TEST_USERNAME to a personal Microsoft account")
    walkthrough(sign_in_step("browser"))
    auth = browser_context(USERNAME)
    async with GraphClient(auth, scopes=["User.Read"]) as graph:
        await graph.login(pick_account=True)
        me = await graph.get("/me", params={"$select": "userPrincipalName"})

    assert auth.tenant == Tenant(PERSONAL_ACCOUNT_TENANT, COMMERCIAL)
    assert me["userPrincipalName"].lower() == USERNAME.lower()
