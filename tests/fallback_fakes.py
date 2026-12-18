"""A partner and a customer account on one :class:`~tests.fakes.FakeMsal`, for the GDAP fallback.

The fallback sends its requests through three accounts and tenants: the partner account at the
customer tenant (GDAP), the partner account at the partner's own tenant, and the customer
account at the customer tenant. A test scripts each as its own function in :class:`Routes`,
and :func:`install` sends every MSAL call to the one it belongs to.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from tests.fakes import Call, FakeMsal, Result, error_result, tenant_guid, token_result

PARTNER_USER = "admin@partner.com"
CUSTOMER_USER = "admin@fabrikam.com"
# The customer tenant, by name, and the GUID the fake lookup finds for it.
CUSTOMER = "fabrikam.com"
CUSTOMER_GUID = tenant_guid(CUSTOMER)

PARTNER_ACCOUNT: dict[str, Any] = {"username": PARTNER_USER, "home_account_id": "partner.home"}
CUSTOMER_ACCOUNT: dict[str, Any] = {
    "username": CUSTOMER_USER,
    "home_account_id": f"customer.{CUSTOMER_GUID}",
}

Script = Callable[[Call], Result | None]


def _nothing(call: Call) -> Result | None:
    """Answer a silent request with nothing, as MSAL does when it holds no sign-in for it.

    Args:
        call: The request.

    Returns:
        ``None``.
    """
    return None


def _signed_in(call: Call) -> Result:
    """Answer an interactive sign-in with a token.

    Args:
        call: The sign-in.

    Returns:
        A token.
    """
    return token_result("signed-in")


@dataclass
class Routes:
    """What each account answers, one script per account and tenant.

    Attributes:
        partner_here: Silent requests by the partner account at the customer tenant.
        partner_home: Silent requests by the partner account at the partner's own tenant.
        customer: Silent requests by the customer account.
        sign_in: Interactive sign-ins, by either account; their results.
    """

    partner_here: Script = field(default=_nothing)
    partner_home: Script = field(default=_nothing)
    customer: Script = field(default=_nothing)
    sign_in: Callable[[Call], Result] = field(default=_signed_in)


def _guid_of(call: Call) -> str:
    """Read the tenant GUID out of the authority of the application a call went to.

    Args:
        call: The call.

    Returns:
        The authority's last path segment, the tenant's GUID.
    """
    return call.app.authority.rstrip("/").rpartition("/")[2]


def install(fake_msal: FakeMsal, routes: Routes) -> None:
    """Send the fake's calls to ``routes`` and cache both accounts.

    The scripts are looked up at each call, so a test may change ``routes`` afterwards.

    Args:
        fake_msal: The fake ``msal`` module the contexts use.
        routes: The scripts.
    """
    fake_msal.accounts = [PARTNER_ACCOUNT, CUSTOMER_ACCOUNT]

    def silent(call: Call) -> Result | None:
        """Send a silent request to the script of its account and tenant."""
        if call.kwargs["account"]["username"].lower() == CUSTOMER_USER.lower():
            return routes.customer(call)
        if _guid_of(call) == CUSTOMER_GUID:
            return routes.partner_here(call)
        return routes.partner_home(call)

    fake_msal.silent = silent
    fake_msal.interactive = lambda call: routes.sign_in(call)


def interactive_calls(fake_msal: FakeMsal) -> list[tuple[str, str | None]]:
    """List the windows that opened: the tenant of each and the prompt it was opened with.

    Args:
        fake_msal: The fake ``msal`` module the contexts use.

    Returns:
        ``(tenant GUID of the authority, prompt)`` for each interactive sign-in, in order.
    """
    return [
        (_guid_of(call), call.kwargs.get("prompt"))
        for call in fake_msal.calls
        if call.method in ("interactive", "initiate_auth_code_flow")
    ]


def refusal(code: int, error: str = "invalid_grant") -> Result:
    """Build Entra's refusal of a token request, with one AADSTS code.

    Args:
        code: The AADSTS code.
        error: The OAuth error.

    Returns:
        The failed MSAL result.
    """
    return error_result(error, f"AADSTS{code}: refused.", error_codes=[code])


def refuse_the_partner(routes: Routes) -> None:
    """Have the customer tenant refuse the partner (AADSTS50020) while its home still works.

    Args:
        routes: The scripts.
    """
    routes.partner_here = lambda call: refusal(50020)
    routes.partner_home = lambda call: token_result("home-token")


def accounts_used(fake_msal: FakeMsal) -> list[str]:
    """List the account each MSAL call was made for, in order.

    Args:
        fake_msal: The fake ``msal`` module.

    Returns:
        The username of each call's account, or of its login hint for a sign-in.
    """
    return [
        str(call.kwargs.get("account", {}).get("username") or call.kwargs.get("login_hint"))
        for call in fake_msal.calls
    ]
