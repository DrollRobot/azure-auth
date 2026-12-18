"""The user lookup and the tenant lookup together: a tenant found from a username.

Both lookups run for real over one fake network, which answers each endpoint the way the real
sign-in hosts did on 2026-12-18 (cut down; the GUIDs are made up).
"""

from __future__ import annotations

from typing import Any

import httpx2
import pytest

from azure_auth import Tenant
from azure_auth.auth.tenant import PERSONAL_ACCOUNT_TENANT
from azure_auth.clouds import COMMERCIAL, US_GOV_DOD
from tests.fake_http import Recorder, ok

pytestmark = pytest.mark.integration

CONTOSO_ID = "22222222-0000-0000-0000-000000000001"
ARMY_ID = "22222222-0000-0000-0000-000000000002"
NOT_FOUND = {"error": "invalid_tenant", "error_description": "AADSTS90002: Tenant not found."}

# The user lookup's replies from the host of the account's own cloud, by username's domain.
# Every other host answers "CloudFederated" with the domain as typed.
REALMS: dict[str, tuple[str, dict[str, Any]]] = {
    "foo.contoso.com": (
        "login.microsoftonline.com",
        {"NameSpaceType": "Managed", "DomainName": "contoso.com"},
    ),
    "army.example": (
        "login.microsoftonline.us",
        {"NameSpaceType": "Managed", "DomainName": "army.example"},
    ),
    "gmail.com": (
        "login.microsoftonline.com",
        {"NameSpaceType": "Federated", "DomainName": "live.com", "ConsumerDomain": True},
    ),
}

# The tenant lookup's configurations, by domain.
CONFIGURATIONS: dict[str, dict[str, Any]] = {
    "contoso.com": {
        "issuer": f"https://login.microsoftonline.com/{CONTOSO_ID}/v2.0",
        "msgraph_host": "graph.microsoft.com",
    },
    "army.example": {
        "issuer": f"https://login.microsoftonline.us/{ARMY_ID}/v2.0",
        "msgraph_host": "dod-graph.microsoft.us",
        "tenant_region_sub_scope": "DOD",
    },
}


def answer(request: httpx2.Request) -> httpx2.Response:
    """Answer the user lookup and the tenant lookup as the real hosts do."""
    path = request.url.path
    if path.startswith("/common/userrealm/"):
        domain = path.rpartition("@")[2]
        home, reply = REALMS[domain]
        if request.url.host == home:
            return ok(reply)
        return ok({"NameSpaceType": "CloudFederated", "DomainName": domain})
    configuration = CONFIGURATIONS.get(path.split("/")[1])
    return ok(configuration) if configuration else ok(NOT_FOUND, status=400)


@pytest.fixture
def network() -> Recorder:
    return Recorder(answer)


def test_a_username_in_an_unverified_subdomain_finds_the_parent_domains_tenant(
    network: Recorder,
) -> None:
    tenant = Tenant.lookup_user("nobody@foo.contoso.com", transport=network.transport)
    assert (tenant.id, tenant.cloud, tenant.domain) == (CONTOSO_ID, COMMERCIAL, "contoso.com")


def test_a_dod_username_finds_its_tenant_and_cloud(network: Recorder) -> None:
    tenant = Tenant.lookup_user("nobody@army.example", transport=network.transport)
    assert (tenant.id, tenant.cloud, tenant.region_sub_scope) == (ARMY_ID, US_GOV_DOD, "DOD")


def test_a_personal_address_finds_the_personal_account_tenant(network: Recorder) -> None:
    tenant = Tenant.lookup_user("someone@gmail.com", transport=network.transport)
    assert tenant == Tenant(PERSONAL_ACCOUNT_TENANT, COMMERCIAL)
    assert all("/common/userrealm/" in url for url in network.urls())
