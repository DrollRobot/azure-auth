"""Unit tests for the tenant: reading its OpenID configuration, the lookup, and the object.

The configurations here are cut down from real ones fetched on 2026-09-26, one per cloud,
with the GUIDs replaced. ``tests/live/test_clouds.py`` fetches the real ones.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from typing import Any

import httpx2
import pytest

from azure_auth import AmbiguousTenant, AuthError, NetworkError, Tenant, TenantNotFound
from azure_auth.auth.tenant import (
    DEFAULT_LOOKUP_TIMEOUT,
    PERSONAL_ACCOUNT_TENANT,
    UserRealm,
    look_up_user_realm,
)
from azure_auth.clouds import CHINA, COMMERCIAL, US_GOV, US_GOV_DOD, Cloud
from tests.fake_http import Recorder, ok

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def fake_lookup() -> None:
    """The lookup is what is under test here, so it is left real."""


@pytest.fixture(autouse=True)
def fake_user_lookup() -> None:
    """The user lookup is under test here too, so it is left real."""


COMMERCIAL_ID = "11111111-0000-0000-0000-000000000001"
GCC_ID = "11111111-0000-0000-0000-000000000002"
GCC_HIGH_ID = "11111111-0000-0000-0000-000000000003"
DOD_ID = "11111111-0000-0000-0000-000000000004"
CHINA_ID = "11111111-0000-0000-0000-000000000005"


def oidc_config(
    tenant_id: str, login_host: str, graph_host: str, scope: str, sub_scope: str | None = None
) -> dict[str, Any]:
    """Build an OpenID configuration with the fields a real one carries for a tenant."""
    return {
        "issuer": f"https://{login_host}/{tenant_id}/v2.0",
        "token_endpoint": f"https://{login_host}/{tenant_id}/oauth2/v2.0/token",
        "tenant_region_scope": scope,
        "tenant_region_sub_scope": sub_scope,
        "cloud_instance_name": login_host.removeprefix("login."),
        "msgraph_host": graph_host,
    }


COMMERCIAL_OIDC = oidc_config(
    COMMERCIAL_ID, "login.microsoftonline.com", "graph.microsoft.com", "NA"
)
GCC_OIDC = oidc_config(GCC_ID, "login.microsoftonline.com", "graph.microsoft.com", "NA", "GCC")
GCC_HIGH_OIDC = oidc_config(
    GCC_HIGH_ID, "login.microsoftonline.us", "graph.microsoft.us", "USGov", "DODCON"
)
DOD_OIDC = oidc_config(DOD_ID, "login.microsoftonline.us", "dod-graph.microsoft.us", "USGov", "DOD")
CHINA_OIDC = oidc_config(
    CHINA_ID, "login.partner.microsoftonline.cn", "microsoftgraph.chinacloudapi.cn", "AS"
)
NOT_FOUND = {"error": "invalid_tenant", "error_description": "AADSTS90002: Tenant not found."}

# The sign-in hosts the lookup asks.
COM, US, CN = "login.microsoftonline.com", "login.microsoftonline.us", "login.chinacloudapi.cn"


# A host that cannot be reached: the handler raises what the real transport would.
SILENT = httpx2.ReadTimeout("timed out")


def by_host(
    answers: dict[str, dict[str, Any] | httpx2.Response | Exception | None],
) -> Recorder:
    """Answer the lookup per sign-in host.

    A configuration is answered, ``None`` is "no such tenant", a response is sent as it is,
    and an exception is raised as the transport would when the host cannot be reached.
    """

    def handler(request: httpx2.Request) -> httpx2.Response:
        answer = answers[request.url.host]
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, httpx2.Response):
            return answer
        return ok(answer) if answer is not None else ok(NOT_FOUND, status=400)

    return Recorder(handler)


# ---------------------------------------------------------------------------- configurations


@pytest.mark.parametrize(
    ("oidc", "tenant_id", "cloud", "sub_scope"),
    [
        (COMMERCIAL_OIDC, COMMERCIAL_ID, COMMERCIAL, None),
        (GCC_OIDC, GCC_ID, COMMERCIAL, "GCC"),
        (GCC_HIGH_OIDC, GCC_HIGH_ID, US_GOV, "DODCON"),
        (DOD_OIDC, DOD_ID, US_GOV_DOD, "DOD"),
        (CHINA_OIDC, CHINA_ID, CHINA, None),
    ],
    ids=["commercial", "gcc", "gcc-high", "dod", "china"],
)
def test_a_configuration_names_its_tenant_and_cloud(
    oidc: dict[str, Any], tenant_id: str, cloud: Cloud, sub_scope: str | None
) -> None:
    tenant = Tenant.from_oidc(oidc)
    assert (tenant.id, tenant.cloud, tenant.region_sub_scope) == (tenant_id, cloud, sub_scope)
    assert tenant.region_scope == oidc["tenant_region_scope"]
    assert tenant.oidc == oidc


def test_the_region_fields_do_not_decide_the_cloud() -> None:
    # Only the hosts do, so a region value never seen before cannot misplace a tenant.
    oidc = {**DOD_OIDC, "tenant_region_scope": "USG", "tenant_region_sub_scope": "UNSEEN"}
    assert Tenant.from_oidc(oidc).cloud is US_GOV_DOD


def test_the_commercial_alias_host_is_recognised() -> None:
    oidc = {**COMMERCIAL_OIDC, "issuer": f"https://login.windows.net/{COMMERCIAL_ID}/v2.0"}
    assert Tenant.from_oidc(oidc).cloud is COMMERCIAL


def test_a_configuration_from_an_unknown_cloud_is_refused() -> None:
    oidc = oidc_config(COMMERCIAL_ID, "login.sovcloud-identity.fr", "graph.svc.sovcloud.fr", "EU")
    with pytest.raises(AuthError, match="matches no known cloud"):
        Tenant.from_oidc(oidc)


def test_a_configuration_whose_issuer_names_no_tenant_is_refused() -> None:
    oidc = {**COMMERCIAL_OIDC, "issuer": "https://login.microsoftonline.com/{tenantid}/v2.0"}
    with pytest.raises(AuthError, match="names no tenant"):
        Tenant.from_oidc(oidc)


# ---------------------------------------------------------------------------- lookup


def test_the_lookup_asks_the_default_hosts_and_merges_the_same_tenant() -> None:
    # The US government host answers for a commercial tenant too.
    recorder = by_host({COM: COMMERCIAL_OIDC, US: COMMERCIAL_OIDC, CN: COMMERCIAL_OIDC})

    tenant = Tenant.lookup("Contoso.com", transport=recorder.transport)

    assert (tenant.id, tenant.cloud, tenant.domain) == (COMMERCIAL_ID, COMMERCIAL, "contoso.com")
    # The hosts are asked at the same time, so the order the requests are seen in varies.
    assert sorted(recorder.urls()) == sorted(
        f"https://{host}/Contoso.com/v2.0/.well-known/openid-configuration" for host in (COM, US)
    )


@pytest.mark.regression
def test_the_china_host_is_not_asked_unless_china_is_named() -> None:
    # Many networks cannot reach the China host, and every lookup would wait for the timeout.
    recorder = by_host({COM: COMMERCIAL_OIDC, US: COMMERCIAL_OIDC, CN: SILENT})

    Tenant.lookup("contoso.com", transport=recorder.transport)
    Tenant.lookup("contoso.com", COMMERCIAL, transport=recorder.transport)

    assert CN not in {request.url.host for request in recorder.requests}


def test_a_us_government_tenant_is_found() -> None:
    recorder = by_host({COM: DOD_OIDC, US: DOD_OIDC, CN: None})
    assert Tenant.lookup("army.example", transport=recorder.transport).cloud is US_GOV_DOD


def test_a_china_tenant_is_found_through_the_commercial_host() -> None:
    # Measured 2026-10-26: the commercial host answers for a China tenant by GUID or name.
    recorder = by_host({COM: CHINA_OIDC, US: None, CN: SILENT})
    assert Tenant.lookup("contoso.cn", transport=recorder.transport).cloud is CHINA


def test_a_china_domain_is_found_through_the_china_host_when_china_is_named() -> None:
    recorder = by_host({COM: None, US: None, CN: CHINA_OIDC})

    named = Tenant.lookup("contoso.cn", CHINA, transport=recorder.transport)
    chosen = Tenant.lookup("contoso.cn", clouds=[COMMERCIAL, CHINA], transport=recorder.transport)

    assert named.cloud is CHINA
    assert chosen.cloud is CHINA


def test_without_china_a_domain_in_two_clouds_is_the_other_clouds_tenant() -> None:
    recorder = by_host({COM: COMMERCIAL_OIDC, US: COMMERCIAL_OIDC, CN: CHINA_OIDC})

    tenant = Tenant.lookup("both.example", transport=recorder.transport)

    assert (tenant.id, tenant.cloud) == (COMMERCIAL_ID, COMMERCIAL)


def test_a_domain_in_two_clouds_is_ambiguous() -> None:
    recorder = by_host({COM: COMMERCIAL_OIDC, US: COMMERCIAL_OIDC, CN: CHINA_OIDC})

    with pytest.raises(AmbiguousTenant) as caught:
        Tenant.lookup(
            "both.example", clouds=[COMMERCIAL, US_GOV, CHINA], transport=recorder.transport
        )

    assert caught.value.name == "both.example"
    assert [tenant.cloud for tenant in caught.value.candidates] == [COMMERCIAL, CHINA]
    assert COMMERCIAL_ID in str(caught.value)
    assert CHINA_ID in str(caught.value)


def test_a_guid_that_is_a_tenant_in_two_clouds_is_ambiguous() -> None:
    # Measured 2026-09-29 for f8cdef31-...: the commercial host answers with a commercial
    # tenant, the US government host with a US government tenant, under the one GUID.
    in_gcc_high = {
        **GCC_HIGH_OIDC,
        "issuer": f"https://login.microsoftonline.us/{COMMERCIAL_ID}/v2.0",
    }
    recorder = by_host({COM: COMMERCIAL_OIDC, US: in_gcc_high, CN: COMMERCIAL_OIDC})

    with pytest.raises(AmbiguousTenant, match="with the cloud of the one you mean") as caught:
        Tenant.lookup(COMMERCIAL_ID, transport=recorder.transport)

    assert [(t.id, t.cloud, t.domain) for t in caught.value.candidates] == [
        (COMMERCIAL_ID, COMMERCIAL, None),
        (COMMERCIAL_ID, US_GOV, None),
    ]


def test_an_unknown_tenant_is_not_found_anywhere() -> None:
    recorder = by_host({COM: None, US: None, CN: None})
    with pytest.raises(TenantNotFound, match="the Commercial or USGov clouds") as caught:
        Tenant.lookup("nobody.example", transport=recorder.transport)
    assert caught.value.name == "nobody.example"


def test_an_unexpected_answer_is_an_error_not_a_miss() -> None:
    recorder = Recorder(lambda request: httpx2.Response(500, text="upstream failure"))
    with pytest.raises(AuthError, match="answered 500: upstream failure"):
        Tenant.lookup("contoso.com", transport=recorder.transport)


def test_an_answer_that_cannot_be_decoded_is_an_error_not_a_miss() -> None:
    garbled = httpx2.Response(
        200, headers={"Content-Encoding": "gzip"}, stream=httpx2.ByteStream(b"not gzip")
    )
    recorder = by_host({COM: garbled, US: None, CN: None})

    with pytest.raises(AuthError, match="cannot be decoded") as caught:
        Tenant.lookup("contoso.com", transport=recorder.transport)

    assert isinstance(caught.value.__cause__, httpx2.DecodingError)


@pytest.mark.parametrize("tenant", ["", "contoso.com/../x", "a b", "contoso.com?x=1", ".hidden"])
def test_anything_but_a_tenant_id_or_domain_is_refused_before_a_request(tenant: str) -> None:
    recorder = Recorder([])
    with pytest.raises(ValueError, match="Not a tenant id or domain name"):
        Tenant.lookup(tenant, transport=recorder.transport)
    assert recorder.requests == []


def test_naming_the_cloud_settles_a_name_that_is_a_tenant_in_two_clouds() -> None:
    recorder = by_host({COM: COMMERCIAL_OIDC, US: COMMERCIAL_OIDC, CN: CHINA_OIDC})

    china = Tenant.lookup("both.example", CHINA, transport=recorder.transport)
    commercial = Tenant.lookup("both.example", COMMERCIAL, transport=recorder.transport)

    assert (china.id, china.cloud) == (CHINA_ID, CHINA)
    assert (commercial.id, commercial.cloud) == (COMMERCIAL_ID, COMMERCIAL)


def test_gcc_high_and_dod_each_find_the_tenant_in_their_shared_directory() -> None:
    recorder = by_host({COM: DOD_OIDC, US: DOD_OIDC, CN: None})
    # The tenant is as found: the cloud named only says where to look.
    assert Tenant.lookup("army.example", US_GOV, transport=recorder.transport).cloud is US_GOV_DOD


def test_a_tenant_not_in_the_named_cloud_is_not_found() -> None:
    recorder = by_host({COM: COMMERCIAL_OIDC, US: COMMERCIAL_OIDC, CN: COMMERCIAL_OIDC})
    with pytest.raises(TenantNotFound, match="the China cloud"):
        Tenant.lookup("contoso.com", CHINA, transport=recorder.transport)


def test_the_hosts_are_asked_at_the_same_time() -> None:
    # Each answer waits for every host to have been asked: one after another, the first
    # request would wait for ever (here, until the barrier breaks and fails the test).
    asked = threading.Barrier(3, timeout=5)

    def handler(request: httpx2.Request) -> httpx2.Response:
        asked.wait()
        return ok(COMMERCIAL_OIDC)

    recorder = Recorder(handler)

    tenant = Tenant.lookup(
        "contoso.com", clouds=[COMMERCIAL, US_GOV, CHINA], transport=recorder.transport
    )

    assert tenant.id == COMMERCIAL_ID
    assert sorted(request.url.host for request in recorder.requests) == sorted([COM, US, CN])


# ---------------------------------------------------------------------------- silent hosts


def test_a_host_that_does_not_answer_is_skipped(caplog: pytest.LogCaptureFixture) -> None:
    recorder = by_host({COM: COMMERCIAL_OIDC, US: SILENT, CN: None})

    with caplog.at_level(logging.WARNING, logger="azure_auth.auth.tenant"):
        tenant = Tenant.lookup("contoso.com", transport=recorder.transport)

    assert (tenant.id, tenant.cloud) == (COMMERCIAL_ID, COMMERCIAL)
    assert len(recorder.requests) == 2
    [record] = [r for r in caplog.records if r.name == "azure_auth.auth.tenant"]
    assert record.levelno == logging.WARNING
    assert "USGov sign-in host did not answer the lookup of contoso.com" in record.message
    assert "ReadTimeout: timed out" in record.message


@pytest.mark.parametrize("error", [SILENT, httpx2.ConnectError("blocked")])
def test_a_connection_that_fails_is_a_host_that_does_not_answer(error: Exception) -> None:
    recorder = by_host({COM: error, US: DOD_OIDC, CN: None})
    assert Tenant.lookup("army.example", transport=recorder.transport).cloud is US_GOV_DOD


def test_nothing_found_with_a_host_unasked_is_an_error_not_a_miss() -> None:
    # The tenant may well be behind the host that did not answer.
    recorder = by_host({COM: None, US: SILENT, CN: None})

    with pytest.raises(NetworkError, match="could not be reached") as caught:
        Tenant.lookup("contoso.us", transport=recorder.transport)

    assert not isinstance(caught.value, TenantNotFound)
    assert "USGov (login.microsoftonline.us): timed out" in str(caught.value)
    assert caught.value.__cause__ is SILENT


def test_no_host_answering_is_an_error() -> None:
    recorder = by_host({COM: SILENT, US: SILENT, CN: SILENT})
    with pytest.raises(NetworkError, match="could not be reached") as caught:
        Tenant.lookup("contoso.com", transport=recorder.transport)
    for host in (COM, US):
        assert host in str(caught.value)


def test_the_named_clouds_own_host_settles_not_found() -> None:
    # The commercial host answers for every commercial tenant, so its "no such tenant" is
    # final; the China host that did not answer has nothing to add.
    recorder = by_host({COM: None, US: None, CN: SILENT})
    with pytest.raises(TenantNotFound, match="the Commercial cloud"):
        Tenant.lookup("nobody.example", COMMERCIAL, transport=recorder.transport)


def test_the_named_clouds_own_host_not_answering_is_an_error() -> None:
    recorder = by_host({COM: COMMERCIAL_OIDC, US: COMMERCIAL_OIDC, CN: SILENT})
    with pytest.raises(NetworkError, match=r"the China cloud.*could not be reached"):
        Tenant.lookup("contoso.cn", CHINA, transport=recorder.transport)


def test_an_unexpected_answer_still_fails_the_lookup_whatever_the_other_hosts_say() -> None:
    recorder = by_host({COM: COMMERCIAL_OIDC, US: SILENT, CN: httpx2.Response(500, text="boom")})
    with pytest.raises(AuthError, match="answered 500: boom"):
        Tenant.lookup(
            "contoso.com", clouds=[COMMERCIAL, US_GOV, CHINA], transport=recorder.transport
        )


# ---------------------------------------------------------------------------- choosing the hosts


def test_only_the_chosen_clouds_hosts_are_asked() -> None:
    recorder = by_host({COM: COMMERCIAL_OIDC, US: COMMERCIAL_OIDC, CN: SILENT})

    tenant = Tenant.lookup("contoso.com", clouds=[US_GOV, COMMERCIAL], transport=recorder.transport)

    assert tenant.id == COMMERCIAL_ID
    assert [request.url.host for request in recorder.requests] == [US, COM]


def test_clouds_may_be_named_and_clouds_sharing_a_host_ask_it_once() -> None:
    recorder = by_host({COM: SILENT, US: DOD_OIDC, CN: SILENT})

    tenant = Tenant.lookup(
        "army.example", clouds=["usgov", US_GOV_DOD, "USGov"], transport=recorder.transport
    )

    assert tenant.cloud is US_GOV_DOD
    assert [request.url.host for request in recorder.requests] == [US]


def test_a_tenant_in_a_cloud_left_out_is_not_found_in_the_clouds_asked() -> None:
    recorder = by_host({COM: None, US: None, CN: CHINA_OIDC})

    with pytest.raises(TenantNotFound, match="the Commercial or USGov clouds") as caught:
        Tenant.lookup("contoso.cn", clouds=["Commercial", "USGov"], transport=recorder.transport)
    with pytest.raises(TenantNotFound, match="the Commercial cloud"):
        Tenant.lookup("contoso.cn", clouds=[COMMERCIAL], transport=recorder.transport)

    assert caught.value.name == "contoso.cn"
    assert CN not in {request.url.host for request in recorder.requests}


@pytest.mark.parametrize(
    ("clouds", "complaint"), [([], "names no cloud"), (["Mars"], "Unknown cloud")]
)
def test_no_cloud_or_an_unknown_one_is_refused_before_a_request(
    clouds: list[str], complaint: str
) -> None:
    recorder = Recorder([])
    with pytest.raises(ValueError, match=complaint):
        Tenant.lookup("contoso.com", clouds=clouds, transport=recorder.transport)
    assert recorder.requests == []


# ---------------------------------------------------------------------------- the object


def test_a_tenant_id_is_held_in_its_one_spelling() -> None:
    assert Tenant(COMMERCIAL_ID.upper(), COMMERCIAL).id == COMMERCIAL_ID
    assert Tenant("Organizations", COMMERCIAL).id == "organizations"


def test_a_domain_name_is_not_an_id() -> None:
    with pytest.raises(ValueError, match=r"use Tenant.lookup"):
        Tenant("contoso.com", COMMERCIAL)


def test_the_same_id_in_the_same_cloud_is_the_same_tenant() -> None:
    plain = Tenant(COMMERCIAL_ID, COMMERCIAL)
    known = Tenant(COMMERCIAL_ID, COMMERCIAL, domain="contoso.com", oidc=COMMERCIAL_OIDC)

    assert plain == known
    assert len({plain, known}) == 1
    assert plain != Tenant(COMMERCIAL_ID, US_GOV)


def test_a_tenant_is_named_by_its_domain_when_known() -> None:
    tenant = Tenant(COMMERCIAL_ID, COMMERCIAL)
    assert str(tenant) == COMMERCIAL_ID
    tenant.domain = "contoso.com"
    assert str(tenant) == "contoso.com"
    assert repr(tenant) == f"Tenant(id={COMMERCIAL_ID!r}, cloud='Commercial', domain='contoso.com')"


def test_a_tenant_built_by_hand_has_no_region() -> None:
    tenant = Tenant(COMMERCIAL_ID, COMMERCIAL)
    assert (tenant.oidc, tenant.region_scope, tenant.region_sub_scope) == (None, None, None)


# ---------------------------------------------------------------------------- user lookup

# Replies cut down from real ones fetched on 2026-12-18.
MANAGED = {
    "NameSpaceType": "Managed",
    "DomainName": "contoso.com",
    "cloud_instance_name": "microsoftonline.com",
}
UNKNOWN = {"NameSpaceType": "Unknown", "cloud_instance_name": "microsoftonline.com"}
CONSUMER = {
    "NameSpaceType": "Federated",
    "DomainName": "live.com",
    "ConsumerDomain": True,
    "cloud_instance_name": "microsoftonline.com",
}
REALM_PATH = "/common/userrealm/"


def realm_by_host(
    answers: dict[str, dict[str, Any] | httpx2.Response | Exception | Callable[[], Any]],
    oidc: dict[str, Any] | None = None,
) -> Recorder:
    """Answer the user lookup per sign-in host, and the tenant lookup with ``oidc``.

    A dict is a 200 reply, a response is sent as it is, an exception is raised as the
    transport would, and a function is called first and its result answered the same way.
    """

    def answer(value: Any) -> httpx2.Response:
        if callable(value) and not isinstance(value, httpx2.Response):
            value = value()
        if isinstance(value, Exception):
            raise value
        if isinstance(value, httpx2.Response):
            return value
        return ok(value)

    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path.startswith(REALM_PATH):
            return answer(answers[request.url.host])
        return ok(oidc) if oidc is not None else ok(NOT_FOUND, status=400)

    return Recorder(handler)


def test_the_user_lookup_asks_the_default_hosts_for_the_username() -> None:
    recorder = realm_by_host({COM: MANAGED, US: MANAGED})

    realm = look_up_user_realm("admin@contoso.com", transport=recorder.transport)

    assert realm == UserRealm(domain="contoso.com", consumer=False)
    assert {request.url.host for request in recorder.requests} <= {COM, US}
    for request in recorder.requests:
        assert request.url.path == "/common/userrealm/admin@contoso.com"
        assert request.url.params["api-version"] == "2.1"


@pytest.mark.regression
def test_the_user_lookup_does_not_ask_the_china_host_unless_china_is_named() -> None:
    # Many networks cannot reach the China host.
    recorder = realm_by_host({COM: MANAGED, US: MANAGED, CN: SILENT})
    look_up_user_realm("admin@contoso.com", transport=recorder.transport)
    look_up_user_realm("admin@contoso.com", COMMERCIAL, transport=recorder.transport)
    assert CN not in {request.url.host for request in recorder.requests}


def test_the_user_lookup_asks_only_the_chosen_clouds() -> None:
    recorder = realm_by_host({COM: SILENT, US: SILENT, CN: MANAGED})
    look_up_user_realm("admin@contoso.cn", clouds=[CHINA], transport=recorder.transport)
    assert [request.url.host for request in recorder.requests] == [CN]


def test_the_domain_is_the_one_the_reply_names() -> None:
    # An unverified subdomain: the reply names the verified parent domain.
    reply = {**MANAGED, "DomainName": "microsoft.com"}
    recorder = realm_by_host({COM: reply, US: reply})
    realm = look_up_user_realm("nobody@foo.microsoft.com", transport=recorder.transport)
    assert realm.domain == "microsoft.com"


def test_a_mixed_case_username_gives_a_lower_case_domain() -> None:
    reply = {**MANAGED, "DomainName": "Contoso.com"}
    recorder = realm_by_host({COM: reply, US: reply})
    assert look_up_user_realm("Admin@Contoso.COM", transport=recorder.transport).domain == (
        "contoso.com"
    )


def test_a_consumer_reply_is_marked_consumer() -> None:
    recorder = realm_by_host({COM: CONSUMER, US: CONSUMER})
    realm = look_up_user_realm("someone@gmail.com", transport=recorder.transport)
    assert realm == UserRealm(domain="live.com", consumer=True)


def test_an_unknown_reply_does_not_win_over_a_complete_one() -> None:
    commercial_answered = threading.Event()

    def commercial() -> dict[str, Any]:
        commercial_answered.set()
        return UNKNOWN

    def us_gov() -> dict[str, Any]:
        assert commercial_answered.wait(timeout=5)
        return MANAGED

    recorder = realm_by_host({COM: commercial, US: us_gov})
    assert look_up_user_realm("admin@contoso.com", transport=recorder.transport).domain == (
        "contoso.com"
    )


def test_a_complete_reply_does_not_wait_for_a_host_that_has_not_answered() -> None:
    release = threading.Event()

    def us_gov() -> dict[str, Any]:
        release.wait(timeout=10)
        return MANAGED

    recorder = realm_by_host({COM: MANAGED, US: us_gov})
    try:
        started = time.monotonic()
        realm = look_up_user_realm("admin@contoso.com", transport=recorder.transport)
        assert time.monotonic() - started < 5
        assert realm.domain == "contoso.com"
    finally:
        release.set()


def test_no_complete_reply_is_tenant_not_found() -> None:
    recorder = realm_by_host({COM: UNKNOWN, US: UNKNOWN})
    with pytest.raises(TenantNotFound, match=r"'admin@contoso\.com'.*tenant=") as caught:
        look_up_user_realm("admin@contoso.com", transport=recorder.transport)
    assert caught.value.name == "admin@contoso.com"


def test_no_complete_reply_and_a_host_unreached_is_a_network_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    recorder = realm_by_host({COM: UNKNOWN, US: SILENT})

    with (
        caplog.at_level(logging.WARNING, logger="azure_auth.auth.tenant"),
        pytest.raises(NetworkError, match="tenant=") as caught,
    ):
        look_up_user_realm("admin@contoso.com", transport=recorder.transport)

    assert not isinstance(caught.value, TenantNotFound)
    [record] = [r for r in caplog.records if r.name == "azure_auth.auth.tenant"]
    assert "USGov" in record.message
    assert "contoso.com" in record.message
    assert "admin@" not in record.message


@pytest.mark.parametrize(
    "reply", [httpx2.Response(400, content=b""), httpx2.Response(200, json=[])], ids=["400", "list"]
)
def test_a_reply_of_an_unexpected_shape_is_an_auth_error(reply: httpx2.Response) -> None:
    recorder = realm_by_host({COM: reply, US: UNKNOWN})
    with pytest.raises(AuthError, match="tenant=") as caught:
        look_up_user_realm("nobody@example.com", transport=recorder.transport)
    assert not isinstance(caught.value, (TenantNotFound, NetworkError))


def test_an_unexpected_reply_does_not_win_over_a_complete_one() -> None:
    recorder = realm_by_host({COM: httpx2.Response(500, text="boom"), US: MANAGED})
    assert look_up_user_realm("admin@contoso.com", transport=recorder.transport).domain == (
        "contoso.com"
    )


@pytest.mark.parametrize(
    "username",
    [
        "admin",
        "a/b@contoso.com",
        "x@contoso.com?y",
        "a b@contoso.com",
        "x@contoso.com#y",
        "a%2F@contoso.com",
        "@contoso.com",
        "admin@",
        "a@b@contoso.com",
    ],
)
def test_a_username_that_is_not_one_is_refused_before_a_request(username: str) -> None:
    recorder = Recorder([])
    with pytest.raises(ValueError, match="username"):
        look_up_user_realm(username, transport=recorder.transport)
    assert recorder.requests == []


def test_lookup_user_looks_the_domain_up_in_the_same_clouds() -> None:
    recorder = realm_by_host({COM: MANAGED, US: MANAGED}, oidc=COMMERCIAL_OIDC)

    tenant = Tenant.lookup_user("admin@contoso.com", transport=recorder.transport)

    assert (tenant.id, tenant.cloud, tenant.domain) == (COMMERCIAL_ID, COMMERCIAL, "contoso.com")
    oidc_urls = [url for url in recorder.urls() if REALM_PATH not in url]
    assert sorted(oidc_urls) == sorted(
        f"https://{host}/contoso.com/v2.0/.well-known/openid-configuration" for host in (COM, US)
    )


def test_lookup_user_with_chosen_clouds_asks_only_their_hosts() -> None:
    recorder = realm_by_host({COM: SILENT, US: MANAGED}, oidc=COMMERCIAL_OIDC)
    Tenant.lookup_user("admin@contoso.com", clouds=[US_GOV], transport=recorder.transport)
    assert {request.url.host for request in recorder.requests} == {US}


def test_lookup_user_gives_the_personal_account_tenant_for_a_consumer_domain() -> None:
    recorder = realm_by_host({COM: CONSUMER, US: CONSUMER}, oidc=COMMERCIAL_OIDC)

    tenant = Tenant.lookup_user("someone@gmail.com", transport=recorder.transport)

    assert tenant == Tenant(PERSONAL_ACCOUNT_TENANT, COMMERCIAL)
    assert PERSONAL_ACCOUNT_TENANT == "9188040d-6c67-4c5b-b112-36a304b66dad"
    assert all(REALM_PATH in url for url in recorder.urls())


# A host outside the account's cloud: the domain as typed, and no ConsumerDomain.
OTHER_CLOUD = {"NameSpaceType": "CloudFederated", "cloud_instance_name": "microsoftonline.com"}


def answers_after(event: threading.Event, reply: dict[str, Any]) -> Callable[[], dict[str, Any]]:
    """Answer ``reply`` once ``event`` is set: the other host has answered first."""

    def answer() -> dict[str, Any]:
        assert event.wait(timeout=5)
        return reply

    return answer


def answers_first(event: threading.Event, reply: dict[str, Any]) -> Callable[[], dict[str, Any]]:
    """Answer ``reply`` and set ``event``."""

    def answer() -> dict[str, Any]:
        event.set()
        return reply

    return answer


def test_the_accounts_own_cloud_wins_over_a_reply_from_another_cloud() -> None:
    # Measured 2026-12-18: the US government host gives the subdomain as typed.
    first = threading.Event()
    recorder = realm_by_host(
        {
            US: answers_first(first, {**OTHER_CLOUD, "DomainName": "foo.microsoft.com"}),
            COM: answers_after(first, {**MANAGED, "DomainName": "microsoft.com"}),
        }
    )
    realm = look_up_user_realm("nobody@foo.microsoft.com", transport=recorder.transport)
    assert realm.domain == "microsoft.com"


def test_a_consumer_reply_wins_over_a_reply_from_another_cloud() -> None:
    first = threading.Event()
    recorder = realm_by_host(
        {
            US: answers_first(first, {**OTHER_CLOUD, "DomainName": "gmail.com"}),
            COM: answers_after(first, CONSUMER),
        }
    )
    realm = look_up_user_realm("someone@gmail.com", transport=recorder.transport)
    assert realm == UserRealm(domain="live.com", consumer=True)


def test_with_only_replies_from_another_cloud_their_domain_is_used() -> None:
    # A China account, with the China host not asked.
    reply = {**OTHER_CLOUD, "DomainName": "contoso.cn"}
    recorder = realm_by_host({COM: reply, US: reply})
    realm = look_up_user_realm("admin@contoso.cn", transport=recorder.transport)
    assert realm == UserRealm(domain="contoso.cn", consumer=False)


@pytest.mark.parametrize(
    ("own_host", "error"),
    [(SILENT, NetworkError), (httpx2.Response(500, text="boom"), AuthError)],
    ids=["unreached", "unexpected"],
)
def test_a_reply_from_another_cloud_does_not_stand_in_for_a_failed_own_cloud(
    own_host: Any, error: type[Exception]
) -> None:
    # Every host answers CloudFederated for an account outside its cloud, so this reply does
    # not mean the account's cloud was not asked: its host may have failed.
    recorder = realm_by_host(
        {COM: own_host, US: {**OTHER_CLOUD, "DomainName": "gmail.com"}}, oidc=COMMERCIAL_OIDC
    )
    with pytest.raises(error, match="tenant="):
        Tenant.lookup_user("someone@gmail.com", transport=recorder.transport)


def test_a_personal_address_is_not_found_in_a_cloud_without_personal_accounts() -> None:
    # Personal accounts are in the commercial cloud only; the caller's cloud is not changed.
    recorder = realm_by_host({COM: CONSUMER, US: CONSUMER, CN: CONSUMER})
    with pytest.raises(TenantNotFound, match="USGov") as caught:
        Tenant.lookup_user("someone@gmail.com", US_GOV, transport=recorder.transport)
    assert caught.value.name == "someone@gmail.com"
    assert Tenant.lookup_user(
        "someone@gmail.com", COMMERCIAL, transport=recorder.transport
    ) == Tenant(PERSONAL_ACCOUNT_TENANT, COMMERCIAL)


# ---------------------------------------------------------------------------- timeout


def test_the_lookups_wait_ten_seconds_by_default() -> None:
    # Each sign-in host answered both lookups in under 0.7 s (measured 2026-12-18).
    assert DEFAULT_LOOKUP_TIMEOUT == 10.0
    recorder = realm_by_host({COM: MANAGED, US: MANAGED}, oidc=COMMERCIAL_OIDC)

    Tenant.lookup_user("admin@contoso.com", transport=recorder.transport)

    assert {request.extensions["timeout"]["read"] for request in recorder.requests} == {10.0}
    assert {request.extensions["timeout"]["connect"] for request in recorder.requests} == {10.0}


def test_a_lookup_takes_another_timeout() -> None:
    recorder = realm_by_host({COM: MANAGED, US: MANAGED}, oidc=COMMERCIAL_OIDC)
    Tenant.lookup_user("admin@contoso.com", timeout=2.5, transport=recorder.transport)
    assert {request.extensions["timeout"]["read"] for request in recorder.requests} == {2.5}
