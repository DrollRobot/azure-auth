"""Unit tests for the pure helpers in ``tests/live/support.py``.

``restore_baseline`` itself signs in to Entra and edits grants, and is exercised by every live
run. What is tested here are the checks it makes: that a token missing a baseline scope is
caught, and that the tenant-wide grant is what has to carry the baseline. Scopes beyond the
baseline are found in the grants, not the token, so the token check does not report them. The
certificate clean-up's test for a certificate already removed is tested here too.

The GDAP tests' read-only guard is tested here too, offline, because the live tests that use it
must never be the first place it is seen to refuse a write.
"""

from __future__ import annotations

import base64
import functools
import json
import threading
import time
import types
from collections.abc import Callable
from pathlib import Path

import httpx2
import pytest

from azure_auth import AuthContext, ExchangeClient, GraphError, Tenant
from azure_auth.clouds import COMMERCIAL
from azure_auth.sync import ExchangeClient as BlockingExchangeClient
from tests import alert_user
from tests.fake_http import Recorder, fake_jwt, ok
from tests.fakes import FakeMsal, token_result
from tests.live import support, test_gdap, test_gdap_fallback, test_graph_client
from tests.live.support import (
    BASELINE_SCOPES,
    ReadOnlyCmdlets,
    _holds_baseline,
    cancel_alarm,
    is_test_user,
    key_already_removed,
    missing_scopes,
    token_claims,
    token_scopes,
    token_user,
    walkthrough,
    walkthrough_if_waiting,
)

pytestmark = [pytest.mark.unit]


def jwt_with(scp: str | None) -> str:
    """Build an unsigned JWT whose payload carries the given ``scp`` claim, or none.

    Args:
        scp: The space-separated scopes, or ``None`` for a payload without the claim.

    Returns:
        A three-segment token. The segments are unpadded, as Entra's are.
    """

    def segment(claims: dict[str, str]) -> str:
        raw = json.dumps(claims).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    payload = {} if scp is None else {"scp": scp}
    return f"{segment({'alg': 'none'})}.{segment(payload)}.signature"


@pytest.mark.parametrize("module", [test_gdap, test_gdap_fallback])
def test_gdap_tests_run_without_the_graph_setting(module: types.ModuleType) -> None:
    """GDAP needs no consent in the partner tenant, so ``AZURE_AUTH_TEST_GRAPH`` skips none."""
    marked = [module, *(value for name, value in vars(module).items() if name.startswith("test_"))]
    reasons = [
        mark.kwargs.get("reason", "")
        for target in marked
        for mark in getattr(target, "pytestmark", [])
    ]
    assert "set AZURE_AUTH_TEST_GRAPH=1" not in reasons


@pytest.mark.parametrize("module", [test_gdap, test_gdap_fallback])
def test_gdap_tests_leave_consent_as_it_is(module: types.ModuleType) -> None:
    assert module.__file__ is not None
    assert not support.uses_consent_baseline(Path(module.__file__))


def test_other_live_tests_start_from_the_consent_baseline() -> None:
    assert test_graph_client.__file__ is not None
    assert support.uses_consent_baseline(Path(test_graph_client.__file__))


def test_token_scopes_reads_the_scp_claim() -> None:
    token = jwt_with("User.Read Application.Read.All")
    assert token_scopes(token) == {"User.Read", "Application.Read.All"}


def test_token_scopes_is_empty_without_the_claim() -> None:
    assert token_scopes(jwt_with(None)) == set()


def test_missing_scopes_names_what_the_token_lacks() -> None:
    token = jwt_with("User.Read")
    assert missing_scopes(token, ["User.Read", "AuditLog.Read.All"]) == {"AuditLog.Read.All"}


def test_missing_scopes_is_empty_when_the_token_carries_more_than_required() -> None:
    # Only what is missing is reported; what is beyond the baseline is read from the grants.
    token = jwt_with("User.Read AuditLog.Read.All Mail.Read")
    assert missing_scopes(token, ["User.Read"]) == set()


def test_token_claims_reads_the_payload() -> None:
    assert token_claims(fake_jwt(tid="t", scp="a b")) == {"tid": "t", "scp": "a b"}


def test_token_user_takes_the_v2_claim_first_and_the_v1_claims_after() -> None:
    assert token_user(fake_jwt(preferred_username="a@x.com", upn="b@x.com")) == "a@x.com"
    assert token_user(fake_jwt(upn="b@x.com")) == "b@x.com"
    assert token_user(fake_jwt(unique_name="c@x.com")) == "c@x.com"
    assert token_user(fake_jwt(sub="nobody")) is None


def test_the_configured_user_is_recognised_as_a_member(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(support, "USERNAME", "Admin@Contoso.com")
    assert is_test_user("admin@contoso.com")
    assert not is_test_user("other@contoso.com")
    assert not is_test_user(None)


def test_the_configured_user_is_recognised_as_a_guest(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(support, "USERNAME", "someone@outlook.com")
    assert is_test_user("someone_outlook.com#EXT#@someoneoutlook.onmicrosoft.com")
    assert not is_test_user("other_outlook.com#EXT#@someoneoutlook.onmicrosoft.com")
    assert not is_test_user("someone_outlook.com@someoneoutlook.onmicrosoft.com")


@pytest.fixture
def alarms(monkeypatch: pytest.MonkeyPatch) -> list[None]:
    """Record the alarm instead of sounding it, and make a forced sign-in's wait short."""
    sounded: list[None] = []
    monkeypatch.setattr(alert_user, "main_for_tests", lambda: sounded.append(None))
    monkeypatch.setattr(support, "FORCED_SIGN_IN_ALARM_SECONDS", 0.01)
    return sounded


def test_a_forced_sign_in_prints_its_steps_at_once_and_sounds_the_alarm_later(
    alarms: list[None], monkeypatch: pytest.MonkeyPatch
) -> None:
    printed: list[str] = []
    monkeypatch.setattr(support, "print_past_capture", printed.append)
    walkthrough("In the browser window, sign in with X.")
    assert "1. In the browser window, sign in with X." in "".join(printed)
    alarm = support._forced_alarm
    assert alarm is not None
    alarm.join(5)
    assert alarms == [None]


def test_a_sign_in_that_returns_in_time_sounds_no_alarm(
    alarms: list[None], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(support, "FORCED_SIGN_IN_ALARM_SECONDS", 5.0)
    walkthrough("In the browser window, sign in with X.")
    alarm = support._forced_alarm
    cancel_alarm()
    assert alarm is not None
    alarm.join(5)
    assert alarms == []


def test_a_sign_in_still_waiting_prints_its_steps_and_sounds_the_alarm(
    alarms: list[None], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(support, "PROMPT_ALARM_SECONDS", 0.01)
    printed: list[str] = []
    called = threading.Event()
    monkeypatch.setattr(support, "print_past_capture", printed.append)
    monkeypatch.setattr(alert_user, "main_for_tests", called.set)
    with walkthrough_if_waiting("In the browser window, sign in with X."):
        assert called.wait(5)
    assert "1. In the browser window, sign in with X." in "".join(printed)


def test_a_sign_in_returning_mid_print_waits_for_the_print_to_finish(
    alarms: list[None], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Regression: the return did not wait, so pytest could go on to teardown while the
    # timer thread still had its capture turned off.
    monkeypatch.setattr(support, "PROMPT_ALARM_SECONDS", 0.01)
    started = threading.Event()
    events: list[str] = []

    def slow_print(text: str) -> None:
        started.set()
        time.sleep(0.2)
        events.append("printed")

    monkeypatch.setattr(support, "print_past_capture", slow_print)
    with walkthrough_if_waiting("In the browser window, sign in with X."):
        assert started.wait(5)
    events.append("returned")
    assert events == ["printed", "returned"]


def test_a_sign_in_that_has_returned_prints_nothing_when_its_timer_fires(
    alarms: list[None], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Regression: a timer that fired as the sign-in returned still printed its steps,
    # turning pytest's capture off and on from outside the test.
    fired: list[Callable[[], None]] = []

    class _HeldTimer:
        """A timer that never fires by itself: the test fires it."""

        daemon = False

        def __init__(
            self, interval: float, function: Callable[..., None], args: tuple[str, ...] = ()
        ) -> None:
            fired.append(functools.partial(function, *args))

        def start(self) -> None:
            pass

        def cancel(self) -> None:
            pass

    printed: list[str] = []
    monkeypatch.setattr(support, "print_past_capture", printed.append)
    held = types.SimpleNamespace(Timer=_HeldTimer, Lock=threading.Lock)
    monkeypatch.setattr(support, "threading", held)
    with walkthrough_if_waiting("In the browser window, sign in with X."):
        pass
    fired[0]()
    assert printed == []
    assert alarms == []


def test_the_baseline_has_to_be_in_a_tenant_wide_grant_for_graph() -> None:
    scopes = " ".join(BASELINE_SCOPES)
    wide = {"consentType": "AllPrincipals", "resourceId": "graph", "scope": f"{scopes} Extra"}
    assert _holds_baseline([wide], "graph")
    # A per-user grant covers only its user, not the non-administrator or anyone else.
    assert not _holds_baseline([{**wide, "consentType": "Principal"}], "graph")
    assert not _holds_baseline([{**wide, "scope": " ".join(BASELINE_SCOPES[1:])}], "graph")
    # The same scope names on another API are not the baseline scopes.
    assert not _holds_baseline([{**wide, "resourceId": "exchange"}], "graph")
    assert not _holds_baseline([], "graph")


REMOVE_KEY = "POST https://graph.microsoft.com/v1.0/applications/app/removeKey"


@pytest.mark.regression
def test_removing_a_certificate_already_gone_counts_as_removed() -> None:
    error = GraphError(
        f"{REMOVE_KEY} -> 400 Request_BadRequest: No credentials found to be removed.",
        status=400,
        code="Request_BadRequest",
    )
    assert key_already_removed(error)


@pytest.mark.parametrize(
    ("status", "text"),
    [
        (400, "Request_BadRequest: Invalid proof."),
        (403, "Authorization_RequestDenied: Insufficient privileges."),
        (500, "No credentials found to be removed."),
    ],
)
def test_any_other_refusal_to_remove_a_certificate_is_an_error(status: int, text: str) -> None:
    error = GraphError(f"{REMOVE_KEY} -> {status} {text}", status=status)
    assert not key_already_removed(error)


TENANT_GUID = "11111111-2222-3333-4444-555555555555"
INVOKE_COMMAND = f"https://outlook.office365.com/adminapi/beta/{TENANT_GUID}/InvokeCommand"


def invoke_command(cmdlet: str) -> httpx2.Request:
    """Build the request an Exchange client sends to run a cmdlet.

    Args:
        cmdlet: The cmdlet's name.

    Returns:
        The request.
    """
    body = {"CmdletInput": {"CmdletName": cmdlet, "Parameters": {}}}
    return httpx2.Request("POST", INVOKE_COMMAND, json=body)


def test_the_read_only_guard_sends_a_listed_cmdlet() -> None:
    recorder = Recorder([ok({"value": []})])
    guard = ReadOnlyCmdlets(recorder.transport)
    response = guard.handle_request(invoke_command("Get-OrganizationConfig"))
    assert response.status_code == 200
    assert len(recorder.requests) == len(guard.requests) == 1


@pytest.mark.parametrize(
    "path",
    ["Mailbox", "Mailbox?PropertySet=Audit&$select=UserPrincipalName", "Mailbox?$skiptoken=2"],
    ids=["bare", "with-options", "next-page"],
)
def test_the_read_only_guard_sends_a_listed_read(path: str) -> None:
    recorder = Recorder([ok({"value": []})])
    guard = ReadOnlyCmdlets(recorder.transport)
    response = guard.handle_request(
        httpx2.Request("GET", INVOKE_COMMAND.replace("InvokeCommand", path))
    )
    assert response.status_code == 200
    assert len(recorder.requests) == len(guard.requests) == 1


@pytest.mark.parametrize(
    "request_",
    [
        invoke_command("Set-OrganizationConfig"),
        invoke_command("Remove-Mailbox"),
        invoke_command("Get-Mailbox"),
        httpx2.Request("POST", INVOKE_COMMAND, content=b"not json"),
        httpx2.Request("POST", INVOKE_COMMAND, json={"CmdletInput": {"CmdletName": ["Get-X"]}}),
        httpx2.Request("GET", INVOKE_COMMAND),
        httpx2.Request(
            "POST",
            INVOKE_COMMAND.replace("InvokeCommand", "Other"),
            json={"CmdletInput": {"CmdletName": "Get-OrganizationConfig"}},
        ),
        httpx2.Request("GET", INVOKE_COMMAND.replace("InvokeCommand", "CasMailbox")),
        httpx2.Request("GET", INVOKE_COMMAND.replace("InvokeCommand", "Mailbox('dXNlcg==')")),
        httpx2.Request(
            "GET", INVOKE_COMMAND.replace("InvokeCommand", "Mailbox('dXNlcg==')/MailboxPermission")
        ),
        httpx2.Request("POST", INVOKE_COMMAND.replace("InvokeCommand", "Mailbox")),
    ],
    ids=[
        "write",
        "remove",
        "unlisted-read",
        "no-json",
        "odd-name",
        "get",
        "other-endpoint",
        "unlisted-collection",
        "key-path",
        "under-a-mailbox",
        "post-to-a-collection",
    ],
)
def test_the_read_only_guard_refuses_anything_else_unsent(request_: httpx2.Request) -> None:
    recorder = Recorder([ok()])
    guard = ReadOnlyCmdlets(recorder.transport)
    with pytest.raises(pytest.fail.Exception, match="refused to send"):
        guard.handle_request(request_)
    assert recorder.requests == guard.requests == []


@pytest.mark.anyio
async def test_the_read_only_guard_checks_asynchronous_requests_too() -> None:
    recorder = Recorder([ok({"value": []})])
    guard = ReadOnlyCmdlets(recorder.transport)
    await guard.handle_async_request(invoke_command("Get-OrganizationConfig"))
    with pytest.raises(pytest.fail.Exception, match="refused to send"):
        await guard.handle_async_request(invoke_command("Set-OrganizationConfig"))
    assert len(recorder.requests) == 1


@pytest.fixture
def exchange_auth(fake_msal: FakeMsal) -> AuthContext:
    """A user-flow context whose every token request succeeds, for the Exchange clients."""
    token = fake_jwt(tid=TENANT_GUID)
    fake_msal.accounts = [{"username": "admin@partner.com"}]
    fake_msal.silent = lambda call: token_result(token)
    return AuthContext(Tenant(TENANT_GUID, COMMERCIAL), username="admin@partner.com")


@pytest.mark.anyio
async def test_no_exchange_client_can_get_a_write_past_the_read_only_guard(
    exchange_auth: AuthContext,
) -> None:
    """The refusal reaches the caller through the client, which neither sends nor retries.

    The clients catch exceptions to retry and to report errors; the guard fails the test with
    a ``BaseException``, which they cannot catch.
    """
    recorder = Recorder([ok({"value": [{"Name": "partner.onmicrosoft.com"}]})])
    guard = ReadOnlyCmdlets(recorder.transport)
    async with ExchangeClient(exchange_auth, transport=guard) as exchange:
        assert await exchange.run("Get-OrganizationConfig") == [{"Name": "partner.onmicrosoft.com"}]
        with pytest.raises(pytest.fail.Exception, match="refused to send"):
            await exchange.run("Set-OrganizationConfig", Confirm=False)
    guard = ReadOnlyCmdlets(recorder.transport)
    with (
        BlockingExchangeClient(exchange_auth, transport=guard) as blocking,
        pytest.raises(pytest.fail.Exception, match="refused to send"),
    ):
        blocking.run("Remove-Mailbox", Identity="a@partner.com", Confirm=False)
    assert [body["CmdletInput"]["CmdletName"] for body in recorder.bodies()] == [
        "Get-OrganizationConfig"
    ]
