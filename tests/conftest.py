"""Shared pytest fixtures.

Tests are tagged with the marker taxonomy documented in AGENTS.TESTING.md.
The dependency axis is what gates external resources:

Live tests (marked @pytest.mark.live) require a real external resource --
network, secrets, a live tenant, or a third-party API.
Select on that axis with:

    pytest -m "not live"   # offline tests only (the default pre-commit run)
    pytest -m live         # live tests only
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from azure_auth.auth import cache as cache_module
from tests import interactive_runs
from tests.fakes import FakeMsal

# ---------------------------------------------------------------------------
# Interactive tests: in series, with their prompts on screen
# ---------------------------------------------------------------------------


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config: pytest.Config) -> None:
    """Run in series when the run can include an interactive test (tests/interactive_runs.py)."""
    interactive_runs.run_interactive_tests_in_series(config)


def pytest_report_header(config: pytest.Config) -> str | None:
    """Say in the header when interactive tests made the run go in series."""
    return interactive_runs.report_header(config)


# ---------------------------------------------------------------------------
# Destructive-test opt-in gates
# ---------------------------------------------------------------------------


def pytest_addoption(parser: pytest.Parser) -> None:
    """Register the opt-in flags: the two destructive categories and the customer grant test."""
    parser.addoption(
        "--run-destructive-local",
        action="store_true",
        default=False,
        help="collect tests that mutate this host (still requires DISPOSABLE_ENVIRONMENT=1)",
    )
    parser.addoption(
        "--run-destructive-remote",
        action="store_true",
        default=False,
        help=(
            "collect tests that mutate a remote system "
            "(still requires tests/verify_remote_disposable.py to exit 0)"
        ),
    )
    parser.addoption(
        "--grant-when-possible",
        action="store_true",
        default=False,
        help=(
            "collect the one live GDAP test that writes to a customer tenant: it adds a scope "
            "to the application's consent grant there and removes it again"
        ),
    )


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Skip each destructive category unless its own flag was passed.

    The flags are the only way in: no environment variable or setting stands in for them, so
    every run that can change something outside this host asks for it on the command line.
    It also refuses an interactive test whose marks tests/interactive_runs.py does not know.
    """
    interactive_runs.check_interactive_marks(items)
    skip_local = pytest.mark.skip(
        reason="destructive_local: needs --run-destructive-local (disposable host only)"
    )
    skip_remote = pytest.mark.skip(
        reason="destructive_remote: needs --run-destructive-remote (disposable remote target only)"
    )
    skip_grant = pytest.mark.skip(
        reason="grant_when_possible: needs --grant-when-possible (writes to a customer tenant)"
    )
    run_local = config.getoption("--run-destructive-local")
    run_remote = config.getoption("--run-destructive-remote")
    run_grant = config.getoption("--grant-when-possible")
    for item in items:
        if "destructive_local" in item.keywords and not run_local:
            item.add_marker(skip_local)
        if "destructive_remote" in item.keywords and not run_remote:
            item.add_marker(skip_remote)
        if item.get_closest_marker("grant_when_possible") and not run_grant:
            item.add_marker(skip_grant)


@pytest.fixture(autouse=True)
def _require_disposable_local(request: pytest.FixtureRequest) -> None:
    """Fail destructive_local tests unless DISPOSABLE_ENVIRONMENT=1 is set.

    Defense-in-depth: --run-destructive-local signals intent, but this guard
    proves the test is running on a host that is safe to mutate. Set
    DISPOSABLE_ENVIRONMENT=1 only in the throwaway VM/container image, never
    on a real workstation.
    """
    if request.node.get_closest_marker("destructive_local") is None:
        return
    # Compare to the literal "1" -- fail-closed. Unset, "0", and any other value
    # all count as non-disposable. Do NOT rewrite this as a truthiness check
    # (`if not os.environ.get(...)`): the string "0" is truthy in Python, so that
    # would arm destructive tests on a host explicitly marked "0" (safe).
    if os.environ.get("DISPOSABLE_ENVIRONMENT") != "1":
        pytest.fail(
            "refusing to run destructive_local test: DISPOSABLE_ENVIRONMENT is not '1' "
            f"(got {os.environ.get('DISPOSABLE_ENVIRONMENT')!r}). This test mutates the "
            "host/device running pytest and must run only on a disposable VM/container.",
            pytrace=False,
        )


@pytest.fixture(scope="session")
def _remote_disposable_confirmed() -> bool:
    """Run tests/verify_remote_disposable.py once per session.

    Session-scoped and lazily materialized: only invoked the first time a
    destructive_remote test actually requests it (see
    _require_disposable_remote), so a session with no destructive_remote
    tests never shells out at all. Re-verifying every session rather than
    caching across runs is deliberate -- a target's disposability can
    change, and a stale "yes" is exactly the failure mode this mechanism
    exists to avoid.
    """
    script = Path(__file__).resolve().parent / "verify_remote_disposable.py"
    if not script.exists():
        return False
    # The script signs in from the live tests' disk cache, which this process writes only
    # when flushed: write the tokens the run has so far, so it finds them.
    for cache in list(cache_module._disk_caches.values()):
        cache.flush()
    result = subprocess.run(  # noqa: S603 (fixed argv list, no shell)
        [sys.executable, str(script)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.stdout:
        print(result.stdout, end="")
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    return result.returncode == 0


@pytest.fixture(autouse=True)
def _require_disposable_remote(request: pytest.FixtureRequest) -> None:
    """Fail destructive_remote tests unless the remote target verifies as disposable.

    Defense-in-depth: --run-destructive-remote signals intent, but this guard
    proves the *specific target this project is currently configured to
    point at* has been marked disposable, by asking
    tests/verify_remote_disposable.py -- never by trusting a local file or
    environment variable.
    """
    if request.node.get_closest_marker("destructive_remote") is None:
        return
    if not request.getfixturevalue("_remote_disposable_confirmed"):
        pytest.fail(
            "refusing to run destructive_remote test: tests/verify_remote_disposable.py "
            "did not confirm the remote target as disposable. This test mutates a remote "
            "system and must run only against a target explicitly marked safe (see "
            "scripts/mark_remote_disposable.py and AGENTS.TESTING.md).",
            pytrace=False,
        )


# ---------------------------------------------------------------------------
# Project fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def anyio_backend() -> str:
    """Run ``@pytest.mark.anyio`` tests on asyncio only."""
    return "asyncio"


@pytest.fixture
def fake_msal(monkeypatch: pytest.MonkeyPatch) -> FakeMsal:
    """Replace the ``msal`` module used by ``AuthContext`` with a scriptable fake."""
    fake = FakeMsal()
    monkeypatch.setattr("azure_auth.auth.context.msal", fake)
    return fake
