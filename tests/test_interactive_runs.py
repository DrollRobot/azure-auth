"""A run that can include interactive tests runs in series, and shows its prompts."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from tests.interactive_runs import selects_interactive_tests

REPO = Path(__file__).resolve().parent.parent


@pytest.mark.unit
@pytest.mark.parametrize(
    "markexpr",
    ["", "live", "interactive", "e2e", "not slow", "live and not slow", "unit or interactive"],
)
def test_an_expression_that_can_select_an_interactive_test(markexpr: str) -> None:
    assert selects_interactive_tests(markexpr)


@pytest.mark.unit
@pytest.mark.parametrize(
    "markexpr",
    ["not live", "not interactive", "live and not interactive", "unit", "not slow and not live"],
)
def test_an_expression_that_cannot_select_an_interactive_test(markexpr: str) -> None:
    assert not selects_interactive_tests(markexpr)


@pytest.mark.unit
def test_an_expression_pytest_cannot_read_runs_in_series() -> None:
    assert selects_interactive_tests("live and (")


# ---------------------------------------------------------------------------- a real run

PROJECT_CONFTEST = """
import pytest

from tests import interactive_runs


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config):
    interactive_runs.run_interactive_tests_in_series(config)


def pytest_report_header(config):
    return interactive_runs.report_header(config)
"""

PROJECT_TESTS = """
import os

import pytest

from tests.interactive_runs import print_past_capture


@pytest.mark.e2e
@pytest.mark.live
@pytest.mark.interactive
def test_interactive():
    print_past_capture("STEP: sign in")
    print("captured, so not shown")
    assert "PYTEST_XDIST_WORKER" not in os.environ


@pytest.mark.unit
def test_unit_a():
    pass


@pytest.mark.unit
def test_unit_b():
    pass
"""

PROJECT_INI = """
[pytest]
markers =
    unit: unit
    e2e: e2e
    live: live
    interactive: interactive
"""


def run_project(tmp_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run pytest, in parallel, on a small project of one interactive test and two others.

    Args:
        tmp_path: Where to write the project.
        *args: More pytest arguments, such as ``-m``.

    Returns:
        The finished run, with its output.
    """
    (tmp_path / "conftest.py").write_text(textwrap.dedent(PROJECT_CONFTEST))
    (tmp_path / "test_project.py").write_text(textwrap.dedent(PROJECT_TESTS))
    (tmp_path / "pytest.ini").write_text(textwrap.dedent(PROJECT_INI))
    env = {**os.environ, "PYTHONPATH": str(REPO)}
    env.pop("PYTEST_XDIST_WORKER", None)
    env.pop("PYTEST_ADDOPTS", None)
    return subprocess.run(  # noqa: S603 -- fixed interpreter and arguments
        [sys.executable, "-m", "pytest", "-n", "2", "-p", "no:cacheprovider", "-v", *args],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


@pytest.mark.integration
def test_a_run_that_can_select_an_interactive_test_runs_in_series(tmp_path: Path) -> None:
    run = run_project(tmp_path)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "the tests run in series" in run.stdout
    assert "[gw" not in run.stdout


@pytest.mark.integration
def test_an_interactive_tests_steps_reach_the_terminal_without_s(tmp_path: Path) -> None:
    run = run_project(tmp_path, "-m", "interactive")
    assert run.returncode == 0, run.stdout + run.stderr
    assert "STEP: sign in" in run.stdout
    assert "captured, so not shown" not in run.stdout


@pytest.mark.integration
def test_a_run_without_interactive_tests_stays_parallel(tmp_path: Path) -> None:
    run = run_project(tmp_path, "-m", "not interactive")
    assert run.returncode == 0, run.stdout + run.stderr
    assert "the tests run in series" not in run.stdout
    assert "[gw" in run.stdout
