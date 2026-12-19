"""Keep a run that can include interactive tests in one process, and its prompts on screen.

``pyproject.toml`` runs the tests in parallel (pytest-xdist, ``-n auto``). An interactive test
waits for a person at a sign-in window, so in parallel every worker opens its window at once.
And a worker's output never reaches the terminal, so the steps that tell the person what to
do in each window are lost. :func:`run_interactive_tests_in_series` turns parallel runs off
for any run whose mark expression can select an interactive test; :func:`print_past_capture`
prints the steps even while pytest captures the test's output, so no ``-s`` is needed.
"""

from __future__ import annotations

import sys

import pytest

# The marks every interactive test has: an interactive test is a live e2e test.
INTERACTIVE_MARKS = frozenset({"interactive", "live", "e2e"})

_SERIAL = pytest.StashKey[bool]()
_config: pytest.Config | None = None


def selects_interactive_tests(markexpr: str) -> bool:
    """Whether a ``-m`` expression can select an interactive test.

    Args:
        markexpr: The expression given to ``-m``; empty for none.

    Returns:
        ``True`` if a test with :data:`INTERACTIVE_MARKS` would be selected, or pytest
        cannot read the expression.
    """
    if not markexpr.strip():
        return True
    try:
        # pytest's own parser for -m: private, so any failure counts as "can select".
        from _pytest.mark.expression import Expression

        return Expression.compile(markexpr).evaluate(
            lambda name, /, **kwargs: name in INTERACTIVE_MARKS
        )
    except Exception:
        return True


def run_interactive_tests_in_series(config: pytest.Config) -> None:
    """Turn parallel runs off when the run can include an interactive test.

    Call it from a ``pytest_configure`` that runs before pytest-xdist's, which starts the
    workers only when the distribution mode is not ``"no"``. In a worker the mode is already
    ``"no"``, so nothing changes there.

    Args:
        config: The run's configuration.
    """
    global _config
    _config = config
    if getattr(config.option, "dist", "no") == "no":
        return
    if selects_interactive_tests(config.option.markexpr or ""):
        config.option.dist = "no"
        config.option.numprocesses = 0
        config.option.tx = []
        config.stash[_SERIAL] = True


def report_header(config: pytest.Config) -> str | None:
    """The line the run's header shows when interactive tests turned parallel runs off.

    Args:
        config: The run's configuration.

    Returns:
        The line, or ``None`` when the run is as configured.
    """
    if config.stash.get(_SERIAL, False):
        return (
            "interactive tests may run, so the tests run in series; "
            "-m 'not interactive' runs them in parallel"
        )
    return None


def print_past_capture(text: str) -> None:
    """Print to the terminal even while pytest captures the running test's output.

    Args:
        text: What to print.
    """
    capture = _config.pluginmanager.getplugin("capturemanager") if _config else None
    if capture is None:
        print(text, flush=True)
        return
    with capture.global_and_fixture_disabled():
        sys.stdout.write(text + "\n")
        sys.stdout.flush()
