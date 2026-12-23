"""Keep a run that can include interactive tests in one process, and its prompts on screen.

``pyproject.toml`` runs the tests in parallel (pytest-xdist, ``-n auto``). An interactive test
waits for a person at a sign-in window, so in parallel every worker opens its window at once.
And a worker's output never reaches the terminal, so the steps that tell the person what to
do in each window are lost. :func:`run_interactive_tests_in_series` turns parallel runs off
for any run whose mark expression can select an interactive test; :func:`print_past_capture`
prints the steps even while pytest captures the test's output, so no ``-s`` is needed.
"""

from __future__ import annotations

import itertools
import sys

import pytest

# The marks every interactive test has: an interactive test is a live e2e test.
INTERACTIVE_MARKS = frozenset({"interactive", "live", "e2e"})
# The other marks some interactive tests have. An expression naming one can select an
# interactive test whether it asks for the mark or for its absence, so each is tried both ways.
# check_interactive_marks keeps this list in step with the tests.
OTHER_INTERACTIVE_MARKS = frozenset({"slow", "regression", "anyio"})
# pytest's own marks, which say how a test runs and not what kind of test it is.
_PYTEST_MARKS = frozenset(
    {"skip", "skipif", "xfail", "parametrize", "usefixtures", "filterwarnings"}
)

_SERIAL = pytest.StashKey[bool]()
_config: pytest.Config | None = None


def selects_interactive_tests(markexpr: str) -> bool:
    """Whether a ``-m`` expression can select an interactive test.

    The expression is tried with :data:`INTERACTIVE_MARKS` present, every other mark absent,
    and each of :data:`OTHER_INTERACTIVE_MARKS` both present and absent, since an interactive
    test may or may not carry it.

    Args:
        markexpr: The expression given to ``-m``; empty for none.

    Returns:
        ``True`` if any of those tries selects, or pytest cannot read the expression.
    """
    if not markexpr.strip():
        return True
    try:
        # pytest's own parser for -m: private, so any failure counts as "can select".
        from _pytest.mark.expression import Expression

        expression = Expression.compile(markexpr)
        others = sorted(OTHER_INTERACTIVE_MARKS)
        for carried in itertools.product((False, True), repeat=len(others)):
            present = INTERACTIVE_MARKS | {m for m, on in zip(others, carried, strict=True) if on}
            if expression.evaluate(lambda name, /, present=present, **kwargs: name in present):
                return True
        return False
    except Exception:
        return True


def check_interactive_marks(items: list[pytest.Item]) -> None:
    """Refuse a run in which an interactive test has a mark the selector does not try.

    :func:`selects_interactive_tests` decides before the tests are collected, from the marks
    listed here. A new mark on an interactive test would let ``-m <that mark>`` run it in
    parallel, so collection stops until the mark is added to
    :data:`OTHER_INTERACTIVE_MARKS`.

    Args:
        items: The collected tests, before ``-m`` deselects any.

    Raises:
        pytest.UsageError: An interactive test has a mark that is not listed.
    """
    known = INTERACTIVE_MARKS | OTHER_INTERACTIVE_MARKS | _PYTEST_MARKS
    for item in items:
        if item.get_closest_marker("interactive") is None:
            continue
        unknown = sorted({m.name for m in item.iter_markers()} - known)
        if unknown:
            raise pytest.UsageError(
                f"{item.nodeid} is interactive and has the mark(s) {', '.join(unknown)}. Add "
                "them to OTHER_INTERACTIVE_MARKS in tests/interactive_runs.py, so that a run "
                "selecting them keeps interactive tests in series."
            )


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
