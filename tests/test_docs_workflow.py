"""Check that the Docs workflow publishes the site with the least access it needs.

The build job runs the docs tools and every docs dependency, so it can only
read the repo. The deploy job can only publish to GitHub Pages and runs no code
from the repo. These tests fail when a later edit gives either job more access,
moves an action off its commit pin, or brings back ``mkdocs gh-deploy``.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "docs.yml"
# owner/repo[/path]@<40 hex characters>: an action pinned to one commit.
COMMIT_PIN = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


def load() -> dict[Any, Any]:
    """Read the Docs workflow.

    PyYAML follows YAML 1.1, so it reads the workflow's ``on`` key as ``True``.

    Returns:
        The parsed workflow.
    """
    workflow = yaml.safe_load(WORKFLOW.read_text("utf-8"))
    assert isinstance(workflow, dict)
    return workflow


def _steps(job: str) -> list[dict[str, Any]]:
    """Return one job's steps.

    Args:
        job: The job's key under ``jobs``.

    Returns:
        The job's steps, in order.
    """
    steps = load()["jobs"][job]["steps"]
    assert isinstance(steps, list)
    return steps


@pytest.mark.unit
def test_docs_workflow_grants_nothing_by_default() -> None:
    """The workflow-level token has no permissions; each job asks for its own."""
    assert load()["permissions"] == {}


@pytest.mark.unit
def test_docs_build_job_can_only_read() -> None:
    """The job that runs the docs tools can only read the repo."""
    assert load()["jobs"]["build"]["permissions"] == {"contents": "read"}


@pytest.mark.unit
def test_docs_only_the_deploy_job_can_write() -> None:
    """Every job but deploy, including any added later, can at most read the repo."""
    jobs = load()["jobs"]
    others = {name: job.get("permissions", {}) for name, job in jobs.items() if name != "deploy"}
    assert others
    assert {n: p for n, p in others.items() if p not in ({}, {"contents": "read"})} == {}


@pytest.mark.unit
def test_docs_deploy_job_holds_only_the_pages_rights() -> None:
    """The deploy job can only publish to Pages, and only from main."""
    deploy = load()["jobs"]["deploy"]
    assert deploy["permissions"] == {"pages": "write", "id-token": "write"}
    assert deploy["needs"] == "build"
    assert deploy["if"] == "github.ref == 'refs/heads/main'"
    assert deploy["environment"]["name"] == "github-pages"


@pytest.mark.unit
def test_docs_deploy_job_runs_no_repo_code() -> None:
    """The deploy job's only step is GitHub's deploy action: no checkout, no run step."""
    assert [step["uses"].split("@")[0] for step in _steps("deploy")] == ["actions/deploy-pages"]


@pytest.mark.unit
def test_docs_workflow_pins_every_action_to_a_commit() -> None:
    """Every action is pinned to a full commit SHA, since the built site is published."""
    uses = [step["uses"] for job in load()["jobs"] for step in _steps(job) if "uses" in step]
    assert uses
    assert [u for u in uses if not COMMIT_PIN.match(u)] == []


@pytest.mark.unit
def test_docs_build_keeps_no_token_and_no_cache() -> None:
    """The checkout keeps no token, uv reads no cache, and no step runs gh-deploy."""
    steps = _steps("build")
    checkouts = [s for s in steps if s.get("uses", "").startswith("actions/checkout@")]
    setups = [s for s in steps if s.get("uses", "").startswith("astral-sh/setup-uv@")]
    assert checkouts
    assert setups
    assert all(s["with"]["persist-credentials"] is False for s in checkouts)
    assert all(s["with"]["enable-cache"] is False for s in setups)
    assert not any("gh-deploy" in s.get("run", "") for s in steps)


@pytest.mark.unit
def test_docs_build_installs_only_the_docs_tools() -> None:
    """The build installs the docs group alone: no dev tools run in the job that is published."""
    runs = [step.get("run", "") for step in _steps("build")]
    assert "uv sync --locked --no-default-groups --group docs" in runs


@pytest.mark.unit
def test_docs_build_uses_zensical_in_strict_mode() -> None:
    """The site is built with Zensical, and a broken link or anchor stops the publish."""
    runs = [step.get("run", "") for step in _steps("build")]
    assert "uv run zensical build --strict" in runs


@pytest.mark.unit
def test_docs_workflow_runs_on_every_push_to_main_or_by_hand() -> None:
    """Every push to main republishes the site, with no path filter, and a person can run it.

    No other trigger: for some, such as ``pull_request_target``, ``github.ref`` is
    main, so the deploy job's ``if`` would let them publish.
    """
    triggers = load()[True]
    assert set(triggers) == {"push", "workflow_dispatch"}
    assert triggers["push"] == {"branches": ["main"]}
