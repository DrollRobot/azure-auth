"""Tests for tests/secrets_push_check.py, the pre-push gate for detect-secrets findings.

The gate runs when a branch is pushed, not at each commit, so agents can commit
between audits. It reads the baseline in every unpushed commit: a finding that
one commit adds and a later commit removes is gone from the latest baseline, but
the push still publishes it in the older commit.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.secrets_push_check import (
    BaselineError,
    Finding,
    parse_baseline,
    removed_before_push,
    unaudited,
)

_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _ROOT / "tests" / "secrets_push_check.py"
_BASELINE = ".secrets.baseline"


def _finding(
    filename: str = "src/app.py",
    hashed: str = "hash-a",
    is_secret: bool | None = None,
) -> Finding:
    """Build a finding with fixed line and type, for the pure-function tests."""
    return Finding(
        filename=filename, line_number=3, kind="Secret Keyword", hashed=hashed, is_secret=is_secret
    )


# ---------------------------------------------------------------------------
# Unit tests: reading a baseline
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_parse_baseline_reads_each_entry() -> None:
    text = json.dumps(
        {
            "version": "1.5.0",
            "results": {
                "src/app.py": [
                    {
                        "type": "Secret Keyword",
                        "filename": "src/app.py",
                        "hashed_secret": "hash-a",
                        "is_verified": False,
                        "line_number": 3,
                        "is_secret": False,
                    },
                    {
                        "type": "Basic Auth Credentials",
                        "filename": "src/app.py",
                        "hashed_secret": "hash-b",
                        "is_verified": False,
                        "line_number": 9,
                    },
                ]
            },
        }
    )

    assert parse_baseline(text) == [
        Finding("src/app.py", 3, "Secret Keyword", "hash-a", False),
        Finding("src/app.py", 9, "Basic Auth Credentials", "hash-b", None),
    ]


@pytest.mark.unit
@pytest.mark.parametrize("text", ["{not json", "[]", '{"results": []}', '{"results": {"a": [1]}}'])
def test_parse_baseline_rejects_text_that_is_not_a_baseline(text: str) -> None:
    with pytest.raises(BaselineError):
        parse_baseline(text)


# ---------------------------------------------------------------------------
# Unit tests: which findings block the push
# ---------------------------------------------------------------------------


@pytest.mark.unit
def test_unaudited_keeps_every_finding_not_labeled_false_positive() -> None:
    audited = _finding(hashed="hash-a", is_secret=False)
    unreviewed = _finding(hashed="hash-b", is_secret=None)
    real = _finding(hashed="hash-c", is_secret=True)

    assert unaudited([audited, unreviewed, real]) == [unreviewed, real]


@pytest.mark.unit
def test_finding_added_and_removed_is_reported_against_the_commit_that_added_it() -> None:
    finding = _finding()
    unpushed = [("c1", []), ("c2", [finding]), ("c3", [finding]), ("c4", [])]

    assert removed_before_push([], unpushed, published=[[]]) == [("c2", finding)]


@pytest.mark.unit
def test_finding_still_in_the_pushed_baseline_is_not_reported_as_removed() -> None:
    finding = _finding()

    assert removed_before_push([finding], [("c1", [finding])], published=[[]]) == []


@pytest.mark.unit
def test_finding_already_published_may_be_removed() -> None:
    finding = _finding(is_secret=False)
    unpushed = [("c1", [finding]), ("c2", [])]

    assert removed_before_push([], unpushed, published=[[finding]]) == []


@pytest.mark.unit
def test_finding_labeled_false_positive_in_an_unpushed_commit_may_be_removed() -> None:
    labeled = _finding(is_secret=False)
    unpushed = [("c1", [_finding()]), ("c2", [labeled]), ("c3", [])]

    assert removed_before_push([], unpushed, published=[[]]) == []


@pytest.mark.unit
def test_real_secret_label_overrules_an_earlier_false_positive_label() -> None:
    first = _finding(is_secret=False)
    unpushed = [("c1", [first]), ("c2", [_finding(is_secret=True)]), ("c3", [])]

    assert removed_before_push([], unpushed, published=[[]]) == [("c1", first)]


@pytest.mark.unit
def test_finding_that_moved_to_another_file_matches_by_its_hash() -> None:
    before = _finding(filename="src/old.py")
    after = _finding(filename="src/new.py", is_secret=False)

    assert removed_before_push([after], [("c1", [before])], published=[[]]) == []


# ---------------------------------------------------------------------------
# Integration tests: the script against real git repositories
# ---------------------------------------------------------------------------


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    """An environment for git that ignores this machine's git config and GIT_* variables.

    Under a hook, git exports GIT_DIR, which would point these git calls at
    this repo instead of the temporary one.
    """
    empty_config = tmp_path / "empty.gitconfig"
    empty_config.write_text("", encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "PRE_COMMIT"))}
    env.update(
        {
            "GIT_CONFIG_GLOBAL": str(empty_config),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Author",
            "GIT_AUTHOR_EMAIL": "author@example.invalid",
            "GIT_COMMITTER_NAME": "Committer",
            "GIT_COMMITTER_EMAIL": "committer@example.invalid",
        }
    )
    return env


def _git(env: dict[str, str], cwd: Path, *args: str) -> str:
    """Run git in ``cwd``, failing the test if git fails."""
    result = subprocess.run(  # noqa: S603  (fixed argv list, no shell)
        ["git", *args],  # noqa: S607  (PATH lookup is deliberate)
        cwd=cwd,
        env=env,
        capture_output=True,
        encoding="utf-8",
        check=True,
    )
    return result.stdout.strip()


def _entry(filename: str, hashed: str, is_secret: bool | None = None) -> dict[str, object]:
    """Return one baseline entry, with every field detect-secrets writes."""
    entry: dict[str, object] = {
        "type": "Secret Keyword",
        "filename": filename,
        "hashed_secret": hashed,
        "is_verified": False,
        "line_number": 3,
    }
    if is_secret is not None:
        entry["is_secret"] = is_secret
    return entry


def _write_baseline(repo: Path, *entries: dict[str, object]) -> None:
    """Write ``.secrets.baseline`` in ``repo`` holding ``entries``."""
    results: dict[str, list[dict[str, object]]] = {}
    for entry in entries:
        results.setdefault(str(entry["filename"]), []).append(entry)
    baseline = {
        "version": "1.5.0",
        "plugins_used": [],
        "filters_used": [],
        "results": results,
        "generated_at": "2026-01-01T00:00:00Z",
    }
    (repo / _BASELINE).write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")


def _commit_baseline(
    env: dict[str, str], repo: Path, message: str, *entries: dict[str, object]
) -> str:
    """Commit a baseline holding ``entries``; return the new commit's short hash."""
    _write_baseline(repo, *entries)
    _git(env, repo, "add", _BASELINE)
    _git(env, repo, "commit", "-q", "-m", message)
    return _git(env, repo, "rev-parse", "--short", "HEAD")


def _check(env: dict[str, str], repo: Path, **push: str) -> subprocess.CompletedProcess[str]:
    """Run the push check in ``repo``, with ``push`` as the variables pre-commit sets."""
    return subprocess.run(  # noqa: S603  (fixed argv list, no shell)
        [sys.executable, str(_SCRIPT), "--baseline", _BASELINE],
        cwd=repo,
        env={**env, **push},
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
    )


# Audited when it was pushed, and present in every later baseline unless a test drops it.
_PUBLISHED = _entry("docs/example.md", "hash-published", is_secret=False)


@pytest.fixture
def repo(tmp_path: Path, env: dict[str, str]) -> Path:
    """A clone whose one commit, with an audited baseline, is pushed."""
    remote = tmp_path / "remote.git"
    _git(env, tmp_path, "init", "-q", "--bare", "-b", "develop", str(remote))
    work = tmp_path / "work"
    _git(env, tmp_path, "clone", "-q", str(remote), str(work))
    _git(env, work, "checkout", "-q", "-b", "develop")
    _commit_baseline(env, work, "chore: init", _PUBLISHED)
    _git(env, work, "push", "-q", "-u", "origin", "develop")
    return work


@pytest.mark.integration
@pytest.mark.functional
def test_finding_added_then_removed_before_the_push_is_refused(
    env: dict[str, str], repo: Path
) -> None:
    added = _commit_baseline(
        env, repo, "feat: add a client", _PUBLISHED, _entry("src/client.py", "hash-new")
    )
    _commit_baseline(env, repo, "fix: drop the token", _PUBLISHED)

    result = _check(env, repo)

    assert result.returncode == 1, result.stdout + result.stderr
    assert added in result.stdout
    assert "src/client.py" in result.stdout


@pytest.mark.integration
@pytest.mark.functional
def test_unaudited_finding_in_the_pushed_commit_is_refused(env: dict[str, str], repo: Path) -> None:
    _commit_baseline(
        env, repo, "feat: add a client", _PUBLISHED, _entry("src/client.py", "hash-new")
    )

    result = _check(env, repo)

    assert result.returncode == 1, result.stdout + result.stderr
    assert "src/client.py" in result.stdout


@pytest.mark.integration
@pytest.mark.functional
def test_push_passes_once_every_new_finding_is_audited(env: dict[str, str], repo: Path) -> None:
    _commit_baseline(
        env, repo, "feat: add a client", _PUBLISHED, _entry("src/client.py", "hash-new")
    )
    _commit_baseline(
        env,
        repo,
        "chore: audit the baseline",
        _PUBLISHED,
        _entry("src/client.py", "hash-new", is_secret=False),
    )

    result = _check(env, repo)

    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.integration
@pytest.mark.functional
def test_finding_published_earlier_may_be_removed(env: dict[str, str], repo: Path) -> None:
    _commit_baseline(env, repo, "refactor: drop the example")

    result = _check(env, repo)

    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.integration
@pytest.mark.functional
def test_the_commit_being_pushed_is_checked_not_head(env: dict[str, str], repo: Path) -> None:
    _git(env, repo, "checkout", "-q", "-b", "feature")
    _commit_baseline(
        env, repo, "feat: add a client", _PUBLISHED, _entry("src/client.py", "hash-new")
    )
    pushed = _git(env, repo, "rev-parse", "HEAD")
    _git(env, repo, "checkout", "-q", "develop")

    result = _check(env, repo, PRE_COMMIT_TO_REF=pushed)

    assert result.returncode == 1, result.stdout + result.stderr
    assert "src/client.py" in result.stdout


@pytest.mark.integration
@pytest.mark.functional
def test_uncommitted_audit_labels_are_pointed_out(env: dict[str, str], repo: Path) -> None:
    _commit_baseline(
        env, repo, "feat: add a client", _PUBLISHED, _entry("src/client.py", "hash-new")
    )
    _write_baseline(repo, _PUBLISHED, _entry("src/client.py", "hash-new", is_secret=False))

    result = _check(env, repo)

    assert result.returncode == 1, result.stdout + result.stderr
    assert "not committed" in result.stdout


@pytest.mark.integration
@pytest.mark.functional
def test_pushed_commit_without_a_baseline_is_refused(env: dict[str, str], repo: Path) -> None:
    _git(env, repo, "rm", "-q", _BASELINE)
    _git(env, repo, "commit", "-q", "-m", "chore: drop the baseline")

    result = _check(env, repo)

    assert result.returncode == 1, result.stdout + result.stderr
    assert _BASELINE in result.stdout


@pytest.mark.integration
@pytest.mark.regression
def test_check_reads_the_repo_a_hook_names_in_git_dir(env: dict[str, str], repo: Path) -> None:
    """git exports GIT_DIR to hooks, absolute in a worktree; the check must still work.

    The old commit-time audit asked git for the repo root, which GIT_DIR made
    git answer wrongly, and every commit from a worktree failed.
    """
    added = _commit_baseline(
        env, repo, "feat: add a client", _PUBLISHED, _entry("src/client.py", "hash-new")
    )
    _commit_baseline(env, repo, "fix: drop the token", _PUBLISHED)

    result = _check(env, repo, GIT_DIR=str(repo / ".git"))

    assert result.returncode == 1, result.stdout + result.stderr
    assert added in result.stdout


@pytest.mark.integration
@pytest.mark.functional
def test_first_push_of_a_repo_checks_every_commit(env: dict[str, str], tmp_path: Path) -> None:
    repo = tmp_path / "new"
    _git(env, tmp_path, "init", "-q", "-b", "develop", str(repo))
    added = _commit_baseline(env, repo, "feat: add a client", _entry("src/client.py", "hash-new"))
    _commit_baseline(env, repo, "fix: drop the token")

    result = _check(env, repo)

    assert result.returncode == 1, result.stdout + result.stderr
    assert added in result.stdout
