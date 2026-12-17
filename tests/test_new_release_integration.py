"""Integration tests for scripts/new_release.py against real git and uv.

Each test builds a throwaway uv project in tmp_path: a bare repository standing
in for origin, and a working repository with ``main`` and a ``develop`` branch
one commit ahead. The script then runs with -y as a child process, from
``develop``, the way a release is cut.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import NamedTuple

import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed"),
    pytest.mark.skipif(shutil.which("uv") is None, reason="uv is not installed"),
]

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "new_release.py"

# The running Python, not a written-out version, so the sample names none that goes stale.
PYPROJECT = f"""\
[project]
name = "demo"
version = "0.1.0"
requires-python = ">={sys.version_info.major}.{sys.version_info.minor}"
dependencies = []
"""


class Repos(NamedTuple):
    """The throwaway repositories a test releases from and to."""

    work: Path
    origin: Path


def _run(env: dict[str, str], args: list[str], cwd: Path | None = None) -> str:
    """Run a setup or inspection command, failing the test if it fails.

    Args:
        env: The isolated environment from the ``env`` fixture.
        args: Command and arguments.
        cwd: Working directory, if not the current one.

    Returns:
        The command's stdout, stripped.
    """
    executable = shutil.which(args[0])
    assert executable is not None
    result = subprocess.run(  # noqa: S603  (fixed argv list, no shell)
        [executable, *args[1:]],
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    return result.stdout.strip()


def _git(env: dict[str, str], cwd: Path, *args: str) -> str:
    """Run git in ``cwd``, failing the test if it fails.

    Args:
        env: The isolated environment from the ``env`` fixture.
        cwd: The repository to run in.
        *args: git arguments.

    Returns:
        git's stdout, stripped.
    """
    return _run(env, ["git", *args], cwd=cwd)


def _release(env: dict[str, str], work: Path, *args: str) -> subprocess.CompletedProcess[str]:
    """Run scripts/new_release.py with -y in ``work``.

    Args:
        env: The isolated environment from the ``env`` fixture.
        work: The working repository, checked out on the source branch.
        *args: The command's arguments, before -y.

    Returns:
        The finished process, with its output captured.
    """
    return subprocess.run(  # noqa: S603  (fixed argv list, no shell)
        [sys.executable, str(SCRIPT), *args, "-y"],
        cwd=work,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )


def _output(result: subprocess.CompletedProcess[str]) -> str:
    """Join a finished process's output, for assertion messages.

    Args:
        result: The finished process.

    Returns:
        Its stdout followed by its stderr.
    """
    return result.stdout + result.stderr


@pytest.fixture
def env(tmp_path: Path) -> dict[str, str]:
    """Build an environment for git and uv that ignores this machine's setup.

    The machine's git config (signing, hooks, default branch) and any GIT_*
    variables are left out. Commits in the throwaway repositories get a
    placeholder author. uv works offline and creates no virtual environment.

    Args:
        tmp_path: The test's temporary directory.

    Returns:
        The environment for every child process the test starts.
    """
    empty_config = tmp_path / "empty.gitconfig"
    empty_config.write_text("", encoding="utf-8")
    env = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith("GIT_") and name != "VIRTUAL_ENV"
    }
    env.update(
        {
            "GIT_CONFIG_GLOBAL": str(empty_config),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Test",
            "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Test",
            "GIT_COMMITTER_EMAIL": "test@example.invalid",
            "GIT_MERGE_AUTOEDIT": "no",
            "UV_OFFLINE": "1",
            "UV_NO_SYNC": "1",
            "NO_COLOR": "1",
        }
    )
    return env


@pytest.fixture
def repos(tmp_path: Path, env: dict[str, str]) -> Repos:
    """Create origin and a working repository checked out on ``develop``.

    Both ``main`` and ``develop`` are pushed, and ``develop`` is one commit
    ahead of ``main``. The project is at version 0.1.0 with a tracked uv.lock.

    Args:
        tmp_path: The test's temporary directory.
        env: The isolated environment from the ``env`` fixture.

    Returns:
        The working repository and origin.
    """
    origin = tmp_path / "origin.git"
    work = tmp_path / "work"
    _run(env, ["git", "init", "--quiet", "--bare", "-b", "main", str(origin)])
    _run(env, ["git", "init", "--quiet", "-b", "main", str(work)])

    (work / "pyproject.toml").write_text(PYPROJECT, encoding="utf-8")
    (work / ".gitignore").write_text(".venv/\n", encoding="utf-8")
    _run(env, ["uv", "lock", "--quiet"], cwd=work)
    _git(env, work, "add", "pyproject.toml", "uv.lock", ".gitignore")
    _git(env, work, "commit", "--quiet", "-m", "init")
    _git(env, work, "remote", "add", "origin", str(origin))
    _git(env, work, "push", "--quiet", "origin", "main")

    _git(env, work, "switch", "--quiet", "-c", "develop")
    (work / "feature.txt").write_text("new feature\n", encoding="utf-8")
    _git(env, work, "add", "feature.txt")
    _git(env, work, "commit", "--quiet", "-m", "add feature")
    _git(env, work, "push", "--quiet", "origin", "develop")
    return Repos(work=work, origin=origin)


@pytest.mark.regression
def test_release_pushes_main_and_only_the_new_tag(repos: Repos, env: dict[str, str]) -> None:
    """A patch release pushes main and v0.1.1, and an unrelated local tag stays local.

    The push used to be 'git push origin --tags', which pushed every local tag.
    """
    _git(env, repos.work, "tag", "unrelated")

    result = _release(env, repos.work, "patch")

    assert result.returncode == 0, _output(result)
    assert _git(env, repos.origin, "tag", "--list").splitlines() == ["v0.1.1"]
    assert 'version = "0.1.1"' in _git(env, repos.origin, "show", "main:pyproject.toml")
    tagged = _git(env, repos.origin, "rev-parse", "v0.1.1^{commit}")
    assert tagged == _git(env, repos.origin, "rev-parse", "main")


@pytest.mark.regression
def test_release_commit_leaves_untracked_files_out(repos: Repos, env: dict[str, str]) -> None:
    """An untracked file is not committed or pushed; the release commit holds the version files.

    The release commit used to stage with 'git add .', which took untracked files too.
    """
    scratch = repos.work / "scratch.txt"
    scratch.write_text("not for release\n", encoding="utf-8")

    result = _release(env, repos.work, "patch")

    assert result.returncode == 0, _output(result)
    committed = _git(
        env, repos.work, "diff-tree", "--no-commit-id", "--name-only", "-r", "v0.1.1^{commit}"
    )
    assert sorted(committed.splitlines()) == ["pyproject.toml", "uv.lock"]
    pushed = _git(env, repos.origin, "ls-tree", "-r", "--name-only", "main").splitlines()
    assert "scratch.txt" not in pushed
    assert scratch.read_text(encoding="utf-8") == "not for release\n"


@pytest.mark.regression
def test_release_stops_before_the_merge_when_the_tag_exists_locally(
    repos: Repos, env: dict[str, str]
) -> None:
    """A local v0.1.1 stops a patch release on develop, with main and the version untouched.

    The tag clash used to surface only at 'git tag', after the merge into main and the
    release commit.
    """
    _git(env, repos.work, "tag", "v0.1.1")
    main_before = _git(env, repos.work, "rev-parse", "main")

    result = _release(env, repos.work, "patch")

    assert result.returncode == 1, _output(result)
    assert "Tag 'v0.1.1' already exists locally" in result.stderr
    assert _git(env, repos.work, "branch", "--show-current") == "develop"
    assert _git(env, repos.work, "rev-parse", "main") == main_before
    assert 'version = "0.1.0"' in (repos.work / "pyproject.toml").read_text(encoding="utf-8")


@pytest.mark.regression
def test_release_stops_before_the_merge_when_only_origin_has_the_tag(
    tmp_path: Path, repos: Repos, env: dict[str, str]
) -> None:
    """A v0.1.1 pushed from another clone stops a patch release on develop.

    The tag points at a commit no branch on origin reaches, so the release's fetch
    does not bring it down; only asking origin finds it.
    """
    other = tmp_path / "other"
    _run(env, ["git", "clone", "--quiet", str(repos.origin), str(other)])
    _git(env, other, "commit", "--quiet", "--allow-empty", "-m", "stray")
    _git(env, other, "tag", "v0.1.1")
    _git(env, other, "push", "--quiet", "origin", "v0.1.1")
    main_before = _git(env, repos.work, "rev-parse", "main")

    result = _release(env, repos.work, "patch")

    assert result.returncode == 1, _output(result)
    assert "Tag 'v0.1.1' already exists on origin" in result.stderr
    assert _git(env, repos.work, "tag", "--list", "v0.1.1") == ""
    assert _git(env, repos.work, "branch", "--show-current") == "develop"
    assert _git(env, repos.work, "rev-parse", "main") == main_before


def test_keep_version_tags_the_current_version(repos: Repos, env: dict[str, str]) -> None:
    """--keep-version merges, tags v0.1.0 and pushes, with no release commit."""
    result = _release(env, repos.work, "--keep-version")

    assert result.returncode == 0, _output(result)
    assert _git(env, repos.origin, "tag", "--list").splitlines() == ["v0.1.0"]
    assert _git(env, repos.origin, "log", "-1", "--format=%s", "main") == "add feature"


def test_release_stops_before_the_commit_when_main_has_another_version(
    repos: Repos, env: dict[str, str]
) -> None:
    """A version change that reached main another way stops the release before the commit.

    The release version (0.1.1) is worked out on develop; main's 0.2.0 makes the bump
    give 0.2.1, which must not be committed or tagged under either number.
    """
    _git(env, repos.work, "switch", "--quiet", "main")
    pyproject = repos.work / "pyproject.toml"
    pyproject.write_text(PYPROJECT.replace('"0.1.0"', '"0.2.0"'), encoding="utf-8")
    _git(env, repos.work, "commit", "--quiet", "-am", "set version by hand on main")
    _git(env, repos.work, "push", "--quiet", "origin", "main")
    _git(env, repos.work, "switch", "--quiet", "develop")

    result = _release(env, repos.work, "patch")

    assert result.returncode == 1, _output(result)
    assert "Version on main is '0.2.1', expected '0.1.1'" in result.stderr
    assert _git(env, repos.work, "tag", "--list") == ""
    assert _git(env, repos.origin, "tag", "--list") == ""


# --- release scripts -------------------------------------------------------------------

# Appends one line per run to the file named by RELEASE_RECORD: the script's name,
# its arguments, the branch it ran on, and whether origin had v0.1.1 at the time.
RECORD_SCRIPT = """\
import os
import subprocess
import sys
from pathlib import Path

branch = subprocess.run(
    ["git", "branch", "--show-current"], capture_output=True, text=True, check=True
).stdout.strip()
tags = subprocess.run(
    ["git", "ls-remote", "--tags", "origin"], capture_output=True, text=True, check=True
).stdout
name = Path(sys.argv[0]).name
line = f"{name} {' '.join(sys.argv[1:])} on {branch} origin-has-tag={'v0.1.1' in tags}\\n"
with open(os.environ["RELEASE_RECORD"], "a", encoding="utf-8") as handle:
    handle.write(line)
"""

# Writes the version it is given into the tracked VERSION.txt, and creates an
# untracked build-output.txt.
BUILD_SCRIPT = """\
import sys
from pathlib import Path

version = sys.argv[sys.argv.index("--version") + 1]
Path("VERSION.txt").write_text(version + "\\n", encoding="utf-8")
Path("build-output.txt").write_text("generated\\n", encoding="utf-8")
"""

FAIL_SCRIPT = "import sys\n\nsys.exit(3)\n"


def _add_release_scripts(env: dict[str, str], work: Path, files: dict[str, str]) -> None:
    """Commit files on ``develop`` and push it, so the release starts in sync.

    Args:
        env: The isolated environment from the ``env`` fixture.
        work: The working repository, checked out on ``develop``.
        files: Each file's path relative to ``work``, and its text.
    """
    for relative, text in files.items():
        path = work / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    _git(env, work, "add", "--", *files)
    _git(env, work, "commit", "--quiet", "-m", "add release scripts")
    _git(env, work, "push", "--quiet", "origin", "develop")


def _committed_files(env: dict[str, str], work: Path, ref: str) -> list[str]:
    """List the files a commit changed.

    Args:
        env: The isolated environment from the ``env`` fixture.
        work: The working repository.
        ref: The commit to inspect.

    Returns:
        The changed files' paths, sorted.
    """
    names = _git(env, work, "diff-tree", "--no-commit-id", "--name-only", "-r", ref)
    return sorted(names.splitlines())


def test_release_scripts_run_in_order_with_the_version(
    tmp_path: Path, repos: Repos, env: dict[str, str]
) -> None:
    """pre_tag runs on develop first, build on main, post_tag on develop after the push.

    Each gets --version with the release version. Only post_tag runs after origin has
    the tag.
    """
    record = tmp_path / "record.txt"
    run_env = env | {"RELEASE_RECORD": str(record)}
    _add_release_scripts(
        env,
        repos.work,
        {f"scripts/release/{name}.py": RECORD_SCRIPT for name in ("pre_tag", "build", "post_tag")},
    )

    result = _release(run_env, repos.work, "patch")

    assert result.returncode == 0, _output(result)
    assert record.read_text(encoding="utf-8").splitlines() == [
        "pre_tag.py --version 0.1.1 on develop origin-has-tag=False",
        "build.py --version 0.1.1 on main origin-has-tag=False",
        "post_tag.py --version 0.1.1 on develop origin-has-tag=True",
    ]


def test_build_changes_go_into_the_release_commit(repos: Repos, env: dict[str, str]) -> None:
    """A tracked file build.py changes is committed with the version; a file it creates is not."""
    _add_release_scripts(
        env,
        repos.work,
        {"scripts/release/build.py": BUILD_SCRIPT, "VERSION.txt": "0.1.0\n"},
    )

    result = _release(env, repos.work, "patch")

    assert result.returncode == 0, _output(result)
    assert _committed_files(env, repos.work, "v0.1.1^{commit}") == [
        "VERSION.txt",
        "pyproject.toml",
        "uv.lock",
    ]
    assert _git(env, repos.origin, "show", "main:VERSION.txt") == "0.1.1"
    pushed = _git(env, repos.origin, "ls-tree", "-r", "--name-only", "main").splitlines()
    assert "build-output.txt" not in pushed


def test_build_changes_are_committed_with_keep_version(repos: Repos, env: dict[str, str]) -> None:
    """With --keep-version, a build that changes a tracked file still gets a release commit."""
    _add_release_scripts(
        env,
        repos.work,
        {"scripts/release/build.py": BUILD_SCRIPT, "VERSION.txt": "stale\n"},
    )

    result = _release(env, repos.work, "--keep-version")

    assert result.returncode == 0, _output(result)
    assert _git(env, repos.origin, "log", "-1", "--format=%s", "v0.1.0") == "Release v0.1.0"
    assert _committed_files(env, repos.work, "v0.1.0^{commit}") == ["VERSION.txt"]


def test_failed_pre_tag_stops_before_the_merge(repos: Repos, env: dict[str, str]) -> None:
    """A pre_tag.py that exits non-zero stops the release on develop, with main untouched."""
    _add_release_scripts(env, repos.work, {"scripts/release/pre_tag.py": FAIL_SCRIPT})
    main_before = _git(env, repos.work, "rev-parse", "main")

    result = _release(env, repos.work, "patch")

    assert result.returncode == 1, _output(result)
    assert "scripts/release/pre_tag.py exited with code 3" in result.stderr
    assert "nothing was merged or tagged" in result.stderr
    assert _git(env, repos.work, "branch", "--show-current") == "develop"
    assert _git(env, repos.work, "rev-parse", "main") == main_before
    assert _git(env, repos.origin, "tag", "--list") == ""


def test_failed_post_tag_reports_the_release_is_out(repos: Repos, env: dict[str, str]) -> None:
    """A post_tag.py that exits non-zero fails the run, after the release is pushed."""
    _add_release_scripts(env, repos.work, {"scripts/release/post_tag.py": FAIL_SCRIPT})

    result = _release(env, repos.work, "patch")

    assert result.returncode == 1, _output(result)
    assert "v0.1.1 is already released" in result.stderr
    assert "uv run scripts/release/post_tag.py --version 0.1.1" in result.stderr
    assert _git(env, repos.origin, "tag", "--list").splitlines() == ["v0.1.1"]


SETTINGS_FAIL_SCRIPT = """\
import sys

print("ERROR: GitHub settings not applied: no token", file=sys.stderr)
raise SystemExit(1)
"""


def test_release_continues_when_settings_fail(repos: Repos, env: dict[str, str]) -> None:
    """A github_settings.py that exits 1 gives a warning, and the release still goes out."""
    _add_release_scripts(env, repos.work, {"scripts/github_settings.py": SETTINGS_FAIL_SCRIPT})

    result = _release(env, repos.work, "patch")

    assert result.returncode == 0, _output(result)
    assert "GitHub settings were not applied" in _output(result)
    assert _git(env, repos.origin, "tag", "--list").splitlines() == ["v0.1.1"]
    assert 'version = "0.1.1"' in _git(env, repos.origin, "show", "main:pyproject.toml")
