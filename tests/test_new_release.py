"""Unit tests for scripts/new_release.py's argument parsing and git/uv probes.

The script is loaded from its file, since scripts/ is not a package.
"""

from __future__ import annotations

import argparse
import importlib.util
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "new_release.py"


def _load_script() -> ModuleType:
    """Load scripts/new_release.py as a module.

    Returns:
        The loaded module.
    """
    spec = importlib.util.spec_from_file_location("new_release", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cmd = _load_script()
parse_args = cmd.parse_args

pytestmark = pytest.mark.unit


def _record(monkeypatch: pytest.MonkeyPatch, name: str, result: str | int) -> list[list[str]]:
    """Replace one of the command's runners with a stub that records each call.

    Args:
        monkeypatch: The test's monkeypatch fixture.
        name: The runner to replace (``capture`` or ``exit_code``).
        result: What the stub returns for every call.

    Returns:
        The list each call's argv is appended to.
    """
    calls: list[list[str]] = []

    def fake(args: Sequence[str], **_kwargs: object) -> str | int:
        calls.append(list(args))
        return result

    monkeypatch.setattr(cmd, name, fake)
    return calls


def _args(**values: object) -> argparse.Namespace:
    """Build a parsed command line with no version selection, overridden by ``values``.

    Args:
        **values: The fields to set (``bump``, ``version`` or ``keep_version``).

    Returns:
        The namespace ``parse_args`` would produce.
    """
    defaults: dict[str, object] = {"bump": None, "version": None, "keep_version": False}
    return argparse.Namespace(**(defaults | values))


# --- parse_args ----------------------------------------------------------------------


def test_parse_args_defaults_to_remote_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """Without --no-remote the release flow talks to origin."""
    monkeypatch.setattr(sys, "argv", ["new_release.py", "patch"])
    args = parse_args()
    assert args.bump == "patch"
    assert args.no_remote is False


def test_parse_args_accepts_no_remote_with_a_bump(monkeypatch: pytest.MonkeyPatch) -> None:
    """--no-remote is independent of how the version is chosen."""
    monkeypatch.setattr(sys, "argv", ["new_release.py", "minor", "--no-remote"])
    args = parse_args()
    assert args.bump == "minor"
    assert args.no_remote is True


def test_parse_args_accepts_no_remote_with_keep_version(monkeypatch: pytest.MonkeyPatch) -> None:
    """--no-remote combines with --keep-version for a purely local merge."""
    monkeypatch.setattr(sys, "argv", ["new_release.py", "--keep-version", "--no-remote"])
    args = parse_args()
    assert args.keep_version is True
    assert args.no_remote is True


def test_parse_args_rejects_no_version_selection(monkeypatch: pytest.MonkeyPatch) -> None:
    """--no-remote alone is not a version selection; the script still needs one."""
    monkeypatch.setattr(sys, "argv", ["new_release.py", "--no-remote"])
    with pytest.raises(SystemExit):
        parse_args()


def test_parse_args_rejects_two_version_selections(monkeypatch: pytest.MonkeyPatch) -> None:
    """A bump level and --version are mutually exclusive."""
    monkeypatch.setattr(sys, "argv", ["new_release.py", "patch", "--version", "1.2.3"])
    with pytest.raises(SystemExit):
        parse_args()


def test_parse_args_rejects_malformed_version(monkeypatch: pytest.MonkeyPatch) -> None:
    """--version must look like X.Y.Z."""
    monkeypatch.setattr(sys, "argv", ["new_release.py", "--version", "v2"])
    with pytest.raises(SystemExit):
        parse_args()


@pytest.mark.regression
def test_parse_args_rejects_text_after_the_version(monkeypatch: pytest.MonkeyPatch) -> None:
    """--version 1.6.0abc is rejected; the check used to match only the start."""
    monkeypatch.setattr(sys, "argv", ["new_release.py", "--version", "1.6.0abc"])
    with pytest.raises(SystemExit):
        parse_args()


def test_parse_args_accepts_an_exact_version(monkeypatch: pytest.MonkeyPatch) -> None:
    """--version X.Y.Z is kept as given."""
    monkeypatch.setattr(sys, "argv", ["new_release.py", "--version", "1.6.0"])
    assert parse_args().version == "1.6.0"


# --- target_version ------------------------------------------------------------------


def test_target_version_keep_version_is_the_current_version() -> None:
    """--keep-version releases the version already set."""
    assert cmd.target_version(_args(keep_version=True), "1.4.2") == "1.4.2"


def test_target_version_explicit_version_is_used_as_given() -> None:
    """--version releases the number given."""
    assert cmd.target_version(_args(version="2.0.0"), "1.4.2") == "2.0.0"


def test_target_version_bump_asks_uv_without_writing(monkeypatch: pytest.MonkeyPatch) -> None:
    """A bump level asks uv for the result as a dry run, so nothing is written yet."""
    calls = _record(monkeypatch, "capture", "1.5.0")
    assert cmd.target_version(_args(bump="minor"), "1.4.2") == "1.5.0"
    assert calls == [["uv", "version", "--bump", "minor", "--dry-run", "--short"]]


def test_target_version_stops_when_uv_prints_nothing(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """An empty answer from uv stops the script instead of tagging 'v'."""
    _record(monkeypatch, "capture", "")
    with pytest.raises(SystemExit):
        cmd.target_version(_args(bump="patch"), "1.4.2")
    assert "Failed to read the 'patch' bump result" in capsys.readouterr().err


# --- tag checks ----------------------------------------------------------------------


@pytest.mark.parametrize(("code", "expected"), [(0, True), (1, False)])
def test_tag_exists_locally_checks_the_tag_ref(
    monkeypatch: pytest.MonkeyPatch, code: int, expected: bool
) -> None:
    """The local check looks up refs/tags/<tag>, so a branch of the same name cannot match."""
    calls = _record(monkeypatch, "exit_code", code)
    assert cmd.tag_exists_locally("v1.2.3") is expected
    assert calls == [["git", "rev-parse", "--verify", "--quiet", "refs/tags/v1.2.3"]]


@pytest.mark.parametrize(("code", "expected"), [(0, True), (2, False)])
def test_tag_exists_on_origin_reads_the_ls_remote_exit_code(
    monkeypatch: pytest.MonkeyPatch, code: int, expected: bool
) -> None:
    """ls-remote --exit-code answers 0 for a listed tag and 2 for a missing one."""
    calls = _record(monkeypatch, "exit_code", code)
    assert cmd.tag_exists_on_origin("v1.2.3") is expected
    assert calls == [
        ["git", "ls-remote", "--exit-code", "--tags", "origin", "refs/tags/v1.2.3"],
    ]


def test_tag_exists_on_origin_stops_when_origin_cannot_be_reached(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Any other exit code means origin was not asked, so the script stops."""
    _record(monkeypatch, "exit_code", 128)
    with pytest.raises(SystemExit):
        cmd.tag_exists_on_origin("v1.2.3")
    assert "Could not list tags on origin (git ls-remote exit 128)" in capsys.readouterr().err


# --- changed_tracked_files -----------------------------------------------------------


def test_changed_tracked_files_splits_the_nul_separated_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Paths come back one per entry, read NUL-separated so any file name survives."""
    calls = _record(monkeypatch, "capture", "pyproject.toml\0src/a b.py\0uv.lock\0")
    assert cmd.changed_tracked_files() == ["pyproject.toml", "src/a b.py", "uv.lock"]
    assert calls == [["git", "diff", "--name-only", "-z", "HEAD", "--"]]


def test_changed_tracked_files_is_empty_for_a_clean_tree(monkeypatch: pytest.MonkeyPatch) -> None:
    """No changed files means nothing to commit."""
    _record(monkeypatch, "capture", "")
    assert cmd.changed_tracked_files() == []


# --- release scripts -----------------------------------------------------------------


def test_find_release_script_returns_the_relative_path(tmp_path: Path) -> None:
    """A script in scripts/release/ is found, and named relative to the repo root."""
    (tmp_path / "scripts" / "release").mkdir(parents=True)
    (tmp_path / "scripts" / "release" / "build.py").write_text("", encoding="utf-8")
    assert cmd.find_release_script(tmp_path, "build") == Path("scripts/release/build.py")


def test_find_release_script_is_none_when_missing(tmp_path: Path) -> None:
    """A repo without the script skips that step."""
    assert cmd.find_release_script(tmp_path, "pre_tag") is None


def test_find_release_script_ignores_a_folder_of_that_name(tmp_path: Path) -> None:
    """Only a file counts, so a folder named like the script is not run."""
    (tmp_path / "scripts" / "release" / "post_tag.py").mkdir(parents=True)
    assert cmd.find_release_script(tmp_path, "post_tag") is None


def test_release_script_command_runs_it_in_the_project_environment() -> None:
    """The script runs through uv run, with the version passed as --version."""
    command = cmd.release_script_command(Path("scripts/release/pre_tag.py"), "1.5.0")
    assert command == ["uv", "run", "scripts/release/pre_tag.py", "--version", "1.5.0"]


def test_run_release_script_runs_from_the_repo_root(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The script runs with the repo root as its working folder."""
    seen: list[tuple[list[str], object]] = []

    def fake_run(command: list[str], cwd: object = None) -> subprocess.CompletedProcess[str]:
        seen.append((command, cwd))
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    cmd.run_release_script(tmp_path, Path("scripts/release/build.py"), "1.5.0", "unused")
    assert seen == [
        (["uv", "run", "scripts/release/build.py", "--version", "1.5.0"], tmp_path),
    ]


def test_run_release_script_stops_the_release_on_failure(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A non-zero exit stops the release, and the message says where it was left."""

    def fake_run(command: list[str], cwd: object = None) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(command, 3)

    monkeypatch.setattr(subprocess, "run", fake_run)
    with pytest.raises(SystemExit):
        cmd.run_release_script(
            tmp_path, Path("scripts/release/pre_tag.py"), "1.5.0", "Nothing was merged."
        )
    err = capsys.readouterr().err
    assert "scripts/release/pre_tag.py exited with code 3. Nothing was merged." in err


def test_run_passes_the_environment_through(monkeypatch: pytest.MonkeyPatch) -> None:
    """run() hands the given environment to the command, so SKIP reaches pre-commit."""
    seen: list[object] = []

    def fake_run(
        command: list[str], cwd: object = None, env: object = None
    ) -> subprocess.CompletedProcess[str]:
        seen.append(env)
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    cmd.run(["git", "push"], env={"SKIP": cmd.PUSH_BACK_SKIP})
    assert seen == [{"SKIP": "pytest-prepush"}]


def test_push_back_skips_only_the_test_hook() -> None:
    """Only the slow test hook is skipped on the push back; the other checks still run."""
    assert cmd.PUSH_BACK_SKIP.split(",") == ["pytest-prepush"]


# --- apply_github_settings -----------------------------------------------------------


def _stub_settings_run(
    monkeypatch: pytest.MonkeyPatch, returncode: int
) -> list[tuple[list[str], object]]:
    """Replace subprocess.run in the script with a stub that records each call.

    Args:
        monkeypatch: The test's monkeypatch fixture.
        returncode: The exit code the stub reports.

    Returns:
        A list each call's argv and cwd is appended to.
    """
    calls: list[tuple[list[str], object]] = []

    def fake(args: Sequence[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        calls.append((list(args), kwargs.get("cwd")))
        return subprocess.CompletedProcess(list(args), returncode)

    monkeypatch.setattr(cmd.subprocess, "run", fake)
    return calls


def test_apply_github_settings_skips_without_the_script(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no scripts/github_settings.py, nothing runs and the step counts as done."""
    calls = _stub_settings_run(monkeypatch, 0)

    assert cmd.apply_github_settings(tmp_path) is True
    assert calls == []


def test_apply_github_settings_runs_it_with_uv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The script runs through uv from the repo root, without syncing the project."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "github_settings.py").write_text("", encoding="utf-8")
    calls = _stub_settings_run(monkeypatch, 0)

    assert cmd.apply_github_settings(tmp_path) is True
    assert calls == [(["uv", "run", "--no-project", "scripts/github_settings.py"], tmp_path)]


def test_apply_github_settings_warns_and_carries_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A failing script gives a warning and False, never a SystemExit."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "github_settings.py").write_text("", encoding="utf-8")
    _stub_settings_run(monkeypatch, 1)

    assert cmd.apply_github_settings(tmp_path) is False
    captured = capsys.readouterr()
    assert "GitHub settings were not applied" in captured.out + captured.err
