"""Interactively merge the current branch into main, bump the version, tag, and push.

Walks through the release process one step at a time. Before each action it
shows what is about to happen and prompts for confirmation (y/n); answering
'n' aborts without making any further changes. The output of every git and
uv command is shown so the process can be watched as it happens. Pass
-y/--yes to answer every prompt with 'y' for non-interactive use.

Along the way it reports the original branch, the working-tree status, and
the current and target project versions.

The new version can either be bumped semantically (patch/minor/major), set
to an explicit version number with --version, or left unchanged with
--keep-version. When --version names the version already in use, the version
change is skipped automatically (same as --keep-version). When the version is
not changed (assuming the version was already updated by hand), the version update and
the release commit are skipped.

Pass --no-remote for a repository with no origin (or when the release should
stay on this machine): the fetch/fast-forward sync and every push are skipped,
so the merge, version bump, release commit, and tag are made locally only.

A repo can add its own release steps with three optional scripts in
scripts/release/. Each runs only when it exists, after its own confirmation
prompt, as `uv run scripts/release/<name>.py --version X.Y.Z` from the repo
root, so it runs in the project's environment. A script stops the release by
exiting non-zero. The scripts run in every mode, --no-remote included.

    pre_tag.py  - Runs on the source branch before anything is merged or
                  tagged, so a failure leaves nothing to undo.
    build.py    - Runs on main after the version change, also when the version
                  is unchanged. The release commit includes every tracked file
                  it changes. A file it creates is not committed.
    post_tag.py - Runs on the source branch as the last step, after main, the
                  tag, and the source branch are pushed. The release is already
                  public by then, so a failure cannot undo it: make the script
                  safe to rerun by hand.

Usage:
    uv run scripts/new_release.py patch
    uv run scripts/new_release.py --version 2.0.0
    uv run scripts/new_release.py --keep-version
    uv run scripts/new_release.py patch -y
    uv run scripts/new_release.py patch --no-remote

Bump levels:
    patch - bug fixes only           (1.4.2 -> 1.4.3)
    minor - new features, no breaks  (1.4.2 -> 1.5.0)
    major - breaking changes         (1.4.2 -> 2.0.0)

Before merging it fetches from origin and fast-forwards both the source branch
and main if either is behind its remote, so a release can never be cut from a
stale branch (e.g. a PR merged on the remote but not yet pulled). A diverged
branch aborts.

Before switching branches it also works out the release version and stops if
that version's tag already exists, locally or on origin. The release commit
holds only the tracked files the version change and build.py changed
(pyproject.toml, uv.lock if git tracks it, and build.py's files), and main and
the new tag are pushed together: both reach origin, or neither.

Requirements:
    - Run from inside the source branch.
    - `uv` installed and the project uses uv for version management.
    - Push access to origin for both main and the source branch (not needed
      with --no-remote).
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn

# pre-commit hook ids to skip on the push back to the source branch (pre-commit's
# SKIP variable: comma-separated hook ids).
PUSH_BACK_SKIP = "pytest-prepush"

# Terminal helpers. Each command carries its own copy, so it runs on its own
# and no other command depends on it.


def _enable_windows_ansi() -> None:
    """Turn on ANSI escape processing in the legacy Windows console.

    Windows Terminal and VS Code handle ANSI already; this is a no-op there.
    """
    if sys.platform != "win32":  # also narrows ctypes.windll for type checkers
        return
    import ctypes

    try:
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            # 0x0004 = ENABLE_VIRTUAL_TERMINAL_PROCESSING
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except (OSError, AttributeError):  # fmt: skip
        pass


def _supports_color() -> bool:
    """Decide whether to emit ANSI colors, enabling VT processing on Windows."""
    if os.environ.get("NO_COLOR"):
        return False
    if not sys.stdout.isatty():
        return False
    if os.name == "nt":
        _enable_windows_ansi()
    return True


_COLOR = _supports_color()


_assume_yes = False


def set_assume_yes(value: bool) -> None:
    """Answer every confirmation prompt with 'y' (for a script's -y/--yes flag).

    Args:
        value: ``True`` to auto-answer prompts, ``False`` to ask normally.
    """
    global _assume_yes
    _assume_yes = value


def _code(escape: str) -> str:
    return escape if _COLOR else ""


CYAN = _code("\x1b[36m")


GREEN = _code("\x1b[32m")


YELLOW = _code("\x1b[33m")


RED = _code("\x1b[31m")


GRAY = _code("\x1b[90m")


RESET = _code("\x1b[0m")


def section(title: str) -> None:
    """Print a labelled section header to separate steps in the output.

    Args:
        title: Section title.
    """
    print()
    print(f"{CYAN}== {title} =={RESET}", flush=True)


def info(label: str, value: str) -> None:
    """Print an aligned ``label: value`` line.

    Args:
        label: Short field name.
        value: Field value.
    """
    print(f"  {GRAY}{label + ':':<20}{RESET}{value}")


def echo(command_text: str) -> None:
    """Show a command line just before it runs.

    Args:
        command_text: The command as it would be typed in a shell.
    """
    # Flush so the echo lands before the command's own output when stdout is
    # piped (block-buffered) rather than a console.
    print(f"  {GRAY}> {command_text}{RESET}", flush=True)


def warn(message: str) -> None:
    """Print a yellow warning line.

    Args:
        message: Warning text.
    """
    print(f"{YELLOW}{message}{RESET}")


def success(message: str) -> None:
    """Print a green success line.

    Args:
        message: Success text.
    """
    print(f"{GREEN}{message}{RESET}")


def die(message: str) -> NoReturn:
    """Print an error and exit with status 1.

    Args:
        message: Error text.
    """
    print(f"{RED}ERROR: {message}{RESET}", file=sys.stderr)
    sys.exit(1)


def confirm(prompt: str) -> bool:
    """Ask the user a yes/no question on the terminal.

    Args:
        prompt: Question to display (without the ``[y/n]`` suffix).

    Returns:
        ``True`` for yes, ``False`` for no. Always ``True`` in assume-yes mode,
        with the auto-answer printed so the transcript still shows the step.
    """
    if _assume_yes:
        print(f"{prompt} [y/n] y {GRAY}(auto: --yes){RESET}")
        return True
    while True:
        answer = input(f"{prompt} [y/n] ").strip().lower()
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("  Please answer 'y' or 'n'.")


def step(prompt: str) -> None:
    """Confirm a step before it runs; answering 'n' aborts the whole script.

    Earlier steps are not undone, so the abort message reports where the
    repository was left.

    Args:
        prompt: Description of the action about to be taken.
    """
    if confirm(prompt):
        return
    print()
    warn("Aborted by user.")
    branch = capture_ok(["git", "branch", "--show-current"]) or "(unknown)"
    warn(f"Repository is currently on branch '{branch}'.")
    warn("Any steps already completed above have NOT been undone.")
    sys.exit(1)


def run(
    args: Sequence[str],
    *,
    cwd: str | os.PathLike[str] | None = None,
    env: dict[str, str] | None = None,
) -> None:
    """Echo a command, run it with output streaming to the terminal, and stop on failure.

    Args:
        args: Command and arguments.
        cwd: Working directory for the command, if not the current one.
        env: Full environment for the command, if not this process's own.
    """
    echo(subprocess.list2cmdline(args))
    # fixed argv list, no shell
    result = subprocess.run(list(args), cwd=cwd, env=env)  # noqa: S603
    if result.returncode != 0:
        die(f"{subprocess.list2cmdline(args)} failed (exit {result.returncode})")


def exit_code(args: Sequence[str], *, cwd: str | os.PathLike[str] | None = None) -> int:
    """Run a command quietly and return its exit code.

    For commands used as yes/no probes (e.g. ``git diff-index --quiet``).

    Args:
        args: Command and arguments.
        cwd: Working directory for the command, if not the current one.

    Returns:
        The command's exit code.
    """
    result = subprocess.run(  # noqa: S603  (fixed argv list, no shell)
        list(args),
        cwd=cwd,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return result.returncode


def capture(
    args: Sequence[str],
    *,
    cwd: str | os.PathLike[str] | None = None,
    quiet_stderr: bool = False,
    echo_cmd: bool = False,
) -> str:
    """Run a command and return its stdout, stopping the script on failure.

    stderr still streams to the terminal unless ``quiet_stderr`` is set.

    Args:
        args: Command and arguments.
        cwd: Working directory for the command, if not the current one.
        quiet_stderr: Suppress stderr (for commands whose failure is handled
            with a clearer message).
        echo_cmd: Show the command line before running it.

    Returns:
        The command's stdout, stripped.
    """
    if echo_cmd:
        echo(subprocess.list2cmdline(args))
    result = subprocess.run(  # noqa: S603  (fixed argv list, no shell)
        list(args),
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL if quiet_stderr else None,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        die(f"{subprocess.list2cmdline(args)} failed (exit {result.returncode})")
    return (result.stdout or "").strip()


def capture_ok(args: Sequence[str], *, cwd: str | os.PathLike[str] | None = None) -> str | None:
    """Run a command quietly and return its stdout, or ``None`` if it failed.

    For probing commands where a non-zero exit is an expected answer (e.g.
    ``git symbolic-ref`` on a detached HEAD, ``gh pr view`` with no PR).

    Args:
        args: Command and arguments.
        cwd: Working directory for the command, if not the current one.

    Returns:
        The command's stdout (stripped), or ``None`` on non-zero exit.
    """
    result = subprocess.run(  # noqa: S603  (fixed argv list, no shell)
        list(args),
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        return None
    return (result.stdout or "").strip()


# Plain Git Bash (mintty) relays a native Windows program's stdin through a
# pipe, and interactive reads are known to stall mid-session - winpty exists
# for exactly this. Warn up front instead of letting a y/n prompt freeze the
# terminal. VS Code's integrated terminal sets TERM_PROGRAM=vscode and is fine.
if os.environ.get("TERM_PROGRAM") == "mintty":
    warn("WARNING: interactive prompts can freeze in plain Git Bash (mintty).")
    warn("Run via 'winpty python ...', or use PowerShell or VS Code's terminal.")


def parse_args() -> argparse.Namespace:
    """Parse and validate the command line.

    Returns:
        The parsed arguments; exactly one of ``bump`` or ``version`` is set.
    """
    parser = argparse.ArgumentParser(
        description="Merge the current branch into main, bump the version, tag, and push."
    )
    parser.add_argument(
        "bump",
        nargs="?",
        choices=("patch", "minor", "major"),
        help="semantic version bump level",
    )
    parser.add_argument(
        "--version",
        help="explicit version number to set (e.g. 1.5.0), instead of a bump",
    )
    parser.add_argument(
        "--keep-version",
        action="store_true",
        help="merge, then tag and push the version already in pyproject.toml (no version change)",
    )
    parser.add_argument(
        "--no-remote",
        action="store_true",
        help="work locally only: skip the origin sync and every push",
    )
    parser.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="assume 'yes' to every confirmation prompt (non-interactive)",
    )
    args = parser.parse_args()

    if sum((bool(args.bump), bool(args.version), args.keep_version)) != 1:
        parser.error(
            "specify exactly one of: a bump level (patch/minor/major), --version, or --keep-version"
        )
    if args.version and not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
        parser.error(f"--version must look like X.Y.Z, got '{args.version}'")
    return args


def sync_status(local: str, remote: str) -> tuple[int, int] | None:
    """Report how far a local ref is ahead of and behind a remote ref.

    Prints an aligned ``ahead/behind`` summary. Aborts the script if the two
    refs have diverged (each has commits the other lacks), since reconciling
    that is a manual decision the release flow should not make automatically.

    Args:
        local: Local ref name (e.g. ``main`` or the source branch).
        remote: Remote-tracking ref name (e.g. ``origin/main``).

    Returns:
        ``(ahead, behind)`` commit counts, or ``None`` if either ref does not
        exist (nothing to compare).
    """
    if capture_ok(["git", "rev-parse", "--verify", "--quiet", local]) is None:
        return None
    if capture_ok(["git", "rev-parse", "--verify", "--quiet", remote]) is None:
        return None
    ahead = int(capture(["git", "rev-list", "--count", f"{remote}..{local}"]))
    behind = int(capture(["git", "rev-list", "--count", f"{local}..{remote}"]))
    info(f"'{local}' vs {remote}", f"{ahead} ahead, {behind} behind")
    if ahead > 0 and behind > 0:
        die(
            f"Local '{local}' has diverged from {remote} "
            f"({ahead} ahead, {behind} behind); reconcile manually before releasing."
        )
    return ahead, behind


def target_version(args: argparse.Namespace, current_version: str) -> str:
    """Work out the version this release will carry, without changing anything.

    Args:
        args: The parsed command line; exactly one of ``bump``, ``version`` or
            ``keep_version`` is set.
        current_version: The project's version before the release.

    Returns:
        The current version for --keep-version, the given version for
        --version, or the version ``uv`` would bump to for a bump level.
    """
    if args.keep_version:
        return current_version
    if args.version:
        return str(args.version)
    version = capture(["uv", "version", "--bump", args.bump, "--dry-run", "--short"])
    if not version:
        die(f"Failed to read the '{args.bump}' bump result from uv.")
    return version


def tag_exists_locally(tag: str) -> bool:
    """Report whether a tag exists in the local repository.

    Args:
        tag: Tag name (e.g. ``v1.2.3``).

    Returns:
        ``True`` if ``refs/tags/<tag>`` exists locally.
    """
    return exit_code(["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}"]) == 0


def tag_exists_on_origin(tag: str) -> bool:
    """Report whether a tag exists on origin, by asking origin directly.

    A fetch does not bring down every tag, so the local tag list can miss one
    that is already on origin.

    Args:
        tag: Tag name (e.g. ``v1.2.3``).

    Returns:
        ``True`` if origin has ``refs/tags/<tag>``. Stops the script if origin
        cannot be reached.
    """
    # With --exit-code, ls-remote exits 0 when a matching ref is listed and 2
    # when none is; anything else is a failure to talk to origin.
    code = exit_code(["git", "ls-remote", "--exit-code", "--tags", "origin", f"refs/tags/{tag}"])
    if code == 0:
        return True
    if code == 2:
        return False
    die(f"Could not list tags on origin (git ls-remote exit {code}).")


# The repo's optional release scripts live here, relative to the repo root.
RELEASE_SCRIPTS = Path("scripts") / "release"


def repo_root() -> Path:
    """Return the top folder of the current git repository.

    Returns:
        The absolute path ``git rev-parse --show-toplevel`` reports.
    """
    return Path(capture(["git", "rev-parse", "--show-toplevel"]))


def find_release_script(root: Path, name: str) -> Path | None:
    """Locate one of the repo's optional release scripts.

    Args:
        root: The repository's top folder.
        name: The script's name without ``.py``: ``pre_tag``, ``build`` or
            ``post_tag``.

    Returns:
        ``scripts/release/<name>.py``, relative to ``root``, when that file
        exists; otherwise ``None``.
    """
    relative = RELEASE_SCRIPTS / f"{name}.py"
    return relative if (root / relative).is_file() else None


def release_script_command(script: Path, version: str) -> list[str]:
    """Build the command that runs a release script.

    ``uv run`` runs the script in the project's environment, so a script can
    use the project's dependencies. The script gets the version being released.

    Args:
        script: The script's path, relative to the repo root.
        version: The version being released, e.g. ``1.5.0``.

    Returns:
        The command and its arguments.
    """
    return ["uv", "run", script.as_posix(), "--version", version]


def run_release_script(root: Path, script: Path, version: str, where_left: str) -> None:
    """Run a release script from the repo root, and stop the release if it fails.

    Args:
        root: The repository's top folder.
        script: The script's path, relative to ``root``.
        version: The version being released.
        where_left: What state the release is in if the script fails, added to
            the error message.
    """
    command = release_script_command(script, version)
    echo(subprocess.list2cmdline(command))
    result = subprocess.run(command, cwd=root)  # noqa: S603  (fixed argv list, no shell)
    if result.returncode != 0:
        die(f"{script.as_posix()} exited with code {result.returncode}. {where_left}")


# The GitHub settings script, relative to the repo root. Only some projects have it.
SETTINGS_SCRIPT = Path("scripts") / "github_settings.py"


def apply_github_settings(root: Path) -> bool:
    """Run the repo's GitHub settings script, if it has one.

    A failure never stops the release: it prints a warning and the release
    carries on. The script prints its own error before it exits non-zero.

    Args:
        root: The repository's top folder.

    Returns:
        ``True`` when there was no script or it exited 0; ``False`` when it
        exited with any other code.
    """
    if not (root / SETTINGS_SCRIPT).is_file():
        return True
    # Standard library only: --no-project never syncs the project or rewrites uv.lock.
    command = ["uv", "run", "--no-project", SETTINGS_SCRIPT.as_posix()]
    echo(subprocess.list2cmdline(command))
    result = subprocess.run(command, cwd=root)  # noqa: S603  (fixed argv list, no shell)
    if result.returncode != 0:
        warn("  GitHub settings were not applied (see the error above). The release carries on.")
        return False
    return True


def changed_tracked_files() -> list[str]:
    """List the tracked files that differ from HEAD, for staging the release commit.

    The working tree is clean when the release starts, so on main these are the
    files the version change and build.py changed. Untracked files are never
    listed, so they stay out of the release commit.

    Returns:
        Each changed file's path, relative to the repo root.
    """
    output = capture(["git", "diff", "--name-only", "-z", "HEAD", "--"])
    return [path for path in output.split("\0") if path]


def main() -> None:
    """Run the interactive release flow."""
    args = parse_args()
    set_assume_yes(args.yes)
    use_bump = bool(args.bump)
    print("")

    # --- gather state --------------------------------------------------------

    section("Release setup")

    source = capture_ok(["git", "symbolic-ref", "--short", "HEAD"])
    if not source:
        die("Not on a branch (detached HEAD?)")
    if source == "main":
        die("Already on main; switch to the source branch first.")

    info("Original branch", source)
    info("Target branch", "main")
    info("Remote", "skipped (--no-remote)" if args.no_remote else "origin")
    if args.keep_version:
        info("Version change", "none (--keep-version)")
    elif use_bump:
        info("Version change", f"bump '{args.bump}'")
    else:
        info("Version change", f"set to '{args.version}'")

    # Find the optional release scripts up front, so their presence is reported
    # before anything changes.
    root = repo_root()
    pre_tag = find_release_script(root, "pre_tag")
    build = find_release_script(root, "build")
    post_tag = find_release_script(root, "post_tag")
    info("Pre-tag script", pre_tag.as_posix() if pre_tag else "none")
    info("Build script", build.as_posix() if build else "none")
    info("Post-tag script", post_tag.as_posix() if post_tag else "none")

    # --- GitHub settings -----------------------------------------------------

    section("GitHub settings")
    if args.no_remote:
        info("GitHub settings", "skipped (--no-remote)")
    else:
        apply_github_settings(root)

    # --- working tree status -------------------------------------------------

    section("Working tree status")
    run(["git", "status", "--short", "--branch"])

    if exit_code(["git", "diff-index", "--quiet", "HEAD", "--"]) != 0:
        die("Working tree is not clean; commit or stash changes first.")
    success("  Working tree is clean.")

    # --- sync with origin ----------------------------------------------------

    # Guard against releasing a stale branch. If a PR was merged into the
    # source branch on the remote but never pulled, the local branch is behind
    # origin and merging it into main would silently omit those commits. Fetch
    # and fast-forward before anything is merged.
    section("Sync with origin")
    if args.no_remote:
        info("Skipped", "--no-remote; branches are not synced with origin")
    else:
        run(["git", "fetch", "origin"])

        # Source branch: it is checked out, so fast-forward it with a pull.
        upstream = f"origin/{source}"
        status = sync_status(source, upstream)
        if status is None:
            info("Note", f"no '{upstream}' on origin; nothing to sync")
        elif status[1] > 0:
            warn(f"  Local '{source}' is {status[1]} commit(s) behind {upstream}.")
            step(f"Fast-forward '{source}' to {upstream}?")
            run(["git", "pull", "--ff-only", "origin", source])
        else:
            success(f"  '{source}' is up to date with {upstream}.")

        # Target branch: main is not checked out yet, so fast-forward its ref with
        # a refspec fetch (which refuses a non-fast-forward update). Catches a stale
        # local main early instead of at the 'git push origin main' rejection.
        main_status = sync_status("main", "origin/main")
        if main_status is None:
            info("Note", "no local 'main' or 'origin/main'; nothing to sync")
        elif main_status[1] > 0:
            warn(f"  Local 'main' is {main_status[1]} commit(s) behind origin/main.")
            step("Fast-forward local 'main' to origin/main?")
            run(["git", "fetch", "origin", "main:main"])
        else:
            success("  'main' is up to date with origin/main.")

    # --- versions --------------------------------------------------------------

    section("Versions")
    current_version = capture(["uv", "version", "--short"])
    if not current_version:
        die("Failed to read current version from uv.")
    info("Current version", current_version)

    version = target_version(args, current_version)
    tag = f"v{version}"
    info("Release version", version)

    # A bump always changes the version; --version only when it differs from
    # the current one; --keep-version never.
    version_changed = version != current_version
    if not version_changed:
        if build:
            info("Result", "version already set; update skipped (build.py may still commit)")
        else:
            info("Result", "version already set; update and release commit are skipped")

    # --- tag check -------------------------------------------------------------

    # Stop now if the tag is taken. Found any later, the merge into main and
    # the release commit would already be made.
    section("Tag check")
    if tag_exists_locally(tag):
        die(f"Tag '{tag}' already exists locally; stopped before the merge.")
    if args.no_remote:
        info("Origin", "skipped (--no-remote)")
    elif tag_exists_on_origin(tag):
        die(f"Tag '{tag}' already exists on origin; stopped before the merge.")
    success(f"  Tag '{tag}' is free.")

    # --- release steps ---------------------------------------------------------

    # Before the switch to main, so a failure stops the release with nothing to undo.
    if pre_tag:
        section("Step: pre-tag script")
        step(f"Run {pre_tag.as_posix()} --version {version}?")
        run_release_script(
            root, pre_tag, version, f"Stopped on '{source}'; nothing was merged or tagged."
        )

    section("Step: switch to main")
    step(f"Switch from '{source}' to 'main'?")
    run(["git", "switch", "main"])

    section(f"Step: merge '{source}' into main")
    step(f"Merge '{source}' into 'main'?")
    run(["git", "merge", source])

    if version_changed:
        section("Step: update version")
        step("Apply the version change?")
        if use_bump:
            run(["uv", "version", "--bump", args.bump])
        else:
            run(["uv", "version", args.version])

        # Brief pause before reading back the version: writing pyproject.toml can
        # leave uv.exe momentarily busy on Windows, which causes errors on the
        # next call.
        time.sleep(1)

    # The release version was worked out on the source branch. If main carried
    # a different version into the merge, the tag would name the wrong number.
    main_version = capture(["uv", "version", "--short"])
    if main_version != version:
        die(
            f"Version on main is '{main_version}', expected '{version}'. Stopped on main "
            "before the release commit: the merge is done, any version change is uncommitted."
        )
    info("Version on main", main_version)

    # After the version change, so the build sees the new version in pyproject.toml.
    # Runs even when the version is unchanged, since merged code may need rebuilding.
    if build:
        section("Step: build script")
        step(f"Run {build.as_posix()} --version {version}?")
        run_release_script(
            root,
            build,
            version,
            "Stopped on main before the release commit: the merge is done, any version "
            "change and build output are uncommitted.",
        )

    # The tree was clean at the start, so every tracked change here came from the
    # version change or the build. A build that leaves its files unchanged leaves
    # nothing to commit.
    files = changed_tracked_files()
    if version_changed and not any(Path(path).name == "pyproject.toml" for path in files):
        die(
            "The version change left no tracked pyproject.toml changed; run from the "
            "project root of a repo that tracks pyproject.toml. Stopped on main before "
            "the release commit."
        )
    if files:
        section("Step: commit release")
        step(f"Stage {', '.join(files)} and commit as 'Release v{version}'?")
        run(["git", "add", "--", *files], cwd=root)
        run(["git", "commit", "-m", f"Release v{version}"])

    section("Step: tag release")
    step(f"Create annotated tag '{tag}'?")
    run(["git", "tag", "-a", tag, "-m", f"Release {version}"])

    if not args.no_remote:
        # --atomic: origin takes both refs or neither, so main can never land
        # without its tag. Naming the tag pushes it alone, not every local tag.
        section("Step: push main and tag")
        step(f"Push 'main' and tag '{tag}' to origin together?")
        run(["git", "push", "--atomic", "origin", "main", f"refs/tags/{tag}"])

    section(f"Step: return to '{source}'")
    step(f"Switch back to '{source}'?")
    run(["git", "switch", source])

    section(f"Step: merge main into '{source}'")
    step(f"Merge 'main' into '{source}'?")
    run(["git", "merge", "main"])

    if not args.no_remote:
        section(f"Step: push '{source}'")
        step(f"Push '{source}' to origin?")
        # The merge left this branch's files the same as main's, which passed every
        # pre-push check moments ago. Skip only the tests, the slow repeat; the other
        # checks still run.
        run(["git", "push", "origin", source], env={**os.environ, "SKIP": PUSH_BACK_SKIP})

    # Last of all, so a failure cannot strand the repo partway through the release.
    if post_tag:
        section("Step: post-tag script")
        step(f"Run {post_tag.as_posix()} --version {version}?")
        run_release_script(
            root,
            post_tag,
            version,
            f"v{version} is already released. Fix the cause, then run "
            f"'uv run {post_tag.as_posix()} --version {version}' again by hand.",
        )

    # --- done ------------------------------------------------------------------

    section("Done")
    if args.no_remote:
        success(f"  Released v{version} locally (nothing pushed).")
    else:
        success(f"  Released v{version}.")
    info("Current branch", capture(["git", "branch", "--show-current"]))


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):  # fmt: skip
        print()
        sys.exit(130)
