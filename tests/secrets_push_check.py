"""Pre-push gate: every detect-secrets finding in the commits being pushed is audited.

The detect-secrets commit hook records each possible secret it finds in
``.secrets.baseline``. A person then labels each entry a false positive or a
real secret with ``detect-secrets audit``. This gate refuses a push until that
is done, so nobody has to stop for an audit at every commit.

It checks two things:

- Every entry in the baseline of the commit being pushed is labeled a false
  positive (``is_secret: false``). An entry nobody has reviewed, or one labeled
  a real secret, refuses the push.
- No unpushed commit adds a finding that a later commit removes. The commit
  hook drops an entry from the baseline once its file no longer holds the
  secret, so such a finding is gone from the latest baseline and no audit can
  label it. The push would still publish it in the older commit. Fixing that
  means rewriting the unpushed commits, and the message says how.

Findings are matched by their ``hashed_secret``, so a finding that moved to
another file still counts as the same finding. A finding already on a remote
was checked when it was pushed, and may be removed freely.

The gate reads every baseline from git, not from the working folder, so it
checks what the push publishes. It refuses the push when it cannot read the
repository: a gate that cannot check must not pass.

pre-commit runs it at the pre-push stage and sets ``PRE_COMMIT_TO_REF`` to the
commit being pushed. Without that variable (when ``pre-commit`` pushes a repo's
first commit, or when run by hand) it checks ``PRE_COMMIT_LOCAL_BRANCH``, then
``HEAD``. Unpushed commits are those not on any remote-tracking branch.

Standard library only.

Usage (as the pre-commit entry):
    uv run python tests/secrets_push_check.py --baseline .secrets.baseline
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

DEFAULT_BASELINE = ".secrets.baseline"

# Seconds a git command may take before the gate gives up and refuses the push.
GIT_TIMEOUT = 120


class BaselineError(ValueError):
    """The text is not a detect-secrets baseline."""


class GitError(RuntimeError):
    """A git command could not run or failed."""


@dataclass(frozen=True)
class Finding:
    """One entry of a detect-secrets baseline.

    Attributes:
        filename: The file the finding is in.
        line_number: The line it is on, or ``None`` if the entry has none.
        kind: The detect-secrets type, such as ``Secret Keyword``.
        hashed: The entry's ``hashed_secret``, a hash of the matched text.
        is_secret: ``False`` for an audited false positive, ``True`` for a
            confirmed real secret, ``None`` when nobody has audited it.
    """

    filename: str
    line_number: int | None
    kind: str
    hashed: str
    is_secret: bool | None


def parse_baseline(text: str) -> list[Finding]:
    """Read the findings out of a ``.secrets.baseline`` file's text.

    Args:
        text: The baseline's JSON text.

    Returns:
        One :class:`Finding` per entry, in file order.

    Raises:
        BaselineError: If the text is not JSON, or does not have the shape of a
            baseline: an object whose ``results`` maps file names to lists of
            entries, each holding a ``hashed_secret``.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise BaselineError(f"it is not valid JSON ({exc})") from exc
    if not isinstance(data, dict):
        raise BaselineError("it is not a JSON object")
    results = data.get("results", {})
    if not isinstance(results, dict):
        raise BaselineError('its "results" is not an object')
    findings: list[Finding] = []
    for filename, entries in results.items():
        if not isinstance(entries, list):
            raise BaselineError(f"the results for {filename} are not a list")
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("hashed_secret"), str):
                raise BaselineError(f"an entry for {filename} has no hashed_secret")
            line = entry.get("line_number")
            is_secret = entry.get("is_secret")
            findings.append(
                Finding(
                    filename=filename,
                    line_number=line if isinstance(line, int) else None,
                    kind=str(entry.get("type", "unknown type")),
                    hashed=entry["hashed_secret"],
                    is_secret=is_secret if isinstance(is_secret, bool) else None,
                )
            )
    return findings


def unaudited(findings: Sequence[Finding]) -> list[Finding]:
    """Return the findings that are not labeled a false positive.

    Args:
        findings: The findings of one baseline.

    Returns:
        Every finding nobody has audited, and every one labeled a real secret,
        in their original order.
    """
    return [finding for finding in findings if finding.is_secret is not False]


def removed_before_push(
    tip: Sequence[Finding],
    unpushed: Sequence[tuple[str, Sequence[Finding]]],
    published: Sequence[Sequence[Finding]],
) -> list[tuple[str, Finding]]:
    """Return the findings that unpushed commits add and later commits remove.

    A finding is reported when an unpushed commit's baseline holds it and all
    of these are true:

    - The baseline of the commit being pushed does not hold it.
    - No baseline already on a remote holds it.
    - No unpushed baseline labels it a false positive, or one labels it a real
      secret. A real-secret label wins over a false-positive label.

    Args:
        tip: The findings in the baseline of the commit being pushed.
        unpushed: Each unpushed commit with its baseline's findings, oldest
            first.
        published: The baselines of the pushed commits the unpushed ones are
            built on.

    Returns:
        ``(commit, finding)`` for each reported finding, with the first unpushed
        commit whose baseline holds it, in commit order.
    """
    in_tip = {finding.hashed for finding in tip}
    known = {finding.hashed for baseline in published for finding in baseline}
    labels = [finding for _, baseline in unpushed for finding in baseline]
    false_positive = {f.hashed for f in labels if f.is_secret is False}
    real = {f.hashed for f in labels if f.is_secret is True}
    cleared = false_positive - real

    reported: list[tuple[str, Finding]] = []
    seen: set[str] = set()
    for commit, baseline in unpushed:
        for finding in baseline:
            if finding.hashed in seen | in_tip | known | cleared:
                continue
            seen.add(finding.hashed)
            reported.append((commit, finding))
    return reported


def run_git(*args: str, stdin: bytes | None = None) -> bytes:
    """Run a git command in the current folder and return its output.

    Args:
        *args: The git subcommand and its arguments.
        stdin: Bytes to send on standard input, or ``None`` for none.

    Returns:
        What the command wrote to standard output.

    Raises:
        GitError: If git cannot start, takes longer than :data:`GIT_TIMEOUT`
            seconds, or exits with an error.
    """
    try:
        result = subprocess.run(  # noqa: S603  (fixed argv list, no shell)
            ["git", *args],  # noqa: S607  (PATH lookup is deliberate)
            input=stdin if stdin is not None else b"",
            capture_output=True,
            timeout=GIT_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitError(f"git {args[0]} could not run: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise GitError(f"git {' '.join(args)} failed: {detail}")
    return result.stdout


def pushed_commit(environ: Mapping[str, str]) -> str:
    """Return the full hash of the commit being pushed.

    Args:
        environ: The environment pre-commit ran the hook with.

    Returns:
        The commit ``PRE_COMMIT_TO_REF`` names, else the one
        ``PRE_COMMIT_LOCAL_BRANCH`` names, else ``HEAD``.

    Raises:
        GitError: If the name does not resolve to a commit.
    """
    ref = environ.get("PRE_COMMIT_TO_REF") or environ.get("PRE_COMMIT_LOCAL_BRANCH") or "HEAD"
    return run_git("rev-parse", "--verify", f"{ref}^{{commit}}").decode().strip()


def commits_to_push(tip: str) -> tuple[list[str], list[str]]:
    """List the commits a push of ``tip`` publishes, and the pushed commits under them.

    Args:
        tip: The full hash of the commit being pushed.

    Returns:
        ``(unpushed, published)``: the commits reachable from ``tip`` that no
        remote-tracking branch holds, oldest first, and the commits on a remote
        that they are built on.

    Raises:
        GitError: If git fails.
    """
    output = run_git(
        "rev-list", "--topo-order", "--reverse", "--boundary", tip, "--not", "--remotes"
    ).decode()
    unpushed: list[str] = []
    published: list[str] = []
    for line in output.split():
        if line.startswith("-"):
            published.append(line[1:])
        else:
            unpushed.append(line)
    return unpushed, published


def read_baselines(commits: Sequence[str], path: str) -> dict[str, str | None]:
    """Read the baseline file's text in each commit, with one git process.

    Args:
        commits: Full commit hashes.
        path: The baseline's path from the repository root, with forward
            slashes.

    Returns:
        Each commit mapped to the file's text, or to ``None`` when the commit
        has no such file.

    Raises:
        GitError: If git fails or its output cannot be read.
    """
    if not commits:
        return {}
    request = "".join(f"{commit}:{path}\n" for commit in commits).encode()
    output = run_git("cat-file", "--batch", stdin=request)
    texts: dict[str, str | None] = {}
    position = 0
    for commit in commits:
        end = output.find(b"\n", position)
        if end < 0:
            raise GitError("git cat-file --batch ended early")
        header = output[position:end].decode("utf-8", errors="replace").split()
        position = end + 1
        if header[-1:] == ["missing"]:
            texts[commit] = None
            continue
        if len(header) != 3 or header[1] != "blob" or not header[2].isdigit():
            raise GitError(f"git cat-file --batch printed {' '.join(header)!r} for {commit}")
        size = int(header[2])
        texts[commit] = output[position : position + size].decode("utf-8", errors="replace")
        position += size + 1
    return texts


def describe_commits(commits: Sequence[str]) -> dict[str, str]:
    """Return each commit's short hash and subject, for messages.

    Args:
        commits: Full commit hashes.

    Returns:
        Each commit mapped to ``<short hash> "<subject>"``.

    Raises:
        GitError: If git fails.
    """
    if not commits:
        return {}
    output = run_git("log", "--no-walk=unsorted", "--format=%H%x00%h%x00%s", *commits).decode(
        "utf-8", errors="replace"
    )
    described: dict[str, str] = {}
    for line in output.splitlines():
        full, short, subject = line.split("\x00", 2)
        described[full] = f'{short} "{subject}"'
    return described


def has_uncommitted_changes(path: str) -> bool:
    """Report whether the working folder's copy of ``path`` differs from ``HEAD``.

    Args:
        path: A path from the repository root.

    Returns:
        ``True`` if git lists the file as changed; ``False`` if not, or if git
        cannot tell.
    """
    try:
        return bool(run_git("status", "--porcelain", "--", path).strip())
    except GitError:
        return False


def _location(finding: Finding) -> str:
    """Return ``file:line  type`` for a finding, for messages."""
    line = f":{finding.line_number}" if finding.line_number is not None else ""
    return f"{finding.filename}{line}  {finding.kind}"


def rewrite_steps() -> list[str]:
    """Return the steps that remove a finding from the unpushed commits.

    Returns:
        The message lines.
    """
    return [
        "To fix it, rewrite the unpushed commits so that no commit adds the finding.",
        "No remote has these commits yet, so rewriting them is safe. For each commit",
        "named above:",
        "  1. Start a rebase that stops at that commit. git rebase -i opens an editor;",
        "     setting sequence.editor to a sed command marks the commit without one:",
        "       git -c sequence.editor=\"sed -i -e 's/^pick <commit>/edit <commit>/'\" \\",
        "         rebase -i <commit>~1",
        "     (Use --root in place of <commit>~1 when it is the repo's first commit.)",
        "  2. Remove the finding from the file, then amend the commit:",
        "       git add <file>",
        "       git commit --amend --no-edit",
        "     The commit hook drops the finding from .secrets.baseline and stops the",
        "     commit. Run git add .secrets.baseline and amend again.",
        "  3. Continue the rebase, with no editor:",
        "       git -c core.editor=true rebase --continue",
        "     If .secrets.baseline conflicts, keep the rewritten version and rescan:",
        "       git checkout --ours .secrets.baseline",
        "       uv run detect-secrets scan --baseline .secrets.baseline",
        "       git add .secrets.baseline",
        "     If another file conflicts, keep the version without the finding and git add",
        "     it. Then continue again. If git says a commit is now empty, run",
        "     git rebase --skip.",
        "  4. Push again, and tell the user which finding was removed, in case it was a",
        "     real secret.",
    ]


def report(
    path: str,
    tip_name: str,
    open_findings: Sequence[Finding],
    removed: Sequence[tuple[str, Finding]],
    names: Mapping[str, str],
    uncommitted: bool,
) -> str:
    """Build the message that explains why the push is refused and what to do.

    Args:
        path: The baseline's path.
        tip_name: The short hash and subject of the commit being pushed.
        open_findings: Findings in that commit's baseline not labeled a false
            positive.
        removed: Findings that unpushed commits add and later ones remove, with
            the commit that adds each.
        names: Short hash and subject for each commit in ``removed``.
        uncommitted: Whether the working folder's baseline has uncommitted
            changes.

    Returns:
        The message, ending in a newline.
    """
    lines = [
        "Push refused: detect-secrets findings in the commits being pushed need attention.",
        "",
    ]
    if open_findings:
        lines.append(f"Findings in {path} at {tip_name} that nobody has labeled a false positive:")
        for finding in open_findings:
            label = "labeled a real secret" if finding.is_secret else "not audited"
            lines.append(f"  {_location(finding)}  ({label})")
        lines += [
            "A person must audit these. Agents do not audit: ask the user to run",
            f"  uv run detect-secrets audit {path}",
            f"then commit {path} and push again.",
        ]
        if any(finding.is_secret for finding in open_findings):
            lines.append(
                "A real secret must also be removed from every unpushed commit that holds it."
            )
        if uncommitted:
            lines += [
                f"Note: {path} has changes that are not committed. If they are the audit",
                "labels, commit them and push again.",
            ]
        lines.append("")
    if removed:
        lines.append("Findings that an unpushed commit adds and a later commit removes:")
        for commit, finding in removed:
            lines.append(f"  {names.get(commit, commit)} adds {_location(finding)}")
        lines += [
            "The files being pushed no longer hold these, so no audit can label them. The",
            "push would still publish them, in the commit that adds each one.",
            "",
        ]
    if removed or any(finding.is_secret for finding in open_findings):
        lines += [*rewrite_steps(), ""]
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Check the commits being pushed, and print why the push is refused if it is.

    Args:
        argv: Command-line arguments; defaults to ``sys.argv[1:]``.

    Returns:
        0 when the push may go ahead, 1 when it is refused.
    """
    parser = argparse.ArgumentParser(
        description="Refuse a push whose commits hold unaudited detect-secrets findings."
    )
    parser.add_argument("--baseline", default=DEFAULT_BASELINE, help="the baseline's path")
    args = parser.parse_args(argv)
    path = args.baseline.replace("\\", "/")

    try:
        tip = pushed_commit(os.environ)
        unpushed, published = commits_to_push(tip)
        if not unpushed:
            return 0
        texts = read_baselines([*unpushed, *published], path)
        tip_name = describe_commits([tip])[tip]
    except GitError as exc:
        print(f"Push refused: the secrets push check could not read the repository.\n{exc}")
        return 1

    tip_text = texts.get(tip)
    if tip_text is None:
        print(
            f"Push refused: the commit being pushed, {tip_name}, has no {path}.\n"
            "detect-secrets needs it to record findings. Restore it and push again."
        )
        return 1

    try:
        parsed = {commit: parse_baseline(text or "{}") for commit, text in texts.items()}
    except BaselineError as exc:
        print(f"Push refused: a {path} in the commits being pushed is not a baseline: {exc}.")
        return 1

    open_findings = unaudited(parsed[tip])
    removed = removed_before_push(
        parsed[tip],
        [(commit, parsed[commit]) for commit in unpushed],
        [parsed[commit] for commit in published],
    )
    if not open_findings and not removed:
        return 0

    try:
        names = describe_commits(sorted({commit for commit, _ in removed}))
    except GitError:
        names = {}
    uncommitted = bool(open_findings) and has_uncommitted_changes(path)
    print(report(path, tip_name, open_findings, removed, names, uncommitted))
    return 1


if __name__ == "__main__":
    sys.exit(main())
