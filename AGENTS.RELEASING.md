# Agent releasing instructions

- If the user asked you to read this file, treat that as them asking you to
  perform the prodedure described below. When replying to the user, do not describe
  every step taken, only decisions and further action required.

## Commit
- Read before committing: [CONTRIBUTING.md, Commits](CONTRIBUTING.md#commits).
- Commit all untracked files.

## Refresh and audit dependencies

Use only the commands below for this section. Do not run other audit tools.

1. **Refresh, audit and fix:**
   ```
   audit-dependencies --fix
   ```
   Follow the "Next steps" at the end of its report, with these limits:
   - Bring every item marked "Needs a decision", every line under "Held back
     by upper bounds", and any `ERROR:` to the user, with the report's text
     for it. Do not resolve them yourself.
   - Do not change the floors the command sets, raise upper bounds, or add
     `[tool.uv] override-dependencies` without the user's approval.

2. **Cross-check with uv audit:**
   ```
   uv audit --locked
   ```
   This is a second check of the locked versions, as insurance. It should find
   nothing that `audit-dependencies` did not already report. The warning that
   `uv audit` is experimental is expected. Report to the user anything it finds
   that `audit-dependencies` did not, including deprecated or quarantined
   packages. Do not fix these yourself.

3. **Install the final lockfile and test:**
   ```
   uv sync --all-groups --all-extras     # install the refreshed lockfile
   ```
   Re-run the test suite as described in [AGENTS.TESTING.md](AGENTS.TESTING.md)
   before continuing.

## Review/Update Documentation

- Review the README.md and if it exists, documentation in docs/. Consult the user
   if anything should be added/removed/updated.
- Don't review or modify files in docs/reference. (filled in by mkdocstrings)
- Build the docs and fix any warnings:
   ```
   uv run zensical build --strict        # build docs, fail on warnings
   ```

## Update CHANGELOG.md

`CHANGELOG.md` in the repo root is the authoritative changelog.
Before proceeding, fetch and review <https://keepachangelog.com> to get the
current format rules. Do not rely on training data -- request a fresh copy every time.

**Deviation from Keep a Changelog:** version headings end with a title after the
date. Use this format in place of Keep a Changelog's `## [1.2.3] - 2026-01-31`:
```markdown
## [1.2.3] - 2026-01-31 - <title>
```
- `<title>` is a few words naming the release's main changes.

`CHANGELOG.md` is for the people who use the package. The test for an entry: include a change
only if a user would notice or care about it. That means a new feature, a change in behavior
(with any step the user must take), a fix for a bug in a released version, or a security fix.
Leave out refactors, tests, CI, formatting, internal docs, and dependency updates that fix no
security issue.

**How to finish the changelog before tagging a new release**

1. **Review `[Unreleased]`** against the test above. Cut entries that fail it, merge entries
   that cover the same change, and shorten entries that hold low-level detail.

2. **Check for missed changes.** List the commits since the last release:
   ```powershell
   $prevTag = git describe --tags --abbrev=0   # most recent tag
   git log "$prevTag..HEAD" --oneline          # no tag yet: git log --oneline
   ```
   Add only changes that pass the test and are not already covered. If the audit steps above
   fixed a vulnerability, add a Security entry.

3. **Pick the version.** Propose one based on the entries, following Semantic Versioning, and
   confirm it with the user.

4. **Turn `[Unreleased]` into the release section:**
   - Rename its heading to `## [<version>] - <today> - <title>`.
   - If no entries remain, the section holds one line: "No user-facing changes."
   - Add a new, empty `## [Unreleased]` heading above it.
   - Update the link references at the bottom of the file: point `[Unreleased]` at
     `compare/v<version>...HEAD`, and add a `[<version>]` link comparing the previous tag to
     `v<version>` (first release: link the `v<version>` tag).
   - Do not edit any earlier release's section.

## Commit any remaining files.

## Prompt user to finish the process.
- Prompt the user to run the command below with the confirmed version. It asks before each
   step. It merges into `main`, sets the version, commits, creates the tag, and pushes. It
   also runs the project's optional release steps in `scripts/release/`. The user runs it;
   the agent's job is complete.
   ```
   uv run scripts/new_release.py --version X.Y.Z
   ```
