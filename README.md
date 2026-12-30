# repo-foundation

Copier template for private, agent-first project repositories: sealed bundles for private data, git hooks that keep it out of the
history, a guard for agent sessions, and one gate that runs the same checks locally and in CI. Needs Python 3.12 and copier 9.6 or newer.

- Generate: `copier copy --trust gh:dfarrell07/repo-foundation <dir>` (`--trust` because its task runs code: only from this repository).
- Update every project: `make update-projects` here, on a timer, opens a pull request in each (see "Updating").
- Work on the template: `make install`, then `make test` renders it, runs the generated project's gate, and runs the engine's tests
  (`tests/engine/`) in such a project. They run only here: CI in each project proves its engine to be a release's.

A generated project is a git repository of its own: `git init -b main` in `<dir>`, then `make install` (it sets the
git hooks) and `make gate`.

`with_engine=false` gives only the shared hook scripts, the common make targets and the drift manifest.

## Shared and project-owned files

Shared files are listed in the generated `.foundation-managed` and hashed in `foundation.manifest`. Change them here, not in the copy: an
edit there fails the drift check. What each check covers and where it runs is in the generated `docs/security.md`.

The files under `_skip_if_exists` in [copier.yml](copier.yml) are written once and belong to the project. Those that the template has a part
in are split, so that no release needs an edit by hand ([owned.py](template/tools/foundation/owned.py)):

| File | The template's part | The project's part |
| --- | --- | --- |
| `AGENTS.md`, `.gitignore`, `.gitattributes` | the marked block; an update rewrites it, CI compares it | the rest |
| `.claude/settings.json` | the deny rules and the hook in `tools/foundation/settings.json`; an update adds and retires them, `make check` finds a missing one | every other line; an update never adds a permission |
| `policy.toml` | the allow and deny lists in `tools/foundation/policy.py` | its own patterns, words, hosts and owners |
| `Makefile` | the recipes in `foundation.mk`, which it includes last | its own targets |
| `requirements-dev.txt`, `.github/dependabot.yml`, `README.md`, `docs/decisions.md`, `tools/<package>/` | a first version | all of it |

What a release changes in `policy.toml`, `Makefile`, `requirements-dev.txt` or `.github/dependabot.yml` goes in where the project did not
change the same lines. So a release must work with the project's version of these four: put what it needs into a shared file.

A project that keeps a shared file elsewhere (say `docs/ops/runs.md` for `docs/runs.md`) adds a `.foundation-paths` file with
one `template-path project-path` per line (no spaces; `#` comments). Targets are relative, without a `..` part, and not symlinks; hooks
and workflows cannot be moved. An update moves the new copy to the project path, and the check fails while both exist. The map is hashed in
the manifest too, so an edit of it shows as drift.

## Releasing

1. A pull request renames "Next release" in CHANGELOG.md to `## vX.Y.Z (date)`; the section says what a project has to look at, and the
   projects' pull requests quote it.
2. On the merged `main`: `make test`, then `git tag -a vX.Y.Z -m "<what it brings>"`. Do not push the tag yet.
3. `make rehearse V=vX.Y.Z` updates a throwaway clone of each project to that tag and runs its gate. It names what fails and what
   the pull request will ask somebody to look over, and can push nothing. If something fails, delete the local tag, fix it and start again.
   Without `V=` it tries the last commit, on any branch; `REPO=owner/name` tries one project (a public one without a login).
4. `git push origin vX.Y.Z`. The timer opens the pull request in the projects with the GitHub topic `foundation-first`, and in the others once
   all of those have merged it. A pull request closed in a first project stops the release everywhere, and each run says so.

To undo a release, never delete or move its pushed tag: the projects that took it pin it, and they refuse an older one. Close its pull
request in the first project if it is still open there. The fix, or the old content, goes out under the next number. When the guard blocks
everything in a project, repair that project from a session outside it.

After adding a project, run `make project-settings`: it shows where the GitHub settings of this repository and the projects differ from the
design, and `APPLY=1` sets them. `main` takes only pull requests with a green `All Checks Pass` and needs nobody's approval, a release tag
here cannot be moved or deleted, and workflows for a pull request from outside a public repository wait for an owner. A free account has no
such rules for a private repository; there it only says so.

## Updating

`make update-projects` finds the account's repositories that were made from this template (their `.copier-answers.yml` names it) and opens a
pull request with the newest release in each one that lacks it. It merges nothing: the project's agents review and merge it like any other
change, and CI there compares every shared file with the release. While nobody changed its branch, a pull request that no longer merges is
made again on the project's main branch, and the next release's pull request replaces it. Closing one skips that release. A release without
its own section in CHANGELOG.md is sent to nobody.

It works in fresh clones in a temporary folder and runs none of the projects' code. It needs `gh`, signed in with the `repo` and `workflow`
scopes, and a git `user.name` and `user.email`. Run it on a timer from a clone of its own, at the newest release, so that a merge here runs
nothing on that computer before it is released:
`git fetch -q --tags && git checkout -q $(git describe --tags --abbrev=0 --match 'v*' origin/main) && make -s install update-projects`.
It prints only what it did or could not do, and fails when a project could not be updated; the next run tries again. `DRY_RUN=1` opens
nothing. It is not a workflow in each project: GitHub's token there may not change workflow files, and its pull requests start no CI.

By hand, in one project on a clean tree: `make foundation-update V=vX.Y.Z` does the same with the engine that the project has. A project
still at v0.5.8 or older takes the pull request instead: only the script knows how to split its files (`scripts/first_move.py`).
[CHANGELOG.md](CHANGELOG.md) names, for each release, what a project notices. A project that does not use the engine takes the pull request
too, or compares its files with the hash list of `make release-notes FROM=vA TO=vB HASHES=1` (to compare with
`git show vB:template/<path>`).

The update and `make drift-rerender` (CI) render only a GitHub source (`gh:owner/name` or `https://github.com/owner/name`) at a plain ref,
and only the source that `origin/main` names. The pull request that adopts the template has nothing to compare with: a warning names its
source, and a reviewer checks it. An update to a release that does not descend from the pinned one is refused.
`FOUNDATION_DRIFT_SOURCE=<source>` allows one other source, exactly as written (the tests use it).
