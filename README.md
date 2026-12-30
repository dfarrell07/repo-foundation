# repo-foundation

Copier template for private, agent-first project repositories: sealed bundles for private data, git hooks that keep it out of the
history, a guard for agent sessions, and one gate that runs the same checks locally and in CI. Needs Python 3.12 and copier 9.6 or newer.

- Generate: `copier copy --trust gh:dfarrell07/repo-foundation <dir>` (`--trust` because its task runs code: only from this repository).
- Update every project: `make update-projects` here, on a timer, opens a pull request in each (see "Updating").
- Work on the template: `make install`, then `make test` renders it and runs the generated project's gate.

A generated project is a git repository of its own: `git init -b main` in `<dir>`, then `make install` (it sets the
git hooks) and `make gate`.

`with_engine=false` gives only the shared hook scripts and the drift manifest.

## Shared and project-owned files

Shared files are listed in the generated `.foundation-managed` and hashed in `foundation.manifest`. Change them here, not in the copy: an
edit there fails the drift check. What each check covers and where it runs is in the generated `docs/security.md`.

The files under `_skip_if_exists` in [copier.yml](copier.yml) (`policy.toml`, `Makefile`, `.gitignore`, `requirements-dev.txt`,
`.claude/settings.json` and others) are written once and belong to the project.

A project that keeps a shared file elsewhere (say `docs/ops/runs.md` for `docs/runs.md`) adds a `.foundation-paths` file with
one `template-path project-path` per line (no spaces; `#` comments). Targets are relative, without a `..` part, and not symlinks; hooks,
workflows and tests cannot be moved. An update moves the new copy to the project path, and the check fails while both exist. The map is hashed in
the manifest too, so an edit of it shows as drift.

## Updating

`make update-projects` finds the account's repositories that were made from this template (their `.copier-answers.yml` names it) and opens a
pull request with the newest release in each one that lacks it. It merges nothing: the update replaces the guard and the sealing code, so an
owner reads and merges it, and CI there compares every shared file with the release. Closing a pull request skips that release. The next one
replaces a pull request that is still open, unless somebody changed its branch. A release needs its own section in CHANGELOG.md: the pull
requests quote it, and without one none is opened.

It works in fresh clones in a temporary folder and runs none of the projects' code. It needs `gh`, signed in with the `repo` and `workflow`
scopes, and a git `user.name` and `user.email`. Run it on a timer from a clone of its own:
`git pull -q --ff-only && make -s install update-projects`. It prints only what it did, and fails when a project could not be updated; the
next run tries again. `DRY_RUN=1` opens nothing. It is not a workflow in each project: GitHub's token there may not change workflow files,
and its pull requests start no CI.

By hand, in one project on a clean tree: `make foundation-update V=vX.Y.Z` runs `copier update`, then prints how the project-owned files
differ from a fresh render, because copier never overwrites those: take over by hand what you want. [CHANGELOG.md](CHANGELOG.md) names, for
each release, the shared files that changed and what to hand-merge. A project that does not use the engine runs `copier update --trust`
itself, or compares its files with the hash list of `make release-notes FROM=vA TO=vB HASHES=1` (to compare with
`git show vB:template/<path>`).

The update and `make drift-rerender` (CI) render only a GitHub source (`gh:owner/name` or `https://github.com/owner/name`) at a plain ref,
and only the source that `origin/main` names. The pull request that adopts the template has nothing to compare with: a warning names its
source, and the owner checks it. An update to a release that does not descend from the pinned one is refused.
`FOUNDATION_DRIFT_SOURCE=<source>` allows one other source, exactly as written (the tests use it).
