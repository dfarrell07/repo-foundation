# repo-foundation

Copier template for the owner's project repositories: private data only in sealed bundles, git hooks and scans that keep it out of the
history, a guard for agent sessions, and one gate that runs the same checks locally and in CI. A release reaches every project as a pull
request.

It needs Python 3.12 and, for the commands about GitHub, `gh` signed in with the `repo` and `workflow` scopes and a git `user.name` and
`user.email`. To work on the template: `make install`, then `make test`, which also runs the engine's tests (`tests/engine/`) in a
rendered project.

## A new project

    make new-project NAME=car sealed=true|false private_files=true|false [PUBLIC=1] [OWNER=<account>] [<question>=<answer> ...]

It copies the newest release to `../car`, installs, runs the gate, commits, creates the GitHub repository (private without `PUBLIC=1`),
pushes and adds the settings below; the same command finishes a run that stopped. An agent runs it once the owner asked for the project, and
passes only what the owner said. Only a project with sealed data still needs a person then: "First setup" in its `docs/keys-runbook.md`.

Two questions decide what a project gets, and the command wants both answered. `sealed`: it will hold data that would do harm if it were
published, sealed to the owners' YubiKeys and closed to agents. `private_files`: its plain files hold private data that agents may read, so a
push to a public repository is refused (always false with `PUBLIC=1`). The others are in [copier.yml](copier.yml) and have defaults. What the
owner named for the start goes into `policy.toml` at once: `file_kinds="*.csv *.pdf"`, `hosts="example.org"`, `websearch=true`.

`make change-answers NAME=car sealed=true` changes an answer later: it opens a pull request in the project that has everything the other
answer brings, and says whether that loosens anything.

On a free account a private repository has about 2,000 minutes of CI a month; a run takes about three.

By hand: `copier copy --trust gh:dfarrell07/repo-foundation car` (copier 9.6 or newer; `--trust` lets its task run code, so only for this
repository), in `car` `git init -b main`, `make install`, `make gate`, commit, push, and here `make project-settings APPLY=1`.

`make project-settings` shows what the GitHub settings of this repository and the projects lack, and `APPLY=1` adds it: `main` takes only
pull requests with a green `All Checks Pass` and needs nobody's approval, a release tag here cannot be moved or deleted, and workflows for
a pull request from outside a public repository wait for an owner. It has rulesets of its own (`foundation: main`) and lowers nothing. A
free account has no such rules for a private repository.

## Shared and project-owned files

Shared files are listed in the generated `.foundation-managed` and hashed in `foundation.manifest`. Change them here: an edit in a project
fails its CI, and the next update drops it. The files under `_skip_if_exists` in [copier.yml](copier.yml) belong to the project. Those
that the template has a part in are split, so that no release needs an edit by hand ([owned.py](template/tools/foundation/owned.py)):

| File | The template's part | The project's part |
| --- | --- | --- |
| `AGENTS.md`, `.gitignore`, `.gitattributes` | the marked block; an update rewrites it, CI compares it | the rest |
| `.claude/settings.json` | the deny rules and the hook in `tools/foundation/settings.json`; an update adds and retires them, `make check` finds a missing one | every other line; an update never adds a permission |
| `policy.toml` | the allow and deny lists in `tools/foundation/policy.py` | its own patterns, words, hosts and owners |
| `Makefile` | the recipes in `foundation.mk`, which it includes last | its own targets |
| `requirements-dev.in`, `requirements-dev.txt`, `.github/dependabot.yml`, `README.md`, `docs/decisions.md`, `tools/<package>/` | a first version | all of it |

What a release changes in `policy.toml`, `Makefile`, `requirements-dev.txt` or `.github/dependabot.yml` goes in where the project did not
change the same lines. So a release must work with the project's version of these four: put what it needs into a shared file.

A project that keeps a shared file elsewhere (say `docs/ops/runs.md` for `docs/runs.md`) adds a `.foundation-paths` file with one
`template-path project-path` per line. Hooks and workflows cannot be moved.

## Releasing

1. A pull request renames "Next release" in CHANGELOG.md to `## vX.Y.Z (date)`. The projects' pull requests quote the section, so it says
   what a project has to look at; the line `Security:` in it stands before a hole that the release closes.
2. On the merged `main`: `make test`, CI's macOS job green (not a required check, since GitHub may have no Mac for hours), and
   `git tag -a vX.Y.Z -m "<what it brings>"`, not pushed yet.
3. `make rehearse V=vX.Y.Z` updates a throwaway clone of each project to that tag and runs its gate. It can push nothing. If something
   fails, delete the local tag, fix it and start again. Without `V=` it tries the last commit; `REPO=owner/name` tries one project.
4. `git push origin vX.Y.Z`. The rest is the timer's.

Never delete or move a pushed tag: projects pin it, and refuse an older one. To stop a release, close its pull request in the first
project; the fix goes out under the next number. When the guard blocks everything in a project, repair that project from a session outside
it.

## Updating

`make update-projects`, on a timer, finds the account's repositories that name this template in `.copier-answers.yml`. In each it compares
the shared files with their release, puts an edited one back by a pull request, and opens one with a newer release: first in the projects
with the GitHub topic `foundation-first`, in the others once all of those have merged it. A project gets at most one release a week,
unless its changelog has a line `Security:` or the run gets `NOW=1`. The project's agents review and merge it like any other change.

While nobody changed its branch, a pull request that no longer merges is made again, and the next release's replaces it. Closing one skips
that release; closed in a first project, it goes to nobody else. The script prints only what it did, could not do or waits for, fails when
something is wrong, and picks up in the next run what this one left. `DRY_RUN=1` opens nothing.

It runs none of the projects' code. Run it from a clone of its own at the newest release, so that a merge here runs nothing on that computer
before it is released:
`git fetch -q --tags && git checkout -q $(git describe --tags --abbrev=0 --match 'v*' origin/main) && make -s install update-projects`.

By hand, in one project on a clean tree: `make foundation-update V=vX.Y.Z`. With the release that the project has, it only puts edited
shared files back. A project at v0.5.8 or older takes the pull request instead: only the script can split its files
(`scripts/first_move.py`).
