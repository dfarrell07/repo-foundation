# Changelog

What a project adopting a release has to look at. Drafted by `make release-notes FROM=vA TO=vB` (add `HASHES=1` for the SHA-256 list);
newest first. A release that changed no shared file says so, and needs no diff review.

## Next release

Releases arrive as pull requests that `make update-projects` in repo-foundation opens (its README, "Updating"): first in the projects with the
GitHub topic `foundation-first`, in the others once those have merged it.

A release no longer needs an edit by hand. This one comes as a pull request, not with `make foundation-update`: only the script splits the
files, and it lists there what it took out and somebody should look over.
- `AGENTS.md`, `.gitignore` and `.gitattributes` have a marked block that an update rewrites and CI compares. The rest is the project's; in
  `AGENTS.md`, a stricter rule there holds. A project can no longer do without one of the three.
- An update puts the shared deny rules and the guard's hook (`tools/foundation/settings.json`) into `.claude/settings.json`, takes out those that
  the template dropped, and adds no permission. `make check` fails while one is missing, or where the file sets `defaultMode`
  or `disableAllHooks`; `tests/test_guard.py` no longer looks at it.
- `SECURITY.md`, `CLAUDE.md` (one line, `@AGENTS.md`), `requirements-lint.txt` and `requirements-audit.txt` are shared files now, which an update
  rewrites; Dependabot leaves the two pins alone (`exclude-paths`). `requirements-lint.in` and `requirements-audit.in` are gone.
- `make check` runs the engine's check before the project's own.
- `help`, `install`, `check` and `test` are in `foundation.mk`, which the `Makefile` includes last, so the shared recipe wins over one of the same
  name; a prerequisite (`check: my-check`) still adds to it. Without the engine, `lint`, `drift` and `gate` are there too.
- The allow and deny lists that every project has are in `tools/foundation/policy.py`; `[files]` in `policy.toml` holds only what the project adds.
  A project can no longer take a shared deny pattern away, and refuses a path that the shared list allows with a deny pattern of its own.

The engine is shorter. What a project can notice:
- `make remove-owner` reads and checks every recipients file before it changes the first, and names the one it cannot edit (a key without
  a label, or the owner's key listed twice). If a write fails midway, run it again.
- A bundle whose `.recipients` file is gone is a problem that `make check` names, not a crash.
- Unattended runs load only the project's settings (`setting_sources="project"`): an "always allow" answer saved in
  `.claude/settings.local.json` no longer widens them, and a deny rule or hook there no longer applies to them. A project that relied on one puts the rule in `.claude/settings.json` or `allowed`.
- The guard refuses writes into `.venv`, and the hooks' Python loads no site packages (`pre-commit` still does, for the project's own check).
- The guard reads Codex's `apply_patch` and `exec_command`, and any unlisted tool that carries a command as a shell.
- The guard still runs when `[repo]` in `policy.toml` holds something that is not text; before, it crashed and blocked every call.
- `make seal` and `make unlock` also refuse when a branch deleted an engine file that `main` still has.
- An update target must descend from the pinned release, whatever its number says, also without `V=`.
- `make gate` passes on macOS.
- `make drift-rerender` and `make foundation-update` ignore a `copier.py` or `yaml.py` at the top of the repository.
- `tools/foundation/runs.py`: TERM or HUP to a runner ends its run too (exit status 143 or 129); a refused login or a rate limit is reported as
  "error", not "success"; a refused Read names its file; `send()` does not count a failed message as reached.
- `make lint` reads script names with spaces, and `make install` replaces a `.venv` whose Python is gone.
- A new project without the engine gets no `policy.toml` and no `requirements-drift.txt`; an existing one keeps them.
- `.copier-answers.yml` may hold only plain `key: value` lines, as copier writes them for this template.
- The guard reads every `git` in a command, not only the first, when it looks for a restore of the engine.
- `tools/foundation/scan.py` takes its rules from `guard.py`: import it as `tools.foundation.scan`, not by its path.
- Agents merge pull requests after a review panel and green CI, whatever files they touch, updates of this template included. An owner merges
  only what lets agents do something that is refused today, protects sealed data or keys less, or changes who can open them; with the engine, every
  pull request says so in a line `Loosens: ...` (`docs/security.md`, Limits). The owner of all projects decided this for all of them. Drop any list of files that waits for an owner from the project's part of `AGENTS.md`.
- `AGENTS.md`, rule 4: a pull request from anybody but an owner's account, its agents or Dependabot is not merged; an owner is told.
- CI refuses a pull request that moves `_commit` in `.copier-answers.yml` to anything but a newer release of the template.
- A file or folder in `tools/foundation/` that is not the template's fails
  `make drift` (Python takes a folder `scan/` for `scan.py`), `.foundation-paths` cannot move a workflow or the
  engine's `__init__.py` (remove such a line before the update), and no package in `.venv` runs code of
  its own when a sealing command starts.
- CI is one job, `All Checks Pass`: `Gate`, `Lint extra` and `Drift re-render` are steps of it, so drop these names where a ruleset requires
  them. The engine alone checks the shared files, the agent settings, the tracked paths, the sealed bundles, the commits and the pinned
  template first; then the project's packages are installed, and lint and its tests run, for at most 30 minutes. `age`, which only the
  engine's tests needed, is not installed there any more. `make lint` fails in CI when `shellcheck` is missing.
- `launch.py` finds only the `tools` folder of the repository, no other file at its top (a project that imports one from there moves it under
  `tools/`), and no longer runs `tools/__init__.py`. Code that starts Python processes with `multiprocessing` needs the `fork` method there. A tracked `.venv/` is refused. make never rebuilds the `Makefile` from a `Makefile.sh`.
- The monthly workflow audits only the packages that the project pins itself.

Sealing:
- While a key change waits for its new seal, `make check`, the commit hook and CI warn and pass; before, they failed. The removed key opens
  the old text until `make seal`.
- A push and CI refuse new sealed text that a removed key may open, in any commit they add: an edit sealed to the old keys and then merged
  over a key change, with or without a conflict. A new seal on top is not enough, since the old text stays in the history: keep your edits
  aside and start again from `origin/main` (`docs/keys-runbook.md`, section "Merge conflict on a `.age` file", which said otherwise).
  An unpushed edit before a key removal of your own is refused as well; before a key that is only added, only if you
  rebase it over that change (merge instead). A first push, where there is no `main` to compare with, needs its key change sealed.
- `make seal`, `make check`, `make backup` and `make verify-backup` refuse when a folder cannot be read; before, they left it out without a
  word, and `make lock` could then delete what was never sealed.
- `make backup` refuses when a `.age` file is missing, empty or not the one that was sealed, and leaves the copy already there alone.
- Only a typed `FORCE=1` or `DISCARD=1` counts: `FORCE=0` no longer forces, and a variable exported in the shell does nothing.
- A file name that is not UTF-8 is refused in a bundle, and a full disk is one error line; both were tracebacks.
- `make lock` after `unlocked/<name>/` was deleted by hand forgets that copy, so `make seal` refuses a new folder without `FORCE=1`.
- An ignored `.DS_Store` in `sealed/` no longer fails `make check`, and a leftover `human.age.*.tmp` is named as one to delete.

Hooks and scans:
- A private key block or an AWS, GitHub or Slack token in a tracked file fails `make check`, the commit hook and the push and CI scan, as an
  age key did. A test or page that needs one builds it from parts.
- A push is refused for a sealed word in a branch or tag name, and for a secret or a sealed word in the message of an annotated tag.
- The push and CI scan reads the message lines that start with `#`, which the commit hook lets through, and finds a phrase that wraps
  over a line break. The commit hook finds such a phrase too.
- The commit that removes a leaked key can be pushed. A merge that brings a published key into your branch is still refused:
  `git pull --rebase` instead.
- `log.showRoot=false` in your git config no longer hides the first commit of a history from the scan.
- A tag on a file or a folder, which no commit brings, cannot be pushed: put it on a commit.
- `make drift` (so also the commit hook) fails when a hook is not executable, which git skips without a word: `make install-git`.
- A second push to `main` no longer cancels the scan of the first.
- A global `core.hooksPath` from an included git config is run.
- A push or a pull request that deletes or moves an `.age` or `.recipients` file which `main` still has is refused, unless an owner lists the unit (or
  `unit/inventory`) under `[keys] retired` in `policy.toml` (`docs/keys-runbook.md`, "Retire a ..."; without the line, none is retired).
- `make lock` warns while the sealed file is in no commit: it is then the only copy.
- `scan.py`: `names_inventory_id` is now `scan_name`, and `secret_key_files` is `secret_files`, which returns (path, kind).

Guard:
- Text that a plain command only carries is no longer refused for what it names: a commit message, a search pattern, a page (`.md`, `.txt`,
  `.rst`) written with a heredoc. Ordinary work in a worktree under `.claude/worktrees/` is allowed too.
- The title, body and notes that `gh` publishes are still refused for naming a sealed folder (`private/`), a key file or the config
  folder, also when they come from a file that the same command writes. The bare word `private` is fine.
- Newly refused: a sealing or hook-skipping command wrapped over two lines, `git commit -m 'a; b' -n`, a restore of the whole tree from a
  revision in more spellings (`git checkout <rev> .` without `--`, `docs/..`, `:`, in brackets) or with a pattern that can match a protected
  file (`'**'`, `'[a-z]*'`, `'p*'`), and a `file:` address of a protected file given to another tool in any field.
- A `;`, `|` or `&` in a quoted word no longer hides the rest of a command: `sed -i 's|a|b|' policy.toml` is refused. So is reading such a file
  with `python3 -c 'import x; ...'` or `awk -F';'`: use `cat` or the Read tool.
- The words in `.git/info/scan-words` count for the guard as well: in a web request, a commit message, a branch name and a text for `gh`.
- A tool that the guard does not know counts as writing unless its name says that it reads, so `mcp__fs__copy` or `mcp__fs__update` no
  longer reaches the settings, the engine or a sealed bundle. It may be given the folder of a worktree (`EnterWorktree`).
- A refused heredoc says what to do: write the file in a call of its own with the Write tool.
- `.claude/settings.json` gained deny rules for `make approve-trust`, `remove-key`, `remove-owner` and `foundation-update`.

## v0.5.8 (from v0.5.7)

Shared files changed (`copier update` rewrites them): 2
- .githooks/pre-commit (changed)
- foundation.mk (changed)

Project-owned files changed (hand-merge what you want): none

The commit hook refuses again while a shared file on disk differs from the manifest. As before, it does not cover the project's own
`tools/<package>/`. It also checks the staged files (since v0.5.7), so run `git add -A` before committing an update.
`make install-git` makes a project's own hooks executable again, which v0.5.7 had stopped.
Coming from v0.5.6 or older, also do the hand-merges listed under v0.5.7.

## v0.5.7 (from v0.5.6)

Skip this release and take v0.5.8. In v0.5.7 the commit hook looks only at the staged files, so an unstaged edit under `tools/foundation/` can switch
its policy check off unnoticed.

Shared files changed (`copier update` rewrites them): 15
- .copier-answers.yml (changed)
- .githooks/chain (changed)
- .githooks/manifest (changed)
- .githooks/pre-commit (changed)
- .github/workflows/monthly.yml (changed)
- docs/security.md (changed)
- foundation.mk (changed)
- requirements-drift.txt (changed)
- tests/test_guard.py (changed)
- tests/test_hooks_e2e.py (changed)
- tests/test_runs.py (changed)
- tests/test_seal.py (changed)
- tools/foundation/__main__.py (changed)
- tools/foundation/runs.py (changed)
- tools/foundation/seal.py (changed)

Project-owned files changed (hand-merge what you want): 6
- .github/dependabot.yml (changed)
- Makefile (changed)
- policy.toml (changed)
- requirements-audit.txt (changed)
- requirements-dev.txt (changed)
- requirements-lint.txt (changed)

Hand-merge after `copier update`, from any older release:
- `requirements-audit.txt`: take the template's file. The old one does not install on Python 3.12, so the monthly audit job fails.
- `.github/dependabot.yml`: add `exclude-paths: [requirements-drift.txt]`. A Dependabot bump of that shared file cannot pass the drift check.
- `policy.toml`, only with a `.foundation-paths` map: add `".foundation-paths"` to `[files] allow`.
- `requirements-dev.txt` and `requirements-lint.txt`: newer pins, optional. `Makefile`: changed only for `with_engine=false`.
- Coming from v0.5.4 or older: also add `"Bash(make add-inventory:*)"` to the deny list in `.claude/settings.json`.

With a `.foundation-paths` map, `copier update` moves the new shared file to its mapped path and overwrites an edit made there.

A `unit_word` that is already a make or environment variable (user, home ...) is refused now, and `copier update --defaults` resets it to `unit`.

## v0.5.6 (from v0.5.5)

Shared files changed (`copier update` rewrites them): none

Project-owned files changed (hand-merge what you want): none

Template repository only: this changelog, `make release-notes` and its hash list. Nothing to adopt.

## v0.5.5 (from v0.5.4)

Shared files changed (`copier update` rewrites them): 12
- docs/guard.md (changed)
- docs/keys-runbook.md (changed)
- docs/restore-drill.md (changed)
- docs/security.md (changed)
- foundation.mk (changed)
- tests/test_cli.py (changed)
- tests/test_guard.py (changed)
- tests/test_seal.py (changed)
- tools/foundation/__main__.py (changed)
- tools/foundation/guard.py (changed)
- tools/foundation/scan.py (changed)
- tools/foundation/seal.py (changed)

Project-owned files changed (hand-merge what you want): 2
- .claude/settings.json (changed)
- policy.toml (changed)

## v0.5.4 (from v0.5.3)

Shared files changed (`copier update` rewrites them): 2
- tests/test_seal.py (changed)
- tools/foundation/drift.py (changed)

Project-owned files changed (hand-merge what you want): none

## v0.5.3 (from v0.5.2)

Shared files changed (`copier update` rewrites them): 5
- docs/guard.md (changed)
- docs/security.md (changed)
- tests/test_seal.py (changed)
- tools/foundation/drift.py (changed)
- tools/foundation/seal.py (changed)

Project-owned files changed (hand-merge what you want): 1
- AGENTS.md (changed)

## v0.5.2 (from v0.5.1)

Shared files changed (`copier update` rewrites them): 1
- tests/test_hooks_e2e.py (changed)

Project-owned files changed (hand-merge what you want): none

## v0.5.1 (from v0.5.0)

Shared files changed (`copier update` rewrites them): 1
- tests/test_hooks_e2e.py (changed)

Project-owned files changed (hand-merge what you want): none

## v0.5.0 and older

What to do by hand when updating from before v0.5.0 is in the README and in docs/upgrading-to-the-quality-tier.md of the v0.5.8 tag.
