# Changelog

What a project adopting a release has to look at; newest first. A release that changed no shared file says so, and needs no diff review.

## Next release

Releases now arrive as pull requests that `make update-projects` in repo-foundation opens: first in the projects with the GitHub topic
`foundation-first`, in the others once those have merged it. The pull request lists what to look over, and where the project's pages name a
file, make target or bundle that is gone. An update puts back a shared file or block that a project edited, and says "the project's edit of
X was dropped".

The guard searches a `playwright-cli` command for private words too, and on a Mac a refusal names the folder of a running agent also where
PATH lacks `/usr/sbin`.

A project that had narrowed the old list of files (`.github/workflows/*.yml` in place of `*.yml`) keeps it narrow: the update lists the
shared patterns it had left out under `[files] without`. `check_all()` no longer looks for age keys in files; `tools.foundation check` does,
and runs before a project's own check.

A project without sealed data may still keep an `.age` file of its own where `[files] allow` names it (`data.age`, not `*.age`).

To do, only where it applies:
- Keys, by a person: delete `sealed/agent.*` and the agent key in the vault (the `agent` bundle is gone: the guard never let an agent open
  it), and `identity-*.txt` in the config folder (nothing reads it now). On every computer that seals, install `age` 1.3.0
  and `age-plugin-yubikey` 0.6.0 or newer before the next seal.
- Backups, by a person: `make backup DEST=<folder>` writes into `<folder>/<project>/` now, since a second project with a unit of the same name
  replaced the backup of the first. Make a new one of each project; what lies in `<folder>/` itself is of the project that wrote last.
- A list of keys with a comment of your own: a person takes the comment out. That needs no new seal.
- A check or test of the project's own that reads a list of keys has to take the line `# removed <owner> <kind> <fingerprint>`, which
  `make remove-key` leaves there, or goes: the engine checks these lists.
- `policy.toml`: agents merge pull requests of the GitHub accounts in `[repo] github` only. Empty or missing, it is the account that the
  repository belongs to; where a second person opens pull requests, a person names both: `github = ["ada", "bob"]`. In a public repository
  everybody reads that file, so only with that person's consent; until then agents merge only the pull requests of the repository's account.
- `AGENTS.md`: drop any list of files that waits for an owner from the project's part, and what the shared rules already say. Make its own
  numbered rules bullets: the numbers are the shared rules'.
- `docs/restore-drill.md` is now a section of `docs/keys-runbook.md`.
- GitHub ruleset: `Gate`, `Lint extra` and `Drift re-render` are steps of the one job `All Checks Pass` now. Require only that one: any
  other blocks every merge.
- Code under `tools/`: `launch.py` no longer finds a module at the top of the repository (move it under `tools/`), nor runs
  `tools/__init__.py`, and `multiprocessing` needs the `fork` method there. Import the scan as `tools.foundation.scan`, not by its path;
  `names_inventory_id` is `scan_name` now, and `secret_key_files` is `secret_files(root, paths)`, which returns (path, kind).
- The project's own `check` may drop its calls of `policy.violations` and `foundation.check_all`, and its checks of what lies in `sealed/`
  or of sealed files elsewhere: the engine's check runs before it. `check_all` looks at the bundles only, no longer for keys in other files:
  a test that expects that of it goes.
- The monthly workflow and `requirements-audit.txt` are gone: Dependabot proposes a newer version of each pin of the project every week, GitHub
  alerts to a known hole, and repo-foundation audits the shared pins.
- CI no longer installs `age`: a test of the project that needs it installs or skips.
- A test or page that holds a private key block, an AWS, GitHub or Slack token or an `sk-` API key builds it from parts.
- Unattended runs load only the project's settings: a run that relied on an "always allow" answer in `.claude/settings.local.json` gets the
  rule in `.claude/settings.json` or in `allowed`. TERM or HUP to a runner ends its run (exit status 143 or 129); a refused login or a rate
  limit is an "error". No run and no alert starts while a sealed bundle is unlocked in any project on the computer, or a damaged list of
  approvals may hide one: status 75, and `failed(out)` says so.
- A hook of the project's own that sources `.githooks/pyfind`: `$py` is the project's `.venv` now, or the hook ends; `pyrun`, `$venvpy` and
  `<PREFIX>_REPO` are gone.
- `requirements-dev.in` is new: before the first `make lock-deps`, write into it whatever else the project's `requirements-dev.txt` pins.

Newly allowed:
- Agents merge pull requests after a review panel and green CI, whatever files they touch, updates of this template included. An owner
  merges only what loosens something (`docs/security.md`, Limits); every pull request says so in a line `Loosens: ...`. The owner of all
  projects decided this. A pull request from anybody but an owner's account, its agents or Dependabot is not merged.
- The required check passes four things that v0.5.8 refused: the keys of an owner who comes or leaves with the change, without the new seal;
  any other change while that seal waits on `main` (until `make seal` a removed key still opens the text, and `make check` warns); a
  comment taken out of a list of keys; and the commit that removes a leaked key. A merge that brings a published key in is still refused:
  rebase.
- `make unlock` no longer takes a program in a folder such as `claude-flow/` for an agent.
- The guard lets a plain command pass that only reads, names, carries or leaves out a protected file or folder, that undoes an edit of the
  engine (`git restore tools/foundation`), or that works in a worktree under `.claude/worktrees/`; a Mac's `/private/tmp` and
  `/private/var` are ordinary folders, in a `file:` address and with a glob too. What holds private data or a key stays closed to
  reading too.
- A text for `gh` may hold the bare word `private` and `unlocked/human/`, but no other sealed folder, key file or config folder.

Newly refused by the gate, the commit hook and CI:
- `.claude/settings.json` without one of the shared entries, or with `defaultMode`, `disableAllHooks` or a permission for every
  command (`Bash`, `Bash(*)`, `Bash(bash:*)`).
- A recipe in the `Makefile` for a target of `foundation.mk`, as `test:`: make leaves it out, so those tests never ran. Call it `my-test`
  and add the line `test: my-test`; the packages of a recipe for `install` go into `requirements-dev.in`.
- Whatever `policy.toml` allows: a path in `unlocked/`, `private/` or `originals/`, a file named `identity*`, `*.pem` or `*.key`, a tracked
  `.venv/`, and an `allow` list that lets every file in.
- A file or folder in `tools/foundation/` that is not the template's.
- A private word in the name or the text of a tracked file that is not a shared one, on a computer that has a list of them, unless
  `private_files` is true. One list now serves every project there, `~/.config/foundation/scan-words`, beside that of a clone in
  `.git/info/`. The push hook looks in the files of each commit that GitHub does not have yet: the way out is a new commit in its place.
- A private key block, an AWS, GitHub or Slack token or an API key that starts with `sk-` in a tracked file or a pushed diff.
- In `sealed/`: a list of keys with a comment that the tool does not write, and an `.age` or `.sealed-to` file that carries text beside what
  it does. A `*.age`, `*.recipients` or `*.sealed-to` anywhere else.
- In CI also: a move of `_commit` in `.copier-answers.yml` to anything but a newer release, any line there that is not a plain `key: value`,
  and a missing `shellcheck`.

Newly refused by a push and by CI:
- A change that deletes or moves a bundle which `main` still has, unless an owner lists it or its unit under `[keys] retired` in
  `policy.toml` (`docs/keys-runbook.md`, "Retire a ...").
- New sealed text that a removed key may open, in any commit: a new seal on top is not enough, since the old text stays in the history
  (`docs/keys-runbook.md`, "Merge conflict on a `.age` file").
- A private word in a branch or tag name, a secret or a private word in the message of an annotated tag or in a message line that starts with
  `#`, and a private phrase over a line break. A tag on a file or a folder: put it on a commit.
- Where `private_files` is true: a push to a repository that can be read without signing in, or that is not on GitHub, and CI in a public
  one.

Newly refused by the guard (`docs/guard.md` has the whole table, with what to do instead):
- A command that deletes, moves, resets, stashes or copies a folder and takes along files in `unlocked/`, `private/` or `originals/`, or a
  sealed file that is in no commit. Also `git checkout <revision> -- <folder>` and `git restore --source` where a sealed file differs there.
- A `find` that deletes by a name which a tracked file of the agent settings, the hooks or the engine has: `find . -name '*.json' -delete`.
- `grep -r` and `rg --no-ignore` of a folder in which something is unlocked: `git grep`, or `--exclude-dir=unlocked`.
- Writes into `.venv` and to Git's own settings and hooks; to sealed or protected files by a pattern, `curl -o`, `git am` or a patch, by a
  short name from the folder above, through `sh -c`, `eval`, a wrapped line or a `file:` address, or with Codex's tools. A tool that the
  guard does not know counts as writing unless its name says that it reads.
- A call that the guard does not judge within a minute. Claude Code 2.1.295 and newer also refuses when the guard itself fails or hangs.
- `gh pr merge` with `--admin` or `--auto`: `gh pr checks --watch`, then `gh pr merge`.
- Where `private_files` is true: what makes the repository public or adds a reader.

What moved:
- `AGENTS.md`, `.gitignore` and `.gitattributes` hold a marked block that an update rewrites and CI compares; the rest is the project's. An
  update puts the shared deny rules and the guard's hook into `.claude/settings.json`, and no permission.
- Each setting has one place. The project's name, `units_dir`, `unit_word` and `env_prefix` are in `tools/foundation/project.toml`, a shared
  file that `make change-answers` changes; the update takes them out of `policy.toml`, and code of the project gets the folder from
  `seal.units_dir(root)`. What a person edits is in `policy.toml` only: `[keys] owners` and `[repo] github` are no answers any more.
- `[files]` in `policy.toml` only adds to the lists of every project (`tools/foundation/policy.py`). `[identifiers] words` still counts, but
  is the same as `[scan] words`, the only one in a new project.
- Two answers replace `with_engine`: `sealed` (data that only the owners may open) and `private_files` (private data that agents may read,
  in a repository that must stay private). A project with the engine becomes `sealed`; one without it gets the guard, the hooks, the scan
  and CI too, and `private_files`. `make change-answers` in repo-foundation changes an answer by a pull request.
- `foundation.mk` has `help` (in groups), `install`, `check` and `test` too: its recipe wins over one of the same name in the `Makefile`, a
  prerequisite (`check: my-check`) adds to it. A worktree without a `.venv` uses the main checkout's, but for the sealing steps.
- The engine's tests run in repo-foundation only, and the update deletes them.
- CI has a second, small check, `Key lists unchanged`: red while a pull request changes a list of keys, which an owner merges. Do not
  require it.

Sealing and keys (`docs/keys-runbook.md`):
- Commands that went: `make approve`, `reseal`, `add-inventory`, `remove-owner`, `agent-key` and `foundation-update`, and `KIND=` of
  `make add-yubikey`. The next lines say what does their work.
- `make unlock` and `make seal` show a list of keys that is new to the computer, or changed, and ask; a key that was approved there before
  for the same owners is marked. `make unlock` needs a terminal, as the key commands do.
- `make seal` without `UNIT=` seals every unit that is unlocked, and every bundle whose list of keys changed: those in memory, with one
  touch each. One that was cut short only has to run again, also after more edits. After a lock that was cut short it says that files may
  be missing, and no longer offers `FORCE=1`. An editor's backup and swap files are sealed too: until now `make lock` deleted them.
- `make add-yubikey` works again: the first YubiKey of an owner is the primary, the next a spare. It refuses one that has a key of the
  same list already.
- `make add-keys FROM=<unit or checkout>` takes over the owners' keys and the paper, so nobody enrolls a YubiKey twice.
  `make remove-key KEY=<last 8 characters>` takes a key out of every unit or of none, and names the other projects that have it. With
  `ALL=1`, these and `make seal` do every project on the computer, and print as commands what they could not finish.
- An owner who leaves: take the name out of `[keys] owners`, then `make remove-key` for each key. For a paper it asks whether that is lost
  or only leaves this project; Enter means lost.
- New lists are post-quantum, the paper key too. A list that has classic keys goes on with classic ones. Fingerprints are 20 characters.
- `make seal`, `make check` and `make backup` refuse when a folder cannot be read, or a file is missing or too large to commit. Only a typed
  `FORCE=1` or `DISCARD=1` counts.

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
