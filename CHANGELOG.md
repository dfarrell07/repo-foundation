# Changelog

What a project adopting a release has to look at; newest first. A release that changed no shared file says so, and needs no diff review.

## Next release

Releases now arrive as pull requests that `make update-projects` in repo-foundation opens: first in the projects with the GitHub topic
`foundation-first`, in the others once those have merged it, and at most one a week unless it closes a hole. They need no edit by hand.
Take this one that way too, not with `make foundation-update`: only the script can split the files that a project owned whole. The pull
request lists what to look over.

To do, only where it applies:
- Before the update: remove a line of `.foundation-paths` that moves a workflow or the engine's `__init__.py`.
- `AGENTS.md`: drop any list of files that waits for an owner from the project's part, and what the shared rules already say. Make its own
  numbered rules bullets: the numbers are the shared rules'.
- What the project's own pages name and this release no longer has: the pull request lists it. `docs/restore-drill.md` is now
  `docs/keys-runbook.md`, "Backup and yearly drill".
- GitHub ruleset: `Gate`, `Lint extra` and `Drift re-render` are steps of the one job `All Checks Pass` now. Require only that one: any other
  blocks every merge, and `make project-settings` in repo-foundation names it.
- Code under `tools/`: `launch.py` no longer finds a module at the top of the repository (move it under `tools/`), nor runs
  `tools/__init__.py`, and `multiprocessing` needs the `fork` method there. Import the scan as `tools.foundation.scan`, not by its path;
  there, `names_inventory_id` is now `scan_name`, and `secret_key_files` is `secret_files`, which returns (path, kind).
- The project's own `check` may drop its calls of `policy.violations` and `foundation.check_all`: the engine's check runs before it.
- CI no longer installs `age`: a test of the project that needs it installs or skips.
- A test or page that holds a private key block or an AWS, GitHub or Slack token builds it from parts.
- Unattended runs load only the project's settings (`setting_sources="project"`). A run that relied on an "always allow" answer in
  `.claude/settings.local.json` gets the rule in `.claude/settings.json` or in `allowed`. TERM or HUP to a runner ends its run too (exit
  status 143 or 129), and a refused login or a rate limit is an "error", not "success". No run and no alert starts while a sealed bundle is
  unlocked in any project on the computer: status 75, and `failed(out)` says so.
- `requirements-dev.in` is new: before the first `make lock-deps`, write into it whatever else the project's `requirements-dev.txt` pins.
- Where `make drift` names a hook that is not executable, which git skips without a word: `make install-git`.

An update puts back a shared file or block that a project edited and says "the project's edit of X was dropped". `make foundation-update V=<the
release that the project has>` does only this.

On each computer `make check` warns while the git hooks are not installed, or while a project with sealed data finds no `scan-words`, and says
how many files in folders named `private` or `originals` are ignored by Git, so in no commit. `make update-projects` compares the shared files on
each project's `main` with their release every time it runs, and opens a pull request that puts an edited one back.

What moved:
- `AGENTS.md`, `.gitignore` and `.gitattributes` hold a marked block that an update rewrites and CI compares; the rest is the project's. A
  project can no longer do without one of the three. In `AGENTS.md`, a stricter rule of the project holds.
- `tools/foundation/settings.json` has the shared deny rules and the guard's hook. An update puts them into `.claude/settings.json`, takes
  out those that the template dropped, and adds no permission.
- `docs/guard.md` is one table: what is refused, and what to do instead. It says plainly that a Codex session has no guard until a person
  adds `.codex/hooks.json` and trusts it there.
- The guard goes on with a newer Python from PATH or Homebrew, not the one in `.venv`, where `python3` is older than 3.11 (a Mac's Dock or
  launchd finds only Apple's). The hook entry stays.
- The guard goes on with a newer Python where `python3` is older than 3.11 (a Mac's Dock or launchd finds only Apple's). The hook entry stays.
- Another answer to the template's questions comes later by a pull request too: `make change-answers NAME=<project> sealed=true` in
  repo-foundation. It says whether the change loosens anything. The folder of sealed data stays once something is sealed.
- `tools/foundation/policy.py` has the allow and deny lists of every project. `[files]` in `policy.toml` only adds to them.
- Two answers replace `with_engine`: `sealed` (data that only the owners may open) and `private_files` (private data that agents may read, in a
  repository that must stay private). A project with the engine becomes `sealed` without `private_files` and keeps its lists and rules. One
  without it now gets the guard, the hooks, the scan and CI too, and `private_files`. The answers are in `tools/foundation/project.toml`.
- `docs/security.md` is a quarter shorter, and says of `policy.toml` what the guard does: an agent writes the line that it wants into the pull
  request or its report, and a person puts it in. New in `AGENTS.md`: whoever merges watches CI on `main` and first repairs or reverts what broke.
- The shared rules in `AGENTS.md` are shorter. `[repo] github` in `policy.toml` names the owners' GitHub accounts, whose pull requests agents
  merge; without it, the account that the repository belongs to.
- `foundation.mk` has `help`, `install`, `check` and `test` too. The `Makefile`
  includes it last, so its recipe wins over one of the same name there; a prerequisite (`check: my-check`) still adds to it.
- `make install` no longer installs copier: `make foundation-update` and `make drift-rerender` do it when they need it, into
  `.venv/copier`, so that the gate never runs with its packages.
- In a git worktree without a `.venv`, `make gate` and every other target but the sealing ones use the main checkout's.
  With one, the git hooks take it too, as make does. The path of the main checkout may hold a space.
- `SECURITY.md`, `CLAUDE.md`, `requirements-lint.txt` and `requirements-audit.txt` are shared files. The two `.in` files are gone.
- The engine's tests run in repo-foundation only, on Linux and macOS, and the update deletes them. The gate runs lint, then the project's
  own tests, and says so when there are none. The monthly workflow audits only `requirements-dev.txt`.
- CI has a second, small check, `Key lists unchanged`: red while a pull request changes a `*.recipients` file, which an owner merges. Do not
  require it in GitHub's settings.
- The rest of CI is one job of at most 30 minutes: the engine alone checks the change, then the project's packages are installed and its tests run.

Newly allowed:
- Agents merge pull requests after a review panel and green CI, whatever files they touch, updates of this template included. An owner
  merges only what loosens something (`docs/security.md`, Limits); every pull request says so in a line `Loosens: ...`.
  The owner of all projects decided this for all of them. A pull request from anybody but an owner's account, its agents or Dependabot is
  not merged.
- While a key change waits for its new seal, `make check` and both hooks warn and pass. The removed key opens the old text until
  `make reseal`. CI refuses the pull request that changes the list until that seal is in it, except for the keys of an owner whom the same
  change adds to `policy.toml` or takes out; other pull requests stay green meanwhile.
- The commit that removes a leaked key can be pushed. A merge that brings a published key into a branch is still refused: rebase instead.
- The guard no longer refuses text that a plain command only carries: a commit message, a search pattern, a page (`.md`, `.txt`, `.rst`)
  written with a heredoc. Nor ordinary work in a worktree under `.claude/worktrees/`. What `gh` publishes may hold the bare word `private`,
  but no sealed folder (`private/`), key file or config folder.
- Nor `pytest --cov=tools`, `git config --get core.hooksPath`, `git clean -e private`, `echo 'make seal ...' >> notes.md`, `make install` and a
  file written with a heredoc in such a worktree, and `unlocked/human/` in a text for `gh`. Each refusal says what to do instead.

Newly refused by the gate, the commit hook and CI:
- `.claude/settings.json` without one of the shared entries, or with `defaultMode` or `disableAllHooks`.
- A `units_dir` in `policy.toml` that is not the one in `.copier-answers.yml`: the deny rules protect the other folder.
- A commit or push that the hooks of the project refuse, also while `<PREFIX>_REPO` names another repository: they took its Python.
- Whatever `policy.toml` allows: a path in `unlocked/`, `private/` or `originals/`, a file named `identity*`, `*.pem` or `*.key`, a tracked
  `.venv/`, and an `allow` list that lets every file in.
- A file or folder in `tools/foundation/` that is not the template's.
- A private word in the name or the text of a tracked file, on a computer that has a list of them, unless `private_files` is true. One list now
  serves every project there: `~/.config/foundation/scan-words`. The one in `.git/info/` still counts for its clone.
- A private key block or an AWS, GitHub or Slack token in a tracked file. The scan of a push and of CI looks for them in every diff too.
- In `sealed/`: a list of keys with a comment that the tool does not write, and an `.age` or `.sealed-to` file that carries text beside what
  it does. A project's own check of the same can go.
- In CI also: a move of `_commit` in `.copier-answers.yml` to anything but a newer release, any line there that is not a plain
  `key: value`, and a missing `shellcheck`.

Newly refused where `private_files` is true: a push to a repository that can be read without signing in, or that is not on GitHub, and CI in a
public repository.

Newly refused by a push and by CI:
- A change that deletes or moves an `.age` or `.recipients` file which `main` still has, unless an owner lists the unit under
  `[keys] retired` in `policy.toml` (`docs/keys-runbook.md`, "Retire a ...").
- New sealed text that a removed key may open, in any commit: an edit sealed to the old keys and merged over a key change, or made before a
  key removal of your own. A new seal on top is not enough, since the old text stays in the history: keep the edit aside and start again
  from `origin/main` (`docs/keys-runbook.md`, "Merge conflict on a `.age` file"). Over a key that is only added, merge and do not rebase. A first
  push, with no `main` to compare with, needs its key change sealed.
- A sealed word in a branch or tag name, a secret or a sealed word in the message of an annotated tag or in a message line that starts with
  `#`, and a sealed phrase that wraps over a line break (the commit hook finds that one too).
- A tag on a file or a folder: put it on a commit.

Newly refused by the guard:
- Writes into `.venv`, and what Codex's `apply_patch` and `exec_command` or any unlisted tool that carries a command would do to protected
  files. A tool that the guard does not know counts as writing unless its name says that it reads (`mcp__fs__copy` writes).
- A sealing or hook-skipping command wrapped over two lines, `git commit -m 'a; b' -n`, a restore of the whole tree in more spellings or
  with a pattern that can match a protected file (`'**'`, `'p*'`), and a `file:` address of a protected file in any field.
- `sed -i 's|a|b|' policy.toml`: a `;`, `|` or `&` in a quoted word no longer hides the rest. So is reading such a file with `python3 -c`
  or `awk -F';'`: use `cat` or the Read tool. After a refused heredoc, write the file in a call of its own with the Write tool.
- `git apply`, `git am` and `patch` with a patch file that changes `policy.toml`, the agent settings, a shared or a sealed file.
- What `sh -c '...'`, `bash -lc '...'` and `eval '...'` run is checked as a command of its own.
- A write to sealed files by a pattern (`git rm '*.age'`), and to `.git/config`, `.git/hooks/` and `.git/info/scan-words`.
- Only while there is something to lose: a command that deletes, moves or resets files (`rm -rf units/a`, `git clean -fdx`,
  `git worktree remove`, `git reset --hard`, `find . -delete`) and takes files in `unlocked/`, `private/` or `originals/`, or a sealed file that
  is in no commit, with it, here or in another worktree. The refusal names the folders (`docs/guard.md`).
  `rm -f *.toml` and `rm -rf *` are refused where they reach a file that a person changes.
- While git is missing or slow: what needs its answer (a commit, a clean-up, an edit in another checkout). The refusal says so.
- A recursive copy (`cp -r . /tmp/x`, `rsync -a`, `tar c`, `zip -r`) that takes files in `unlocked/`, `private/` or `originals/` along, and a command
  that names such a folder of a copy in `/tmp` (`cat /tmp/x/private/a`). A copy of the checkout: `git worktree add` or `git clone`.
- `git stash` where it takes a sealed file that is in no commit (commit it first), and a command that deletes, moves or copies a folder above
  `~/.config/<project>`.
- Where `private_files` is true, or `project.toml` does not say: `gh repo edit --visibility public`, `gh repo create --public`, `gh repo deploy-key
  add`, and a `gh api` call that makes a repository public or adds a reader. `--visibility private` passes in every project.
- `gh pr merge` with `--admin` (passes red checks) or `--auto` (waits for the required one only): `gh pr checks --watch`, then `gh pr merge`.
- `curl -o`, `tar`, `chown` and the like beside a path in `sealed/`, and a commit message in double quotes with a `$` that names `copier update` or an alias:
  put it in a file.
- The words in `scan-words`, in a web request, a commit message, a branch name and a text for `gh`.

Sealing:
- Only a typed `FORCE=1` or `DISCARD=1` counts: not `FORCE=0`, nor a variable of the shell. After `unlocked/<name>/` was deleted by hand and
  `make lock` ran, `make seal` wants `FORCE=1` for a new folder.
- `make seal`, `make check`, `make backup` and `make verify-backup` refuse when a folder cannot be read; before, they left it out without a
  word. `make backup` also refuses when a `.age` file is missing, empty or not the one that was sealed. `make seal` and `make unlock` refuse
  when a branch deleted an engine file that `main` still has.
- `make seal` refuses, before it writes anything, a bundle that would be larger than `[files] max_mib` lets into a commit.
- `make reseal` seals every bundle whose list of keys changed again, with one touch each: it asks for the approval of a list where it is
  missing, opens the data in memory only, and refuses while a working copy has edits. It replaces approve, unlock, seal and lock by hand.
- While a key change waits for its seal, `make check` names the keys that were removed and still open the data, and those added that cannot yet.
- `make approve` without `UNIT=` asks for each list that waits. With `ALL=1`, `make approve`, `make reseal`, `make remove-key` and
  `make add-keys` do the same in every other project on the computer.
- Where an agent program runs, the refusal names its process, program and folder. A program in a folder such as `claude-notes/` is none.
- `make lock` warns while the sealed file is in no commit: it is then the only copy.

Keys:
- A post-quantum age secret key (`AGE-SECRET-KEY-PQ-1...`, what `age-keygen` 1.4.0 makes by default) in a file, a diff or a message is refused
  like a classic one; before, only a commit message was stopped.
- The `agent` bundle and `make agent-key` are gone: the guard never let an agent open it. Delete `sealed/agent.*` files (`make check` names
  them) and the agent key in the vault.
- `make approve` marks a key that was approved on this computer before, for a list of the same owners. Never a recovery key: write its
  fingerprint on the paper.
- `make add-yubikey` offers a key that a failed enrolment left on the YubiKey, and no longer asks for 8 characters: `make approve` shows the key.
- `make unlock` tries every key of the YubiKey, so that the old one opens the data between a change of keys and the new seal.
- `make add-yubikey` works: its proof asked the plugin for a "default" identity, which no version of age-plugin-yubikey has, so it failed after
  the key was made. It also accepts the keys that age-plugin-yubikey 0.6.0 makes, and checks both tools before it uses a slot.
- New lists of keys are post-quantum, the paper key too, and need age 1.3.0 and age-plugin-yubikey 0.6.0 on every computer that seals. A list
  that has classic keys goes on with classic ones, since age does not seal to both.
- `make unlock` finds the YubiKey that is plugged in by itself: `identity-*.txt` in the config folder is no longer read (delete it).
  `<PREFIX>_IDENTITY=<file>` still names a key file, for the paper key.
- `make add-keys FROM=<unit or checkout>` takes over the owners' keys, and the paper key unless `PAPER=own`, from another unit or project, so that
  nobody enrolls a YubiKey twice. `make approve` marks the keys that this computer approved for another list.
- `make remove-key KEY=` takes the last 8 characters of a key, removes it from every unit of the project or from none, names the other checkouts
  on this computer that still have it, and leaves a `# removed` line: `make add-keys` cannot bring the key back, `make seal` refuses it in every
  list of the checkout, and `make check` names it.
- Fingerprints are 20 characters in groups of four (12 before): 48 bits were few enough to make a second key for.
- `B=` is `human` unless you say `B=inventory`, and the printed next steps hold the `UNIT=` and `B=` that they need.
- The key commands say what a list still lacks instead of "Next: make approve", and `make approve` checks that before it asks.
- An agent that commits a changed `.age` for an owner writes "Sealed by <owner> on <date>" into the pull request's text. Without it the change
  counts as loosening.
- An owner who leaves may have the paper: the runbook now replaces it too, in every project that shares it.
- `docs/keys-runbook.md` is half as long, starts from what happened, and takes in the restore drill: `docs/restore-drill.md` is gone. A line for
  it in `.foundation-paths` goes too.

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
