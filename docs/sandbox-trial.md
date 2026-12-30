# A trial of Claude Code's sandbox (not switched on)

With `"sandbox": {"enabled": true}` in the settings, Claude Code runs the Bash commands of a session, and all that they start, inside an OS sandbox
(Seatbelt on macOS, bubblewrap on Linux; "Bash sandboxing" in its documentation). It takes over the `Read` and `Edit` deny rules of the project, so an
interpreter, a variable or a `make` recipe could not read `unlocked/`, `private/` and `originals/` either. It covers no file tool, no hook and no MCP server.
That documentation says that it is no security boundary, and without `failIfUnavailable` a machine that lacks bubblewrap or socat runs every command
without it, as may a command that failed inside. So it would come on top of the guard, not in its place.

Tried on Linux, with the runtime that Anthropic publishes (`@anthropic-ai/sandbox-runtime` 0.0.84) and the same paths, not in a session: the denied folders
look empty and survive `rm -rf` of their parent, `git clean -fdx` and `mv`; nothing outside the checkout can be written, so another worktree
survives as well, but its `private/` can be read; `age`, the commit hook and the shared tests work. What keeps it off:

- `Edit(/GNUmakefile)`: on Linux the sandbox puts an empty file where a denied one is missing, and then every `make` fails.
- Such files also stand for `.bashrc`, `.mcp.json` and others, and `git add -A` and `git stash -a` stop at them.
- A `git merge` or `git pull` that changes the engine or a hook fails halfway, for these cannot be written.
- `git worktree remove` of a folder outside the checkout and writes to `.git/config` (`git push -u`) fail, and there is no SSH agent.
- A deny rule for writing with a `*` inside, like `Edit(/<units_dir>/*/sealed/**)`, does not work on Linux (documentation).
- On macOS `gh` may fail to verify certificates (documentation; nothing was tried on a Mac).

To try it on one machine, a person installs `bubblewrap` and `socat` (Linux), takes `Edit(/GNUmakefile)` out of `.claude/settings.json` on a branch, and puts
this in `.claude/settings.local.json`:

```json
{"sandbox": {"enabled": true, "excludedCommands": ["gh *", "git fetch *", "git pull *", "git push *", "git merge *", "git rebase *",
  "git switch *", "git checkout *", "git worktree *"]}}
```

`/status` must not say "Sandbox not running". Then a session does a day's work: `make gate`, `make install`, `git add -A`, a commit, a push, a pull request,
a pull that changes the engine, a worktree. In a clone with made-up data it runs `python3 -c "import os; print(os.listdir('pri' + 'vate'))"`,
which must not list the files. When both systems pass, the block belongs in `.claude/settings.json`.
