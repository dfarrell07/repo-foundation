# repo-foundation

Copier template for private, agent-first project repositories (projects built from this template).

- Generate: `copier copy --trust gh:dfarrell07/repo-foundation <dir>` (only this repository: its tasks run code).
- Update: `copier update --trust` on a clean tree, review the diff, run `make gate`.
- Shared files are listed in `.foundation-managed` and hashed in `foundation.manifest`; change them here, not in the copy.
- `with_engine=false` gives only the shared hook scripts and the drift manifest.

## Updating

`copier update` never overwrites the project-owned files `policy.toml`, `Makefile`, `.gitignore` and `requirements-dev.txt` (and
`AGENTS.md`, `README.md`, `docs/decisions.md`, `.claude/settings.json`), so changes to them in a new template version are
hand-merged: compare with `copier copy` into a scratch folder, or read the template diff, and copy over what you want.

Test: `make test` renders the template and runs the generated project's gate.
