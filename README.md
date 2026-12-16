# repo-foundation

Copier template for private, agent-first project repositories (projects built from this template).

- Generate: `copier copy --trust gh:dfarrell07/repo-foundation <dir>` (only this repository: its tasks run code).
- Update: `copier update --trust` on a clean tree, review the diff, run `make gate`.
- Shared files are listed in `.foundation-managed` and hashed in `foundation.manifest`; change them here, not in the copy.
- `with_engine=false` gives only the shared hook scripts and the drift manifest.

Test: `make test` renders the template and runs the generated project's gate.
