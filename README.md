# repo-foundation

Copier template for private, agent-first project repositories (projects built from this template).

- Generate: `copier copy --trust gh:dfarrell07/repo-foundation <dir>` (only this repository: its tasks run code).
- Update: `copier update --trust` on a clean tree, review the diff, run `make gate`.
- Shared files are listed in `.foundation-managed` and hashed in `foundation.manifest`; change them here, not in the copy.
- A project that keeps a shared file elsewhere (say `tools/check/runs.py` for `tools/foundation/runs.py`) adds a `.foundation-paths`
  file, one `template-path project-path` per line (no spaces; `#` comments); the manifest still names the template path but
  hashes the project path. `copier update` still writes the template path, so the project deletes or skips that copy: the check
  fails while both exist. Targets must be relative, without a `..` segment, and not symlinks; `.githooks/*` cannot be mapped;
  `.foundation-paths` must be a readable regular file and is itself hashed in the manifest, so editing it shows as drift.
- `with_engine=false` gives only the shared hook scripts and the drift manifest.

## Quality tier

`make gate` runs the drift check, `make lint` (ruff and shellcheck), the policy check and the tests. CI (`ci.yml`) has the jobs
`Gate` and `Lint extra` (actionlint, zizmor, gitleaks) and the one required check, `All Checks Pass`; `monthly.yml` runs
`pip-audit` and the gate on macOS. A `commit-msg` hook refuses messages with secret-shaped values or sealed words. The list of
checks and where each runs is in the generated `docs/security.md`.

## Updating

`copier update` never overwrites the project-owned files `policy.toml`, `Makefile`, `.gitignore` and `requirements-dev.txt` (and
`requirements-lint.*`, `requirements-audit.*`, `SECURITY.md`, `.gitattributes`, `.github/dependabot.yml`, `AGENTS.md`,
`README.md`, `docs/decisions.md`, `.claude/settings.json`), so changes to them in a new template version are hand-merged: compare with `copier copy` into a scratch folder, or read the template diff, and copy over what you want.

Test: `make test` renders the template and runs the generated project's gate.
