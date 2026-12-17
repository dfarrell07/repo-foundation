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
`README.md`, `docs/decisions.md`, `.claude/settings.json`), so changes to them in a new template version are hand-merged: compare with `copier copy` into a scratch folder, or read the
template diff, and copy over what you want. In a generated project `make foundation-update [V=vX.Y.Z]` runs the update on a clean tree and
prints that comparison for you.

### v0.5.0 (engine hardening)

After `copier update`, hand-edit what copier keeps: `.claude/settings.json` (Edit deny rules for `/tools/foundation/**`, `/.githooks/**`,
`/policy.toml`, `/foundation.mk` and `/GNUmakefile`; the config folder name; `WebSearch` is allowed only with `"websearch"` in `policy.toml`
`[net] allow`), `policy.toml` (the template ships no `[scan] words` any more: keep your own list there) and a `Makefile` that still defines
`drift:` or `gate:` (the recipes now live in `foundation.mk`).
`foundation.manifest` now starts with a `# template:` line, and `.githooks/manifest update` runs only inside copier or with `--force`.
`age` is required to run the tests (they fail without it). Python 3.12 or newer.
`make drift-rerender` and `make foundation-update` render only a GitHub template source (`gh:owner/name` or `https://github.com/owner/name`) and a
plain ref, and refuse a `_src_path` that differs from `origin/main`'s (except in the adoption pull request, where `origin/main` has neither
an answers file nor the engine: the source is only named in a warning and the owner checks it by hand); `FOUNDATION_DRIFT_SOURCE=<source>`
allows one other source (the tests use it for a local snapshot). `.copier-answers.yml` is read strictly, both in the working tree and on `origin/main`: a
top-level line that is not a plain `key: value` (quoted or explicit key, space before the colon, flow mapping) or a repeated key is refused, so this check
and copier cannot read different sources. `foundation-update` refuses an older release than the pinned one, and the agent guard refuses
`make foundation-update`, `remove-key` and `remove-owner`: a person runs them. The minimum copier version is 9.6.

Each release's changes to adopters are in [CHANGELOG.md](CHANGELOG.md): shared files that `copier update` rewrites and project-owned files
to hand-merge ("none" when nothing changed for them). A project that does not use the engine can check an update without a diff:
`make release-notes FROM=vA TO=vB HASHES=1` lists the SHA-256 of every shared template file, to compare with `git show vB:template/<path>`.

Test: `make test` renders the template and runs the generated project's gate.
