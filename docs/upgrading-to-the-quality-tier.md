# Upgrading a project to the quality tier

For a project rendered before the quality tier (v0.3.0 and earlier) that runs `copier update --trust`.
`tests/test_render.py` renders v0.3.0, updates to the branch head and runs `make gate` and `make lint-extra` to prove the steps below.

## What arrives by itself

The shared files: `foundation.mk` (now holding `lint` and `lint-extra`, and `gate: lint`, which adds lint to the project's `gate`
without touching its Makefile), `ruff.toml`, `ci.yml` (jobs `Gate`, `Lint extra`, `All Checks Pass`), `monthly.yml`, the
`commit-msg` hook, `tools/foundation/scan.py`, `docs/security.md`. New project-owned files are created when absent
(`requirements-lint.*`, `requirements-audit.*`, `SECURITY.md`, `.gitattributes`, `.github/dependabot.yml`); existing ones are kept.

## What the project does by hand

1. `make install` again (or `.venv/bin/pip install --require-hashes -r requirements-lint.txt`): the gate now runs ruff, and `make lint`
   says so when ruff is missing. `make install` in the project's Makefile does not install `requirements-lint.txt` until its
   `install:` recipe gets the line from `Makefile.jinja`.
2. Fix what ruff finds, or per-file-ignore it in a project-owned section; `ruff.toml` itself is shared, so a change belongs in
   repo-foundation.
3. Run `make gate` and `make lint-extra`. In CI `lint-extra` fails when a tool is missing (`CI` is set); locally it skips one.
4. Branch protection: the one required check stays `All Checks Pass`.

## A project that already has `tools/foundation/scan.py` (house)

`copier update` reports a conflict on that file, because the project had an unmanaged copy at a path the template now manages.
Take the template side (`git checkout --theirs`, or the template copy of the file): it keeps `scan_text(text)` and
`scan_files(root, paths)` byte-for-byte and adds `scan_message` for the commit-msg hook. Then run the project's own tests.

## house

- Its Makefile `gate:` line needs no change: `foundation.mk` adds `lint` as a prerequisite. If its Makefile defines its own `lint`
  target, delete that one, or make will warn about two recipes.
- Add `-r requirements-lint.txt` to the `install:` recipe's pip line, as `Makefile.jinja` does.
- `tests/test_spec.py` imports after `sys.path` setup: ruff's E402 is ignored for `tests/**` in the shared `ruff.toml`.
- Take the template side of `tools/foundation/scan.py` (above).

## A project that defines `lint` or `lint-extra` itself

Remove its recipe, or rename it: both targets now come from `foundation.mk`.
