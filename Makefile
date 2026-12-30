.PHONY: install test release-notes update-projects

install: ## venv with the pinned copier
	python3 -m venv .venv
	.venv/bin/pip install --quiet --disable-pip-version-check --require-hashes -r requirements-dev.txt

test: ## the template's tests, and the engine's in a rendered project
	.venv/bin/python scripts/run_tests.py

release-notes: ## draft the note for a tag: make release-notes FROM=v0.5.4 TO=v0.5.5 [HASHES=1]
	@test -n "$(FROM)" -a -n "$(TO)" || { echo "usage: make release-notes FROM=vA TO=vB [HASHES=1]"; exit 2; }
	.venv/bin/python scripts/release_notes.py "$(FROM)" "$(TO)" $(if $(filter 1,$(HASHES)),--hashes)

update-projects: ## open a pull request with the newest release in each project that lacks it: [DRY_RUN=1]
	.venv/bin/python scripts/update_projects.py $(if $(filter 1,$(DRY_RUN)),--dry-run)
