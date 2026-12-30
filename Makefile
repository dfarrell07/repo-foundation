.PHONY: install test rehearse update-projects project-settings

install: ## venv with the pinned copier
	python3 -m venv .venv
	.venv/bin/pip install --quiet --disable-pip-version-check --require-hashes -r requirements-dev.txt

test: ## the template's tests, and the engine's in a rendered project
	.venv/bin/python scripts/run_tests.py

rehearse: ## try the last commit, or a local tag, on every project before the tag is pushed: [V=v0.5.9] [REPO=owner/name]
	.venv/bin/python scripts/rehearse.py "$(or $(V),HEAD)" $(if $(REPO),"$(REPO)")

update-projects: ## open a pull request with the newest release in each project that lacks it: [NOW=1] [DRY_RUN=1]
	.venv/bin/python scripts/update_projects.py $(if $(filter 1,$(NOW)),--now) $(if $(filter 1,$(DRY_RUN)),--dry-run)

project-settings: ## show where the GitHub settings of this repository and each project differ from the design, and add what is missing: [APPLY=1]
	.venv/bin/python scripts/project_settings.py $(if $(filter 1,$(APPLY)),--apply)
