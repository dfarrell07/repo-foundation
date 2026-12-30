.PHONY: install test new-project rehearse update-projects change-answers project-settings

install: ## venv with the pinned copier
	python3 -m venv .venv
	.venv/bin/pip install --quiet --disable-pip-version-check --require-hashes -r requirements-dev.txt

test: ## the template's tests, and the engine's in a rendered project
	.venv/bin/python scripts/run_tests.py

new-project: ## make a project from the newest release, here and on GitHub: NAME=car sealed=true|false private_files=true|false [PUBLIC=1] [OWNER=...] [...]
	.venv/bin/python scripts/new_project.py $(MAKEOVERRIDES)

rehearse: ## try the last commit, or a local tag, on every project before the tag is pushed: [V=v0.5.9] [REPO=owner/name]
	.venv/bin/python scripts/rehearse.py "$(or $(V),HEAD)" $(if $(REPO),"$(REPO)")

update-projects: ## open a pull request with the newest release in each project that lacks it: [DRY_RUN=1] [REPO=owner/name]
	.venv/bin/python scripts/update_projects.py $(if $(filter 1,$(DRY_RUN)),--dry-run) $(if $(REPO),--repo "$(REPO)")

change-answers: ## change what a project answered to the questions of copier.yml, by a pull request in it: NAME=car <question>=<answer>
	.venv/bin/python scripts/change_answers.py $(MAKEOVERRIDES)

project-settings: ## show where the GitHub settings of this repository and each project differ from the design, and add what is missing: [APPLY=1]
	.venv/bin/python scripts/project_settings.py $(if $(filter 1,$(APPLY)),--apply)
