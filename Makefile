.PHONY: install test

install: ## venv with the pinned copier
	python3 -m venv .venv
	.venv/bin/pip install --quiet --disable-pip-version-check --require-hashes -r requirements-dev.txt

test: ## render the template and run a generated project's gate
	.venv/bin/python -m unittest discover -s tests
