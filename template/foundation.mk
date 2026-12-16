.PHONY: lint lint-extra install-git seal unlock lock backup approve add-yubikey recovery-key agent-key verify-backup

# Quality checks live here, in the shared file, so a project that updated from an older template has them though its Makefile did
# not change. `gate: lint` only adds a prerequisite: the project's own `gate:` recipe line still runs. In lint-extra a missing tool
# is skipped, unless CI or LINT_EXTRA_REQUIRE is set: then it is an error (a broken tool install must not turn the job green).
gate: lint

lint: ## ruff check on tools and tests, shellcheck on the shell scripts (part of gate)
	@$(PY) -m ruff --version >/dev/null 2>&1 || { echo "lint: ruff is not in the venv; run: .venv/bin/pip install --require-hashes -r requirements-lint.txt (make install does)" >&2; exit 1; }
	$(PY) -m ruff check tools tests
	@if command -v shellcheck >/dev/null 2>&1; then shellcheck -S warning .githooks/* $$(git ls-files '*.sh'); \
	else echo "lint: shellcheck is not installed, skipped here (CI runs it)"; fi

lint-extra: ## actionlint, zizmor (offline), gitleaks; not in gate (own CI job); a missing tool is skipped unless CI or LINT_EXTRA_REQUIRE is set
	@req="$(or $(LINT_EXTRA_REQUIRE),$(CI))"; \
	miss() { if [ -n "$$req" ]; then echo "lint-extra: $$1 is not installed and CI or LINT_EXTRA_REQUIRE is set" >&2; exit 1; fi; \
	  echo "lint-extra: $$1 is not installed, skipped (CI runs it)"; }; \
	if command -v actionlint >/dev/null 2>&1; then actionlint || exit 1; else miss actionlint; fi; \
	z=$$(command -v zizmor || echo .venv/bin/zizmor); \
	if [ -x "$$z" ]; then "$$z" --offline .github/workflows || exit 1; else miss zizmor; fi; \
	if command -v gitleaks >/dev/null 2>&1; then gitleaks detect --no-banner --redact || exit 1; else miss gitleaks; fi

install-git: ## set core.fsync committed and core.hooksPath .githooks (safe to repeat; `make install` runs it)
	git config core.fsync committed
	git config core.hooksPath .githooks

# Sealed bundles (docs/keys-runbook.md). HOUSE=<unit id> B=human|agent. Key steps need a person at a terminal.
F = $(PY) -m tools.foundation $(if $(HOUSE),--house "$(HOUSE)")

seal: ## HOUSE= B= [FORCE=1]  seal unlocked/<B>/ to its recipients (no secret needed)
	$(F) seal "$(B)" $(if $(FORCE),--force)

unlock: ## HOUSE= B=  decrypt a bundle (human: only with no agent programs running; needs the key)
	$(F) unlock "$(B)"

lock: ## HOUSE= B= [DISCARD=1]  remove the plain working copy
	$(F) lock "$(B)" $(if $(DISCARD),--discard)

backup: ## DEST=  copy the ciphertext and recipients outside the repo, with checksums
	$(F) backup "$(DEST)"

approve: ## HOUSE=  approve the recipients on this computer after checking them with the other owner
	$(F) approve

add-yubikey: ## HOUSE= OWNER= KIND=primary|spare  enroll a YubiKey as a human-bundle recipient (person at the key)
	$(F) add-yubikey "$(OWNER)" "$(KIND)"

recovery-key: ## HOUSE=  make the offline recovery recipient and print its passphrase-protected paper copy
	$(F) recovery-key

verify-backup: ## DEST=  check a backup folder against its checksums
	$(F) verify-backup "$(DEST)"

agent-key: ## HOUSE= OUT=  make the agent bundle's key (file mode 600) for the agent tier of the vault
	$(F) agent-key --out "$(OUT)"
