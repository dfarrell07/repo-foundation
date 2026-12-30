.PHONY: gate drift lint lint-extra install-git scan-range drift-rerender foundation-update seal unlock lock backup approve add-inventory add-yubikey remove-owner remove-key recovery-key agent-key verify-backup

# The gate and the lints live here, in the shared file, so a project that updates gets them though its own Makefile did not change (one
# that still says `drift:` or `gate: drift check test` is fine: the same recipe twice is harmless, and the prerequisites add up).
gate: drift check test lint ## everything a commit must pass

drift: ## shared files still match foundation.manifest
	sh .githooks/manifest check

lint: ## ruff check on tools and tests, shellcheck on the shell scripts (part of gate)
	@$(PY) -m ruff --version >/dev/null 2>&1 || { echo "lint: ruff is not in the venv; run: .venv/bin/pip install --require-hashes -r requirements-lint.txt (make install does)" >&2; exit 1; }
	$(PY) -m ruff check tools tests
	@if command -v shellcheck >/dev/null 2>&1; then { printf '%s\0' .githooks/*; git ls-files -z '*.sh'; } | xargs -0 shellcheck -S warning; \
	else echo "lint: shellcheck is not installed, skipped here (CI runs it)"; fi

# In CI a missing tool is an error: a broken tool install must not turn the job green.
lint-extra: ## actionlint, zizmor (offline), gitleaks; not in gate (own CI job); a missing tool is skipped unless CI or LINT_EXTRA_REQUIRE is set
	@req="$(or $(LINT_EXTRA_REQUIRE),$(CI))"; \
	miss() { if [ -n "$$req" ]; then echo "lint-extra: $$1 is not installed and CI or LINT_EXTRA_REQUIRE is set" >&2; exit 1; fi; \
	  echo "lint-extra: $$1 is not installed, skipped (CI runs it)"; }; \
	if command -v actionlint >/dev/null 2>&1; then actionlint || exit 1; else miss actionlint; fi; \
	z=$$(command -v zizmor || echo .venv/bin/zizmor); \
	if [ -x "$$z" ]; then "$$z" --offline .github/workflows || exit 1; else miss zizmor; fi; \
	if command -v gitleaks >/dev/null 2>&1; then gitleaks git --no-banner --redact || exit 1; else miss gitleaks; fi

install-git: ## set core.fsync committed, core.hooksPath .githooks and make every hook executable (safe to repeat; `make install` runs it)
	git config core.fsync committed
	git config core.hooksPath .githooks
	@# manifest and pyfind are no hooks: a mode change of a tracked file leaves the tree dirty
	@for h in .githooks/*; do case $$h in */manifest|*/pyfind) ;; *) chmod +x "$$h" ;; esac; done
	@# .githooks/chain runs the global hook of the same name (commit-msg, prepare-commit-msg, pre-commit, pre-push), which this
	@# repository's core.hooksPath shadows.
	@for h in commit-msg prepare-commit-msg pre-commit pre-push chain; do [ -x ".githooks/$$h" ] || { echo "install-git: .githooks/$$h is missing" >&2; exit 1; }; done

# The same scan as the pre-push hook, over the commits BASE..HEAD (CI calls the engine for it, with a pull request's base and head).
scan-range: ## BASE= HEAD=  scan the message, paths and diff of every commit in the range (what CI and pre-push run)
	$(RUN) tools.foundation scan-range "$(BASE)" "$(or $(HEAD),HEAD)"

# Needs copier (requirements-drift.txt): CI installs it from the hash-locked file. A local run uses the venv's copier.
drift-rerender: ## render the template again at the pinned commit and compare the shared files (CI job drift-rerender)
	$(RUN) tools.foundation drift-rerender

foundation-update: ## [V=vX.Y.Z]  copier update on a clean tree, then show how policy.toml, Makefile, .claude/settings.json ... differ from the template
	$(RUN) tools.foundation foundation-update $(if $(V),--ref "$(V)")

# Sealed bundles (docs/keys-runbook.md). UNIT=<unit id> B=human|agent|inventory. Key steps need a person at a terminal.
RUN = $(PY) -I -P tools/foundation/launch.py
# -S: a package in .venv cannot run code of its own at the start of a command that opens or seals data
F = $(RUN:-P=-P -S) tools.foundation $(if $(UNIT),--unit "$(UNIT)")
# FORCE and DISCARD give up data: only a 1 typed on this command line counts, not `0`, `no` or a variable of the environment
typed = $(and $(filter 1,$($1)),$(filter command,$(origin $1)))

seal: ## UNIT= B= [FORCE=1]  seal unlocked/<B>/ to its recipients (no secret needed)
	$(F) seal "$(B)" $(if $(call typed,FORCE),--force)

unlock: ## UNIT= B=  decrypt a bundle (human, inventory: only with no agent programs running; needs the key)
	$(F) unlock "$(B)"

lock: ## UNIT= B= [DISCARD=1]  remove the plain working copy
	$(F) lock "$(B)" $(if $(call typed,DISCARD),--discard)

backup: ## DEST=  copy the ciphertext and recipients outside the repo, with checksums
	$(F) backup "$(DEST)"

approve: ## UNIT=  approve the recipients on this computer after checking them with the other owner
	$(F) approve

add-inventory: ## UNIT=  start the optional inventory bundle with the human bundle's keys (person; approve follows)
	$(F) add-inventory

add-yubikey: ## UNIT= OWNER= KIND=primary|spare  enroll a YubiKey for the human bundle, and inventory if the unit has it (person at the key)
	$(F) add-yubikey "$(OWNER)" "$(KIND)"

remove-owner: ## UNIT= NAME=  an owner leaves: remove their keys from every bundle and from policy.toml owners
	$(F) remove-owner "$(NAME)"

remove-key: ## UNIT= KEY=age1...  a key is lost or retired: take it out of every bundle (a lost primary is replaced by its owner's spare)
	$(F) remove-key "$(KEY)"

recovery-key: ## UNIT=  make the offline recovery recipient (human, and inventory if any) and print its passphrase-protected paper copy
	$(F) recovery-key

verify-backup: ## DEST=  check a backup folder against its checksums
	$(F) verify-backup "$(DEST)"

agent-key: ## UNIT= OUT=  make the agent bundle's key (file mode 600) for the agent tier of the vault
	$(F) agent-key --out "$(OUT)"

# make has a built-in rule that makes any file from the same name with `.sh`: a Makefile.sh would replace the Makefile before `make seal` runs
$(sort Makefile $(firstword $(MAKEFILE_LIST)) $(lastword $(MAKEFILE_LIST))): ;
