.PHONY: install-git seal unlock lock backup approve add-yubikey recovery-key agent-key verify-backup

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
