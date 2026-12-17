# Changelog

What a project adopting a release has to look at. Drafted by `make release-notes FROM=vA TO=vB` (add `HASHES=1` for the SHA-256 list);
newest first. A release that changed no shared file says so, and needs no diff review.

## v0.5.6 (from v0.5.5)

Shared files changed (`copier update` rewrites them): none

Project-owned files changed (hand-merge what you want): none

Template repository only: this changelog, `make release-notes` and its hash list. Nothing to adopt.

## v0.5.5 (from v0.5.4)

Shared files changed (`copier update` rewrites them): 12
- docs/guard.md (changed)
- docs/keys-runbook.md (changed)
- docs/restore-drill.md (changed)
- docs/security.md (changed)
- foundation.mk (changed)
- tests/test_cli.py (changed)
- tests/test_guard.py (changed)
- tests/test_seal.py (changed)
- tools/foundation/__main__.py (changed)
- tools/foundation/guard.py (changed)
- tools/foundation/scan.py (changed)
- tools/foundation/seal.py (changed)

Project-owned files changed (hand-merge what you want): 2
- .claude/settings.json (changed)
- policy.toml (changed)

## v0.5.4 (from v0.5.3)

Shared files changed (`copier update` rewrites them): 2
- tests/test_seal.py (changed)
- tools/foundation/drift.py (changed)

Project-owned files changed (hand-merge what you want): none

## v0.5.3 (from v0.5.2)

Shared files changed (`copier update` rewrites them): 5
- docs/guard.md (changed)
- docs/security.md (changed)
- tests/test_seal.py (changed)
- tools/foundation/drift.py (changed)
- tools/foundation/seal.py (changed)

Project-owned files changed (hand-merge what you want): 1
- AGENTS.md (changed)

## v0.5.2 (from v0.5.1)

Shared files changed (`copier update` rewrites them): 1
- tests/test_hooks_e2e.py (changed)

Project-owned files changed (hand-merge what you want): none
