# Unified 5-Command Developer Interface — GemBridge (Poteto v3)

set shell := ["bash", "-euo", "pipefail", "-c"]

py := "python3"

default:
    @just --list

setup:
    chmod +x .githooks/pre-commit .githooks/commit-msg .githooks/pre-push scripts/check-brain-integrity.sh scripts/agent-lane.sh scripts/sync-codeowners.py
    git config core.hooksPath .githooks
    {{py}} ./scripts/sync-codeowners.py --write
    @echo "[OK] GemBridge local hooks (.githooks) and CODEOWNERS configured."

fmt:
    PYTHONDONTWRITEBYTECODE=1 {{py}} -m py_compile init.py verify.py gateway/*.py gateway/routes/*.py gateway/mcp/*.py gateway/hub/*.py

lint:
    ./scripts/check-brain-integrity.sh --mode project
    {{py}} ./scripts/sync-codeowners.py --check
    node --check gateway/ui_assets/app.js
    node --check gateway/ui_assets/i18n.js
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. {{py}} -m unittest tests.test_modularization_smoke tests.test_i18n_and_packaging

test:
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. {{py}} -m unittest discover -s tests

verify: lint test
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. {{py}} -u verify.py --spawn-temp
    @echo "[OK] VERIFIED_COMMIT_SHA=$(git rev-parse HEAD)"

sync-owners:
    {{py}} ./scripts/sync-codeowners.py --write

lanes:
    ./scripts/agent-lane.sh list
