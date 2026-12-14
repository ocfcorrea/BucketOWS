.PHONY: api frontend worker-start clean-cache
.PHONY: bucketows-dev-up bucketows-dev-down bucketows-test-security bucketows-docs-validate bucketows-lint bucketows-typecheck bucketows-validate-all

VERSION := $(shell grep -m1 version pyproject.toml | cut -d'"' -f2)

# === Execução Local Direta (sem Compose) ===
api:
	uv run --env-file .env run_api.py

frontend:
	cd frontend && npm run dev

worker-start:
	uv run --env-file .env surreal-commands-worker --import-modules commands --max-tasks "$${WORKER_CONCURRENCY:-1}"

# === BucketOWS Standard Automation (Docker Desktop / Local) ===
bucketows-dev-up:
	docker compose -p bucketows-dev -f deploy/compose.development.yml -f deploy/compose.cpu.yml up -d

bucketows-dev-down:
	docker compose -p bucketows-dev -f deploy/compose.development.yml -f deploy/compose.cpu.yml down

bucketows-test-security:
	uv run pytest tests/security/ -v

bucketows-docs-validate:
	uv run python scripts/validate_docs.py
	uv run pytest tests/test_docs_integrity.py -v

bucketows-lint:
	uv run ruff check open_notebook/security open_notebook/auth open_notebook/vault open_notebook/processing open_notebook/transcriber open_notebook/rag open_notebook/chat open_notebook/ai open_notebook/backup open_notebook/cli api/bucketows_app.py api/v1 scripts/validate_docs.py tests/security tests/integration tests/test_docs_integrity.py
	cd frontend && npm run lint

bucketows-typecheck:
	uv run python -m mypy open_notebook/security open_notebook/auth open_notebook/vault open_notebook/processing open_notebook/transcriber open_notebook/rag open_notebook/chat open_notebook/ai open_notebook/backup open_notebook/cli api/bucketows_app.py api/v1 scripts/validate_docs.py

bucketows-validate-all: bucketows-docs-validate bucketows-lint bucketows-typecheck bucketows-test-security
	cd frontend && npm run test && npm run build

# === Limpeza de Caches Python ===
clean-cache:
	@find . -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
	@find . -name ".mypy_cache" -type d -exec rm -rf {} + 2>/dev/null || true
	@find . -name ".ruff_cache" -type d -exec rm -rf {} + 2>/dev/null || true
	@find . -name ".pytest_cache" -type d -exec rm -rf {} + 2>/dev/null || true
	@find . -name "*.pyc" -type f -delete 2>/dev/null || true
