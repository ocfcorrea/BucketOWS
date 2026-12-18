<#
.SYNOPSIS
Automação padronizada do BucketOWS para desenvolvimento e testes locais isolados no Docker Desktop.
#>
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet(
        "dev-start",
        "dev-stop",
        "test-unit",
        "test-security",
        "test-integration",
        "test-e2e",
        "lint",
        "typecheck",
        "build",
        "docs-validate",
        "validate-all"
    )]
    [string]$Command
)

$ErrorActionPreference = "Stop"
$env:UV_LINK_MODE = "copy"

function Assert-LocalDockerContext {
    $ctx = (docker context show).Trim()
    if (-not $ctx) {
        throw "Nenhum contexto Docker ativo detectado."
    }
    if ($ctx -match "ssh|remote|prod") {
        throw "Contexto Docker não parece local ($ctx). Operação abortada por segurança."
    }
    Write-Host "Contexto Docker local confirmado: $ctx" -ForegroundColor Cyan
}

switch ($Command) {
    "dev-start" {
        Assert-LocalDockerContext
        docker compose -p bucketows-dev -f deploy/compose.development.yml -f deploy/compose.cpu.yml up -d
    }
    "dev-stop" {
        Assert-LocalDockerContext
        docker compose -p bucketows-dev -f deploy/compose.development.yml -f deploy/compose.cpu.yml down
    }
    "test-unit" {
        uv run pytest tests/test_encryption.py tests/test_docs_integrity.py -v
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Push-Location frontend
        try {
            npm run test
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally { Pop-Location }
    }
    "test-security" {
        uv run pytest tests/security/ -v
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    "test-integration" {
        Assert-LocalDockerContext
        docker compose -p bucketows-integration -f deploy/compose.integration.yml up -d bucketows-int-db
        try {
            uv run pytest tests/integration/ -v
        }
        finally {
            docker compose -p bucketows-integration -f deploy/compose.integration.yml down -v
        }
    }
    "test-e2e" {
        Assert-LocalDockerContext
        docker compose -p bucketows-e2e -f deploy/compose.e2e.yml up -d --build
        try {
            uv run pytest tests/e2e/ -v
        }
        finally {
            docker compose -p bucketows-e2e -f deploy/compose.e2e.yml down -v
        }
    }
    "lint" {
        uv run ruff check open_notebook/security open_notebook/auth open_notebook/vault open_notebook/processing open_notebook/transcriber open_notebook/rag open_notebook/chat open_notebook/ai open_notebook/backup open_notebook/cli open_notebook/database/state_store.py open_notebook/database/async_migrate.py open_notebook/database/maintenance.py api/bucketows_app.py api/v1 commands/bucketows_worker.py commands/transcriber_worker.py scripts/validate_docs.py scripts/validate_compose.py scripts/setup scripts/coolify tests/security tests/integration tests/test_docs_integrity.py
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Push-Location frontend
        try {
            npm run lint
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally { Pop-Location }
    }
    "typecheck" {
        uv run python -m mypy open_notebook/security open_notebook/auth open_notebook/vault open_notebook/processing open_notebook/transcriber open_notebook/rag open_notebook/chat open_notebook/ai open_notebook/backup open_notebook/cli open_notebook/database/state_store.py open_notebook/database/async_migrate.py open_notebook/database/maintenance.py api/bucketows_app.py api/v1 commands/bucketows_worker.py commands/transcriber_worker.py scripts/validate_docs.py scripts/validate_compose.py scripts/setup scripts/coolify
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    "build" {
        Push-Location frontend
        try {
            npm run build
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } finally { Pop-Location }
    }
    "docs-validate" {
        uv run python scripts/validate_docs.py
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        uv run pytest tests/test_docs_integrity.py -v
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
    "validate-all" {
        & $PSCommandPath "docs-validate"
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        & $PSCommandPath "lint"
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        & $PSCommandPath "typecheck"
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        & $PSCommandPath "test-security"
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        & $PSCommandPath "test-unit"
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        & $PSCommandPath "build"
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }
}
