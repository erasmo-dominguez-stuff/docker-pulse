# DockerPulse — Developer Makefile
# Usage: make <target>  |  make scan IMAGE=nginx:latest

.DEFAULT_GOAL := help
PYTHON        := python3
IMAGE         ?= python:3.8-slim
SEVERITY      ?= critical,high
MODEL         ?= deepseek-coder:6.7b
OUTPUT        ?= plan
SAVE          ?=
PORT          ?= 8000

# ── Colours ──────────────────────────────────────────────────────────────────
BOLD  := \033[1m
RESET := \033[0m
GREEN := \033[32m
CYAN  := \033[36m

# ────────────────────────────────────────────────────────────────────────────
# Help
# ────────────────────────────────────────────────────────────────────────────

.PHONY: help
help:           ## Show this help message
	@echo ""
	@echo "$(BOLD)DockerPulse — developer commands$(RESET)"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*##' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*##"}; {printf "  $(CYAN)%-22s$(RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo "  Variables (override with make <target> VAR=value):"
	@echo "  $(CYAN)IMAGE$(RESET)=$(IMAGE)   $(CYAN)SEVERITY$(RESET)=$(SEVERITY)   $(CYAN)MODEL$(RESET)=$(MODEL)   $(CYAN)OUTPUT$(RESET)=$(OUTPUT)"
	@echo ""

# ────────────────────────────────────────────────────────────────────────────
# Setup
# ────────────────────────────────────────────────────────────────────────────

.PHONY: install
install:        ## Install the package (runtime deps only)
	pip install -e .

.PHONY: install-dev
install-dev:    ## Install the package with dev/test dependencies
	pip install -e '.[dev]'

# ────────────────────────────────────────────────────────────────────────────
# Code quality
# ────────────────────────────────────────────────────────────────────────────

.PHONY: lint
lint:           ## Run ruff linter (no auto-fix)
	ruff check src tests

.PHONY: lint-fix
lint-fix:       ## Run ruff linter and auto-fix issues
	ruff check --fix src tests

.PHONY: format
format:         ## Format code with ruff
	ruff format src tests

.PHONY: format-check
format-check:   ## Check formatting without modifying files
	ruff format --check src tests

.PHONY: check
check: lint format-check ## Run all quality checks (lint + format)

# ────────────────────────────────────────────────────────────────────────────
# Tests
# ────────────────────────────────────────────────────────────────────────────

.PHONY: test
test:           ## Run unit tests
	pytest tests/unit/ -v

.PHONY: test-cov
test-cov:       ## Run unit tests with coverage report
	pytest tests/unit/ -v --cov=src --cov-report=term-missing --cov-report=html

.PHONY: test-fast
test-fast:      ## Run unit tests without verbose output (CI-friendly)
	pytest tests/unit/ -q

.PHONY: test-file
test-file:      ## Run a specific test file: make test-file FILE=tests/unit/test_parser.py
	pytest $(FILE) -v

# ────────────────────────────────────────────────────────────────────────────
# Combined
# ────────────────────────────────────────────────────────────────────────────

.PHONY: ci
ci: check test  ## Full CI pipeline: lint + format-check + tests

# ────────────────────────────────────────────────────────────────────────────
# CLI commands
# ────────────────────────────────────────────────────────────────────────────

.PHONY: doctor
doctor:         ## Check all runtime dependencies (trivy + ollama)
	dockerpulse doctor

.PHONY: scan
scan:           ## Scan IMAGE for CVEs  [make scan IMAGE=nginx:latest]
	dockerpulse scan $(IMAGE)

.PHONY: scan-critical
scan-critical:  ## Scan IMAGE showing only CRITICAL & HIGH  [make scan-critical IMAGE=...]
	dockerpulse scan $(IMAGE) --severity critical,high

.PHONY: heal
heal:           ## Stream AI remediation plan  [make heal IMAGE=... SEVERITY=critical,high]
	dockerpulse heal $(IMAGE) --severity $(SEVERITY) --model $(MODEL)

.PHONY: heal-fixable
heal-fixable:   ## Heal: only fixable CRITICAL/HIGH vulns  [make heal-fixable IMAGE=...]
	dockerpulse heal $(IMAGE) --severity $(SEVERITY) --fix-only --model $(MODEL)

.PHONY: heal-dockerfile
heal-dockerfile: ## Generate hardened Dockerfile  [make heal-dockerfile IMAGE=...]
	$(eval _SAVE := $(if $(SAVE),--save $(SAVE),--save Dockerfile.hardened))
	dockerpulse heal $(IMAGE) --severity $(SEVERITY) --fix-only \
		--output dockerfile $(_SAVE) --model $(MODEL)

.PHONY: heal-commands
heal-commands:  ## Generate shell patch commands  [make heal-commands IMAGE=...]
	dockerpulse heal $(IMAGE) --severity $(SEVERITY) --fix-only \
		--output commands --model $(MODEL)

.PHONY: serve
serve:          ## Start the MCP server (stdio transport, for Claude Desktop)
	dockerpulse serve

.PHONY: serve-sse
serve-sse:      ## Start the MCP server over HTTP/SSE  [make serve-sse PORT=8000]
	dockerpulse serve --transport sse --port $(PORT)

# ────────────────────────────────────────────────────────────────────────────
# Stack  (containerised deployment — for end-users)
# ────────────────────────────────────────────────────────────────────────────

.PHONY: stack-up
stack-up:       ## Build & start the full stack (Ollama + model pull + MCP server)
	docker compose up --build -d

.PHONY: stack-down
stack-down:     ## Stop and remove stack containers (volumes are preserved)
	docker compose down

.PHONY: stack-logs
stack-logs:     ## Follow live logs for all stack services
	docker compose logs -f

.PHONY: stack-ps
stack-ps:       ## Show status of stack containers
	docker compose ps

.PHONY: stack-restart
stack-restart:  ## Restart only the dockerpulse service (after a code change)
	docker compose up --build -d dockerpulse

# ────────────────────────────────────────────────────────────────────────────
# Build & release
# ────────────────────────────────────────────────────────────────────────────

.PHONY: build
build:          ## Build the wheel and sdist
	$(PYTHON) -m build

.PHONY: build-check
build-check:    ## Validate the built distribution with twine
	$(PYTHON) -m twine check dist/*

# ────────────────────────────────────────────────────────────────────────────
# Housekeeping
# ────────────────────────────────────────────────────────────────────────────

.PHONY: clean
clean:          ## Remove build artefacts and __pycache__
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name '*.egg-info' -exec rm -rf {} + 2>/dev/null || true
	find . -name '*.pyc' -delete 2>/dev/null || true
	rm -rf dist/ build/ .coverage htmlcov/ .pytest_cache/ Dockerfile.hardened

.PHONY: reset
reset: clean    ## clean + reinstall dev deps
	pip install -e '.[dev]'
