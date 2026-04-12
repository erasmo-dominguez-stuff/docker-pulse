# DockerPulse — Makefile
# Usage: make <target>  |  make scan IMAGE=nginx:latest

.DEFAULT_GOAL := help

IMAGE    ?= python:3.8-slim
SEVERITY ?= critical,high
MODEL    ?= deepseek-coder:6.7b
PORT     ?= 8000

PYTHON  ?= /usr/local/opt/python@3.11/bin/python3.11

BOLD := \033[1m
CYAN := \033[36m
RESET := \033[0m

.PHONY: help
help:
	@echo ""
	@echo "$(BOLD)DockerPulse$(RESET)"
	@echo ""
	@grep -E '^[a-zA-Z_-]+:.*##' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*##"}; {printf "  $(CYAN)%-12s$(RESET) %s\n", $$1, $$2}'
	@echo ""
	@echo "  Vars: IMAGE=$(IMAGE)  SEVERITY=$(SEVERITY)  MODEL=$(MODEL)  PORT=$(PORT)"
	@echo ""

# ── Setup ────────────────────────────────────────────────────────────────────

.PHONY: install
install:    ## Install with dev dependencies
	pip install -e '.[dev]'

# ── Dev ──────────────────────────────────────────────────────────────────────

.PHONY: fmt
fmt:        ## Format + lint (auto-fix)
	ruff format src tests && ruff check --fix src tests

.PHONY: ci
ci:         ## Lint + format-check + tests (full pipeline)
	ruff check src tests && ruff format --check src tests && pytest tests/unit/ -q

.PHONY: test
test:       ## Run tests (verbose)
	pytest tests/unit/ -v

# ── CLI ──────────────────────────────────────────────────────────────────────

.PHONY: doctor
doctor:     ## Check runtime deps (trivy + ollama)
	dockerpulse doctor

.PHONY: scan
scan:       ## Scan IMAGE for CVEs  [IMAGE=nginx:latest SEVERITY=critical,high]
	dockerpulse scan $(IMAGE) $(if $(SEVERITY),--severity $(SEVERITY),)

.PHONY: heal
heal:       ## AI remediation plan  [IMAGE=... SEVERITY=... MODEL=...]
	dockerpulse heal $(IMAGE) --severity $(SEVERITY) --model $(MODEL)

.PHONY: serve
serve:      ## MCP server — stdio (Claude Desktop)
	dockerpulse serve

.PHONY: serve-sse
serve-sse:  ## MCP server — HTTP/SSE  [PORT=8000]
	dockerpulse serve --transport sse --port $(PORT)

# ── Stack ────────────────────────────────────────────────────────────────────

.PHONY: stack-up
stack-up:   ## Start full stack in Docker (Ollama + MCP server)
	docker compose up --build -d

.PHONY: stack-down
stack-down: ## Stop stack
	docker compose down

# ── Housekeeping ─────────────────────────────────────────────────────────────

# ── Benchmark ────────────────────────────────────────────────────────────────

.PHONY: bench
bench:      ## Stress test: scan+heal 5 real images  [IMAGES="a b" OP=both]
	bash scripts/bench.sh both

.PHONY: bench-scan
bench-scan: ## Stress test: scan only
	bash scripts/bench.sh scan

.PHONY: bench-heal
bench-heal: ## Stress test: heal only
	bash scripts/bench.sh heal

# ── Housekeeping ─────────────────────────────────────────────────────────────

.PHONY: clean
clean:      ## Remove build artefacts and caches
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name '*.egg-info' -exec rm -rf {} + 2>/dev/null || true
	rm -rf dist/ build/ .coverage htmlcov/ .pytest_cache/ Dockerfile.hardened
