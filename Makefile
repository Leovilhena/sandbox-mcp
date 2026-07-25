VENV := .venv
PY := $(VENV)/bin/python
PIP := $(VENV)/bin/pip
BIN := $(VENV)/bin

IMAGE_EXEC := sandbox-exec:dev
IMAGE_FETCH := sandbox-fetch:dev
CONTAINER_ENGINE ?= podman

.DEFAULT_GOAL := help
.PHONY: help venv install lint types security audit check test test-unit test-security test-all build build-exec build-fetch scan-image lint-dockerfile clean

help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2}'

venv: ## Create the virtualenv
	python3 -m venv $(VENV)
	$(PIP) install --quiet --upgrade pip setuptools wheel

install: venv ## Install the package with dev extras
	$(PIP) install --quiet -e '.[dev]'

lint: ## ruff (includes flake8-bandit security rules)
	$(BIN)/ruff check src tests
	$(BIN)/ruff format --check src tests

types: ## mypy --strict
	$(BIN)/mypy

security: ## bandit static security analysis
	$(BIN)/bandit -q -c pyproject.toml -r src

audit: ## pip-audit dependency CVE scan
	# --strict is omitted deliberately: it escalates the skipped local editable
	# install into a failure. Real vulnerabilities still exit non-zero.
	$(BIN)/pip-audit --skip-editable --progress-spinner=off

test-unit: ## Every test that needs no container (includes most of tests/security)
	$(BIN)/pytest -m "not container"

test-security: ## Adversarial suite against real containers (requires built images)
	$(BIN)/pytest tests/security -m container

test-all: ## Everything, containers included
	$(BIN)/pytest -m "container or not container"

test: test-unit ## Alias for the fast suite

check: lint types security audit test-unit ## All gates that need no container

lint-dockerfile: ## hadolint via container (no local install needed)
	$(CONTAINER_ENGINE) run --rm -i docker.io/hadolint/hadolint:latest \
		hadolint --failure-threshold warning - < Dockerfile.exec
	$(CONTAINER_ENGINE) run --rm -i docker.io/hadolint/hadolint:latest \
		hadolint --failure-threshold warning - < Dockerfile.fetch

build-exec: ## Build the executor image
	$(CONTAINER_ENGINE) build -f Dockerfile.exec -t $(IMAGE_EXEC) .

build-fetch: ## Build the fetcher image
	$(CONTAINER_ENGINE) build -f Dockerfile.fetch -t $(IMAGE_FETCH) .

build: build-exec build-fetch ## Build both images

scan-image: build ## trivy CVE scan of both built images (via container)
	# Scans an exported tar so it needs no engine socket mounted in.
	@for image in $(IMAGE_EXEC) $(IMAGE_FETCH); do \
		echo "=== $$image ==="; \
		$(CONTAINER_ENGINE) save -o /tmp/sandbox-scan.tar $$image; \
		$(CONTAINER_ENGINE) run --rm -v /tmp:/scan:ro docker.io/aquasec/trivy:latest \
			image --input /scan/sandbox-scan.tar --severity HIGH,CRITICAL --scanners vuln; \
		rm -f /tmp/sandbox-scan.tar; \
	done

clean:
	rm -rf $(VENV) .pytest_cache .mypy_cache .ruff_cache dist build
	find . -name __pycache__ -type d -prune -exec rm -rf {} +
