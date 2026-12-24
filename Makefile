.PHONY: help install dev test lint fmt scan clean build

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-12s\033[0m %s\n", $$1, $$2}'

install: ## Install passclip
	pip install .

dev: ## Install in place, with pytest and ruff
	pip install -e ".[dev]"

test: ## Run tests
	python -m pytest tests/ -v

lint: ## Run ruff linter + format check (same scope as CI)
	ruff check .
	ruff format --check .

fmt: ## Auto-format with ruff
	ruff format .

scan: ## Scan for hardcoded credentials (needs: pip install credactor)
	credactor --dry-run .

clean: ## Remove build artifacts
	rm -rf build/ dist/ *.egg-info __pycache__ .pytest_cache .ruff_cache
	find . -name '*.pyc' -delete

build: ## Build package for PyPI (needs: pip install build)
	python -m build
