.PHONY: install test lint

install: ## Install locked dependencies
	uv sync --frozen --extra reports

test: ## Run the tests
	uv run --frozen --extra reports pytest -q

lint: ## Run static checks
	uv run --frozen ruff check .
	uv run --frozen ruff format --check .
