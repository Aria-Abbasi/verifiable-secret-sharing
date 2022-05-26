# verifiable-secret-sharing — developer entrypoints
PYTHON ?= python3
NPM ?= npm
NPM_CACHE ?= $(HOME)/.npm
SDK_DIR := ts/vss-sdk
WEB_DIR := web
.PHONY: install install-python install-sdk install-web test test-python test-sdk test-web \
        typecheck lint format build run fixtures clean

install: install-python install-sdk install-web

install-python:
	$(PYTHON) -m pip install -e ".[api,dev]"

install-sdk:
	cd $(SDK_DIR) && $(NPM) install --no-audit --no-fund --cache $(NPM_CACHE)

install-web:
	cd $(WEB_DIR) && $(NPM) install --no-audit --no-fund --cache $(NPM_CACHE)

test: test-python test-sdk test-web

test-python:
	$(PYTHON) -m pytest -q

test-sdk:
	cd $(SDK_DIR) && $(NPM) test --silent

test-web:
	cd $(WEB_DIR) && $(NPM) test --silent

typecheck:
	cd $(SDK_DIR) && $(NPM) run typecheck
	cd $(WEB_DIR) && $(NPM) run typecheck

lint:
	$(PYTHON) -m ruff check python tests scripts
	$(PYTHON) -m ruff format --check python tests scripts

format:
	$(PYTHON) -m ruff format python tests scripts

build:
	cd $(SDK_DIR) && $(NPM) run build
	cd $(WEB_DIR) && $(NPM) run build

run:
	PYTHONPATH=$(CURDIR)/python $(PYTHON) -m vss_cli serve

fixtures:
	$(PYTHON) scripts/generate_fixtures.py
	cd $(SDK_DIR) && $(NPM) run build
	cd $(SDK_DIR) && node scripts/emit-interop.mjs

clean:
	rm -rf .pytest_cache .ruff_cache .hypothesis $(WEB_DIR)/dist $(SDK_DIR)/dist
	find . -name __pycache__ -type d -prune -exec rm -rf {} +