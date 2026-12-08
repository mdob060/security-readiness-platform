# AEGIS - common tasks. Use `make help`.
PY ?= python3
VENV ?= .venv
BIN := $(VENV)/bin
COMPOSE ?= docker compose
export LOCAL_UID := $(shell id -u)
export LOCAL_GID := $(shell id -g)

.PHONY: help venv keys test lint run up down logs monitoring scenarios bench bench-local rotate clean

help:            ## show this help
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

venv:            ## create virtualenv and install dev dependencies
	$(PY) -m venv $(VENV) && $(BIN)/pip install -r requirements-dev.txt

keys:            ## generate signing / audit keys and the lab admin token (.env)
	$(BIN)/python scripts/generate_keys.py

test:            ## run unit, property and integration tests
	$(BIN)/python -m pytest -q

lint:            ## static checks
	$(BIN)/ruff check aegis tests scripts

run: keys        ## run everything locally without Docker (http://127.0.0.1:8080)
	$(BIN)/python scripts/run_local.py

up: keys         ## build and start the Docker lab
	$(COMPOSE) up --build -d && $(COMPOSE) ps

monitoring:      ## start Prometheus (:9090) and Grafana (:3000) too
	$(COMPOSE) --profile monitoring up -d

down:            ## stop the Docker lab
	$(COMPOSE) --profile monitoring down

logs:            ## follow service logs
	$(COMPOSE) logs -f --tail=100

scenarios:       ## run the committee scenarios against the running lab
	curl -s -X POST -H "x-aegis-admin-token: $$(cat keys/admin_token)" http://127.0.0.1:8080/aegis/lab/scenarios | $(PY) -m json.tool

e2e:             ## browser end-to-end tests (needs: pip install playwright && python -m playwright install chromium)
	$(BIN)/python -m pytest tests/e2e -v

scan:            ## attack-simulation security scan against the running gateway
	curl -s -X POST -H "x-aegis-admin-token: $$(cat keys/admin_token)" http://127.0.0.1:8080/aegis/security/scan | $(PY) -m json.tool

users:           ## list dashboard users (add: python scripts/manage_users.py add NAME --role viewer)
	$(BIN)/python scripts/manage_users.py list

bench:           ## measured benchmark against the running lab, saved in results/
	$(BIN)/python scripts/benchmark.py -n 200

bench-local:     ## benchmark fully in-process (no servers)
	$(BIN)/python scripts/benchmark.py --inprocess -n 200

rotate:          ## rotate the origin signing key (then restart origin)
	$(BIN)/python scripts/rotate_keys.py rotate

clean:           ## remove caches (keeps keys and data)
	rm -rf .pytest_cache .hypothesis .ruff_cache && find . -name __pycache__ -prune -exec rm -rf {} +
