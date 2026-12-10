# AEGIS v4 - common tasks. Use `make help`.
PY ?= python3
VENV ?= .venv
BIN := $(VENV)/bin
COMPOSE ?= docker compose
URL ?= http://127.0.0.1:8080
export LOCAL_UID := $(shell id -u)
export LOCAL_GID := $(shell id -g)

.PHONY: help venv keys test lint run up down ps logs password monitoring drill restore bench bench-local e2e web rotate clean shield public deb apk apk-release mobile-dev clean-old verify redteam

help:            ## show this help
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

venv:            ## create virtualenv and install dev dependencies
	$(PY) -m venv $(VENV) && $(BIN)/pip install -r requirements-dev.txt

keys:            ## generate signing/audit keys, admin token and DB password (.env)
	$(PY) scripts/generate_keys.py

up: keys         ## build and start everything in Docker (HAProxy + 3 gateways + PostgreSQL + CDN lab)
	mkdir -p data/origin && $(COMPOSE) up --build -d && $(COMPOSE) ps
	@echo "\n  console : $(URL)   (HAProxy stats: http://127.0.0.1:8404)"
	@echo "  login   : admin / run 'make password' (the file appears a few seconds after first start)"

password:        ## show the generated first admin password
	@cat data/initial_admin_password.txt 2>/dev/null || $(COMPOSE) logs gw-1 | grep -m1 "initial superadmin"

ps:              ## container status
	$(COMPOSE) ps

down:            ## stop the Docker lab (data stays in the pgdata volume)
	$(COMPOSE) --profile monitoring down

clean:           ## stop and DELETE all data (database volume, logs)
	$(COMPOSE) --profile monitoring down -v; rm -rf data/aegis.db* data/initial_admin_password.txt

logs:            ## follow service logs
	$(COMPOSE) logs -f --tail=100

monitoring:      ## start Prometheus (:9090) and Grafana (:3000) too
	$(COMPOSE) --profile monitoring up -d

drill:           ## REAL crash test: kill gateway 1 and watch HAProxy move traffic to gw-2
	docker stop aegis-gw-1 && sleep 3 && curl -s $(URL)/healthz; echo

restore:         ## bring every gateway back
	docker start aegis-gw-1 aegis-gw-2 aegis-gw-3

run: keys        ## run everything locally WITHOUT Docker (SQLite; HAProxy if installed)
	$(PY) scripts/run_local.py

test:            ## unit + integration tests (in-process, no servers needed)
	$(PY) -m pytest -q

e2e:             ## browser tests against the running platform
	AEGIS_E2E_URL=$(URL) AEGIS_E2E_PASSWORD="$$(cat data/initial_admin_password.txt)" $(PY) -m pytest tests/e2e -v

lint:            ## static checks
	ruff check aegis tests scripts

bench:           ## run the 10 experiments on the running platform -> results/report-*.md
	$(PY) scripts/benchmark.py -n 50 --url $(URL)

bench-local:     ## the same experiments fully in-process
	$(PY) scripts/benchmark.py --inprocess -n 30

web:             ## rebuild the React console into aegis/web (needs Node 20+)
	cd web && npm ci && npm run build

rotate:          ## rotate the origin signing key (then: docker compose restart origin gw-1 gw-2 gw-3)
	$(PY) scripts/rotate_keys.py rotate

shield:          ## enforce WAF/SOC blocks + zero-trust rules in this host's kernel (nftables, needs sudo)
	sudo env AEGIS_ADMIN_TOKEN="$$(cat keys/admin_token)" AEGIS_SHIELD_CLEANUP=1 $(PY) -m aegis.shield --url $(URL) --protect-port 8080 --protect-port 443

public:          ## HTTPS with Caddy: make public DOMAIN=aegis.example.com EMAIL=you@example.com (LAN: DOMAIN=<IP>)
	@test -n "$(DOMAIN)" || (echo "usage: make public DOMAIN=... [EMAIL=...]"; exit 1)
	AEGIS_DOMAIN=$(DOMAIN) AEGIS_TLS=$(or $(EMAIL),internal) AEGIS_SECURE_COOKIES=true $(COMPOSE) --profile public up -d --build

deb:             ## build dist/aegis_4.0.0_all.deb (desktop app for Kali / Debian)
	bash packaging/build_deb.sh

apk:             ## build the AEGIS Responder Android app -> dist/AEGIS-Responder-4.0.0-debug.apk
	bash mobile/build-apk.sh

apk-release:     ## signed release APK (keystore created once in ~/.aegis)
	bash mobile/build-apk.sh --release

mobile-dev:      ## run the mobile app UI in a browser at :5175 (pair it with the console QR/code)
	cd mobile \&\& npm install \&\& npx vite --host --port 5175

verify:          ## LIVE check that everything works (gateways, WAF, scanner+autofix, mobile, failover...) -> results/
	$(PY) scripts/verify.py

redteam:         ## DEMO: launch real web attacks at your own AEGIS and watch every one get blocked -> results/
	$(PY) scripts/redteam_demo.py

clean-old:       ## remove OLD AEGIS versions from this machine (Docker, .deb, folders) - asks first
	bash scripts/clean_old_versions.sh
