export LANG = pl_PL.UTF-8

.PHONY: all fcc fmt check clippy test test-rust test-runtime test-runtime-health test-runtime-crypto test-runtime-authorization test-runtime-invalid-input net-up net-down docker-down docker-up docker-rebuild profile clean rebuild init unlock ca-init ca-load bootstrap setup-all unlock-dev init-dev activate-master-key-dev bootstrap-keys-dev ca-init-dev ca-load-dev bootstrap-dev migrate migrate-dev tools audit-verify audit-logs db-reset check-targets check-creds dev-build dev-infra dev dev-status dev-up dev-down dev-clean prod dev-recreate dev-recreate-vhsm check-dev-config

DEV_COMPOSE = MSYS_NO_PATHCONV=1 docker compose -f docker-compose.yml -f docker-compose.dev.yml
DEV_CLI = $(DEV_COMPOSE) --profile tools run --rm --no-deps kms-ceremony-cli cargo run -p kms-ceremony-cli --
DEV_CLI_TTY = $(DEV_COMPOSE) --profile tools run --rm --no-deps -it kms-ceremony-cli cargo run -p kms-ceremony-cli --
MIGRATE_ARGS ?= run

all: fmt check clippy test

fcc: fmt check clippy

fmt:
	cargo fmt --all

check:
	cargo check --workspace --all-targets --all-features

clippy:
	cargo clippy --workspace --all-targets --all-features -- -D warnings

# --- TESTY ---
test: test-rust

test-rust:
	cargo test --workspace --all-targets --all-features

# Runtime scripts require Git Bash/MSYS (for make), Python 3, Docker Compose v2.
# Crypto/auth tests are explicit and may make authenticated changes/audit entries.
test-runtime: test-runtime-health

test-runtime-health:
	bash tests/runtime/health.sh

test-runtime-crypto:
	bash tests/runtime/crypto/encrypt-decrypt.sh

test-runtime-authorization:
	bash tests/runtime/crypto/authorization.sh

test-runtime-invalid-input:
	bash tests/runtime/crypto/invalid-input.sh

# --- ZARZĄDZANIE SIECIAMI (STALE SIECI) ---
net-up:
	@docker network inspect kms_internal_net >/dev/null 2>&1 || docker network create kms_internal_net
	@docker network inspect kms_sec_net >/dev/null 2>&1 || docker network create kms_sec_net
	@docker network inspect kms_target_admin_net >/dev/null 2>&1 || docker network create kms_target_admin_net

net-down:
	@docker network rm kms_internal_net 2>/dev/null || true
	@docker network rm kms_sec_net 2>/dev/null || true
	@docker network rm kms_target_admin_net 2>/dev/null || true

docker-down:
	docker compose down --remove-orphans

docker-up: net-up
	docker compose up -d

docker-rebuild: net-up
	docker compose down --remove-orphans
	docker compose up -d --build --force-recreate

profile:
	docker compose --profile tools build kms-ceremony-cli

clean:
	cargo clean

rebuild: net-up
	@echo "===> Czyszczenie starych kontenerów..."
	docker compose --profile tools down --remove-orphans
	@echo "===> Formatowanie kodu (cargo fmt)..."
	cargo fmt
	@echo "===> Budowanie wszystkich obrazów (w tym tools) bez cache..."
	docker compose --profile tools build --no-cache
	@echo "===> Uruchamianie podstawowych usług..."
	docker compose up -d
	@echo "===> Śledzenie logów migratora..."
	docker compose --profile tools run --rm kms-migrate cargo run -p kms-migrate -- run

init:
	MSYS_NO_PATHCONV=1 docker compose --profile tools run --rm -it kms-ceremony-cli interactive --socket-path /run/vhsm/vhsm.sock

# --- PRODUKCJA ---
unlock:
	MSYS_NO_PATHCONV=1 docker compose --profile tools run --rm -it kms-ceremony-cli unseal --threshold 3 --shares-dir ./out/shares --socket-path /run/vhsm/vhsm.sock

ca-init:
	MSYS_NO_PATHCONV=1 KMS_CLI__SERVICE_URL=http://kms-service:8080 KMS_CLI__SERVICE_ID=kms-cli docker compose --profile tools run --rm -it kms-ceremony-cli ca-init --socket-path /run/vhsm/vhsm.sock --ca-tag root

ca-load:
	MSYS_NO_PATHCONV=1 KMS_CLI__SERVICE_URL=http://kms-service:8080 KMS_CLI__SERVICE_ID=kms-cli docker compose --profile tools run --rm -it kms-ceremony-cli ca-load --socket-path /run/vhsm/vhsm.sock --ca-tag root

bootstrap:
	MSYS_NO_PATHCONV=1 docker compose --profile tools run --rm -it kms-ceremony-cli import-bootstrap --file ./out/bootstrap-secrets.json.enc --service-url http://kms-service:8080

setup-all: unlock ca-init bootstrap

init-dev: dev-infra
	@if [ -e out/shares/keyring.json ]; then echo "Signed keyring already exists; refusing to create another ceremony. Use make dev-status or make unlock-dev." >&2; exit 1; fi
	@if [ -d out/shares ] && find out/shares -mindepth 1 -print -quit | grep -q .; then echo "Files already exist in out/shares without a signed manifest; refusing to generate replacement key material. Restore the matching signed manifest." >&2; exit 1; fi
	$(DEV_CLI_TTY) interactive --socket-path /run/vhsm/vhsm.sock --output-dir ./out

unlock-dev: dev-infra
	@test -s out/shares/keyring.json || { \
		if [ -d out/shares ] && find out/shares -mindepth 1 -print -quit | grep -q .; then \
			echo "Files exist in out/shares but the signed manifest is missing; restore the matching original manifest before unseal." >&2; \
		else \
			echo "No signed keyring or shares exist; initialize a genuinely new environment with make init-dev." >&2; \
		fi; exit 1; \
	}
	$(DEV_CLI_TTY) unseal --threshold 3 --shares-dir ./out/shares --socket-path /run/vhsm/vhsm.sock

activate-master-key-dev: unlock-dev
	$(DEV_CLI_TTY) activate-master-key --shares-dir ./out/shares --socket-path /run/vhsm/vhsm.sock

bootstrap-keys-dev: dev-infra
	$(DEV_CLI) status --shares-dir ./out/shares --socket-path /run/vhsm/vhsm.sock --require-kms-startable
	$(DEV_COMPOSE) run --rm --no-deps kms-service cargo run -p kms-service -- bootstrap-keys

ca-init-dev: dev-up
	$(DEV_CLI) ca-init --socket-path /run/vhsm/vhsm.sock --ca-tag root

ca-load-dev: dev-up
	$(DEV_CLI) ca-load --socket-path /run/vhsm/vhsm.sock --ca-tag root

bootstrap-dev: dev-up
	@test -s out/bootstrap-secrets.json.enc || { echo "Missing encrypted bootstrap file: out/bootstrap-secrets.json.enc" >&2; exit 1; }
	$(DEV_CLI) import-bootstrap --file ./out/bootstrap-secrets.json.enc --service-url http://kms-service:8080

# --- MIGRACJE ---
migrate:
	$(MAKE) migrate-dev

migrate-dev: net-up check-dev-config
	$(DEV_COMPOSE) --profile tools run --rm kms-migrate cargo run -p kms-migrate -- $(MIGRATE_ARGS)

tools:
	docker compose --profile tools build kms-ceremony-cli

audit-verify:
	MSYS_NO_PATHCONV=1 docker compose --profile tools run --rm kms-ceremony-cli verify-audit-chain

audit-logs:
	MSYS_NO_PATHCONV=1 docker compose --profile tools run --rm kms-ceremony-cli audit-logs

db-reset:
	docker compose stop postgres kms-service vhsm-daemon
	docker compose rm -f postgres
	-docker volume ls -q -f name=postgres_data | xargs -r docker volume rm
	docker compose up -d

# Domyślne wartości zmiennych
DB_CONTAINER ?= db_kms
DB_USER      ?= kms_root_user
DB_NAME      ?= kms_db

check-targets:
	docker exec -it $(DB_CONTAINER) psql -U $(DB_USER) -d $(DB_NAME) -c "SELECT id, target_name, target_type, active, created_at FROM target_resources;"

check-creds:
	docker exec -it $(DB_CONTAINER) psql -U $(DB_USER) -d $(DB_NAME) -c "SELECT id, service_id, target_type, target_db, username, status FROM db_credentials;"

dev-build: net-up vol-up check-dev-config
	$(DEV_COMPOSE) --profile tools build vhsm-daemon kms-service kms-ceremony-cli kms-migrate

vol-up:
	@docker volume inspect kms_sockets >/dev/null 2>&1 || docker volume create kms_sockets
	@docker volume inspect spire_sockets >/dev/null 2>&1 || docker volume create spire_sockets

check-dev-config:
	@test -r .env.dev || { echo "Missing readable .env.dev" >&2; exit 1; }
	@for secret in secrets/.db_root_password secrets/.kms_app_password secrets/.kms_migrator_password; do \
		if [ ! -r "$$secret" ]; then echo "Missing readable Docker secret file: $$secret" >&2; exit 1; fi; \
	done

dev-infra: net-up vol-up check-dev-config
	$(DEV_COMPOSE) up -d --wait postgres vhsm-daemon
	$(MAKE) migrate-dev

dev: dev-infra
	@status_output="$$( $(DEV_CLI) status --socket-path /run/vhsm/vhsm.sock --shares-dir ./out/shares 2>&1 )"; status_rc=$$?; \
	printf '%s\n' "$$status_output"; \
	if [ $$status_rc -ne 0 ]; then exit $$status_rc; fi; \
	case "$$status_output" in \
		*"STATE: READY"*) \
			$(DEV_CLI) status --socket-path /run/vhsm/vhsm.sock --shares-dir ./out/shares --require-kms-startable && \
			$(DEV_COMPOSE) up -d --wait kms-service && \
			echo "Development environment is ready; kms-service passed its health check." ;; \
		*"STATE: AWAITING_AUTHORIZATION"*) \
			echo "vHSM is restored but KMS authorization/ACL key bootstrap is pending. Run make bootstrap-keys-dev, then make dev." ;; \
		*"STATE: VHSM_UNAVAILABLE"*) \
			echo "vHSM socket is unavailable; inspect docker compose logs vhsm-daemon." >&2; exit 1 ;; \
		*"STATE: NOT_INITIALIZED"*|*"STATE: SIGNED_MANIFEST_MISSING"*|*"STATE: INCOMPLETE_KEYRING"*|*"STATE: ACTIVATION_REQUIRED"*|*"STATE: WAITING_FOR_UNSEAL"*) \
			echo "KMS API was not started. Follow the state-specific instructions above; no key material was generated." ;; \
		*) echo "Unexpected vHSM lifecycle status; refusing to start kms-service." >&2; exit 1 ;; \
	esac

dev-status: check-dev-config
	$(DEV_CLI) status --socket-path /run/vhsm/vhsm.sock --shares-dir ./out/shares

dev-up: dev-infra
	$(DEV_CLI) status --socket-path /run/vhsm/vhsm.sock --shares-dir ./out/shares --require-kms-startable
	$(DEV_COMPOSE) up -d --wait kms-service
	@echo "kms-service is operational. Check http://localhost:8081/health."

dev-down:
	$(DEV_COMPOSE) down --remove-orphans
	@echo "Development containers stopped; database and project volumes were preserved."

dev-clean:
	$(DEV_COMPOSE) down -v --remove-orphans
	@echo "Development containers and Compose-managed volumes removed. External shared socket volumes were preserved."

prod: net-up
	docker compose up --build

# dev-recreate: dev-up
dev-recreate:
	$(DEV_COMPOSE) up -d --wait --force-recreate kms-service

dev-recreate-vhsm:
	$(DEV_COMPOSE) up -d --wait --force-recreate vhsm-daemon