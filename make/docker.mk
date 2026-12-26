.PHONY: net-up net-down docker-down docker-up docker-rebuild profile tools rebuild prod

# --- Shared Docker networks ---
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

tools:
	docker compose --profile tools build kms-ceremony-cli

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

prod: net-up
	docker compose up --build
