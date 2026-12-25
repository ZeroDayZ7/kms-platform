.PHONY: migrate migrate-dev db-reset check-targets check-creds

# --- Database migrations and inspection ---
migrate:
	$(MAKE) migrate-dev

migrate-dev: net-up check-dev-config
	$(DEV_COMPOSE) --profile tools run --rm kms-migrate cargo run -p kms-migrate -- $(MIGRATE_ARGS)

db-reset:
	docker compose stop postgres kms-service vhsm-daemon
	docker compose rm -f postgres
	-docker volume ls -q -f name=postgres_data | xargs -r docker volume rm
	docker compose up -d

check-targets:
	docker exec -it $(DB_CONTAINER) psql -U $(DB_USER) -d $(DB_NAME) -c "SELECT id, target_name, target_type, active, created_at FROM target_resources;"

check-creds:
	docker exec -it $(DB_CONTAINER) psql -U $(DB_USER) -d $(DB_NAME) -c "SELECT id, service_id, target_type, target_db, username, status FROM db_credentials;"
