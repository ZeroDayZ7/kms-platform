.PHONY: dev-build vol-up check-dev-config dev-infra dev dev-status dev-up dev-down dev-clean dev-recreate dev-recreate-vhsm

# --- Development environment ---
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

# dev-recreate: dev-up
dev-recreate:
	$(DEV_COMPOSE) up -d --wait --force-recreate kms-service

dev-recreate-vhsm:
	$(DEV_COMPOSE) up -d --wait --force-recreate vhsm-daemon
