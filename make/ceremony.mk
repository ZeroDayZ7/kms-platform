.PHONY: init unlock ca-init ca-load bootstrap setup-all init-dev unlock-dev activate-master-key-dev bootstrap-keys-dev ca-init-dev ca-load-dev bootstrap-dev

# --- Production key ceremonies ---
init:
	MSYS_NO_PATHCONV=1 docker compose --profile tools run --rm -it kms-ceremony-cli interactive --socket-path /run/vhsm/vhsm.sock

unlock:
	MSYS_NO_PATHCONV=1 docker compose --profile tools run --rm -it kms-ceremony-cli unseal --threshold 3 --shares-dir ./out/shares --socket-path /run/vhsm/vhsm.sock

ca-init:
	MSYS_NO_PATHCONV=1 KMS_CLI__SERVICE_URL=http://kms-service:8080 KMS_CLI__SERVICE_ID=kms-cli docker compose --profile tools run --rm -it kms-ceremony-cli ca-init --socket-path /run/vhsm/vhsm.sock --ca-tag root

ca-load:
	MSYS_NO_PATHCONV=1 KMS_CLI__SERVICE_URL=http://kms-service:8080 KMS_CLI__SERVICE_ID=kms-cli docker compose --profile tools run --rm -it kms-ceremony-cli ca-load --socket-path /run/vhsm/vhsm.sock --ca-tag root

bootstrap:
	MSYS_NO_PATHCONV=1 docker compose --profile tools run --rm -it kms-ceremony-cli import-bootstrap --file ./out/bootstrap-secrets.json.enc --service-url http://kms-service:8080

setup-all: unlock ca-init bootstrap

# --- Development key ceremonies ---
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
