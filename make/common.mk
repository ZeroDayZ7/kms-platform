# Shared environment and command configuration for all Make modules.
export LANG = pl_PL.UTF-8

DEV_COMPOSE = MSYS_NO_PATHCONV=1 docker compose -f docker-compose.yml -f docker-compose.dev.yml
DEV_CLI = $(DEV_COMPOSE) --profile tools run --rm --no-deps kms-ceremony-cli cargo run -p kms-ceremony-cli --
DEV_CLI_TTY = $(DEV_COMPOSE) --profile tools run --rm --no-deps -it kms-ceremony-cli cargo run -p kms-ceremony-cli --
MIGRATE_ARGS ?= run

DB_CONTAINER ?= db_kms
DB_USER ?= kms_root_user
DB_NAME ?= kms_db
