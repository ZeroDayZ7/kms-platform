```sh
#!/bin/sh
set -eu

MIGRATOR_USER="${POSTGRES_MIGRATOR_USER:-kms_migrator_user}"
MIGRATOR_PASSWORD="$(cat /run/secrets/kms_migrator_db_pass)"

APP_USER="${POSTGRES_APP_USER:-kms_app_user}"
APP_PASSWORD="$(cat /run/secrets/kms_app_db_pass)"

TARGET_DB="${POSTGRES_DB:-kms_db}"

# Podstawowa walidacja konfiguracji.
: "${POSTGRES_USER:?POSTGRES_USER is required}"

[ -n "$MIGRATOR_PASSWORD" ] || {
    echo "ERROR: Migrator password is empty" >&2
    exit 1
}

[ -n "$APP_PASSWORD" ] || {
    echo "ERROR: App password is empty" >&2
    exit 1
}

[ "$MIGRATOR_USER" != "$APP_USER" ] || {
    echo "ERROR: Migrator and app users must be different" >&2
    exit 1
}

[ "$MIGRATOR_USER" != "$POSTGRES_USER" ] || {
    echo "ERROR: Migrator user cannot be the root user" >&2
    exit 1
}

[ "$APP_USER" != "$POSTGRES_USER" ] || {
    echo "ERROR: App user cannot be the root user" >&2
    exit 1
}

export MIGRATOR_USER MIGRATOR_PASSWORD APP_USER APP_PASSWORD

psql -v ON_ERROR_STOP=1 \
    --username "$POSTGRES_USER" \
    --dbname "$TARGET_DB" <<'EOSQL'

-- Pobranie wartości ze środowiska do zmiennych klienta psql.
\getenv migrator_user MIGRATOR_USER
\getenv migrator_password MIGRATOR_PASSWORD
\getenv app_user APP_USER
\getenv app_password APP_PASSWORD

-- Tworzenie migratora.
SELECT format(
    'CREATE ROLE %I LOGIN
     NOSUPERUSER NOCREATEDB NOCREATEROLE
     NOREPLICATION NOBYPASSRLS PASSWORD %L',
    :'migrator_user',
    :'migrator_password'
)
WHERE NOT EXISTS (
    SELECT FROM pg_catalog.pg_roles
    WHERE rolname = :'migrator_user'
)
\gexec

-- Tworzenie użytkownika aplikacji.
SELECT format(
    'CREATE ROLE %I LOGIN
     NOSUPERUSER NOCREATEDB NOCREATEROLE
     NOREPLICATION NOBYPASSRLS PASSWORD %L',
    :'app_user',
    :'app_password'
)
WHERE NOT EXISTS (
    SELECT FROM pg_catalog.pg_roles
    WHERE rolname = :'app_user'
)
\gexec

-- Aktualizacja haseł również przy ponownym uruchomieniu skryptu.
SELECT format(
    'ALTER ROLE %I LOGIN PASSWORD %L',
    :'migrator_user',
    :'migrator_password'
)
\gexec

SELECT format(
    'ALTER ROLE %I LOGIN PASSWORD %L',
    :'app_user',
    :'app_password'
)
\gexec

-- Uprawnienia migratora.
SELECT format(
    'GRANT ALL PRIVILEGES ON DATABASE %I TO %I',
    current_database(),
    :'migrator_user'
)
\gexec

SELECT format(
    'ALTER SCHEMA public OWNER TO %I',
    :'migrator_user'
)
\gexec

-- Uprawnienia aplikacji.
SELECT format(
    'GRANT CONNECT ON DATABASE %I TO %I',
    current_database(),
    :'app_user'
)
\gexec

SELECT format(
    'GRANT USAGE ON SCHEMA public TO %I',
    :'app_user'
)
\gexec

-- Dostęp do istniejących tabel i sekwencji.
SELECT format(
    'GRANT SELECT, INSERT, UPDATE, DELETE
     ON ALL TABLES IN SCHEMA public TO %I',
    :'app_user'
)
\gexec

SELECT format(
    'GRANT USAGE, SELECT
     ON ALL SEQUENCES IN SCHEMA public TO %I',
    :'app_user'
)
\gexec

-- Domyślne uprawnienia dla nowych tabel.
SELECT format(
    'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public
     GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO %I',
    :'migrator_user',
    :'app_user'
)
\gexec

-- Domyślne uprawnienia dla nowych sekwencji.
SELECT format(
    'ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public
     GRANT USAGE, SELECT ON SEQUENCES TO %I',
    :'migrator_user',
    :'app_user'
)
\gexec

EOSQL
```