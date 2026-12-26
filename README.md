# KMS Platform

## Development

Requirements: Docker Desktop with Compose v2, GNU Make in Git Bash/MSYS, `.env`, `.env.dev`, and the three local PostgreSQL secret files listed in [secrets/README.md](secrets/README.md). Set `ACL__SERVICES__KMS_CLI__SECRET` in `.env`; Compose does not fall back to a hard-coded HMAC secret. Do not put secret values in this file or terminal logs.

```sh
make dev
```

`make dev` starts PostgreSQL and vHSM, waits for the PostgreSQL health check and vHSM socket, applies migrations, and reports the signed-keyring state. It starts `kms-service` only when the keyring is verified and `READY`. It never creates or replaces master keys, Shamir shares, or a keyring. For non-ready states it exits without starting the API and prints the next action.

For a brand-new environment only, create the initial signed keyring interactively, restore it, then explicitly activate the pending version:

```sh
make init-dev
make unlock-dev
make activate-master-key-dev
make bootstrap-keys-dev
make dev
```

`init-dev` creates encrypted share files and `out/shares/keyring.json`; protect and back them up. Never rerun it to repair missing/corrupt files. It refuses to run if any file already exists in `out/shares`. For an existing environment, use its original manifest and shares, then run `make unlock-dev`; use `make dev-up` to start the API when ACL service keys already exist, or `make bootstrap-keys-dev` to explicitly ensure those keys before `make dev`. Normal `kms-service serve` only verifies existing keys and never generates replacements.

After the API is healthy, `make bootstrap-dev` optionally imports `out/bootstrap-secrets.json.enc`; it is separate from ACL key bootstrap. `make dev-status` reports manifest/share/vHSM state without changing it.

## Development commands

| Command                                | Purpose                                                                    |
| -------------------------------------- | -------------------------------------------------------------------------- |
| `make dev`                             | Start PostgreSQL and vHSM, run migrations, report lifecycle state.         |
| `make dev-infra`                       | Start PostgreSQL and vHSM and apply migrations; does not start KMS.        |
| `make dev-status`                      | Read-only signed-manifest, share, and vHSM status.                         |
| `make migrate-dev`                     | Apply pending PostgreSQL migrations.                                       |
| `make migrate`                         | Alias for `make migrate-dev`.                                              |
| `make init-dev`                        | Explicit initial Shamir ceremony; refuses existing shares/manifest.        |
| `make unlock-dev`                      | Restore the existing signed keyring; safe to repeat when already loaded.   |
| `make activate-master-key-dev`         | Explicitly activate a pending master-key version.                          |
| `make bootstrap-keys-dev`              | Explicitly authorize the restored keyring and create any missing ACL keys. |
| `make dev-up`                          | Start KMS after keyring preflight and wait for API health.                 |
| `make bootstrap-dev`                   | Import the optional encrypted bootstrap file through KMS API.              |
| `make ca-init-dev`, `make ca-load-dev` | Initialize/load Root CA through the authorized KMS API.                    |
| `make dev-build`                       | Build development images without starting services.                        |
| `make test`                            | Run Rust workspace tests only; does not run runtime/API tests.             |
| `make test-runtime`                    | Run non-mutating runtime health diagnostics only.                          |
| `make test-runtime-health`             | Alias for the detailed runtime health check.                               |
| `make test-runtime-crypto`             | Explicit HTTP Encrypt/Decrypt round trips; appends audit events.           |
| `make test-runtime-authorization`      | Explicit authenticated HMAC/ACL API tests; appends audit events.           |
| `make test-runtime-invalid-input`      | Explicit authenticated invalid-request API tests.                          |

Runtime Make targets require GNU Make from Git Bash/MSYS, Python 3 and Docker Compose v2. PowerShell users can invoke the matching `.ps1` wrappers under [tests/runtime](tests/runtime). The crypto, authorization and invalid-input targets send real HTTP requests using synthetic test fixtures; they prompt for existing HMAC credentials, append audit events, and never create/rotate keys. Runtime tests work at any log level; DEBUG/TRACE may record the synthetic payload fixtures, so never replace them with application data. Run `make test` for Rust tests only.

## Reset environment

- `make dev-down` stops Compose containers but **preserves database, vHSM, and other project volumes**. The configured shared Docker networks are external and remain in place.
- `make dev-clean` removes Compose-managed volumes as well as containers. This deletes persistent development data. It was not run as part of this change.

The named external socket volumes are not removed by Compose `down -v`. Do not use `dev-clean` to troubleshoot an existing keyring or database.

## Troubleshooting

- **`relation "keys"` / `relation "provisioned_credentials"` does not exist:** run `make migrate-dev` and check its exit status. KMS starts only after this step. Do not reset the volume to hide a migration/role problem.
- **`relation "_sqlx_migrations"` does not exist:** this is normal before the first migration; `kms-migrate` handles an absent history table and creates it. If migration reports a permission error, check the migrator role and the local secret files. `scripts/init-user.sh` creates roles only when PostgreSQL initializes a new data directory; it is not replayed for an existing volume.
- **`A signed keyring manifest is required for unseal`:** inspect `make dev-status`. For a genuinely new environment use `make init-dev`; otherwise restore the original `out/shares/keyring.json` and matching share files. Never generate replacement shares to work around a missing manifest.
- **`INCOMPLETE_KEYRING`:** restore the original threshold shares for every manifest-listed version. Do not regenerate shares or edit/re-sign the manifest.
- **`WAITING_FOR_UNSEAL`:** run `make unlock-dev`. **`ACTIVATION_REQUIRED`:** restore the pending keyring, then run `make activate-master-key-dev`. **`AWAITING_AUTHORIZATION`:** run `make bootstrap-keys-dev` to reconcile activation audit, authorize the restored manifest, and explicitly ensure ACL keys; then run `make dev`. If ACL keys are already present, `make dev-up` can start KMS directly.
- **`vHSM keyring is sealed or has not been authorized`:** follow the reported status; authorization is performed by KMS only after migrations and activation-audit reconciliation. Do not bypass manifest verification.
- **Repeated “keyring not restored” messages:** the wait is bounded. Run `make dev-status` and check that the daemon is running, the signed manifest matches the vHSM, and original shares are present. `make dev-up` also waits for the KMS `/health` endpoint.
- **`make unlock-dev` exits 1:** the manifest may be missing, shares may be incomplete, or a share password/integrity check may have failed. The command does not create or replace shares.
