# Runtime diagnostics and crypto tests

These scripts target the existing Compose project. They do not start, stop, or restart services, run a key ceremony, create keys, or change the database schema. Python 3 and Docker Compose v2 are required; Bash wrappers support Git Bash/MSYS2 and PowerShell wrappers support Windows PowerShell/PowerShell 7.

## Make targets

| Command                           | Action                                                           |
| --------------------------------- | ---------------------------------------------------------------- |
| `make test`                       | Rust workspace tests only.                                       |
| `make test-runtime`               | Health diagnostics only.                                         |
| `make test-runtime-health`        | Detailed health check.                                           |
| `make test-runtime-crypto`        | Real Encrypt/Decrypt HTTP round trips; appends audit events.     |
| `make test-runtime-authorization` | Real authenticated HMAC/ACL HTTP requests; appends audit events. |
| `make test-runtime-invalid-input` | Real authenticated negative HTTP requests.                       |

GNU Make recipes use Bash and are supported from Git Bash/MSYS. From PowerShell, invoke the corresponding `.ps1` wrapper directly. No target installs Python or Docker. The runner works regardless of `RUST_LOG`; crypto test payloads are fixed synthetic fixtures, never application data. When DEBUG/TRACE HTTP body logging is active, those synthetic plaintext fixtures may appear in KMS logs, but HMAC secrets and service credentials are not part of request bodies or output.

## Health and lifecycle

- Bash: `bash tests/runtime/health.sh`
- PowerShell: `./tests/runtime/health.ps1`

This checks the three named containers, PostgreSQL's Compose healthcheck, whether KMS is bound only to loopback on host port 8081, HTTP `/health` and `/status`, the three relevant Unix socket paths, and the vHSM's read-only `Status` response plus local signed-manifest/share readiness. The output distinguishes each result.

If the loopback binding check fails, compare the live container's published port with the Compose declaration. A container created with the former all-interface `8081:8080` mapping retains that binding until a **planned KMS-only recreate**; editing Compose does not change an existing container. Do not restart vHSM or PostgreSQL to apply this port correction.

The current `/health` handler actually verifies PostgreSQL and optional Redis. Its `kms: "ready"` value is hard-coded; it does not query vHSM or prove crypto readiness. The separate vHSM status check is required. `kms-service` currently has no Docker healthcheck in the development Compose file.

## Crypto API tests

The current debug middleware formats request JSON bodies, including synthetic base64 plaintext sent to Encrypt. Runtime tests intentionally use only canned synthetic fixtures. They do not use or read application plaintext. The middleware logs request signatures/headers, but the HMAC secret itself is only used in memory to calculate a signature and is never sent. Tests do not alter log level or restart services.

- Bash round trips: `bash tests/runtime/crypto/encrypt-decrypt.sh`
- PowerShell round trips: `./tests/runtime/crypto/encrypt-decrypt.ps1`
- Bash ACL/HMAC: `bash tests/runtime/crypto/authorization.sh`
- PowerShell ACL/HMAC: `./tests/runtime/crypto/authorization.ps1`
- Bash invalid input: `bash tests/runtime/crypto/invalid-input.sh`
- PowerShell invalid input: `./tests/runtime/crypto/invalid-input.ps1`

Each mode prompts for the needed service ID(s) and HMAC secret(s); secrets are entered without echo and are never command-line arguments, environment variables, files, or output. The shared Python implementation creates request signatures in memory. Use the existing configured ACL credentials, not synthetic identities. Default IDs are suggestions only. The authorization test requires two distinct configured service secrets and expects the denied identity to have no Encrypt grant for the requested resource.

The round-trip suite sends empty, short, UTF-8/Polish, special-character, JSON, 96 KiB text, 256 KiB payload, and five repeat cases. It prints only case labels and PASS/FAIL, never plaintext or API response bodies. It verifies successful audit rows have the expected actor and target. The invalid-input suite first performs one Encrypt request to obtain a valid ciphertext for the wrong-version check. These calls intentionally append audit events; they do not create or rotate keys.

Authorization checks expect allowed encrypt/decrypt to return 200, ACL denials to return 403, missing/invalid HMAC to return 401, and audit attribution to identify both the allowed caller and the denied caller with their requested target. Invalid-input checks expect current responses: malformed JSON 400, missing fields 422, invalid base64 400, and malformed ciphertext or mismatched key version 422. These expectations were checked against Axum 0.8 JSON rejection statuses and `AppError` response mapping. If implementation behavior changes, update the expected contract only after inspecting the handler/error mapping.

## Secret and log safety

Debug/trace middleware will log the canned test plaintext and ciphertext request bodies; do not substitute real application data into the fixtures. Credentials are input using hidden prompts, kept only in the test process for HMAC signing, and never written to files or printed. Crypto and authorization API tests require live service credentials with the configured ACL grants. No vHSM restart is needed for these tests; restarting vHSM would erase its in-memory keyring and require the existing signed-manifest/share recovery process.

Tests use small, local-only requests and ordinary HTTPS is not used; the runner enforces a loopback-only HTTP URL. Do not expose this development API to an untrusted network. HMAC keys are held only in the Python process memory and overwritten in its bytearray buffers after use; process-memory zeroization is not guaranteed by Python.
