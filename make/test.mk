.PHONY: test test-rust test-runtime test-runtime-health test-runtime-crypto test-runtime-authorization test-runtime-invalid-input

# --- Tests ---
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
