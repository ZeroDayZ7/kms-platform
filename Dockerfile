# STAGE 1: Chef Base
FROM lukemathwalker/cargo-chef:latest-rust-1-slim-bookworm AS chef
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# STAGE 2: Planner
FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# STAGE 3: Builder
FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json
COPY . .
RUN cargo build --release -p kms-ceremony-cli -p kms-service -p kms-migrate -p vhsm-daemon

# STAGE 4: Base Runtime
FROM debian:bookworm-slim AS runtime-base
RUN groupadd -g 10001 kmsgroup && \
    groupadd -g 10002 operatorgroup && \
    groupadd -g 10003 vhsmgroup && \
    groupadd -g 10005 vhsmclients && \
    useradd -u 10001 -g kmsgroup -G vhsmclients -s /sbin/nologin -M kmsuser && \
    useradd -u 10002 -g operatorgroup -G vhsmclients -s /sbin/nologin -M kmsoperator && \
    useradd -u 10003 -g vhsmgroup -G vhsmclients -s /sbin/nologin -M vhsmuser
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    tzdata \
    libssl3 \
    curl \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app

# ------------------------------------------------------------------------------
# TARGET 1: vhsm-daemon
# ------------------------------------------------------------------------------
FROM runtime-base AS vhsm-daemon
COPY --from=builder /app/target/release/vhsm-daemon /app/vhsm-daemon
COPY --from=builder /app/target/release/hsm_probe /app/hsm_probe
RUN mkdir -p /run/vhsm && \
    chown -R vhsmuser:vhsmgroup /run/vhsm && \
    chmod 711 /run/vhsm
RUN chown -R vhsmuser:vhsmgroup /app
USER vhsmuser:vhsmclients
ENV RUST_LOG=info APP_ENVIRONMENT=production VHSM_SOCKET_GID=10005 VHSM_KMS_CLIENT_UID=10001 VHSM_KMS_CLIENT_GID=10001 VHSM_OPERATOR_CLIENT_UID=10002 VHSM_OPERATOR_CLIENT_GID=10002
ENTRYPOINT ["/app/vhsm-daemon"]

# ------------------------------------------------------------------------------
# TARGET 2: kms-service
# ------------------------------------------------------------------------------
FROM runtime-base AS kms-service
COPY --from=builder /app/target/release/kms-service /app/kms-service
RUN mkdir -p /app/config /app/ceremony && \
    chown -R kmsuser:kmsgroup /app
USER kmsuser:kmsgroup
ENV RUST_LOG=info APP_ENVIRONMENT=production VHSM_SERVER_UID=10003 VHSM_SERVER_GID=10005 KMS_SPIRE_ALLOWED_UIDS=10006
EXPOSE 8080
ENTRYPOINT ["/app/kms-service"]

# ------------------------------------------------------------------------------
# TARGET 3: kms-ceremony-cli
# ------------------------------------------------------------------------------
FROM runtime-base AS kms-ceremony-cli
COPY --from=builder /app/target/release/kms-ceremony-cli /app/kms-ceremony-cli
RUN mkdir -p /app/ceremony && \
    chown -R kmsoperator:operatorgroup /app
USER kmsoperator:operatorgroup
ENV RUST_LOG=info VHSM_SERVER_UID=10003 VHSM_SERVER_GID=10005
ENTRYPOINT ["/app/kms-ceremony-cli"]

# ------------------------------------------------------------------------------
# TARGET 4: kms-migrate
# ------------------------------------------------------------------------------
FROM runtime-base AS kms-migrate
COPY --from=builder /app/target/release/kms-migrate /app/kms-migrate
COPY --from=builder /app/crates/kms-migrate/migrations /app/migrations
RUN chown -R kmsuser:kmsgroup /app
USER kmsuser:kmsgroup
ENV RUST_LOG=info
ENTRYPOINT ["/app/kms-migrate"]