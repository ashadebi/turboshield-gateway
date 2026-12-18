# Build dari root repo: docker build -f dashboard-rs/Dockerfile -t turboshield-dashboard-rs .
FROM rust:1-slim AS build
WORKDIR /build
COPY dashboard-rs/Cargo.toml dashboard-rs/Cargo.lock ./
COPY dashboard-rs/src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends ca-certificates openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/target/release/turboshield-dashboard /usr/local/bin/turboshield-dashboard
COPY dashboard/static /app/static
ENV TS_DATA_DIR=/app/data \
    TS_STATIC_DIR=/app/static \
    TS_AUDIT_LOG=/waf/logs/modsec_audit.log \
    TS_MANAGED_RULE=/waf/rules/aaa-turboshield-managed.conf \
    TS_CUSTOM_RULE=/waf/rules/turboshield-custom.conf \
    TZ=Asia/Jakarta
EXPOSE 8181
HEALTHCHECK --interval=30s --timeout=10s --retries=3 --start-period=10s \
  CMD ["sh", "-c", "exec 3<>/dev/tcp/127.0.0.1/8181 && printf 'GET /api/health HTTP/1.0\\r\\n\\r\\n' >&3 && grep -q healthy <&3"]
CMD ["turboshield-dashboard"]
