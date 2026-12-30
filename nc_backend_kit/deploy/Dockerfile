FROM rust:1.88-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --bin nc && \
    ./target/release/nc build packages/nc_backend_kit/src/main.nc -o /out/nc-api

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --home /nonexistent nc
COPY --from=builder /out/nc-api /usr/local/bin/nc-api
USER nc
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=2s --retries=3 CMD ["/bin/sh", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n' >&3 && grep -q '200 OK' <&3"]
ENTRYPOINT ["/usr/local/bin/nc-api", "--serve"]
