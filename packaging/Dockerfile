FROM rust:1.86-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --bin zw

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates iproute2 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/zw /usr/local/bin/zw
EXPOSE 51877/udp 51878/tcp
ENTRYPOINT ["/usr/local/bin/zw"]
CMD ["relay", "--listen", "0.0.0.0:51878"]
