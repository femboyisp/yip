# Multi-stage production Dockerfile for yip suite

# Stage 1: Builder
FROM rust:alpine AS builder

# Install build essentials required for compiling C/C++ dependencies and BoringSSL
RUN apk add --no-cache musl-dev gcc g++ make linux-headers git cmake perl clang-dev

ENV LIBCLANG_PATH=/usr/lib
# Note on crt-static: On Alpine Linux, bindgen links dynamically against libclang.so,
# and BoringSSL compiles C++ components. We compile with -crt-static and package
# into a minimal (~20MB) Alpine runtime layer with ca-certificates and libstdc++.
ENV RUSTFLAGS="-C target-feature=-crt-static"

WORKDIR /usr/src/yip

# Copy workspace manifests and source code
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY bin ./bin

# Build release binaries and place them into /usr/local/bin
RUN cargo build --release --bin yipd --bin yip-ca --bin yip-rendezvous --bin yip-ctrl && \
    cp target/release/yipd /usr/local/bin/yipd && \
    cp target/release/yip-ca /usr/local/bin/yip-ca && \
    cp target/release/yip-rendezvous /usr/local/bin/yip-rendezvous && \
    cp target/release/yip-ctrl /usr/local/bin/yip-ctrl

# Stage 2: yipd
FROM alpine:latest AS yipd

RUN apk add --no-cache ca-certificates libstdc++

COPY --from=builder /usr/local/bin/yipd /usr/local/bin/yipd
COPY --from=builder /usr/local/bin/yip-ca /usr/local/bin/yip-ca

RUN mkdir -p /etc/yip /run/yipd

VOLUME ["/etc/yip", "/run/yipd"]

ENTRYPOINT ["/usr/local/bin/yipd"]
CMD ["/etc/yip/yipd.conf"]

# Stage 3: yip-ctrl (self-hosted coordination service). Build it with
# --target yip-ctrl; a plain build still yields the yip-rendezvous stage below.
FROM alpine:latest AS yip-ctrl

RUN apk add --no-cache ca-certificates libstdc++

COPY --from=builder /usr/local/bin/yip-ctrl /usr/local/bin/yip-ctrl

RUN mkdir -p /var/lib/yip-ctrl /etc/yip-ctrl && chmod 0700 /var/lib/yip-ctrl /etc/yip-ctrl

VOLUME ["/var/lib/yip-ctrl"]

ENTRYPOINT ["/usr/local/bin/yip-ctrl"]
CMD ["serve", "--listen", "0.0.0.0:8080", "--db", "/var/lib/yip-ctrl/ctrl.db", "--admin-token-file", "/etc/yip-ctrl/admin-token"]

# Stage 4: yip-rendezvous
FROM alpine:latest AS yip-rendezvous

RUN apk add --no-cache ca-certificates libstdc++

COPY --from=builder /usr/local/bin/yip-rendezvous /usr/local/bin/yip-rendezvous
COPY --from=builder /usr/local/bin/yip-ca /usr/local/bin/yip-ca

ENTRYPOINT ["/usr/local/bin/yip-rendezvous"]
