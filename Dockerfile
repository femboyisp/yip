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
    echo mdns=on >/tmp/mdns.conf && \
    target/release/yipd /tmp/mdns.conf 2>&1 | grep -q 'the mDNS reflector is not ready' && \
    cp target/release/yipd /usr/local/bin/yipd && \
    cp target/release/yip-ca /usr/local/bin/yip-ca && \
    cp target/release/yip-rendezvous /usr/local/bin/yip-rendezvous && \
    cp target/release/yip-ctrl /usr/local/bin/yip-ctrl

# Stage 2: yipd
FROM alpine:latest AS yipd

RUN apk add --no-cache ca-certificates libstdc++

COPY --from=builder /usr/local/bin/yipd /usr/local/bin/yipd
COPY --from=builder /usr/local/bin/yip-ca /usr/local/bin/yip-ca

# yipd runs as the control client when called as yipctl:
#   docker exec <container> yipctl status
RUN mkdir -p /etc/yip /run/yipd && ln -s yipd /usr/local/bin/yipctl

VOLUME ["/etc/yip", "/run/yipd"]

ENTRYPOINT ["/usr/local/bin/yipd"]
CMD ["/etc/yip/yipd.conf", "--control-default", "/run/yipd/yip.sock"]

# Stage 3: yip-ctrl (self-hosted coordination service). Build it with
# --target yip-ctrl; a plain build still yields the yip-rendezvous stage below.
#
# yip-ctrl speaks plain HTTP and has no TLS of its own; its admin API is
# authenticated by the admin token only. It listens on 0.0.0.0:8080 inside the
# container so the port can be published, but publish it ONLY to a
# TLS-terminating reverse proxy (Caddy, Nginx, Traefik) or a private network,
# e.g. -p 127.0.0.1:8080:8080, never on a public address.
#
# It runs as uid/gid 10001 (yip-ctrl), which owns /var/lib/yip-ctrl (database
# and signing keys; a bind mount there must be owned by 10001, mode 0700). Mount
# the admin token (16 characters or more) as a read-only secret at
# /run/secrets/yip-ctrl-admin-token: a token file of its own, owned by 10001
# and mode 0400 (docs/01-getting-started.md has the commands), e.g. with
# Compose secrets or -v /path/to/token:/run/secrets/yip-ctrl-admin-token:ro.
# Admin commands run as the same user: docker exec <container> yip-ctrl mesh
# create --db /var/lib/yip-ctrl/ctrl.db ...
FROM alpine:latest AS yip-ctrl

RUN apk add --no-cache ca-certificates libstdc++

COPY --from=builder /usr/local/bin/yip-ctrl /usr/local/bin/yip-ctrl

RUN addgroup -S -g 10001 yip-ctrl && \
    adduser -S -D -H -u 10001 -G yip-ctrl -h /var/lib/yip-ctrl -s /sbin/nologin yip-ctrl && \
    install -d -m 0700 -o yip-ctrl -g yip-ctrl /var/lib/yip-ctrl

USER 10001:10001

VOLUME ["/var/lib/yip-ctrl"]

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/yip-ctrl"]
CMD ["serve", "--listen", "0.0.0.0:8080", "--db", "/var/lib/yip-ctrl/ctrl.db", "--admin-token-file", "/run/secrets/yip-ctrl-admin-token"]

# Stage 4: yip-rendezvous. Runs as uid/gid 10002 (no need for root), so it
# listens on a high port in the container and the host maps 443 to it, e.g.
# -p 443:8443/udp ... --listen-udp 0.0.0.0:8443. Files it reads (roots, TLS
# keys) must be readable by 10002.
FROM alpine:latest AS yip-rendezvous

RUN apk add --no-cache ca-certificates libstdc++

COPY --from=builder /usr/local/bin/yip-rendezvous /usr/local/bin/yip-rendezvous
COPY --from=builder /usr/local/bin/yip-ca /usr/local/bin/yip-ca

RUN addgroup -S -g 10002 yip-rendezvous && \
    adduser -S -D -H -u 10002 -G yip-rendezvous -h /nonexistent -s /sbin/nologin yip-rendezvous

USER 10002:10002

ENTRYPOINT ["/usr/local/bin/yip-rendezvous"]
