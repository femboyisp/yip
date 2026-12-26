# Release images: ghcr.io/femboyisp/{yipd,yip-rendezvous,yip-ctrl}.
#
# Built by the release workflow with docker buildx for linux/amd64 and
# linux/arm64 from the static musl binaries the release ships, so nothing is
# compiled here (and arm64 needs no emulated Rust build). The build context
# holds bin/<arch>/ (amd64, arm64) with yipd, yip-ca, yip-rendezvous and
# yip-ctrl, extracted from the release tarballs; build one image with
# --target yipd, yip-rendezvous or yip-ctrl. The repository's top-level
# Dockerfile builds the same images from source.

# By digest; bump deliberately (docker buildx imagetools inspect alpine:3).
FROM alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS base
ARG TARGETARCH
RUN apk add --no-cache ca-certificates

# yipd: runs as root, since it creates and configures its TUN device; it
# needs NET_ADMIN and /dev/net/tun at run time, e.g.
#   docker run --cap-add NET_ADMIN --device /dev/net/tun \
#     -v /etc/yip:/etc/yip ghcr.io/femboyisp/yipd
# Its control socket is /run/yipd/yip.sock (root only in the image):
#   docker exec <container> yipctl status
# A CMD of your own replaces the --control-default below; add it back.
FROM base AS yipd
ARG TARGETARCH
COPY --chmod=0755 bin/${TARGETARCH}/yipd bin/${TARGETARCH}/yip-ca /usr/local/bin/
RUN mkdir -p /etc/yip /run/yipd && ln -s yipd /usr/local/bin/yipctl
VOLUME ["/etc/yip", "/run/yipd"]
ENTRYPOINT ["/usr/local/bin/yipd"]
CMD ["/etc/yip/yipd.conf", "--control-default", "/run/yipd/yip.sock"]

# yip-rendezvous: runs as uid/gid 10002, so it listens on a high port in the
# container (8443) and the host maps 443 to it. Give it the registration
# mode as arguments; files it reads (roots, TLS keys) must be readable by
# 10002, e.g.
#   docker run -p 443:8443/udp -v /etc/yip:/etc/yip:ro \
#     ghcr.io/femboyisp/yip-rendezvous \
#     --listen-udp 0.0.0.0:8443 --roots /etc/yip/roots.pem --network-id <hex32>
FROM base AS yip-rendezvous
ARG TARGETARCH
COPY --chmod=0755 bin/${TARGETARCH}/yip-rendezvous bin/${TARGETARCH}/yip-ca /usr/local/bin/
RUN addgroup -S -g 10002 yip-rendezvous && \
    adduser -S -D -H -u 10002 -G yip-rendezvous -h /nonexistent -s /sbin/nologin yip-rendezvous
USER 10002:10002
ENTRYPOINT ["/usr/local/bin/yip-rendezvous"]

# yip-ctrl: as the top-level Dockerfile's yip-ctrl stage. Plain HTTP with no
# TLS of its own: publish it only to a TLS-terminating proxy or a private
# network (-p 127.0.0.1:8080:8080). Runs as uid/gid 10001, which owns
# /var/lib/yip-ctrl; the admin token (16 characters or more) is read from the
# secret /run/secrets/yip-ctrl-admin-token: a token file of its own owned by
# 10001, mode 0400 (not the package's /etc/yip-ctrl/admin-token, which
# 10001 cannot read). docs/01-getting-started.md has the commands, and the
# release workflow runs them as written.
FROM base AS yip-ctrl
ARG TARGETARCH
COPY --chmod=0755 bin/${TARGETARCH}/yip-ctrl /usr/local/bin/
RUN addgroup -S -g 10001 yip-ctrl && \
    adduser -S -D -H -u 10001 -G yip-ctrl -h /var/lib/yip-ctrl -s /sbin/nologin yip-ctrl && \
    install -d -m 0700 -o yip-ctrl -g yip-ctrl /var/lib/yip-ctrl
USER 10001:10001
VOLUME ["/var/lib/yip-ctrl"]
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/yip-ctrl"]
CMD ["serve", "--listen", "0.0.0.0:8080", "--db", "/var/lib/yip-ctrl/ctrl.db", "--admin-token-file", "/run/secrets/yip-ctrl-admin-token"]
