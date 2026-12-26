FROM ghcr.io/qdm12/godevcontainer:v0.24.0-alpine
RUN apk add wireguard-tools htop openssl tcpdump iptables nftables
RUN apk add nodejs npm && npm install markdownlint-cli2 --global && apk del npm
USER root
# /var/run/wireguard: where wireguard-go's ipc.UAPIOpen creates the UAPI socket of the
# userspace implementation. Owned by the unprivileged account so `go test ./...` passes
# as uid 1000 (CI runs its tests as root). /run is not a tmpfs in a container, so the
# directory baked here survives to runtime; wg(8) uses the same path.
RUN mkdir -p /gluetun /var/run/wireguard && \
    chown user:user /gluetun /var/run/wireguard
USER user
