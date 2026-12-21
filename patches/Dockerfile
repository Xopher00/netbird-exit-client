# The exit server's image with the own server: NetBird's client image with Hopper's patched client in place of its own,
# at the path its entrypoint runs (NETBIRD_BIN). scripts/publish.sh builds it; the context holds the client as `netbird`.
ARG NB_VERSION
FROM netbirdio/netbird:${NB_VERSION}
LABEL org.opencontainers.image.source=https://github.com/Xopher00/netbird-exit-client
COPY --chmod=755 netbird /usr/local/bin/netbird
