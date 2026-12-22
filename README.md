# netbird-exit-client

A Linux (amd64) build of the [NetBird](https://github.com/netbirdio/netbird) client for short-lived exit servers.
It adds small patches to an unmodified NetBird release. `patches/versions.env` names the release and
`patches/patches.list` lists the patches, each with its reason.

What the patches change:

- **gRPC over WebSocket.** With `NB_GRPC_WEBSOCKET=true`, gRPC to the management and signal servers runs inside the
  server's WebSocket wrapper. Use it for a server behind a proxy that does not pass gRPC.
- **Private name lookups.** The client looks up its own servers over DNS over HTTPS, not through the network's DNS.
  It uses Encrypted Client Hello when a server's name publishes a key.
- **Faster direct connections.** A new ICE agent also gets the remote candidates of the last 5 seconds, so candidates
  that arrive early are not lost ([netbirdio/netbird#8443](https://github.com/netbirdio/netbird/discussions/8443)).

This repository is generated from a private project, which writes `patches/` and `MODULES.txt` at each publish.

## Use

The client is published as a container image: NetBird's own image with the patched client in its place.

```
docker pull ghcr.io/xopher00/netbird-exit-client:<tag>
```

The [package page](https://github.com/Xopher00/netbird-exit-client/pkgs/container/netbird-exit-client) lists the tags.
A tag is the NetBird version and the first 8 characters of the SHA-256 of the compressed client.
The files under Releases are from before the image existed, and no new ones are added.

## Build

`patches/build-client.sh` clones NetBird, applies the patches and builds a static program without cgo. It needs Go 1.26.
Set `GO_ROOT` to the folder of your Go installation, and `NB_SRC` to an existing NetBird clone if you have one.
`patches/Dockerfile` makes the image from the result.

## Licence

See `NOTICE.md`.
