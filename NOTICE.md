# Notices

The client in the image, and in each release, is NetBird's client, built from the NetBird repository and modified by the
patches in `patches/`. The image is NetBird's own image with that client in place of NetBird's.

| Component | Licence | Source |
|---|---|---|
| NetBird client (everything outside `management/`, `signal/`, `relay/` and `combined/`, which the client does not include) | BSD-3-Clause, `LICENSES/netbird-LICENSE` and `LICENSES/netbird-BSD-3-Clause.txt` | https://github.com/netbirdio/netbird |
| wireguard-go, NetBird's fork, unmodified | MIT, `LICENSES/wireguard-go-LICENSE` | https://github.com/netbirdio/wireguard-go |
| Go modules compiled into the client | Each module's own licence | `MODULES.txt` lists them with versions |

Releases up to and including `0.85.0-5aafbe57` also contain traffic padding: Mullvad's DAITA changes to wireguard-go
(MIT, https://github.com/mullvad/wireguard-go) and Maybenot with maybenot-ffi (MIT OR Apache-2.0,
https://github.com/maybenot-io/maybenot). The notice at each of those tags names them.
