# Changelog

## 0.2.1

### Before you upgrade

- From 0.2.0: no changes are necessary.
- From 0.1.0: upgrade clients first, or start the server with
  `serve --psk=false`. See the notes for 0.2.0.

### Fixed

- Machines behind different routers can now connect directly. Before, they could
  stay on the relay, because Tailscale's relays ignored incomplete requests for
  the public address (STUN).
- This also works with STUN servers that have an IPv6 socket, such as Headscale's
  embedded DERP server.
- New servers choose the nearest relay region. Before, they chose a random one.

## 0.2.0

### Before you upgrade

- **Upgrade clients first.** New servers put a pre-shared key in their address.
  A 0.1.0 client cannot connect to such an address: the dial times out. Until
  all clients are on 0.2.0, start the server with `serve --psk=false`. A 0.2.0
  client connects to a 0.1.0 server without changes.
- **Library API:** `ServerConfig::allowed_clients` and
  `Server::add_allowed_client` are replaced by the `ServerConfig::allow_client`
  callback. `ServerConfig` has new fields, so use `..Default::default()`.
- **Memory:** transfers use larger buffers. One busy stream uses about 45 to
  65 MB, compared with about 20 MB before. Many busy streams on a machine with
  many cores can use several hundred MB.

### Fixed

- TCP streams over a direct UDP path no longer stall for up to a minute.
- Packet loss no longer causes waits of one second or more. A new loss recovery
  and congestion control layer works in the native and browser builds.
- Packets that arrive out of order no longer make a direct stream slow.
- A connection no longer hangs when the last segment is only partly accepted.
- `serve perf` no longer stays busy after a client disappears.
- A flood of junk UDP packets no longer blocks other tasks. Open streams survive
  it, but can pause for some seconds while it lasts.

### Faster

- Encryption uses several threads, and Linux sends and receives UDP packets in
  batches. One stream between two processes on a 64-core Linux test machine
  went from 0.8 to 8 Gbit/s. Other platforms were not measured.

### Added

- Compatibility with [tailscale/tailcat at `99a1576`](https://github.com/tailscale/tailcat/tree/99a157626aa205966c71d416d581069b551a178e).
- `perf` measures TCP and UDP throughput and latency.
- UDP services, Unix socket targets, and SSH loopback forwarding.
- Pre-shared keys by default, and an experimental post-quantum handshake with
  `serve --hybrid`.
- Relay connections through proxies, with a WebSocket fallback.
- `--qr`, `--log`, and `-i` for `ssh` and `cp`.

## 0.1.0

First release.
