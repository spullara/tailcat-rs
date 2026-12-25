This directory contains the WireGuard protocol engine of
[BoringTun 0.7.1](https://crates.io/crates/boringtun/0.7.1) (`noise` and
`sleepyinstant`), under its original BSD-3-Clause [license](LICENSE). The native
crate and the browser crate both compile it.

Local changes:

- An optional ML-KEM-768 hybrid handshake (`Noise_IKhfs+psk2`), compatible with
  `github.com/tailscale/wireguard-go`.
- `web-time` clocks on wasm32.
- A counter of authenticated packets, which the server uses to find idle clients.
- Unused entry points and tests that need extra crates are removed.
