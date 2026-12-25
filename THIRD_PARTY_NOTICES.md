# Third-party notices

## Tailcat provenance

`tailcat-rs` is an independent Rust implementation of
[Tailcat](https://github.com/tailscale/tailcat). Its protocol behavior,
documentation, artwork, and browser UI derive from that project. The standalone
Rust source was extracted from the port in
[spullara/tailcat at `689b74e2405c18fbdf4b21a0610d8c1abae8f334`](https://github.com/spullara/tailcat/tree/689b74e2405c18fbdf4b21a0610d8c1abae8f334).

The original BSD-3-Clause license and copyright are preserved in
[LICENSE](LICENSE):

Copyright (c) 2020 Tailscale Inc & contributors.

This port's repository name and independent maintenance do not change the
attribution or redistribution requirements. The upstream project does not
endorse or maintain this port.

## Rust dependencies and browser adaptation

Native open-source dependencies are recorded in [Cargo.lock](Cargo.lock).
The full source checkout additionally records browser dependencies in
[wasm/Cargo.lock](https://github.com/spullara/tailcat-rs/blob/main/wasm/Cargo.lock),
which is outside the published Cargo package. Their individual licenses and
notices continue to apply; lockfiles are an inventory, not replacement license
texts.

The WireGuard engine in [src/wireguard](src/wireguard/) is derived from
[BoringTun 0.7.1](https://crates.io/crates/boringtun/0.7.1), provided by
Cloudflare, Inc. under BSD-3-Clause. Native and browser builds share it, and the
published Cargo package includes it. Its [README](src/wireguard/README.md) lists
the changes.

Copyright (c) 2019 Cloudflare, Inc. All rights reserved.

The [BoringTun license](src/wireguard/LICENSE) must accompany
redistributed browser artifacts and binaries using BoringTun. Platform release
archives include that license, the project license, and these notices. Other dependencies retain their applicable terms.
