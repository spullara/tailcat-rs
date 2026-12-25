//! Control-plane-free TCP streams using tailcat's address and discovery protocol,
//! DERP relays, WireGuard encryption, and a userspace TCP stack.
pub mod cli;
pub mod derp;
pub mod perf;
pub mod protocol;
mod proxy;
pub mod runtime;
pub mod services;
mod tcp_recovery;
pub mod webdemo;
#[allow(clippy::all, dead_code, deprecated, mismatched_lifetime_syntaxes)]
mod wireguard;

pub use protocol::{ConnInfo, PrivateKey, Region, parse_addr};
pub use runtime::{
    AcceptedConnection, AllowClient, Client, ConnectionInfo, DatagramStream, KeySet, Listener,
    PeerStatus, PingResult, RuntimeStatus, Server, ServerConfig, TcpHandler, UdpHandler,
};
