//! The access log of `serve --log`: one line for each client admitted or
//! refused, and for each connection it opens. It is separate from `--verbose`.
use crate::runtime::{AllowClient, CONNECTION_INFO, ConnectionInfo, TcpHandler, UdpHandler};
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Refused clients are strangers who can invent keys, so remember only this
/// many. Refusals of further keys are not logged.
const MAX_LOGGED_REFUSALS: usize = 1024;

fn log(line: &str) {
    eprintln!(
        "{} {line}",
        chrono::Local::now().format("%Y/%m/%d %H:%M:%S")
    );
}

fn node_key(key: &[u8; 32]) -> String {
    format!("nodekey:{}", hex::encode(key))
}

/// Log the decisions of `allow`; `None` admits everyone.
pub fn wrap_allow(allow: Option<AllowClient>) -> AllowClient {
    let refused = Arc::new(Mutex::new(HashSet::new()));
    Arc::new(move |key| {
        let allow = allow.clone();
        let refused = refused.clone();
        Box::pin(async move {
            let allowed = match allow {
                Some(allow) => allow(key).await,
                None => true,
            };
            if allowed {
                log(&format!("[peer] allowed key={}", node_key(&key)));
                return true;
            }
            // A refused client retries every second, so log it only once.
            let mut refused = refused.lock().unwrap_or_else(|e| e.into_inner());
            if refused.len() < MAX_LOGGED_REFUSALS && refused.insert(key) {
                log(&format!(
                    "[peer] refused key={} reason=not-in-allow",
                    node_key(&key)
                ));
            }
            false
        })
    })
}

/// Log connections to `destination`. Without a handler the server is about to
/// refuse the connection, and knows only the port.
pub fn wrap_tcp(destination: &str, handler: Option<TcpHandler>) -> Option<TcpHandler> {
    let destination = format!("proto=tcp {destination}");
    let Some(handler) = handler else {
        log(&format!("[conn] refused {destination}"));
        return None;
    };
    Some(Arc::new(move |stream| {
        let open = OpenConnection::new(&destination);
        let served = handler(stream);
        Box::pin(async move {
            let _open = open;
            served.await;
        })
    }))
}

/// Dropped UDP packets are not logged: each one could ask for a handler again.
pub fn wrap_udp(destination: &str, handler: Option<UdpHandler>) -> Option<UdpHandler> {
    let handler = handler?;
    let destination = format!("proto=udp {destination}");
    Some(Arc::new(move |stream| {
        let open = OpenConnection::new(&destination);
        let served = handler(stream);
        Box::pin(async move {
            let _open = open;
            served.await;
        })
    }))
}

struct OpenConnection {
    description: String,
    since: Instant,
}
impl OpenConnection {
    fn new(destination: &str) -> Self {
        let info = CONNECTION_INFO.try_with(Clone::clone).ok();
        let peer = info
            .as_ref()
            .filter(|info| info.peer_key != [0; 32])
            .map_or_else(|| "unknown".into(), |info| node_key(&info.peer_key));
        let description = format!("peer={peer} {destination}");
        log(&format!(
            "[conn] open {description} via={}",
            info.map_or_else(|| "unknown".into(), path)
        ));
        Self {
            description,
            since: Instant::now(),
        }
    }
}
impl Drop for OpenConnection {
    fn drop(&mut self) {
        log(&format!(
            "[conn] close {} duration={}",
            self.description,
            format_duration(self.since.elapsed())
        ));
    }
}

fn path(info: ConnectionInfo) -> String {
    match info.direct_endpoint {
        Some(endpoint) => format!("direct:{endpoint}"),
        None => format!("derp:{}", info.derp_region_code),
    }
}

/// Milliseconds in the style of Go's `time.Duration`: `120ms`, `8.104s`, `1h2m3s`.
fn format_duration(duration: Duration) -> String {
    let millis = (duration.as_secs_f64() * 1000.0).round() as u64;
    if millis == 0 {
        return "0s".into();
    }
    if millis < 1000 {
        return format!("{millis}ms");
    }
    let (hours, minutes) = (millis / 3_600_000, millis / 60_000 % 60);
    let mut out = String::new();
    if hours > 0 {
        out += &format!("{hours}h");
    }
    if hours > 0 || minutes > 0 {
        out += &format!("{minutes}m");
    }
    out + &format!("{}s", (millis % 60_000) as f64 / 1000.0)
}
