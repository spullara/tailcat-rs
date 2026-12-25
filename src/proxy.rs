//! Outbound proxies for DERP connections, configured with the usual
//! HTTPS_PROXY, ALL_PROXY and NO_PROXY environment variables.
use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use percent_encoding::percent_decode_str;
use reqwest::Url;
use rustls::pki_types::ServerName;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};

pub(crate) trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> IoStream for T {}

/// Proxy settings, read once per relay connection so that tests can supply
/// their own.
#[derive(Clone, Debug, Default)]
pub(crate) struct ProxySettings {
    pub https: Option<Url>,
    pub all: Option<Url>,
    pub no_proxy: String,
}

impl ProxySettings {
    pub fn from_env() -> Self {
        let get = |upper: &str, lower: &str| {
            [upper, lower]
                .into_iter()
                .filter_map(|name| std::env::var(name).ok())
                .find(|value| !value.is_empty())
                .unwrap_or_default()
        };
        Self {
            https: parse_proxy(&get("HTTPS_PROXY", "https_proxy")),
            all: parse_proxy(&get("ALL_PROXY", "all_proxy")).filter(is_socks),
            no_proxy: get("NO_PROXY", "no_proxy"),
        }
    }

    pub fn for_target(&self, host: &str, port: u16) -> Option<&Url> {
        let url = self.https.as_ref().or(self.all.as_ref())?;
        (!bypasses(&self.no_proxy, host, port)).then_some(url)
    }
}

fn is_socks(url: &Url) -> bool {
    matches!(url.scheme(), "socks5" | "socks5h")
}

fn parse_proxy(value: &str) -> Option<Url> {
    if value.is_empty() {
        return None;
    }
    let url = if value.contains("://") {
        Url::parse(value)
    } else {
        Url::parse(&format!("http://{value}"))
    };
    match url {
        Ok(url)
            if url.has_host() && (matches!(url.scheme(), "http" | "https") || is_socks(&url)) =>
        {
            Some(url)
        }
        _ => {
            tracing::warn!("ignoring an invalid or unsupported proxy URL");
            None
        }
    }
}

fn in_prefix(ip: IpAddr, network: IpAddr, bits: u32) -> bool {
    match (ip, network) {
        (IpAddr::V4(a), IpAddr::V4(b)) if bits <= 32 => {
            (a.to_bits() ^ b.to_bits())
                .checked_shr(32 - bits)
                .unwrap_or(0)
                == 0
        }
        (IpAddr::V6(a), IpAddr::V6(b)) if bits <= 128 => {
            (a.to_bits() ^ b.to_bits())
                .checked_shr(128 - bits)
                .unwrap_or(0)
                == 0
        }
        _ => false,
    }
}

/// NO_PROXY rules as in Go's `httpproxy`: `*`, addresses, networks, and domains
/// that also match their subdomains. Loopback targets never use a proxy.
fn bypasses(no_proxy: &str, host: &str, port: u16) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let ip = host.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
    if host == "localhost" || ip.is_some_and(|ip| ip.is_loopback()) {
        return true;
    }
    no_proxy.split(',').any(|rule| {
        let rule = rule.trim().to_ascii_lowercase();
        if rule.is_empty() {
            return false;
        }
        if rule == "*" {
            return true;
        }
        if let Some((network, bits)) = rule.split_once('/')
            && let (Ok(network), Ok(bits)) = (network.parse(), bits.parse())
        {
            return ip.is_some_and(|ip| in_prefix(ip, network, bits));
        }
        if let Ok(address) = rule.parse::<IpAddr>() {
            return ip == Some(address.to_canonical());
        }
        if let Ok(address) = rule.parse::<SocketAddr>() {
            return ip == Some(address.ip().to_canonical()) && port == address.port();
        }
        let (name, rule_port) = match rule.rsplit_once(':') {
            Some((name, rule_port)) => match rule_port.parse::<u16>() {
                Ok(rule_port) => (name, Some(rule_port)),
                Err(_) => return false,
            },
            None => (rule.as_str(), None),
        };
        if rule_port.is_some_and(|rule_port| rule_port != port) || ip.is_some() {
            return false;
        }
        let name = name.strip_prefix('*').unwrap_or(name);
        match name.strip_prefix('.') {
            Some(domain) => host
                .strip_suffix(domain)
                .is_some_and(|rest| rest.ends_with('.')),
            None => {
                host == name
                    || host
                        .strip_suffix(name)
                        .is_some_and(|rest| rest.ends_with('.'))
            }
        }
    })
}

fn credentials(url: &Url) -> Option<(Vec<u8>, Vec<u8>)> {
    if url.username().is_empty() && url.password().is_none() {
        return None;
    }
    let decode = |s: &str| percent_decode_str(s).collect::<Vec<u8>>();
    Some((
        decode(url.username()),
        decode(url.password().unwrap_or_default()),
    ))
}

/// Open a tunnel to `host:port` through the proxy.
pub(crate) async fn connect(proxy: &Url, host: &str, port: u16) -> Result<Box<dyn IoStream>> {
    let proxy_host = proxy
        .host_str()
        .context("proxy URL has no host")?
        .trim_matches(['[', ']']);
    let default_port = match proxy.scheme() {
        "https" => 443,
        "http" => 80,
        _ => 1080,
    };
    let proxy_port = proxy.port().unwrap_or(default_port);
    let tcp = TcpStream::connect((proxy_host, proxy_port))
        .await
        .with_context(|| format!("connect to proxy {proxy_host}:{proxy_port}"))?;
    tcp.set_nodelay(true)?;
    if is_socks(proxy) {
        let mut stream = tcp;
        socks5_connect(&mut stream, credentials(proxy), host, port).await?;
        return Ok(Box::new(stream));
    }
    let mut stream: Box<dyn IoStream> = if proxy.scheme() == "https" {
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_webpki_verifier(crate::derp::verifier()?)
        .with_no_client_auth();
        let name = ServerName::try_from(proxy_host.to_owned()).context("invalid proxy name")?;
        Box::new(
            tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(name, tcp)
                .await
                .context("proxy TLS handshake")?,
        )
    } else {
        Box::new(tcp)
    };
    http_connect(&mut stream, credentials(proxy), host, port).await?;
    Ok(stream)
}

/// The host comes from an address or a DERP map and is written into the request
/// line, so anything outside the host name and address alphabet is refused.
pub(crate) fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'%'))
}

pub(crate) fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

async fn http_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    credentials: Option<(Vec<u8>, Vec<u8>)>,
    host: &str,
    port: u16,
) -> Result<()> {
    if !valid_host(host) {
        bail!("invalid host name for proxy connection");
    }
    let target = host_port(host, port);
    let authorization = credentials.map_or_else(String::new, |(user, password)| {
        let pair = [user.as_slice(), b":", &password].concat();
        format!("Proxy-Authorization: Basic {}\r\n", STANDARD.encode(pair))
    });
    stream
        .write_all(
            format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{authorization}\r\n")
                .as_bytes(),
        )
        .await?;
    stream.flush().await?;
    let head = read_http_head(stream).await?;
    let status = head.lines().next().unwrap_or_default();
    if status.split_whitespace().nth(1) != Some("200") {
        bail!("proxy refused CONNECT to {target}: {status}");
    }
    Ok(())
}

/// Read an HTTP message head without consuming any byte after it.
pub(crate) async fn read_http_head<R: AsyncRead + Unpin>(stream: &mut R) -> Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 16384 {
            bail!("HTTP headers too large");
        }
        head.push(stream.read_u8().await?);
    }
    String::from_utf8(head).context("invalid HTTP response")
}

async fn socks5_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    credentials: Option<(Vec<u8>, Vec<u8>)>,
    host: &str,
    port: u16,
) -> Result<()> {
    let greeting: &[u8] = if credentials.is_some() {
        &[5, 2, 0, 2]
    } else {
        &[5, 1, 0]
    };
    stream.write_all(greeting).await?;
    let mut choice = [0; 2];
    stream.read_exact(&mut choice).await?;
    match (choice, credentials) {
        ([5, 0], _) => {}
        ([5, 2], Some((user, password))) => {
            let mut request = vec![1];
            for field in [user, password] {
                request.push(u8::try_from(field.len()).context("SOCKS credentials are too long")?);
                request.extend(field);
            }
            stream.write_all(&request).await?;
            let mut reply = [0; 2];
            stream.read_exact(&mut reply).await?;
            if reply[1] != 0 {
                bail!("SOCKS proxy rejected the credentials");
            }
        }
        _ => bail!("SOCKS proxy requires an unsupported authentication method"),
    }
    let mut request = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            request.push(1);
            request.extend(ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            request.push(4);
            request.extend(ip.octets());
        }
        Err(_) => {
            request.push(3);
            request.push(u8::try_from(host.len()).context("host name is too long")?);
            request.extend(host.as_bytes());
        }
    }
    request.extend(port.to_be_bytes());
    stream.write_all(&request).await?;
    stream.flush().await?;
    let mut reply = [0; 4];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 5 || reply[1] != 0 {
        bail!("SOCKS proxy could not connect (code {})", reply[1]);
    }
    let address_len = match reply[3] {
        1 => 4,
        3 => usize::from(stream.read_u8().await?),
        4 => 16,
        _ => bail!("invalid SOCKS reply"),
    };
    stream
        .read_exact(&mut vec![0; address_len + 2])
        .await
        .context("invalid SOCKS reply")?;
    Ok(())
}
