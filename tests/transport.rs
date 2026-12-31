//! End-to-end transport regressions, using only the public API and the CLI.
//!
//! The ignored tests need an optimized build and a quiet machine:
//! `cargo test --release --test transport -- --include-ignored --test-threads=1 --nocapture`
//! Set `TS_DEBUG_ALWAYS_USE_DERP=1` to run the stream test through the relay.
use std::{
    net::SocketAddr,
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};
use tailcat::{
    Client, Region, Server, ServerConfig, TcpHandler,
    protocol::{DISCO_MAGIC, DerpMap, Node, pick_best_region},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream},
    net::UdpSocket,
    process::Command,
    sync::mpsc,
    time::{sleep, timeout},
};

const EXCHANGE_LIMIT: Duration = Duration::from_secs(5);
const FLOOD_TIME: Duration = Duration::from_secs(4);
// The kernel drops many packets in a flood, so an echo can wait until after its end.
const FLOOD_ECHO_LIMIT: Duration = Duration::from_secs(20);
const FLOOD_TIMER_LIMIT: Duration = Duration::from_millis(500);
const MIN_GBITS: f64 = 1.0;

async fn wait_for_direct_path(client: &Client) -> SocketAddr {
    timeout(Duration::from_secs(20), async {
        loop {
            let status = client.status().await.unwrap();
            if let Some(endpoint) = status.peers.first().and_then(|p| p.direct_endpoint) {
                return endpoint;
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("no direct path")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_streams_do_not_stall() {
    let relayed = std::env::var_os("TS_DEBUG_ALWAYS_USE_DERP").is_some();
    let (region, _relay) = tailcat::derp::start_local_relay().await.unwrap();
    let (accepted, mut accepts) = mpsc::channel(1);
    let handler: TcpHandler = Arc::new(move |stream| {
        let accepted = accepted.clone();
        Box::pin(async move { accepted.send(stream).await.unwrap() })
    });
    let server = Server::start(ServerConfig {
        region: Some(region),
        on_tcp: Some(Arc::new(move |_| Some(handler.clone()))),
        ..Default::default()
    })
    .await
    .unwrap();

    let mut worst = Duration::ZERO;
    for round in 0..3 {
        let mut exchanges = Vec::new();
        for caller in 0..3u8 {
            let client = Client::connect(&server.tailcat_addr(), None, None)
                .await
                .unwrap();
            let stream = client.dial_tcp_port(1).await.unwrap();
            let host = accepts.recv().await.unwrap();
            if relayed {
                let status = client.status().await.unwrap();
                assert!(status.peers[0].direct_endpoint.is_none());
            } else {
                wait_for_direct_path(&client).await;
            }
            exchanges.push(tokio::spawn(async move {
                let start = Instant::now();
                let done = timeout(EXCHANGE_LIMIT, exchange(stream, host, caller)).await;
                assert!(
                    done.is_ok(),
                    "round {round} caller {caller} stalled: {:?}",
                    client.status().await
                );
                start.elapsed()
            }));
        }
        for exchange in exchanges {
            worst = worst.max(exchange.await.unwrap());
        }
    }
    println!("RESULT streams relayed={relayed} worst_exchange={worst:?}");
    server.close().await;
}

async fn exchange(client: DuplexStream, host: DuplexStream, caller: u8) {
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut host_read, mut host_write) = tokio::io::split(host);
    let upload = async {
        for i in 0..32u8 {
            client_write.write_all(&[i ^ caller; 16384]).await.unwrap();
        }
    };
    let receive_upload = async {
        let mut chunk = vec![0; 16384];
        for i in 0..32u8 {
            host_read.read_exact(&mut chunk).await.unwrap();
            assert!(chunk.iter().all(|b| *b == i ^ caller));
        }
    };
    let download = async {
        for i in 0..64u8 {
            host_write.write_all(&[i ^ caller; 16384]).await.unwrap();
        }
    };
    let receive_download = async {
        let mut chunk = vec![0; 16384];
        for i in 0..64u8 {
            client_read.read_exact(&mut chunk).await.unwrap();
            assert!(chunk.iter().all(|b| *b == i ^ caller));
            if caller == 1 {
                sleep(Duration::from_millis(2)).await;
            }
        }
    };
    tokio::join!(upload, receive_upload, download, receive_download);
}

/// Answers STUN requests as strictly as Tailscale's relays, and says that every
/// sender has the public address `mapped`. Returns its port. A server with an IPv6
/// socket reports an IPv4 sender as an IPv4-mapped IPv6 address.
async fn start_strict_stun_server(mapped: SocketAddr, ipv6_socket: bool) -> u16 {
    fn is_complete(request: &[u8]) -> bool {
        // Header, SOFTWARE "tailnode", and FINGERPRINT.
        let mut crc = !0u32;
        for byte in &request[..request.len().saturating_sub(8)] {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xedb8_8320 * (crc & 1));
            }
        }
        request.len() == 40
            && request[..8] == [0, 1, 0, 20, 0x21, 0x12, 0xa4, 0x42]
            && request[20..32] == *b"\x80\x22\x00\x08tailnode"
            && request[32..36] == [0x80, 0x28, 0, 4]
            && request[36..] == (!crc ^ 0x5354_554e).to_be_bytes()
    }
    let SocketAddr::V4(mapped) = mapped else {
        panic!("the public address must be IPv4");
    };
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut request = [0; 1500];
        loop {
            let (len, source) = socket.recv_from(&mut request).await.unwrap();
            if !is_complete(&request[..len]) {
                continue;
            }
            let (family, ip) = if ipv6_socket {
                (2, mapped.ip().to_ipv6_mapped().octets().to_vec())
            } else {
                (1, mapped.ip().octets().to_vec())
            };
            let size = 4 + ip.len() as u8;
            let mut response = vec![1, 1, 0, 4 + size];
            response.extend_from_slice(&request[4..20]);
            response.extend_from_slice(&[0, 0x20, 0, size, 0, family]);
            response.extend_from_slice(&(mapped.port() ^ 0x2112).to_be_bytes());
            response.extend(ip.iter().zip(&request[4..20]).map(|(a, b)| a ^ b));
            socket.send_to(&response, source).await.unwrap();
        }
    });
    port
}

#[tokio::test]
async fn peers_try_the_public_address_from_stun() {
    peers_try_the_public_address(false).await;
}

#[tokio::test]
async fn peers_try_the_public_address_from_stun_on_an_ipv6_socket() {
    peers_try_the_public_address(true).await;
}

async fn peers_try_the_public_address(ipv6_socket: bool) {
    if std::env::var_os("TS_DEBUG_ALWAYS_USE_DERP").is_some() {
        return;
    }
    let public = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stun_port = start_strict_stun_server(public.local_addr().unwrap(), ipv6_socket).await;
    let (mut region, _relay) = tailcat::derp::start_local_relay().await.unwrap();
    region.nodes[0].stun_port = stun_port.into();
    let server = Server::start(ServerConfig {
        region: Some(region),
        ..Default::default()
    })
    .await
    .unwrap();
    let client = Client::connect(&server.tailcat_addr(), None, None)
        .await
        .unwrap();
    // Only the STUN response contains this address, so a disco packet that arrives
    // here shows that one side learned it, sent it, and the other side tried it.
    let mut packet = [0; 1500];
    let (len, _) = timeout(Duration::from_secs(20), public.recv_from(&mut packet))
        .await
        .expect("no peer tried the public address")
        .unwrap();
    assert!(packet[..len].starts_with(DISCO_MAGIC));
    drop(client);
    server.close().await;
}

#[tokio::test]
async fn region_choice_uses_stun_answers() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let answering = start_strict_stun_server("127.0.0.1:1".parse().unwrap(), false).await;
    let region = |id, port: u16| Region {
        region_id: id,
        nodes: vec![Node {
            ipv4: "127.0.0.1".into(),
            stun_port: port.into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let map = DerpMap {
        regions: [
            (1, region(1, silent.local_addr().unwrap().port())),
            (2, region(2, answering)),
        ]
        .into(),
    };
    assert_eq!(pick_best_region(&map).await, Some(2));
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "floods a UDP port for several seconds; run in release mode"]
async fn udp_flood_does_not_block_other_tasks() {
    let (region, _relay) = tailcat::derp::start_local_relay().await.unwrap();
    let echo: TcpHandler = Arc::new(|stream| {
        Box::pin(async move {
            let (mut read, mut write) = tokio::io::split(stream);
            let _ = tokio::io::copy(&mut read, &mut write).await;
        })
    });
    let server = Server::start(ServerConfig {
        region: Some(region),
        on_tcp: Some(Arc::new(move |_| Some(echo.clone()))),
        ..Default::default()
    })
    .await
    .unwrap();
    let client = Client::connect(&server.tailcat_addr(), None, None)
        .await
        .unwrap();
    let mut stream = client.dial_tcp_port(1).await.unwrap();
    let target = wait_for_direct_path(&client).await;

    let start = Instant::now();
    let senders: Vec<_> = (0..4)
        .map(|_| {
            std::thread::spawn(move || {
                let local = if target.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let socket = std::net::UdpSocket::bind(local).unwrap();
                let mut sent = 0u64;
                while start.elapsed() < FLOOD_TIME {
                    sent += socket.send_to(&[4; 1300], target).is_ok() as u64;
                }
                sent
            })
        })
        .collect();

    let (mut worst_timer, mut worst_echo, mut echoes) = (Duration::ZERO, Duration::ZERO, 0);
    let mut answered = true;
    while answered && start.elapsed() < FLOOD_TIME {
        let timer = Instant::now();
        sleep(Duration::from_millis(1)).await;
        worst_timer = worst_timer.max(timer.elapsed());
        let sent = Instant::now();
        stream.write_all(b"x").await.unwrap();
        answered = matches!(
            timeout(FLOOD_ECHO_LIMIT, stream.read_u8()).await,
            Ok(Ok(b'x'))
        );
        worst_echo = worst_echo.max(sent.elapsed());
        echoes += 1;
    }
    let packets: u64 = senders.into_iter().map(|s| s.join().unwrap()).sum();
    println!(
        "RESULT flood packets={packets} echoes={echoes} worst_echo={worst_echo:?} worst_timer={worst_timer:?}"
    );
    assert!(answered, "the echo stream did not survive the flood");
    assert!(packets > 100_000, "the flood was too small to be a test");
    assert!(worst_timer < FLOOD_TIMER_LIMIT);
    server.close().await;
}

#[tokio::test]
#[ignore = "measures throughput; run in release mode"]
async fn one_stream_keeps_its_speed() {
    let home = tempfile::tempdir().unwrap();
    let tailcat = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tailcat"));
        command
            .env("HOME", home.path())
            .env("TS_DEBUG_TAILCAT_LOCAL_DERP", "1")
            .env_remove("TS_DEBUG_ALWAYS_USE_DERP")
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    };
    let mut server = tailcat()
        .args(["serve", "--key=new", "--full-address", "perf"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut log = BufReader::new(server.stderr.take().unwrap()).lines();
    let address = timeout(Duration::from_secs(30), async {
        while let Some(line) = log.next_line().await.unwrap() {
            if let Some((_, address)) = line.split_once("new address: ") {
                return address.trim().to_owned();
            }
        }
        panic!("the server stopped before it printed its address");
    })
    .await
    .unwrap();
    tokio::spawn(async move { while let Ok(Some(_)) = log.next_line().await {} });

    for (direction, flag, receiver) in [
        ("up", None, "serverReceived"),
        ("down", Some("--reverse"), "clientReceived"),
    ] {
        let mut best = 0f64;
        for _ in 0..3 {
            let output = tailcat()
                .args(["--key=new", "--json", "perf", "--time=4s", "--interval=0"])
                .args(flag)
                .arg(&address)
                .output();
            let output = timeout(Duration::from_secs(60), output)
                .await
                .unwrap()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["path"]["direct"], true, "{report}");
            let received = &report[receiver];
            let bits = received["bytes"].as_f64().unwrap() * 8.0;
            best = best.max(bits / received["duration"].as_f64().unwrap());
        }
        println!("RESULT speed direction={direction} best_gbits={best:.2}");
        assert!(
            best >= MIN_GBITS,
            "{direction}: {best:.2} Gbit/s is below {MIN_GBITS}"
        );
    }
}
