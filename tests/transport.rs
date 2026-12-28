//! End-to-end transport regressions, using only the public API and the CLI.
//!
//! The ignored tests need an optimized build and a quiet machine:
//! `cargo test --release --test transport -- --include-ignored --test-threads=1 --nocapture`
//! Set `TS_DEBUG_ALWAYS_USE_DERP=1` to run the stream test through the relay.
use std::{
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};
use tailcat::{Client, Server, ServerConfig, TcpHandler};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream},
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

async fn wait_for_direct_path(client: &Client) -> std::net::SocketAddr {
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
