//! Live recapture test against a production HTTP relay on IPv4 loopback.
//! An IPv6 fixture forwards to that same relay without widening its bind.
//! Run once with port 3000 and once with a nondefault relay port.
#[path = "fixtures/agent_auth.rs"]
mod agent_auth;
#[cfg(target_os = "linux")]
#[path = "fixtures/follow_fragments.rs"]
mod follow_fragments;

use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine};
use capture_agent::{follow_config::DEFAULT_RELAY_PORT, parse, pcapng};
use serde_json::{json, Value};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const LOOPBACK: &str = if cfg!(target_os = "macos") {
    "lo0"
} else {
    "lo"
};
const AGENT: &str = "127.0.0.1:9990";
const WAIT: Duration = Duration::from_secs(12);
const MAX_LINE: usize = 256 * 1024;
const SENTINEL: &[u8] = b"harmless-kan110-marker-x";
const CREDENTIAL: &str = "fixture-capture-value";
const RESPONSE: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
const MARKER: &[u8] = b"GET /verified-capture-path HTTP/1.1\r\nHost: fixture\r\n\r\n";

struct Agent(Child);

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_for<T>(description: &str, mut poll: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(value) = poll() {
            return value;
        }
        assert!(Instant::now() < deadline, "{description}");
        thread::sleep(Duration::from_millis(50));
    }
}

fn configure(socket: &TcpStream) {
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.set_write_timeout(Some(WAIT)).unwrap();
}

fn connect(address: SocketAddr) -> TcpStream {
    let socket = TcpStream::connect_timeout(&address, WAIT).expect("loopback fixture listening");
    configure(&socket);
    socket
}

struct Wire {
    socket: BufReader<TcpStream>,
    next_request: u64,
    markers: Option<[SocketAddr; 2]>,
}

impl Wire {
    fn send(&mut self, message: &Value) {
        writeln!(self.socket.get_mut(), "{message}").expect("write agent control");
    }

    fn event(&mut self, kind: &str, accept: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            assert!(Instant::now() < deadline, "no {kind} event before timeout");
            let mut line = Vec::new();
            self.socket
                .by_ref()
                .take((MAX_LINE + 1) as u64)
                .read_until(b'\n', &mut line)
                .expect("read agent event");
            assert!(
                line.ends_with(b"\n") && line.len() <= MAX_LINE,
                "invalid agent line length"
            );
            let event: Value = serde_json::from_slice(&line).expect("valid agent JSON");
            if event["type"] == "packet" {
                if let Some(markers) = self.markers {
                    assert!(
                        markers.iter().any(|addr| from_marker(&event, *addr)),
                        "traffic outside the two positive controls reached packet events"
                    );
                }
            }
            assert!(
                !matches!(
                    event["type"].as_str(),
                    Some("capture_config_error" | "capture_file_error" | "interface_error")
                ),
                "agent rejected a live fixture control"
            );
            if event["type"] == kind && accept(&event) {
                return event;
            }
        }
    }

    fn page(&mut self, connection: &str, relay_port: u16) -> Value {
        self.next_request += 1;
        let id = format!("{:032x}", self.next_request);
        self.send(&json!({
            "type": "get_stream", "requestId": id, "connectionId": connection,
            "relayPort": relay_port, "c2s": { "offset": 0 }, "s2c": { "offset": 0 },
        }));
        self.event("stream_data", |event| event["requestId"] == id)
    }

    fn filter(&mut self, filter: &str) {
        self.send(&json!({"type": "set_capture_filter", "filter": filter}));
        self.event("capture_config", |event| {
            event["config"]["filter"] == filter
        });
    }

    fn switch(&mut self, interface: &str) {
        self.send(&json!({"type": "set_interface", "name": interface}));
        self.event("interface_changed", |event| {
            event["interface"]["name"] == interface
        });
    }
}

fn from_marker(event: &Value, server: SocketAddr) -> bool {
    let endpoint = format!("{}:{}", server.ip(), server.port());
    ["src", "dst"]
        .iter()
        .any(|field| event["packet"][field].as_str() == Some(&endpoint))
}

fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    bytes.windows(needle.len()).any(|window| window == needle)
}

fn contains_sentinel(bytes: &[u8]) -> bool {
    // The fixture aligns this 24-byte sentinel on a base64 triple boundary.
    let encoded = BASE64_STANDARD.encode(SENTINEL);
    contains(bytes, SENTINEL) || contains(bytes, encoded.as_bytes())
}

fn raw_direction<'a>(page: &'a Value, dir: &str) -> Option<&'a str> {
    page["directions"][dir]["dataBase64"].as_str()
}

fn sentinel_page(page: &Value) -> bool {
    let Some(encoded) = raw_direction(page, "clientToServer") else {
        return false;
    };
    let bytes = BASE64_STANDARD
        .decode(encoded)
        .expect("valid stream page base64");
    page["found"] == true
        && contains(&bytes, SENTINEL)
        && contains(&bytes, &[b'*'; CREDENTIAL.len()])
        && !contains(&bytes, CREDENTIAL.as_bytes())
}

fn assert_no_stream_content(page: &Value) {
    assert!(
        page["enabled"] == true && page["found"] == false,
        "expected no retained stream entry"
    );
    for dir in ["clientToServer", "serverToClient"] {
        assert!(
            raw_direction(page, dir) == Some("") && page["directions"][dir]["storedBytes"] == 0,
            "expected an empty stream response"
        );
    }
}

fn connection_id(client: SocketAddr, server: SocketAddr) -> String {
    let (a, b) =
        if (client.ip().to_string(), client.port()) <= (server.ip().to_string(), server.port()) {
            (client, server)
        } else {
            (server, client)
        };
    format!("Tcp-{}:{}-{}:{}", a.ip(), a.port(), b.ip(), b.port())
}

fn exchange(listener: &TcpListener, request: &[u8]) -> SocketAddr {
    let mut client = connect(listener.local_addr().unwrap());
    let (mut server, source) = listener.accept().unwrap();
    configure(&server);
    client.write_all(request).unwrap();
    let mut delivered = vec![0; request.len()];
    server.read_exact(&mut delivered).unwrap();
    assert!(
        request == delivered.as_slice(),
        "fixture source delivery incomplete"
    );
    server.write_all(RESPONSE).unwrap();
    let mut response = vec![0; RESPONSE.len()];
    client.read_exact(&mut response).unwrap();
    assert_eq!(response, RESPONSE);
    source
}

fn http_request(relay: SocketAddr, connection: &str) -> String {
    let body =
        json!({"connectionId": connection, "c2s": {"offset": 0}, "s2c": {"offset": 0}}).to_string();
    format!(
        "POST /api/follow-stream HTTP/1.1\r\nHost: {relay}\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn read_http(socket: &mut TcpStream) -> Vec<u8> {
    let mut response = Vec::new();
    socket
        .take((MAX_LINE + 1) as u64)
        .read_to_end(&mut response)
        .expect("read bounded loopback HTTP response");
    assert!(
        response.len() <= MAX_LINE,
        "oversized loopback HTTP response"
    );
    response
}

fn http_parts(response: &[u8]) -> (u16, &str, &[u8]) {
    let header_end = response
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .expect("complete HTTP headers");
    let header = std::str::from_utf8(&response[..header_end]).expect("HTTP header text");
    let status = header
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .expect("HTTP status");
    (status, header, &response[header_end + 4..])
}

fn http_body(response: &[u8]) -> Vec<u8> {
    let (status, header, mut body) = http_parts(response);
    assert_eq!(status, 200, "production relay did not return a stream page");
    if !header
        .lines()
        .any(|line| line.eq_ignore_ascii_case("transfer-encoding: chunked"))
    {
        return body.to_vec();
    }
    let mut decoded = Vec::new();
    loop {
        let end = body
            .windows(2)
            .position(|bytes| bytes == b"\r\n")
            .expect("complete chunk header");
        let count = u32::from_str_radix(
            std::str::from_utf8(&body[..end]).expect("chunk size text"),
            16,
        )
        .expect("valid chunk size") as usize;
        body = &body[end + 2..];
        if count == 0 {
            return decoded;
        }
        assert!(
            count <= body.len().saturating_sub(2)
                && body.get(count..count + 2) == Some(&b"\r\n"[..]),
            "invalid HTTP chunk"
        );
        decoded.extend_from_slice(&body[..count]);
        body = &body[count + 2..];
    }
}

fn verify_http(response: &[u8]) {
    assert!(
        response.len() <= MAX_LINE,
        "oversized loopback HTTP response"
    );
    let body = http_body(response);
    assert!(
        body.len() <= MAX_LINE,
        "oversized loopback HTTP response body"
    );
    assert!(
        contains_sentinel(&body),
        "sentinel representation missing from actual HTTP transport"
    );
    let page: Value = serde_json::from_slice(&body).expect("valid bounded relay JSON");
    assert!(
        sentinel_page(&page),
        "the relay did not return the masked source page with its sentinel"
    );
}

fn fetch_ipv4(relay: SocketAddr, request: &str) -> (SocketAddr, Vec<u8>) {
    let mut client = connect(relay);
    client.write_all(request.as_bytes()).unwrap();
    (client.local_addr().unwrap(), read_http(&mut client))
}

fn fetch_ipv6_fixture(
    ipv4: SocketAddr,
    ipv6: &TcpListener,
    request: &str,
) -> [(SocketAddr, SocketAddr); 2] {
    // This fixture carries the real IPv4 relay's HTTP bytes over an IPv6
    // loopback connection using multiple writes. It does not inject IP fragments.
    const SPLIT: usize = 512;
    let address = ipv6.local_addr().unwrap();
    let mut client = connect(address);
    let (mut bridge, addr) = ipv6.accept().unwrap();
    configure(&bridge);
    bridge.set_nodelay(true).unwrap();
    let request_len = request.len();
    let (received_prefix, wait_for_prefix) = mpsc::channel();
    let forwarded = thread::spawn(move || {
        let mut request = vec![0; request_len];
        bridge.read_exact(&mut request).unwrap();
        let mut origin = connect(ipv4);
        origin.write_all(&request).unwrap();
        let response = read_http(&mut origin);
        assert!(
            response.len() > SPLIT,
            "HTTP fixture needs multiple response writes"
        );
        bridge.write_all(&response[..SPLIT]).unwrap();
        wait_for_prefix
            .recv_timeout(WAIT)
            .expect("client received the first response segment");
        bridge.write_all(&response[SPLIT..]).unwrap();
        origin.local_addr().unwrap()
    });
    client.write_all(request.as_bytes()).unwrap();
    let mut prefix = [0; SPLIT];
    client.read_exact(&mut prefix).unwrap();
    received_prefix.send(()).unwrap();
    verify_http(&[prefix.as_slice(), &read_http(&mut client)].concat());
    [(addr, address), (forwarded.join().unwrap(), ipv4)]
}

fn recapture_window(
    wire: &mut Wire,
    relay: SocketAddr,
    ipv6: &TcpListener,
    prior_source: Option<&str>,
) -> String {
    let capture = agent_auth::AuthFixture::new();
    let path = capture.token_path().with_file_name("relay-window.pcapng");
    let port = relay.port();
    let source = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let source_server = source.local_addr().unwrap();
    wire.filter(&format!("tcp and port {}", source_server.port()));
    if let Some(prior) = prior_source {
        assert_no_stream_content(&wire.page(prior, port));
    }
    let header = format!(
        "POST /fixture HTTP/1.1\r\nAuthorization: {CREDENTIAL}\r\nHost: fixture\r\nContent-Length: {}\r\nX-Pad: ",
        SENTINEL.len() + 2,
    );
    let mut request = header.into_bytes();
    let pad = (3 - (request.len() + 4) % 3) % 3;
    request.extend(std::iter::repeat_n(b'x', pad));
    request.extend_from_slice(b"\r\n\r\n");
    request.extend_from_slice(SENTINEL);
    request.extend_from_slice(b"\r\n");
    let id = connection_id(exchange(&source, &request), source_server);
    wait_for(
        "source flow did not retain the harmless sentinel and mask the credential",
        || {
            let page = wire.page(&id, port);
            let response = raw_direction(&page, "serverToClient")
                .and_then(|encoded| BASE64_STANDARD.decode(encoded).ok());
            (sentinel_page(&page) && response.as_deref() == Some(RESPONSE)).then_some(())
        },
    );
    let wrong_port = if port == DEFAULT_RELAY_PORT {
        port + 1
    } else {
        DEFAULT_RELAY_PORT
    };
    let mismatch = wire.page(&id, wrong_port);
    assert!(
        mismatch["unavailable"] == "relay_port_mismatch",
        "agent accepted a mismatched relay port"
    );
    assert_no_stream_content(&mismatch);

    // The singleton may only begin its authenticated agent connection on
    // the first HTTP request. Warm up with an absent flow before recording.
    let readiness = http_request(relay, "Tcp-127.0.0.1:1-127.0.0.1:2");
    wait_for("relay did not authenticate to the live agent", || {
        let (_, response) = fetch_ipv4(relay, &readiness);
        if http_parts(&response).0 == 503 {
            return None;
        }
        let body = http_body(&response);
        assert!(body.len() <= MAX_LINE, "oversized readiness response");
        assert_no_stream_content(
            &serde_json::from_slice(&body).expect("valid readiness stream page"),
        );
        Some(())
    });

    let markers = [
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap(),
        TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap(),
    ];
    let [marker4, marker6] = markers
        .each_ref()
        .map(|listener| listener.local_addr().unwrap());
    let filter = format!(
        "(host 127.0.0.1 and tcp and (port {port} or port {})) or \
         (host ::1 and tcp and (port {port} or port {}))",
        marker4.port(),
        marker6.port()
    );
    let request = http_request(relay, &id);
    #[cfg(target_os = "linux")]
    let (fragment_destination, fragments, filter) = {
        let (_, response) = fetch_ipv4(relay, &request);
        verify_http(&response);
        // Reserve the destination for the entire window. Neither marker can
        // match the synthetic tuple, even if the two families reuse a port.
        let mut destination = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        if destination.local_addr().unwrap().port() == marker4.port() {
            destination = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).unwrap();
        }
        let fragments = follow_fragments::Ipv6TcpFragments::new(
            &response,
            BASE64_STANDARD.encode(SENTINEL).as_bytes(),
            port,
            destination.local_addr().unwrap().port(),
        )
        .expect("build loopback fragments from the masked HTTP response");
        let filter = format!("({filter}) or ({})", fragments.capture_filter());
        (destination, fragments, filter)
    };
    #[cfg(not(target_os = "linux"))]
    eprintln!(
        "Skipping the live IP-fragment case on this platform; it uses Linux loopback capture"
    );
    wire.filter(&filter);
    wire.send(&json!({"type": "start_capture_file", "path": path}));
    let recording_started = wire.event("capture_file_status", |event| {
        event["status"]["writing"] == true
    });
    wire.markers = Some([marker4, marker6]);
    let (ipv4_client, response) = fetch_ipv4(relay, &request);
    verify_http(&response);
    let [v6, upstream] = fetch_ipv6_fixture(relay, ipv6, &request);
    #[cfg(target_os = "linux")]
    fragments
        .inject_and_observe()
        .expect("observe both synthetic fragments on loopback");
    // The writer queues frames before broadcasting their packet events.
    // Seeing a positive-control packet puts its capture after the HTTP traffic.
    for marker in &markers {
        let server = marker.local_addr().unwrap();
        eprintln!(
            "Live positive control: {} handshake",
            if server.is_ipv4() { "IPv4" } else { "IPv6" }
        );
        // Leave a sampling interval after the previous control closes too.
        thread::sleep(Duration::from_millis(25));
        let mut sender = connect(server);
        let (mut receiver, client) = marker.accept().unwrap();
        configure(&receiver);
        wire.event("packet", |event| from_marker(event, server));
        // Packet events admit one packet per 10 ms. Observe the handshake
        // first, then leave a sampling interval before the payload so the
        // positive control does not depend on a handshake/payload burst.
        thread::sleep(Duration::from_millis(25));
        eprintln!("Live positive control: sending payload");
        sender.write_all(MARKER).unwrap();
        let mut delivered = vec![0; MARKER.len()];
        receiver.read_exact(&mut delivered).unwrap();
        assert_eq!(delivered, MARKER);
        let expected_hex = MARKER
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(" ");
        wire.event("packet", |event| {
            from_marker(event, server)
                && event["packet"]["hexDump"]
                    .as_str()
                    .is_some_and(|hex| hex.eq_ignore_ascii_case(&expected_hex))
        });
        eprintln!("Live positive control: payload observed");
        receiver.write_all(RESPONSE).unwrap();
        let mut delivered_response = vec![0; RESPONSE.len()];
        sender.read_exact(&mut delivered_response).unwrap();
        assert_eq!(delivered_response, RESPONSE);
        // Finish both directions before asserting the complete page: the
        // final unterminated body line remains withheld until close.
        drop(receiver);
        drop(sender);
        let control_id = connection_id(client, server);
        wait_for("positive control was missing from the stream store", || {
            let page = wire.page(&control_id, port);
            let request = raw_direction(&page, "clientToServer")
                .and_then(|encoded| BASE64_STANDARD.decode(encoded).ok());
            let response = raw_direction(&page, "serverToClient")
                .and_then(|encoded| BASE64_STANDARD.decode(encoded).ok());
            (request.as_deref() == Some(MARKER) && response.as_deref() == Some(RESPONSE))
                .then_some(())
        });
    }
    wire.send(&json!({"type": "stop_capture_file"}));
    let recording_stopped = wire.event("capture_file_status", |event| {
        event["status"]["writing"] == false
    });
    assert_eq!(
        recording_stopped["status"]["backpressureDrops"]
            .as_u64()
            .expect("capture drop count"),
        recording_started["status"]["backpressureDrops"]
            .as_u64()
            .expect("capture drop count"),
        "raw capture dropped frames during the observation window"
    );
    let excluded = [(ipv4_client, relay), v6, upstream].into_iter();
    #[cfg(target_os = "linux")]
    let excluded = excluded.chain([(
        ipv6.local_addr().unwrap(),
        fragment_destination.local_addr().unwrap(),
    )]);
    for (client, server) in excluded {
        assert_no_stream_content(&wire.page(&connection_id(client, server), port));
        assert_no_stream_content(&wire.page(&connection_id(server, client), port));
    }
    wire.markers = None;

    let (mut recording, _) =
        pcapng::Reader::new(File::open(path).unwrap()).expect("valid pcapng recording");
    let mut saw_marker = [false; 2];
    while let Some(frame) = recording.next_packet().expect("valid pcapng frame") {
        assert!(
            !contains_sentinel(&frame.data),
            "sentinel reached the raw capture"
        );
        let packet = parse::parse_packet(&frame.data, frame.link_type)
            .expect("parse recorded loopback frame");
        let index = [marker4, marker6]
            .iter()
            .position(|addr| {
                let ip = addr.ip().to_string();
                (packet.src_ip == ip && packet.src_port == Some(addr.port()))
                    || (packet.dst_ip == ip && packet.dst_port == Some(addr.port()))
            })
            .expect("traffic outside the two positive controls reached raw capture");
        saw_marker[index] |= contains(&packet.payload, MARKER);
    }
    assert!(
        saw_marker.into_iter().all(|seen| seen),
        "positive control missing from the raw capture"
    );
    id
}

#[test]
#[ignore = "requires exclusive port 9990, a production IPv4 relay, and live loopback pcap permissions"]
fn real_relay_response_is_not_recaptured() {
    let host = std::env::var("FOLLOW_TEST_RELAY_URL")
        .expect("set FOLLOW_TEST_RELAY_URL to the isolated production Next relay");
    let relay: SocketAddr = host
        .strip_prefix("http://")
        .and_then(|host| host.parse().ok())
        .expect("use a numeric loopback HTTP address without a path");
    assert!(relay.ip() == Ipv4Addr::LOCALHOST && ![0, 9990].contains(&relay.port()));
    let ipv6 = TcpListener::bind((Ipv6Addr::LOCALHOST, relay.port()))
        .expect("reserve IPv6 loopback on the IPv4 relay's port");
    let token_path = PathBuf::from(
        std::env::var_os("FOLLOW_TEST_TOKEN_FILE")
            .expect("share a private AGENT_TOKEN_FILE path with the relay"),
    );
    assert!(!token_path.exists(), "test credential path must be fresh");

    let binary = std::env::var_os("FOLLOW_TEST_AGENT")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_capture-agent").into());
    let mut command = Command::new(binary);
    command
        .env("AGENT_TOKEN_FILE", &token_path)
        .env("FOLLOW_STREAM", "1")
        .env("CAPTURE_INTERFACE", LOOPBACK)
        .env_remove("REPLAY_FILE")
        .env_remove("REPLAY_WAIT_FOR_IO_SERIES")
        .env_remove("FRONT_DOOR_PORT")
        .env_remove("RELAY_PORT")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if relay.port() != DEFAULT_RELAY_PORT {
        command.env("RELAY_PORT", relay.port().to_string());
    }
    let mut agent = Agent(command.spawn().expect("start real live capture agent"));
    let socket = wait_for("live agent did not listen on port 9990", || {
        assert!(
            agent.0.try_wait().unwrap().is_none(),
            "live agent exited during startup"
        );
        TcpStream::connect(AGENT).ok()
    });
    configure(&socket);
    let socket = agent_auth::authenticate(&token_path, socket);
    let mut wire = Wire {
        socket,
        next_request: 0,
        markers: None,
    };
    wire.event("agent_status", |event| {
        event["status"]["mode"] == "live" && event["status"]["interface"] == LOOPBACK
    });
    let original = recapture_window(&mut wire, relay, &ipv6, None);

    wire.send(&json!({"type": "list_interfaces"}));
    let interfaces = wire.event("interface_list", |_| true);
    let other = interfaces["interfaces"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|interface| interface["name"].as_str().filter(|name| *name != LOOPBACK));
    if let Some(other) = other {
        // Switch a real capture handle, while keeping the fixture from
        // ingesting unrelated traffic on the temporary nonloopback device.
        wire.send(&json!({"type": "pause"}));
        wire.event("agent_status", |event| {
            event["status"]["capturing"] == false
        });
        wire.switch(other);
        wire.switch(LOOPBACK);
        wire.send(&json!({"type": "resume"}));
        wire.event("agent_status", |event| {
            event["status"]["capturing"] == true && event["status"]["interface"] == LOOPBACK
        });
        recapture_window(&mut wire, relay, &ipv6, Some(&original));
    } else {
        eprintln!("Skipping the runtime switch because only one capture interface has an address");
    }
}

fn start_live_agent(token_path: &std::path::Path, env: &[(&str, String)]) -> (Agent, Wire) {
    let binary = std::env::var_os("FOLLOW_TEST_AGENT")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_capture-agent").into());
    let mut command = Command::new(binary);
    command
        .env("AGENT_TOKEN_FILE", token_path)
        .env("CAPTURE_INTERFACE", LOOPBACK)
        .env_remove("FOLLOW_STREAM")
        .env_remove("RELAY_CALLER_AUTH")
        .env_remove("REPLAY_FILE")
        .env_remove("REPLAY_WAIT_FOR_IO_SERIES")
        .env_remove("FRONT_DOOR_PORT")
        .env_remove("RELAY_PORT")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    for (key, value) in env {
        command.env(key, value);
    }
    let mut agent = Agent(command.spawn().expect("start real live capture agent"));
    let socket = wait_for("live agent did not listen on port 9990", || {
        assert!(
            agent.0.try_wait().unwrap().is_none(),
            "live agent exited during startup"
        );
        TcpStream::connect(AGENT).ok()
    });
    configure(&socket);
    let mut wire = Wire {
        socket: agent_auth::authenticate(token_path, socket),
        next_request: 0,
        markers: None,
    };
    wire.event("agent_status", |event| {
        event["status"]["mode"] == "live" && event["status"]["interface"] == LOOPBACK
    });
    (agent, wire)
}

/// KAN-105 spec D9: with `RELAY_CALLER_AUTH=1` and Follow Stream off, a
/// bearer sent to the relay port never reaches the raw capture, while the
/// same request to another loopback port does (the positive control).
#[test]
#[ignore = "requires exclusive port 9990 and live loopback pcap permissions"]
fn relay_auth_traffic_is_not_recorded() {
    const BEARER: &str = "kan105-relay-bearer-sentinel";
    let request = format!(
        "GET /api/stream HTTP/1.1\r\nHost: fixture\r\nAuthorization: Bearer {BEARER}\r\n\r\n"
    );
    let relay = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let control = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let (relay_port, control_port) = (
        relay.local_addr().unwrap().port(),
        control.local_addr().unwrap().port(),
    );
    let fixture = agent_auth::AuthFixture::new();
    let path = fixture.token_path().with_file_name("relay-auth.pcapng");
    let (_agent, mut wire) = start_live_agent(
        &fixture.token_path(),
        &[
            ("RELAY_CALLER_AUTH", "1".to_string()),
            ("RELAY_PORT", relay_port.to_string()),
        ],
    );
    wire.filter(&format!(
        "host 127.0.0.1 and tcp and (port {relay_port} or port {control_port})"
    ));
    wire.send(&json!({"type": "start_capture_file", "path": path}));
    wire.event("capture_file_status", |event| {
        event["status"]["writing"] == true
    });

    exchange(&relay, request.as_bytes());
    // The writer queues frames before broadcasting their packet events, so
    // seeing the control's payload puts every earlier relay frame on disk.
    // Packet events admit one packet per 10 ms; leave a sampling interval so
    // relay frames, if they were captured, can't crowd out the handshake.
    thread::sleep(Duration::from_millis(25));
    let control_server = control.local_addr().unwrap();
    let mut sender = connect(control_server);
    let (mut receiver, _) = control.accept().unwrap();
    configure(&receiver);
    wire.event("packet", |event| from_marker(event, control_server));
    thread::sleep(Duration::from_millis(25));
    sender.write_all(request.as_bytes()).unwrap();
    let mut delivered = vec![0; request.len()];
    receiver.read_exact(&mut delivered).unwrap();
    // Packet events carry at most the first 64 payload bytes.
    let expected_hex = request.as_bytes()[..request.len().min(64)]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    wire.event("packet", |event| {
        from_marker(event, control_server)
            && event["packet"]["hexDump"]
                .as_str()
                .is_some_and(|hex| hex.eq_ignore_ascii_case(&expected_hex))
    });
    drop((sender, receiver));

    wire.send(&json!({"type": "stop_capture_file"}));
    wire.event("capture_file_status", |event| {
        event["status"]["writing"] == false
    });
    let (mut recording, _) =
        pcapng::Reader::new(File::open(&path).unwrap()).expect("valid pcapng recording");
    let mut control_bearer = false;
    while let Some(frame) = recording.next_packet().expect("valid pcapng frame") {
        let packet = parse::parse_packet(&frame.data, frame.link_type)
            .expect("parse recorded loopback frame");
        let ports = [packet.src_port, packet.dst_port];
        assert!(
            !ports.contains(&Some(relay_port)),
            "relay-port traffic reached the raw capture"
        );
        control_bearer |=
            ports.contains(&Some(control_port)) && contains(&frame.data, BEARER.as_bytes());
    }
    assert!(
        control_bearer,
        "positive control missing from the raw capture"
    );
}
