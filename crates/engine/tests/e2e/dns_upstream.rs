use super::*;

/// A TCP nameserver that answers one A query on each connection with 127.0.0.1.
async fn tcp_nameserver() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut query = vec![0; usize::from(stream.read_u16().await.ok()?)];
                stream.read_exact(&mut query).await.ok()?;
                let end = 12 + query[12..].iter().position(|byte| *byte == 0)? + 5;
                let mut answer = query[..end].to_vec();
                answer[2..4].copy_from_slice(&[0x81, 0x80]);
                answer[6..12].copy_from_slice(&[0, 1, 0, 0, 0, 0]);
                answer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                answer.extend_from_slice(&[127, 0, 0, 1]);
                stream.write_u16(answer.len().try_into().ok()?).await.ok()?;
                stream.write_all(&answer).await.ok()
            });
        }
    });
    port
}

async fn listener_answers(port: u16, name: &str) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    socket
        .send_to(&dns_query(name), (Ipv4Addr::LOCALHOST, port))
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    let (len, _) = timeout(PATIENCE, socket.recv_from(&mut buf))
        .await
        .expect("no answer")
        .unwrap();
    assert_eq!(last_a_record(&buf[..len]), [127, 0, 0, 1], "{name}");
}

/// A profile whose nameserver and direct-nameserver are one upstream known by name, reached
/// through `via`.
fn profile(via: &str, upstream: u16, bootstrap: SocketAddr, listen: u16) -> String {
    let upstream = format!("tcp://upstream.test:{upstream}#{via}");
    format!(
        "dns:\n  enable: true\n  listen: 127.0.0.1:{listen}\n  enhanced-mode: redir-host\n  \
         default-nameserver: ['udp://{bootstrap}']\n  nameserver: ['{upstream}']\n  \
         direct-nameserver: ['{upstream}']\n\
         proxies:\n  - {{name: dead, type: socks5, server: 127.0.0.1, port: 1}}\n\
         proxy-groups:\n  - {{name: pick, type: select, proxies: [dead, DIRECT]}}\n\
         rules:\n  - MATCH,DIRECT\n"
    )
}

async fn started(config: &str) -> Rig {
    let rig = Rig::new();
    let selected = BTreeMap::from([("pick".to_string(), "DIRECT".to_string())]);
    rig.apply_with(config, selected).await.unwrap();
    rig.engine.start_listeners().await;
    rig
}

async fn resolves_through(via: &str) {
    let bootstrap = loopback_nameserver(true, Duration::ZERO).await;
    let listen = port_to_bind_later();
    let rig = started(&profile(via, tcp_nameserver().await, bootstrap, listen)).await;
    listener_answers(listen, "a.example").await;
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_by_name_is_reached_through_direct() {
    resolves_through("DIRECT").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_by_name_is_reached_through_a_group_that_selected_direct() {
    resolves_through("pick").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_by_name_is_reached_the_way_the_rules_say() {
    resolves_through("RULES").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hosts_entry_still_gives_an_upstream_through_direct_its_address() {
    let no_bootstrap = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
    let listen = port_to_bind_later();
    let profile = profile("DIRECT", tcp_nameserver().await, no_bootstrap, listen);
    let rig = started(&format!("hosts:\n  upstream.test: 127.0.0.1\n{profile}")).await;
    listener_answers(listen, "a.example").await;
    rig.engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upstream_address_the_dns_mapping_has_named_is_dialed_through_direct() {
    let bootstrap = loopback_nameserver(true, Duration::ZERO).await;
    let listen = port_to_bind_later();
    let profile = profile("DIRECT", tcp_nameserver().await, bootstrap, listen);
    let rig = started(&format!("hosts:\n  other.test: 127.0.0.1\n{profile}")).await;
    // The answer maps 127.0.0.1 to this name, and the mapping outlives the hosts entry.
    listener_answers(listen, "other.test").await;
    rig.apply(&profile).await.unwrap();
    listener_answers(listen, "a.example").await;
    rig.engine.shutdown().await;
}
