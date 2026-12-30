//! Public DNS cache and static-override precedence contracts.
mod support;
use std::{
    io::{ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
    time::{Duration, Instant},
};

use nexora::{
    BytesMut, DnsCache, HostResolver, HttpClient, Request, Result, SubsystemId,
    proto::http2::{CLIENT_PREFACE, Http2Frame, Http2Settings, decode_frame, encode_frame},
};
use support::{DnsPlan, IntoCheck, MockDns, Slot, TestResult, check, drive_until};

fn address(port: u16) -> Vec<SocketAddr> {
    vec![SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        port,
    )]
}

#[test]
fn cache_serves_live_entries_and_drops_expired_ones() {
    let now = Instant::now();
    let mut cache = DnsCache::new(4);
    cache.insert(
        "Example.COM.",
        443,
        address(443),
        Duration::from_secs(30),
        now,
    );
    assert_eq!(
        cache.lookup("example.com", 443, now + Duration::from_secs(10)),
        Some(address(443))
    );
    assert!(
        cache
            .lookup("example.com", 443, now + Duration::from_secs(30))
            .is_none()
    );
    assert!(cache.is_empty());
}

#[test]
fn cache_rejects_zero_ttl_and_empty_address_lists() {
    let now = Instant::now();
    let mut cache = DnsCache::new(4);
    cache.insert("a.test", 80, address(80), Duration::ZERO, now);
    cache.insert("b.test", 80, Vec::new(), Duration::from_secs(30), now);
    assert!(cache.is_empty());
}

#[test]
fn cache_evicts_the_earliest_expiring_entry() {
    let now = Instant::now();
    let mut cache = DnsCache::new(1);
    cache.insert("short.test", 80, address(80), Duration::from_secs(5), now);
    cache.insert("long.test", 80, address(80), Duration::from_secs(60), now);
    assert_eq!(cache.len(), 1);
    assert!(
        cache
            .lookup("short.test", 80, now + Duration::from_secs(1))
            .is_none()
    );
    assert!(
        cache
            .lookup("long.test", 80, now + Duration::from_secs(1))
            .is_some()
    );
}

#[test]
fn overrides_win_over_cached_answers_and_ip_literals() -> Result<()> {
    let options = cares::ResolverOptions::builder().build()?;
    let mut resolver =
        HostResolver::new(SubsystemId::new_unchecked(9), options, "127.0.0.1:53", 1)?;
    let now = Instant::now();
    let override_address = vec![SocketAddr::from(([192, 0, 2, 7], 443))];
    resolver.resolve_host(
        "Static.Example.",
        443,
        vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7))],
    );
    assert_eq!(
        resolver.lookup_static_or_cache("static.example", 443, now),
        Some(override_address.clone())
    );
    assert_eq!(
        resolver.lookup_static_or_cache("127.0.0.1", 8080, now),
        Some(vec![SocketAddr::from(([127, 0, 0, 1], 8080))])
    );
    resolver.store_cache(
        "static.example",
        443,
        address(443),
        Duration::from_secs(60),
        now,
    );
    assert_eq!(
        resolver.lookup_static_or_cache("static.example", 443, now),
        Some(override_address)
    );
    resolver.resolve_host("static.example", 443, Vec::new());
    assert_eq!(
        resolver.lookup_static_or_cache("static.example", 443, now),
        Some(address(443))
    );
    resolver.clear_static("static.example", 443);
    assert!(
        resolver
            .lookup_static_or_cache("static.example", 443, now)
            .is_none()
    );
    Ok(())
}

#[test]
fn families_merge_and_expire_independently() {
    let mut cache = DnsCache::new(1);
    let now = Instant::now();
    let v4 = address(443);
    let v6 = SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 443));
    cache.insert("test", 443, v4.clone(), Duration::from_secs(2), now);
    cache.insert("TEST.", 443, vec![v6], Duration::from_secs(5), now);
    let both = cache.lookup("test", 443, now).unwrap_or_default();
    assert!(both.contains(&v4[0]) && both.contains(&v6));
    assert_eq!(
        cache.lookup("test", 443, now + Duration::from_secs(2)),
        Some(vec![v6])
    );
    assert!(
        cache
            .lookup("test", 443, now + Duration::from_secs(5))
            .is_none()
    );
}

fn read_peer(peer: &mut TcpStream, input: &mut BytesMut) -> Result<()> {
    let mut buf = [0; 4096];
    match peer.read(&mut buf) {
        Ok(0) => return Err(nexora::Error::ConnectionClosed),
        Ok(n) => input.extend_from_slice(&buf[..n]),
        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

fn expansion(h2: bool, refused: bool) -> TestResult {
    let _exclusive = support::exclusive();
    let dns = MockDns::spawn(DnsPlan::answer(vec![Ipv4Addr::LOCALHOST]).with_ttl(0)).t()?;
    let listener = TcpListener::bind("127.0.0.1:0").t()?;
    listener.set_nonblocking(true).t()?;
    let url = format!("http://expand.test:{}/", listener.local_addr().t()?.port());
    let mut ring = support::proactor().t()?;
    let mut config = support::client_config(1, 2).t()?;
    config.http2_prior_knowledge = h2;
    config.pool.max_connections_per_origin = 2;
    config.dns_servers_csv = Some(dns.servers_csv());
    let mut client = HttpClient::new(&mut ring, config).t()?;
    let first = Slot::new();
    let done = first.clone();
    client
        .submit(&mut ring, Request::get(&url).t()?, move |_, _, r| {
            done.set(r)
        })
        .t()?;
    let mut peer = None;
    let mut input = BytesMut::new();
    let mut preface = false;
    let mut headers = false;
    let mut ack = false;
    check(
        drive_until(
            &mut ring,
            |ring| {
                client.drive(ring)?;
                if peer.is_none()
                    && let Ok((mut socket, _)) = listener.accept()
                {
                    socket.set_nonblocking(true)?;
                    if h2 {
                        let mut bytes = BytesMut::new();
                        encode_frame(
                            &Http2Frame::Settings {
                                ack: false,
                                settings: Http2Settings {
                                    enable_push: false,
                                    max_concurrent_streams: 1,
                                    ..Http2Settings::default()
                                },
                            },
                            &mut bytes,
                        )?;
                        socket.write_all(bytes.as_slice())?;
                    }
                    peer = Some(socket);
                }
                let Some(socket) = peer.as_mut() else {
                    return Ok(false);
                };
                read_peer(socket, &mut input)?;
                if !h2 {
                    return Ok(input.as_slice().ends_with(b"\r\n\r\n"));
                }
                if !preface {
                    if input.len() < CLIENT_PREFACE.len() {
                        return Ok(false);
                    }
                    assert!(input.as_slice().starts_with(CLIENT_PREFACE));
                    input.advance(CLIENT_PREFACE.len());
                    preface = true;
                }
                while let Some(frame) = decode_frame(&mut input, 16384)? {
                    headers |= matches!(frame, Http2Frame::Headers { stream_id: 1, .. });
                    ack |= matches!(frame, Http2Frame::Settings { ack: true, .. });
                }
                Ok(headers && ack)
            },
            Duration::from_secs(1),
        )
        .t()?,
        "first request not active",
    )?;
    let mut peer = peer.ok_or("missing socket")?;
    input.clear();
    let before = dns.udp_queries();
    dns.set_plan(if refused {
        DnsPlan::answer(vec![Ipv4Addr::new(127, 0, 0, 2)])
    } else {
        DnsPlan::script(support::DnsAction::Drop)
    });
    let second = Slot::new();
    let done = second.clone();
    client
        .submit(&mut ring, Request::get(&url).t()?, move |_, _, r| {
            done.set(r)
        })
        .t()?;
    check(
        drive_until(
            &mut ring,
            |ring| {
                client.drive(ring)?;
                Ok(dns.udp_queries() >= before + 2)
            },
            Duration::from_secs(1),
        )
        .t()?,
        "refresh missing",
    )?;
    let until = Instant::now() + Duration::from_millis(30);
    while Instant::now() < until {
        client.drive(&mut ring).t()?;
    }
    assert_eq!(dns.udp_queries(), before + 2);
    let reply = |socket: &mut TcpStream, id| -> TestResult {
        if h2 {
            let mut bytes = BytesMut::new();
            encode_frame(
                &Http2Frame::Headers {
                    stream_id: id,
                    end_headers: true,
                    end_stream: true,
                    header_block: nexora::Bytes::from_static(&[0x88]),
                },
                &mut bytes,
            )
            .t()?;
            socket.write_all(bytes.as_slice()).t()
        } else {
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .t()
        }
    };
    reply(&mut peer, 1)?;
    check(
        drive_until(
            &mut ring,
            |ring| {
                client.drive(ring)?;
                read_peer(&mut peer, &mut input)?;
                if !h2 {
                    return Ok(input.as_slice().ends_with(b"\r\n\r\n"));
                }
                while let Some(frame) = decode_frame(&mut input, 16384)? {
                    if matches!(frame, Http2Frame::Headers { stream_id: 3, .. }) {
                        return Ok(true);
                    }
                }
                Ok(false)
            },
            Duration::from_millis(500),
        )
        .t()?,
        "freed sibling stayed hidden",
    )?;
    reply(&mut peer, 3)?;
    check(
        drive_until(
            &mut ring,
            |ring| {
                client.drive(ring)?;
                Ok(second.calls() == 1)
            },
            Duration::from_millis(500),
        )
        .t()?,
        "second response missing",
    )?;
    first.take().ok_or("first missing")?.t()?;
    second.take().ok_or("second missing")?.t()?;
    client.shutdown(&mut ring);
    Ok(())
}

#[test]
fn refused_expansion_reuses_busy_peer() -> TestResult {
    expansion(false, true)
}
#[test]
fn pending_dns_allows_keepalive_reuse() -> TestResult {
    expansion(false, false)
}
#[test]
fn pending_dns_allows_h2_reuse() -> TestResult {
    expansion(true, false)
}

#[test]
fn expired_ipv4_triggers_fresh_query() -> TestResult {
    let _exclusive = support::exclusive();
    let initial = Ipv4Addr::new(127, 0, 0, 2);
    let dns = MockDns::spawn(
        DnsPlan::dual(vec![initial], vec![Ipv6Addr::LOCALHOST])
            .with_ttl(1)
            .with_v6_ttl(60),
    )
    .t()?;
    let mut ring = support::proactor().t()?;
    let mut cfg = support::client_config(1, 2).t()?;
    cfg.dns_servers_csv = Some(dns.servers_csv());
    let mut client = HttpClient::new(&mut ring, cfg).t()?;
    let listener = TcpListener::bind((initial, 0)).t()?;
    let port = listener.local_addr().t()?.port();
    let next = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).t()?;
    let mut before = 0;
    for listener in [listener, next] {
        listener.set_nonblocking(true).t()?;
        let result = Slot::new();
        let done = result.clone();
        client
            .submit(
                &mut ring,
                Request::get(&format!("http://families.test:{port}/")).t()?,
                move |_, _, r| done.set(r),
            )
            .t()?;
        let mut peer = None;
        let mut input = BytesMut::new();
        let reached = drive_until(
            &mut ring,
            |ring| {
                client.drive(ring)?;
                if peer.is_none()
                    && let Ok((socket, _)) = listener.accept()
                {
                    socket.set_nonblocking(true)?;
                    peer = Some(socket);
                }
                if let Some(socket) = peer.as_mut() {
                    read_peer(socket, &mut input)?;
                    if input.as_slice().ends_with(b"\r\n\r\n") {
                        socket.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )?;
                        return Ok(true);
                    }
                }
                Ok(false)
            },
            Duration::from_secs(1),
        )
        .t()?;
        check(reached, "new A record did not reach the listener")?;
        check(dns.udp_queries() > before, "no fresh DNS query")?;
        check(
            drive_until(
                &mut ring,
                |ring| {
                    client.drive(ring)?;
                    Ok(result.calls() == 1)
                },
                Duration::from_secs(1),
            )
            .t()?,
            "response missing",
        )?;
        result.take().ok_or("no response")?.t()?;
        if before == 0 {
            before = dns.udp_queries();
            assert!(before >= 2);
            dns.set_plan(DnsPlan::answer(vec![Ipv4Addr::LOCALHOST]));
            std::thread::sleep(Duration::from_millis(1100));
        }
    }
    client.shutdown(&mut ring);
    Ok(())
}
