use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};

use nexora::{ClientConfig, Error, HttpClient};

use super::*;
struct Dns {
    udp: UdpSocket,
    tcp: TcpListener,
    peers: Vec<(TcpStream, Vec<u8>)>,
    pending: Vec<(Instant, SocketAddr, Vec<u8>)>,
    counts: [usize; 2],
    fallback: usize,
}
impl Dns {
    fn new() -> Check<Self> {
        let udp = UdpSocket::bind("127.0.0.1:0")?;
        let tcp = TcpListener::bind("127.0.0.1:0")?;
        udp.set_nonblocking(true)?;
        tcp.set_nonblocking(true)?;
        Ok(Self {
            udp,
            tcp,
            peers: vec![],
            pending: vec![],
            counts: [0; 2],
            fallback: 0,
        })
    }
    fn poll(&mut self, case: &str) -> Check {
        let mut buf = [0u8; 4096];
        while let Ok((n, addr)) = self.udp.recv_from(&mut buf) {
            let q = &buf[..n];
            let end = question_end(q).ok_or("DNS question")?;
            let aaaa = q[end - 3] == 28;
            self.counts[usize::from(aaaa)] += 1;
            if matches!(case, "timeout" | "cancel" | "shutdown") {
                continue;
            }
            let delay = matches!((case, aaaa), ("late_a", false) | ("late_aaaa", true));
            let mut v4 = vec![Ipv4Addr::LOCALHOST];
            let mut v6 = vec![Ipv6Addr::LOCALHOST];
            if case == "dead" {
                v4.insert(0, Ipv4Addr::new(127, 0, 0, 2));
                v6.clear()
            }
            if case == "empty" {
                v4.clear();
                v6.clear()
            }
            let reply = build_response(q, &v4, &v6, case == "tcp", false, 1).ok_or("DNS reply")?;
            self.pending.push((
                Instant::now() + Duration::from_millis(if delay { 25 } else { 0 }),
                addr,
                reply,
            ));
        }
        self.pending.sort_by_key(|r| std::cmp::Reverse(r.0));
        for i in (0..self.pending.len()).rev() {
            if self.pending[i].0 <= Instant::now() {
                let (_, addr, bytes) = self.pending.swap_remove(i);
                self.udp.send_to(&bytes, addr)?;
            }
        }
        while let Ok((s, _)) = self.tcp.accept() {
            s.set_nonblocking(true)?;
            self.peers.push((s, vec![]))
        }
        for (s, input) in &mut self.peers {
            match s.read(&mut buf) {
                Ok(n) => input.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e.into()),
            }
            while input.len() >= 2 {
                let end = 2 + usize::from(u16::from_be_bytes([input[0], input[1]]));
                if input.len() < end {
                    break;
                }
                let reply = build_response(
                    &input[2..end],
                    &[Ipv4Addr::LOCALHOST],
                    &[Ipv6Addr::LOCALHOST],
                    false,
                    false,
                    1,
                )
                .ok_or("TCP question")?;
                s.write_all(&(reply.len() as u16).to_be_bytes())?;
                s.write_all(&reply)?;
                input.drain(..end);
                self.fallback += 1;
            }
        }
        Ok(())
    }
}
pub fn dual_stack() -> Check {
    // Never attempt ::1 on hosts that route it outside the local namespace.
    let _local = TcpListener::bind((Ipv6Addr::LOCALHOST, 0))?;
    for case in [
        "dual",
        "tcp",
        "late_a",
        "late_aaaa",
        "dead",
        "ttl",
        "empty",
        "timeout",
        "cancel",
        "shutdown",
    ] {
        eprintln!("DNS {case}");
        let mut live = Live::new(ServerConfig::default())?;
        let mut dns = Dns::new()?;
        let mut client = HttpClient::new(
            &mut live.ring,
            ClientConfig {
                dns_servers_csv: Some(format!(
                    "dns://127.0.0.1:{}?tcpport={}",
                    dns.udp.local_addr()?.port(),
                    dns.tcp.local_addr()?.port()
                )),
                request_timeout: Duration::from_millis(if case == "timeout" { 150 } else { 2000 }),
                ..Default::default()
            },
        )?;
        for round in 0..=usize::from(case == "ttl") {
            if round == 1 {
                std::thread::sleep(Duration::from_millis(1100))
            }
            let before = dns.counts;
            let done = Rc::new(RefCell::new(None));
            let output = done.clone();
            let mut req = Request::get(&format!(
                "http://dual.test:{}/",
                live.server.local_addr().port()
            ))?;
            if case == "ttl" {
                req.headers.insert("connection", "close");
            }
            let id = client.submit(&mut live.ring, req, move |_, _, r| {
                output.replace(Some(r));
            })?;
            let start = Instant::now();
            loop {
                dns.poll(case)?;
                live.server.drive(&mut live.ring)?;
                client.drive_with(&mut live.ring, &mut live.server)?;
                if dns.counts.iter().zip(before).all(|(a, b)| *a > b) && done.borrow().is_none() {
                    if case == "cancel" && !client.cancel(&mut live.ring, id) {
                        return Err("cancel missed".into());
                    }
                    if case == "shutdown" {
                        client.shutdown_with(&mut live.ring, &mut live.server)?;
                    }
                }
                if done.borrow().is_some() && dns.pending.is_empty() {
                    break;
                }
                if start.elapsed() > Duration::from_secs(3) {
                    return Err("DNS deadline".into());
                }
            }
            if dns.counts.iter().zip(before).any(|(a, b)| *a <= b)
                || (case == "tcp" && dns.fallback == 0)
            {
                return Err(format!("missing query: {:?}", dns.counts).into());
            }
            match (case, done.take().ok_or("missing result")?) {
                ("cancel" | "shutdown", Err(Error::Cancelled))
                | ("timeout", Err(Error::Timeout))
                | ("empty", Err(Error::DnsResolutionFailed { .. })) => {}
                ("dual" | "tcp" | "late_a" | "late_aaaa" | "dead" | "ttl", Ok(r))
                    if r.body.as_slice() == b"ok" => {}
                (_, other) => {
                    return Err(format!(
                        "unexpected {other:?} counts={:?} active={}",
                        dns.counts,
                        live.server.active_connections()
                    )
                    .into());
                }
            }
        }
        client.shutdown_with(&mut live.ring, &mut live.server)?;
        drop(client);
        live.finish()?;
    }
    Ok(())
}
fn build_response(
    query: &[u8],
    v4: &[Ipv4Addr],
    v6: &[Ipv6Addr],
    truncated: bool,
    nxdomain: bool,
    ttl: u32,
) -> Option<Vec<u8>> {
    if query.len() < 12 || u16::from_be_bytes([query[4], query[5]]) == 0 {
        return None;
    }
    let end = question_end(query)?;
    let qtype = u16::from_be_bytes([query[end - 4], query[end - 3]]);
    let records: Vec<Vec<u8>> = if truncated {
        Vec::new()
    } else if qtype == 1 {
        v4.iter().map(|ip| record(1, &ip.octets(), ttl)).collect()
    } else if qtype == 28 {
        v6.iter().map(|ip| record(28, &ip.octets(), ttl)).collect()
    } else {
        Vec::new()
    };
    let mut flags0 = 0x84 | (query[2] & 0x01);
    if truncated {
        flags0 |= 0x02;
    }
    let flags1 = 0x80 | (u8::from(nxdomain) * 3);
    let mut out = Vec::with_capacity(end + records.len() * 28);
    out.extend_from_slice(&query[..2]);
    out.push(flags0);
    out.push(flags1);
    out.extend_from_slice(&query[4..6]);
    out.extend_from_slice(&(records.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0]);
    out.extend_from_slice(&query[12..end]);
    for record in records {
        out.extend_from_slice(&record);
    }
    Some(out)
}

fn record(kind: u16, data: &[u8], ttl: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(12 + data.len());
    bytes.extend_from_slice(&[0xc0, 0x0c]);
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes.extend_from_slice(&[0x00, 0x01]);
    bytes.extend_from_slice(&ttl.to_be_bytes());
    bytes.extend_from_slice(&(data.len() as u16).to_be_bytes());
    bytes.extend_from_slice(data);
    bytes
}

fn question_end(message: &[u8]) -> Option<usize> {
    let mut offset = 12usize;
    let mut hops = 0u8;
    loop {
        if offset >= message.len() || hops > 16 {
            return None;
        }
        let label = message[offset];
        if label == 0 {
            offset += 1;
            break;
        }
        if label & 0xc0 == 0xc0 {
            offset += 2;
            break;
        }
        offset += 1 + usize::from(label);
        hops += 1;
    }
    (offset + 4 <= message.len()).then_some(offset + 4)
}
