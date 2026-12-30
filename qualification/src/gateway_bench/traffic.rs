use std::{cell::Cell, net::SocketAddr};

use nexora::{
    ClientConfig, HttpClient, ProactorConfig, ProactorMode, SqPollConfig, WebSocketMessage,
    WebSocketServerSession, WebSocketUpgradeHandler,
};

use super::*;
struct Ws;
impl WebSocketUpgradeHandler for Ws {
    fn on_message(
        &mut self,
        s: &mut WebSocketServerSession,
        m: WebSocketMessage,
    ) -> nexora::Result<()> {
        if matches!(m, WebSocketMessage::Text(_) | WebSocketMessage::Binary(_)) {
            s.send(m)?
        }
        Ok(())
    }
}
fn gateway() -> Check<Live> {
    let mut live = Live::new(ServerConfig::default())?;
    live.server = live.server.with_websocket_handler("/echo", Ws);
    Ok(live)
}
pub fn serve() -> Check {
    let mut live = gateway()?;
    println!("{}", live.server.local_addr().port());
    loop {
        live.ring.wait_completions(1, None, &mut live.server)?;
        live.server.drive(&mut live.ring)?;
    }
}
fn read(s: &mut TcpStream, mut pump: impl FnMut() -> Check, stop: &[u8]) -> Check<Vec<u8>> {
    let mut data = Vec::new();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(3) && data.len() < 8192 {
        pump()?;
        let mut buf = [0; 1024];
        match s.read(&mut buf) {
            Ok(0) => return Err("WS EOF".into()),
            Ok(n) => data.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e.into()),
        }
        if data.ends_with(stop) {
            return Ok(data);
        }
    }
    Err("WS timeout".into())
}
fn ws(addr: SocketAddr, pump: impl FnMut() -> Check) -> Check<TcpStream> {
    let mut s = TcpStream::connect(addr)?;
    s.set_nodelay(true)?;
    s.write_all(b"GET /echo HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")?;
    s.set_nonblocking(true)?;
    let reply = read(&mut s, pump, b"\r\n\r\n")?;
    if !reply.starts_with(b"HTTP/1.1 101 ")
        || !std::str::from_utf8(&reply)?.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
    {
        return Err("WS upgrade".into());
    }
    Ok(s)
}
fn send_ws(s: &mut TcpStream) -> Check {
    let mut frame = [0x82, 0x82, 0, 0, 0, 0, b'o', b'k'];
    // SAFETY: frame has four writable bytes starting at offset two.
    if unsafe { libc::getrandom(frame[2..6].as_mut_ptr().cast(), 4, 0) } != 4 {
        return Err(std::io::Error::last_os_error().into());
    }
    frame[6] ^= frame[2];
    frame[7] ^= frame[3];
    s.write_all(&frame)?;
    Ok(())
}
fn echo(s: &mut TcpStream, pump: impl FnMut() -> Check) -> Check {
    send_ws(s)?;
    if read(s, pump, b"ok")? != b"\x82\x02ok" {
        return Err("WS echo mismatch".into());
    }
    Ok(())
}
fn new_ring(sq: bool) -> Check<Proactor> {
    let mut config = ProactorConfig::default();
    if sq {
        // SAFETY: the kernel fills an initialized cpu_set_t of exactly the supplied size.
        let cpu = unsafe {
            let mut set = std::mem::zeroed::<libc::cpu_set_t>();
            if libc::sched_getaffinity(0, size_of_val(&set), &mut set) != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            (0..libc::CPU_SETSIZE as usize)
                .rev()
                .find(|i| libc::CPU_ISSET(*i, &set))
                .ok_or("CPU affinity")?
        };
        config.mode = ProactorMode::SqPoll(SqPollConfig::pinned(cpu as u32));
    }
    let mut ring = Proactor::new(config)?;
    if sq {
        // Proactor always creates the poller with SQ_AFF. Restore the caller's
        // full allowed set on the thread identified by this private ring.
        // SAFETY: the fresh ring is owned and borrowed exclusively until its fd is copied.
        let fd = unsafe { ring.ring_mut().as_ref() }
            .ok_or("missing SQ ring")?
            .as_raw_fd();
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))?;
        let tid = info
            .lines()
            .find_map(|l| l.strip_prefix("SqThread:"))
            .ok_or("no SQ thread")?
            .trim()
            .parse::<i32>()?;
        if tid <= 0 {
            return Err("invalid SQ thread".into());
        }
        // SAFETY: both syscalls use a live cpu_set_t. The private ring stays open
        // so its kernel thread cannot be recycled during this operation.
        unsafe {
            let mut set = std::mem::zeroed::<libc::cpu_set_t>();
            if libc::sched_getaffinity(0, size_of_val(&set), &mut set) != 0
                || libc::sched_setaffinity(tid, size_of_val(&set), &set) != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
        }
    }
    Ok(ring)
}
struct Http {
    ring: Proactor,
    client: HttpClient,
    url: String,
    version: nexora::Version,
}
impl Http {
    fn new(addr: SocketAddr, h2: bool) -> Check<Self> {
        let mut ring = new_ring(false)?;
        let client = HttpClient::new(
            &mut ring,
            ClientConfig {
                http2_prior_knowledge: h2,
                dns_servers_csv: Some("127.0.0.1".into()),
                ..Default::default()
            },
        )?;
        Ok(Self {
            ring,
            client,
            version: if h2 {
                nexora::Version::Http2
            } else {
                nexora::Version::Http11
            },
            url: format!("http://{addr}/"),
        })
    }
    fn one(&mut self, mut pump: impl FnMut() -> Check) -> Check {
        let slot = Rc::new(RefCell::new(None));
        let out = slot.clone();
        self.client
            .submit(&mut self.ring, Request::get(&self.url)?, move |_, _, r| {
                out.replace(Some(r));
            })?;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(3) {
            self.client.drive(&mut self.ring)?;
            pump()?;
            if let Some(result) = slot.take() {
                let r = result?;
                if r.version != self.version
                    || r.status != StatusCode::OK
                    || r.body.as_slice() != b"ok"
                {
                    return Err("HTTP mismatch".into());
                }
                return Ok(());
            }
        }
        Err("HTTP deadline".into())
    }
    fn close(mut self) -> usize {
        self.client.shutdown(&mut self.ring);
        self.ring.operation_count() + self.client.active_request_count()
    }
}
fn send_http(ring: &mut Proactor, stream: &TcpStream, sq: bool) -> Check {
    use liburing::{
        Completion, OperationId, OperationPayload, SubmissionContext, SubsystemId,
        ops::net::prep_send,
    };
    let id = OperationId::pack(
        SubsystemId::new_unchecked(1),
        OperationPayload::new_unchecked(1),
    );
    let mut remaining = GET;
    while !remaining.is_empty() {
        ring.prepare_sqe_with(id, |sqe| {
            // SAFETY: GET is static. The sender owns the socket through completion
            // and drops the ring before the socket on any submission failure.
            unsafe {
                prep_send(
                    sqe,
                    stream.as_raw_fd(),
                    remaining.as_ptr(),
                    remaining.len(),
                    libc::MSG_NOSIGNAL,
                )
            }
        })?;
        let mut sent = None;
        while sent.is_none() {
            let mut complete = |c: Completion, ctx: &mut SubmissionContext<'_>| {
                ctx.claim_completion(c)?;
                sent = Some(c.result);
                Ok(())
            };
            if sq {
                ring.tick(&mut complete)?;
            } else {
                ring.wait_completions(1, None, &mut complete)?;
            }
        }
        let n = sent.ok_or("missing send completion")?;
        if n < 0 {
            return Err(std::io::Error::from_raw_os_error(-n).into());
        }
        if n == 0 {
            return Err("empty send".into());
        }
        remaining = &remaining[n as usize..];
    }
    Ok(())
}

fn replies(
    stream: TcpStream,
    websocket: bool,
    count: usize,
    due: impl Fn(usize) -> Instant,
) -> std::io::Result<Vec<f64>> {
    use std::io::{BufRead, BufReader, Error};
    let mut reader = BufReader::new(stream);
    let mut samples = Vec::with_capacity(count);
    let mut line = String::new();
    for i in 0..count {
        if websocket {
            let mut data = [0; 4];
            reader.read_exact(&mut data)?;
            if data != *b"\x82\x02ok" {
                return Err(Error::other("unexpected WS echo"));
            }
        } else {
            line.clear();
            reader.read_line(&mut line)?;
            if !line.starts_with("HTTP/1.1 200 ") {
                return Err(Error::other("unexpected HTTP status"));
            }
            let mut length = None;
            loop {
                line.clear();
                if reader.read_line(&mut line)? == 0 {
                    return Err(Error::other("truncated response"));
                }
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    length = value.trim().parse::<usize>().ok();
                }
            }
            let mut body = [0; 2];
            if length != Some(body.len()) {
                return Err(Error::other("unexpected HTTP length"));
            }
            reader.read_exact(&mut body)?;
            if body != *b"ok" {
                return Err(Error::other("unexpected HTTP body"));
            }
        }
        samples.push(due(i).elapsed().as_secs_f64() * 1e6);
    }
    Ok(samples)
}

pub fn measure(kind: &str, port: u16, rate: usize, count: usize) -> Check {
    if count == 0 || rate == 0 {
        return Err("empty workload".into());
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let websocket = kind == "ws";
    let sq = kind == "sqpoll";
    let mut stream = if websocket {
        ws(addr, || Ok(()))?
    } else {
        TcpStream::connect(addr)?
    };
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let reader = stream.try_clone()?;
    // Give the sender time to set up its private ring before the first deadline.
    let start = Instant::now() + Duration::from_millis(25);
    let due = |i: usize| start + Duration::from_nanos((i * 1_000_000_000 / rate) as u64);
    let (mut samples, elapsed) = std::thread::scope(|scope| -> Check<_> {
        let sender = scope.spawn(move || -> Result<(), String> {
            let mut send = || -> Check {
                let mut ring = if websocket { None } else { Some(new_ring(sq)?) };
                for i in 0..count {
                    while Instant::now() < due(i) {
                        std::hint::spin_loop()
                    }
                    if let Some(ring) = ring.as_mut() {
                        send_http(ring, &stream, sq)?;
                    } else {
                        send_ws(&mut stream)?;
                    }
                }
                if ring.is_some_and(|ring| !ring.is_idle()) {
                    return Err("ring drain".into());
                }
                Ok(())
            };
            send().map_err(|e| e.to_string())
        });
        let samples = replies(reader, websocket, count, due);
        let elapsed = start.elapsed();
        sender.join().map_err(|_| "sender failed")??;
        Ok((samples?, elapsed))
    })?;
    let rps = count as f64 / elapsed.as_secs_f64();
    samples.sort_unstable_by(f64::total_cmp);
    let p = |q: usize| samples[(q * count).div_ceil(1000) - 1];
    println!("{count} {rps} {} {} {}", p(500), p(990), p(999));
    Ok(())
}
fn rss() -> Check<f64> {
    let text = std::fs::read_to_string("/proc/self/status")?;
    let kb = text
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.split_whitespace().next())
        .ok_or("VmRSS")?;
    Ok(kb.parse::<f64>()? / 1024.)
}
pub fn soak(seconds: u64) -> Check {
    let before = fds()?;
    let mut live = gateway()?;
    let addr = live.server.local_addr();
    let mut a = Http::new(addr, false)?;
    let mut b = Http::new(addr, true)?;
    let mut s = ws(addr, || live.step())?;
    let pending = Rc::new(Cell::new(0i64));
    let mut cycle = |schedule: bool| -> Check {
        if schedule {
            for h in [&mut a, &mut b] {
                let signal = pending.clone();
                h.client
                    .set_timer(&mut h.ring, Duration::from_millis(1), move |_, _| {
                        signal.set(signal.get() - 1)
                    })?;
                pending.set(pending.get() + 1);
            }
        }
        a.one(|| live.step())?;
        b.one(|| live.step())?;
        echo(&mut s, || live.step())
    };
    for _ in 0..1000 {
        cycle(false)?;
    }
    let base = rss()?;
    let start = Instant::now();
    let mut operations = 0u64;
    while start.elapsed() < Duration::from_secs(seconds) {
        cycle(operations.is_multiple_of(3072))?;
        operations += 3;
    }
    let drift = rss()? - base;
    let wait = Instant::now();
    while pending.get() > 0 && wait.elapsed() < Duration::from_secs(1) {
        a.client.drive(&mut a.ring)?;
        b.client.drive(&mut b.ring)?;
        live.step()?;
    }
    let timers = pending.get();
    let leaks = a.close() + b.close();
    drop(s);
    live.finish()?;
    println!("{operations} {drift} {} {leaks} {timers}", fds()? - before);
    Ok(())
}
