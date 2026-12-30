use std::{
    cell::RefCell,
    io::{ErrorKind, Read, Write},
    net::TcpStream,
    os::fd::AsRawFd,
    rc::Rc,
    time::{Duration, Instant},
};

use nexora::{
    AlpnProtocol, HttpServer, HttpService, Proactor, Request, RequestContext, Responder, Response,
    ServerConfig, StatusCode, TlsServerConfig,
};

pub type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;
pub fn fds() -> Check<i64> {
    Ok(std::fs::read_dir("/proc/self/fd")?.count() as i64)
}
type Held = Rc<RefCell<Option<Responder>>>;
#[derive(Default)]
pub struct Echo(Held);
impl HttpService for Echo {
    fn call(&mut self, _: &mut RequestContext, r: Request, out: Responder) -> nexora::Result<()> {
        match r.path() {
            "/hold" => {
                self.0.replace(Some(out));
                Ok(())
            }
            "/drop" => Ok(()),
            _ => out.respond(Response::text(StatusCode::OK, "ok")),
        }
    }
}
pub struct Live {
    pub ring: Proactor,
    pub server: HttpServer<Echo>,
    held: Held,
}
impl Live {
    pub fn new(config: ServerConfig) -> Check<Self> {
        let mut ring = Proactor::builder().build()?;
        let held = Held::default();
        let server = HttpServer::bind(
            &mut ring,
            "127.0.0.1:0".parse()?,
            config,
            Echo(held.clone()),
        )?;
        Ok(Self { ring, server, held })
    }
    pub fn step(&mut self) -> Check {
        self.ring.poll_completions(128, &mut self.server)?;
        self.server.drive(&mut self.ring)?;
        Ok(())
    }
    fn until(&mut self, mut done: impl FnMut(&Self) -> Check<bool>) -> Check {
        let start = Instant::now();
        loop {
            self.step()?;
            if done(self)? {
                return Ok(());
            }
            if start.elapsed() > Duration::from_secs(3) {
                return Err("gateway deadline".into());
            }
        }
    }
    fn peer(&self, bytes: &[u8]) -> Check<TcpStream> {
        let mut s = TcpStream::connect(self.server.local_addr())?;
        s.write_all(bytes)?;
        s.set_nonblocking(true)?;
        Ok(s)
    }
    fn receive(&mut self, s: &mut TcpStream, tail: &str, count: usize) -> Check {
        let mut data = Vec::new();
        self.until(|_| {
            let mut buf = [0; 4096];
            match s.read(&mut buf) {
                Ok(0) => return Err(format!("unexpected EOF: {data:?}").into()),
                Ok(n) => data.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e.into()),
            }
            let wire = std::str::from_utf8(&data)?;
            Ok(wire.matches("HTTP/1.1 ").count() == count
                && wire.contains(tail)
                && (tail != "200 OK" || wire.matches("\r\n\r\nok").count() == count))
        })
    }
    fn rejected(&mut self, peer: &mut TcpStream, oversized: bool) -> Check {
        use nexora_proto::http2::{Http2Frame, decode_frame};
        let mut input = nexora::BytesMut::new();
        self.until(|_| {
            let mut buf = [0u8; 4096];
            match peer.read(&mut buf) {
                Ok(0) => return Ok(true),
                Ok(n) => input.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) if e.kind() == ErrorKind::ConnectionReset => return Ok(true),
                Err(e) => return Err(e.into()),
            }
            while let Some(frame) = decode_frame(&mut input, 16384)? {
                match frame {
                    Http2Frame::GoAway { error_code, .. }
                        if error_code != nexora::Http2ErrorCode::NoError =>
                    {
                        return Ok(true);
                    }
                    Http2Frame::RstStream { stream_id: 1, .. } if oversized => return Ok(true),
                    Http2Frame::Settings { .. } | Http2Frame::WindowUpdate { .. } => {}
                    other => {
                        return Err(format!("unexpected response to invalid H2: {other:?}").into());
                    }
                }
            }
            Ok(false)
        })
    }
    fn finish(mut self) -> Check {
        self.until(|live| Ok(live.server.active_connections() == 0))?;
        self.server.initiate_graceful_shutdown(&mut self.ring)?;
        self.until(|live| Ok(live.ring.is_idle()))?;
        self.ring.shutdown_with(&mut self.server)?;
        Ok(())
    }
}
const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
fn reset(s: TcpStream) -> Check {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: s owns the descriptor and linger is readable for the supplied length.
    if unsafe {
        libc::setsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            size_of_val(&linger) as _,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    drop(s);
    Ok(())
}
pub fn lifecycle() -> Check {
    let mut live = Live::new(ServerConfig::default())?;
    let mut pipe = live.peer(&[GET, GET].concat())?;
    live.receive(&mut pipe, "200 OK", 2)?;
    drop(pipe);
    let mut dropped = live.peer(b"GET /drop HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
    live.receive(&mut dropped, "500 ", 1)?;
    drop(dropped);
    for disconnect in [false, true] {
        let mut s = live.peer(b"GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
        live.until(|l| Ok(l.held.borrow().is_some()))?;
        let out = live.held.take().ok_or("missing responder")?;
        let ok = Response::text(StatusCode::OK, "ok");
        if disconnect {
            reset(s)?;
            live.until(|l| Ok(l.server.active_connections() == 0))?;
            if out.respond(ok).is_ok() {
                return Err("accepted response after reset".into());
            }
        } else {
            out.respond(ok)?;
            live.receive(&mut s, "200 OK", 1)?;
        }
    }
    live.finish()
}
pub fn isolation(n: usize, inject: bool) -> Check<usize> {
    let tls = TlsServerConfig::self_signed_for_localhost(&[AlpnProtocol::Http11])?.0;
    let mut live = Live::new(ServerConfig {
        tls: Some(tls),
        max_body_size: 4,
        ..Default::default()
    })?;
    let mut healthy = live.peer(b"")?;
    let mut stalled = None;
    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0";
    let mut failures = 0;
    for i in 0..n {
        let mut bad = None;
        match i {
            0 => {
                // The unified listener accepts plain HTTP even when TLS is configured.
                let mut plain = live.peer(GET)?;
                live.receive(&mut plain, "200 OK", 1)?;
            }
            1 => {
                let mut malformed = live.peer(b"GET / HTTP/1.1\r\nBroken\r\n\r\n")?;
                live.receive(&mut malformed, "400 ", 1)?;
            }
            2 => {
                let empty_ping = b"\0\0\0\x06\0\0\0\0\0";
                bad = Some(live.peer(&[preface.as_slice(), empty_ping].concat())?);
            }
            3 => {
                // HEADERS on stream 1, then a five-byte DATA frame against a four-byte limit.
                let post = b"\0\0\x06\x01\x04\0\0\0\x01\x83\x86\x84\x01\x01a";
                let data = b"\0\0\x05\0\x01\0\0\0\x01abcde";
                bad = Some(live.peer(&[preface.as_slice(), post, data].concat())?);
            }
            4 => reset(live.peer(GET)?)?,
            5 => stalled = Some(live.peer(b"\x16\x03\x01\0\x40")?),
            _ => {}
        }
        if inject && i == 1 {
            healthy.shutdown(std::net::Shutdown::Both)?;
        }
        if let Err(e) = healthy.write_all(GET) {
            if inject && e.kind() == ErrorKind::BrokenPipe {
                failures += 1;
                healthy = live.peer(b"")?;
                continue;
            }
            return Err(e.into());
        }
        live.receive(&mut healthy, "200 OK", 1)?;
        if let Some(mut peer) = bad {
            live.rejected(&mut peer, i == 3)?;
        }
    }
    drop((healthy, stalled));
    live.finish()?;
    Ok(failures)
}
pub mod dns;
pub mod pool;
pub mod redirect;
pub mod traffic;
