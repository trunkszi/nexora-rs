//! One TLS session of the library on a loopback connection, as a client or as an echo server.

use std::{
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, TcpStream},
    process::ExitCode,
    time::Duration,
};

use nexora_proto::{AlpnProtocol, BytesMut, TlsClientConfig, TlsServerConfig, TlsSession};

use super::{
    aws_lc::pem_blocks,
    loopback::{announce, finish, prepare},
    records::{Options, Outcome, as_word, failed, print_record, usage},
};

pub(super) const TIMEOUT: Duration = Duration::from_secs(10);

/// Where a session ended. It is complete after the close_notify of the peer.
pub(super) struct Report {
    pub(super) stage: &'static str,
    pub(super) alpn: &'static str,
    pub(super) received: usize,
}

impl Report {
    /// Runs one session and prints its report. Only a session without an error ends with status 0.
    pub(super) fn of(session: impl FnOnce(&mut Self) -> Outcome<()>) -> Outcome<ExitCode> {
        let mut report = Self {
            stage: "config",
            alpn: "none",
            received: 0,
        };
        let result = session(&mut report);
        let error = match &result {
            Ok(()) => "none".to_owned(),
            Err(error) => as_word(&error.to_string()),
        };
        let Self {
            stage,
            alpn,
            received,
        } = report;
        print_record(&format!(
            "stage={stage} error={error} alpn={alpn} received={received}"
        ))?;
        Ok(ExitCode::from(u8::from(result.is_err())))
    }
}

pub(super) fn alpn_option(options: &Options) -> Outcome<AlpnProtocol> {
    match options.text("--alpn")? {
        "h2" => Ok(AlpnProtocol::Http2),
        "http/1.1" => Ok(AlpnProtocol::Http11),
        other => Err(usage(format!("unknown protocol {other}"))),
    }
}

fn alpn_name(protocol: Option<AlpnProtocol>) -> &'static str {
    match protocol {
        Some(AlpnProtocol::Http2) => "h2",
        Some(AlpnProtocol::Http11) => "http/1.1",
        None => "none",
    }
}

/// The certificate chain and the private key of this side.
fn identity(options: &Options) -> Outcome<(Vec<Vec<u8>>, Vec<u8>)> {
    let chain = pem_blocks(&fs::read_to_string(options.text("--cert")?)?, "CERTIFICATE")?;
    let keys = pem_blocks(&fs::read_to_string(options.text("--key")?)?, "PRIVATE KEY")?;
    let key = keys.into_iter().next();
    Ok((chain, key.ok_or_else(|| failed("no private key"))?))
}

struct Connection {
    stream: TcpStream,
    tls: TlsSession,
    chunk: Vec<u8>,
}

impl Connection {
    fn new(stream: TcpStream, tls: TlsSession) -> Self {
        Self {
            stream,
            tls,
            chunk: vec![0; 16_384],
        }
    }

    fn flush(&mut self) -> Outcome<()> {
        let mut wire = BytesMut::new();
        self.tls.take_ciphertext(&mut wire)?;
        self.stream.write_all(&wire)?;
        Ok(())
    }

    /// Passes one read of the socket to the session and sends its answer, which may be an alert.
    fn advance(&mut self) -> Outcome<()> {
        let count = self.stream.read(&mut self.chunk)?;
        let result = if count == 0 {
            self.tls.feed_eof()
        } else {
            self.tls.feed_ciphertext(&self.chunk[..count]).map(drop)
        };
        if let Err(error) = result {
            // The peer may already be gone. The error of the session is the one that counts.
            if self.flush().is_ok() {
                finish(&mut self.stream)?;
            }
            return Err(error.into());
        }
        self.flush()
    }

    fn handshake(&mut self, report: &mut Report) -> Outcome<()> {
        report.stage = "handshake";
        self.flush()?;
        while self.tls.is_handshaking() {
            self.advance()?;
        }
        report.stage = "exchange";
        report.alpn = alpn_name(self.tls.alpn_protocol());
        Ok(())
    }

    /// Appends the next plaintext. Returns false after the close_notify of the peer.
    fn receive(&mut self, plaintext: &mut BytesMut) -> Outcome<bool> {
        // The last flight of a handshake may already carry data.
        while self.tls.read_plaintext(plaintext)? == 0 {
            if !self.tls.wants_read() {
                return Ok(false);
            }
            self.advance()?;
        }
        Ok(true)
    }

    fn send(&mut self, mut plaintext: &[u8]) -> Outcome<()> {
        while !plaintext.is_empty() {
            let accepted = self.tls.write_plaintext(plaintext)?;
            plaintext = &plaintext[accepted..];
            self.flush()?;
        }
        Ok(())
    }

    fn close(&mut self) -> Outcome<()> {
        self.tls.send_close_notify();
        self.flush()
    }
}

fn optional_file(options: &Options, name: &str) -> Outcome<Vec<u8>> {
    Ok(match options.get(name) {
        Some(path) => fs::read(path)?,
        None => Vec::new(),
    })
}

fn contains(text: &[u8], wanted: &[u8]) -> bool {
    wanted.is_empty() || text.windows(wanted.len()).any(|part| part == wanted)
}

fn client(options: &Options, report: &mut Report) -> Outcome<()> {
    let request = optional_file(options, "--send")?;
    let wanted = optional_file(options, "--expect")?;
    let roots = fs::read(options.text("--ca")?)?;
    let mut config = TlsClientConfig::with_pem_root_certificates(&roots, &[alpn_option(options)?])?;
    if options.has("--cert") {
        let (chain, key) = identity(options)?;
        config = config.with_client_auth(chain, key)?;
    }
    let tls = TlsSession::new_client(&config, options.text("--server-name")?)?;
    report.stage = "connect";
    let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, options.port()?))?;
    prepare(&stream, TIMEOUT, TIMEOUT)?;
    let mut connection = Connection::new(stream, tls);
    connection.handshake(report)?;
    connection.send(&request)?;

    let mut received = BytesMut::new();
    let mut closing = options.has("--until-peer-closes");
    loop {
        if !closing && contains(&received, &wanted) {
            connection.close()?;
            closing = true;
            report.stage = "closing";
        }
        let open = connection.receive(&mut received);
        report.received = received.len();
        if !open? {
            break;
        }
    }
    if !contains(&received, &wanted) {
        return Err(failed(
            "the peer closed the session before the reply was complete",
        ));
    }
    report.stage = "complete";
    Ok(())
}

fn server(options: &Options, report: &mut Report) -> Outcome<()> {
    let alpn = [alpn_option(options)?];
    let (chain, key) = identity(options)?;
    let config = match options.get("--ca") {
        Some(path) => {
            let roots = pem_blocks(&fs::read_to_string(path)?, "CERTIFICATE")?;
            TlsServerConfig::from_der_with_client_auth(chain, key, &roots, &alpn)?
        }
        None => TlsServerConfig::from_der(chain, key, &alpn)?,
    };
    let tls = TlsSession::new_server(&config)?;
    report.stage = "connect";
    let (stream, _) = announce()?.accept()?;
    prepare(&stream, TIMEOUT, TIMEOUT)?;
    let mut connection = Connection::new(stream, tls);
    connection.handshake(report)?;
    let mut plaintext = BytesMut::new();
    while connection.receive(&mut plaintext)? {
        report.received += plaintext.len();
        connection.send(&plaintext)?;
        plaintext.clear();
    }
    connection.close()?;
    finish(&mut connection.stream)?;
    report.stage = "complete";
    Ok(())
}

pub fn run_client(options: &Options) -> Outcome<ExitCode> {
    Report::of(|report| client(options, report))
}

pub fn run_server(options: &Options) -> Outcome<ExitCode> {
    Report::of(|report| server(options, report))
}
