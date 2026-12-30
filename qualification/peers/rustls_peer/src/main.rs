//! One side of a TLS 1.3 session on the loopback interface, driven by rustls.
//!
//! The client sends a payload and expects it back. The server returns the payload and then waits
//! for close_notify.

use std::{
    collections::HashMap,
    error::Error,
    fs,
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, ProtocolVersion, RootCertStore, ServerConfig,
    ServerConnection, SideData, StreamOwned,
    crypto::{CryptoProvider, ring},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    server::WebPkiClientVerifier,
    version::TLS13,
};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

type Outcome<T> = Result<T, Box<dyn Error>>;

const TIMEOUT: Duration = Duration::from_secs(15);

struct Options(HashMap<String, String>);

impl Options {
    fn parse(mut arguments: impl Iterator<Item = String>) -> Outcome<Self> {
        let mut values = HashMap::new();
        while let Some(name) = arguments.next() {
            let name = name.strip_prefix("--").ok_or("options start with --")?;
            values.insert(
                name.to_owned(),
                arguments.next().ok_or("option without a value")?,
            );
        }
        Ok(Self(values))
    }

    fn has(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    fn text(&self, name: &str) -> Outcome<&str> {
        self.0
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| format!("--{name} is missing").into())
    }

    fn certificates(&self, name: &str) -> Outcome<Vec<CertificateDer<'static>>> {
        Ok(CertificateDer::pem_file_iter(self.text(name)?)?.collect::<Result<_, _>>()?)
    }

    fn key(&self) -> Outcome<PrivateKeyDer<'static>> {
        Ok(PrivateKeyDer::from_pem_file(self.text("key")?)?)
    }

    fn roots(&self) -> Outcome<Arc<RootCertStore>> {
        let mut roots = RootCertStore::empty();
        for certificate in self.certificates("ca")? {
            roots.add(certificate)?;
        }
        Ok(Arc::new(roots))
    }

    /// Keeps only the requested suite, so a finished handshake proves that it was negotiated.
    fn provider(&self) -> Outcome<Arc<CryptoProvider>> {
        let wanted = self.text("cipher")?;
        #[expect(
            deprecated,
            reason = "aws-lc-rs would test the library behind nexora against itself"
        )]
        let mut provider = ring::default_provider();
        provider
            .cipher_suites
            .retain(|suite| iana_name(suite.suite()) == wanted);
        if provider.cipher_suites.is_empty() {
            return Err(format!("unknown cipher suite {wanted}").into());
        }
        Ok(Arc::new(provider))
    }
}

/// rustls writes TLS13_AES_128_GCM_SHA256 for the suite that IANA calls TLS_AES_128_GCM_SHA256.
fn iana_name(suite: rustls::CipherSuite) -> String {
    format!("{suite:?}").replacen("TLS13_", "TLS_", 1)
}

fn describe<Side: SideData>(
    connection: &ConnectionCommon<Side>,
    received: usize,
) -> Outcome<String> {
    if connection.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err("the session does not use TLS 1.3".into());
    }
    let cipher = iana_name(
        connection
            .negotiated_cipher_suite()
            .ok_or("no cipher suite")?
            .suite(),
    );
    let alpn = std::str::from_utf8(connection.alpn_protocol().unwrap_or_default())?;
    let certificates = connection.peer_certificates().map_or(0, <[_]>::len);
    Ok(format!(
        r#"{{"version":"TLS 1.3","cipher":"{cipher}","alpn":"{alpn}","peer_certificates":{certificates},"received":{received}}}"#
    ))
}

fn receive(stream: &mut impl Read, payload: &[u8]) -> Outcome<()> {
    let mut received = vec![0; payload.len()];
    stream.read_exact(&mut received)?;
    if received != payload {
        return Err("the payload changed in transit".into());
    }
    Ok(())
}

fn client(options: &Options, payload: &[u8]) -> Outcome<String> {
    let builder = ClientConfig::builder_with_provider(options.provider()?)
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(options.roots()?);
    let mut config = if options.has("cert") {
        builder.with_client_auth_cert(options.certificates("cert")?, options.key()?)?
    } else {
        builder.with_no_client_auth()
    };
    config.alpn_protocols = vec![options.text("alpn")?.into()];
    let name = ServerName::try_from(options.text("server-name")?.to_owned())?;
    let connection = ClientConnection::new(Arc::new(config), name)?;
    let socket = TcpStream::connect((Ipv4Addr::LOCALHOST, options.text("port")?.parse()?))?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    let mut stream = StreamOwned::new(connection, socket);
    stream.write_all(payload)?;
    stream.flush()?;
    receive(&mut stream, payload)?;
    stream.conn.send_close_notify();
    stream.flush()?;
    describe(&stream.conn, payload.len())
}

fn server(options: &Options, payload: &[u8]) -> Outcome<String> {
    let provider = options.provider()?;
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&TLS13])?;
    let builder = if options.has("ca") {
        builder.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(options.roots()?, provider).build()?,
        )
    } else {
        builder.with_no_client_auth()
    };
    let mut config = builder.with_single_cert(options.certificates("cert")?, options.key()?)?;
    config.alpn_protocols = vec![options.text("alpn")?.into()];
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    println!("{}", listener.local_addr()?.port());
    let (socket, _) = listener.accept()?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    let mut stream = StreamOwned::new(ServerConnection::new(Arc::new(config))?, socket);
    receive(&mut stream, payload)?;
    stream.write_all(payload)?;
    stream.flush()?;
    // rustls reports a TCP connection that ends without close_notify as an unexpected EOF.
    if stream.read(&mut [0])? != 0 {
        return Err("unexpected bytes after the payload".into());
    }
    stream.conn.send_close_notify();
    stream.flush()?;
    describe(&stream.conn, payload.len())
}

fn run() -> Outcome<String> {
    let mut arguments = std::env::args().skip(1);
    let mode = arguments
        .next()
        .ok_or("the first argument is client or server")?;
    let options = Options::parse(arguments)?;
    let payload = fs::read(options.text("payload")?)?;
    match mode.as_str() {
        "client" => client(&options, &payload),
        "server" => server(&options, &payload),
        _ => Err("the first argument is client or server".into()),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
