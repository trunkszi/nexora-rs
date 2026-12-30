//! TLS conversations whose outcome must not depend on ciphertext fragmentation.
use nexora_proto::{AlpnProtocol, BytesMut, Result, TlsClientConfig, TlsServerConfig, TlsSession};

use super::equivalence::{Entry, Framing, Plan, Random, Transcript};

/// How the client ends the conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    CloseNotify,
    Truncated,
}

/// One handshake with payloads in both directions.
#[derive(Debug, Clone)]
pub struct Conversation {
    pub name: String,
    pub client_alpn: Vec<AlpnProtocol>,
    pub server_alpn: Vec<AlpnProtocol>,
    pub trusted: bool,
    pub upload: Vec<u8>,
    pub download: Vec<u8>,
    pub ending: Ending,
}

/// Identities shared by all conversations. Key generation dominates a handshake.
pub struct Identities {
    entries: Vec<(Vec<AlpnProtocol>, TlsServerConfig, Vec<u8>)>,
}
impl Identities {
    /// # Errors
    /// Returns certificate generation errors.
    pub fn new() -> Result<Self> {
        let choices: [&[AlpnProtocol]; 4] = [
            &[],
            &[AlpnProtocol::Http11],
            &[AlpnProtocol::Http2],
            &[AlpnProtocol::Http2, AlpnProtocol::Http11],
        ];
        let mut entries = Vec::new();
        for alpn in choices {
            let (server, anchor) = TlsServerConfig::self_signed_for_localhost(alpn)?;
            entries.push((alpn.to_vec(), server, anchor));
        }
        Ok(Self { entries })
    }

    /// Creates both ends of one conversation.
    ///
    /// # Errors
    /// Returns session setup errors.
    ///
    /// # Panics
    /// Panics for a server protocol list outside the prepared choices.
    pub fn sessions(&self, conversation: &Conversation) -> Result<(TlsSession, TlsSession)> {
        let Some((_, server, anchor)) = self
            .entries
            .iter()
            .find(|(alpn, ..)| *alpn == conversation.server_alpn)
        else {
            panic!(
                "no identity was prepared for {:?}",
                conversation.server_alpn
            );
        };
        let anchors = if conversation.trusted {
            std::slice::from_ref(anchor)
        } else {
            &[]
        };
        let client = TlsClientConfig::with_root_certificates(anchors, &conversation.client_alpn)?;
        Ok((
            TlsSession::new_client(&client, "localhost")?,
            TlsSession::new_server(server)?,
        ))
    }
}

struct End {
    name: &'static str,
    session: TlsSession,
    received: BytesMut,
    failure: Option<Entry>,
}
impl End {
    fn new(name: &'static str, session: TlsSession) -> Self {
        Self {
            name,
            session,
            received: BytesMut::new(),
            failure: None,
        }
    }

    fn note(&mut self, outcome: Result<usize>) {
        if let Err(error) = outcome
            && self.failure.is_none()
        {
            self.failure = Some(Entry::failure(&error));
        }
    }

    fn receive(&mut self, read: &[u8]) {
        let outcome = self.session.feed_ciphertext(read);
        let failed = outcome.is_err();
        self.note(outcome);
        if !failed {
            let outcome = self.session.read_plaintext(&mut self.received);
            self.note(outcome);
        }
    }
}

/// Bits to flip in one ciphertext byte, counted over both directions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Damage {
    pub at: usize,
    pub mask: u8,
}

struct Wire {
    plan: Plan,
    damage: Option<Damage>,
}
impl Wire {
    /// Returns whether any ciphertext moved.
    fn deliver(&mut self, from: &mut End, to: &mut End) -> bool {
        let mut wire = BytesMut::new();
        let outcome = from.session.take_ciphertext(&mut wire);
        from.note(outcome);
        if wire.is_empty() {
            return false;
        }
        let mut wire = wire.as_slice().to_vec();
        if let Some(Damage { at, mask }) = self.damage.take() {
            match wire.get_mut(at) {
                Some(byte) => *byte ^= mask,
                None => {
                    let at = at - wire.len();
                    self.damage = Some(Damage { at, mask });
                }
            }
        }
        for read in self.plan.cut(&wire, Framing::TlsRecord) {
            to.receive(read);
        }
        true
    }

    fn settle(&mut self, client: &mut End, server: &mut End) {
        while self.deliver(client, server) | self.deliver(server, client) {}
    }

    fn send(&mut self, data: &[u8], from: &mut End, to: &mut End) {
        let mut offset = 0;
        while offset < data.len() && from.failure.is_none() && to.failure.is_none() {
            match from.session.write_plaintext(&data[offset..]) {
                Ok(count) => offset += count,
                Err(error) => return from.note(Err(error)),
            }
            self.settle(from, to);
        }
    }
}

/// Runs one conversation and records everything that either end can observe.
///
/// # Errors
/// Returns session setup errors. Protocol failures belong to the transcript.
///
/// # Panics
/// Panics when an end delivers plaintext that its peer never sent.
pub fn converse(
    identities: &Identities,
    conversation: &Conversation,
    plan: Plan,
    damage: Option<Damage>,
) -> Result<Transcript> {
    let (client, server) = identities.sessions(conversation)?;
    let mut client = End::new("client", client);
    let mut server = End::new("server", server);
    let mut wire = Wire { plan, damage };
    wire.settle(&mut client, &mut server);
    let mut transcript: Transcript = [&client, &server]
        .map(|end| {
            if end.session.is_handshaking() || end.failure.is_some() {
                return Entry::Failure(format!("{} handshake: {:?}", end.name, end.failure));
            }
            let alpn = end.session.alpn_protocol();
            Entry::Event(format!("{} connected with {alpn:?}", end.name))
        })
        .to_vec();
    wire.send(&conversation.upload, &mut client, &mut server);
    wire.send(&conversation.download, &mut server, &mut client);
    if conversation.ending == Ending::CloseNotify {
        client.session.send_close_notify();
        wire.settle(&mut client, &mut server);
    }
    transcript.push(match server.session.feed_eof() {
        Ok(()) => Entry::Event("server closed".into()),
        Err(error) => Entry::failure(&error),
    });
    for (end, sent) in [
        (&server, &conversation.upload),
        (&client, &conversation.download),
    ] {
        assert!(
            sent.starts_with(end.received.as_slice()),
            "{} delivered bytes that were never sent",
            end.name
        );
        transcript.push(Entry::Event(format!(
            "{} received {} bytes, failure {:?}",
            end.name,
            end.received.len(),
            end.failure
        )));
    }
    Ok(transcript)
}

/// Fixed conversations followed by `seeds` generated ones.
#[must_use]
pub fn conversations(seeds: u64) -> Vec<Conversation> {
    use AlpnProtocol::{Http2, Http11};
    use Ending::{CloseNotify, Truncated};
    let both = [Http2, Http11];
    type Row<'a> = (
        &'a str,
        &'a [AlpnProtocol],
        &'a [AlpnProtocol],
        bool,
        usize,
        usize,
        Ending,
    );
    let rows: [Row<'_>; 12] = [
        ("no payload", &both, &both, true, 0, 0, CloseNotify),
        ("one byte each way", &both, &both, true, 1, 1, CloseNotify),
        (
            "http/1.1 only",
            &[Http11],
            &[Http11],
            true,
            100,
            2000,
            CloseNotify,
        ),
        ("h2 only", &[Http2], &[Http2], true, 2000, 100, CloseNotify),
        (
            "server picks http/1.1",
            &both,
            &[Http11],
            true,
            64,
            64,
            CloseNotify,
        ),
        ("no server protocols", &both, &[], true, 64, 64, CloseNotify),
        (
            "no common protocol",
            &[Http11],
            &[Http2],
            true,
            64,
            64,
            CloseNotify,
        ),
        ("unknown issuer", &both, &both, false, 64, 64, CloseNotify),
        (
            "full record",
            &both,
            &both,
            true,
            16_384,
            16_384,
            CloseNotify,
        ),
        (
            "record plus one",
            &both,
            &both,
            true,
            16_385,
            16_385,
            CloseNotify,
        ),
        (
            "beyond the queue limit",
            &both,
            &both,
            true,
            70_000,
            70_000,
            CloseNotify,
        ),
        (
            "missing close_notify",
            &both,
            &both,
            true,
            500,
            500,
            Truncated,
        ),
    ];
    let mut random = Random::new(7);
    let mut all: Vec<Conversation> = rows
        .into_iter()
        .map(
            |(name, client, server, trusted, up, down, ending)| Conversation {
                name: name.into(),
                client_alpn: client.to_vec(),
                server_alpn: server.to_vec(),
                trusted,
                upload: random.bytes(up),
                download: random.bytes(down),
                ending,
            },
        )
        .collect();
    all.extend((0..seeds).map(|seed| {
        let mut random = Random::new(seed + 1000);
        let (up, down) = (random.below(20_000), random.below(20_000));
        Conversation {
            name: format!("seed {seed}"),
            client_alpn: both.to_vec(),
            server_alpn: both.to_vec(),
            trusted: true,
            upload: random.bytes(up),
            download: random.bytes(down),
            ending: if random.below(4) == 0 {
                Truncated
            } else {
                CloseNotify
            },
        }
    }));
    all
}

/// Feeds raw bytes to a fresh session and records whether it accepts them.
///
/// # Errors
/// Returns session setup errors.
pub fn receive_raw(
    identities: &Identities,
    to_client: bool,
    bytes: &[u8],
    plan: Plan,
) -> Result<Transcript> {
    let conversation = Conversation {
        name: String::from("raw"),
        client_alpn: vec![AlpnProtocol::Http11],
        server_alpn: vec![AlpnProtocol::Http11],
        trusted: true,
        upload: Vec::new(),
        download: Vec::new(),
        ending: Ending::Truncated,
    };
    let (client, server) = identities.sessions(&conversation)?;
    let mut end = if to_client {
        End::new("client", client)
    } else {
        End::new("server", server)
    };
    for read in plan.cut(bytes, Framing::TlsRecord) {
        end.receive(read);
    }
    assert!(end.received.is_empty(), "plaintext before a handshake");
    Ok(vec![end.failure.unwrap_or_else(|| {
        Entry::Event(format!("handshaking {}", end.session.is_handshaking()))
    })])
}
