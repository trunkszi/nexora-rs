//! Resource, policy, alert and closure boundaries at the public TLS API.
#[path = "support/certificate.rs"]
mod certificate;
// Use the same callback with a native client to inspect the private SSL state.
#[path = "../src/tls/policy.rs"]
mod policy;

use std::{
    alloc::{GlobalAlloc, Layout, System},
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, Ordering},
};

use aws_lc_sys as ffi;
use certificate::{Identity, KeyKind, Recipe, Signature};
use nexora_proto::{
    AlpnProtocol, BytesMut, ProtoError, Result, TlsClientConfig, TlsServerConfig, TlsSession,
};

struct ErasureProbe;
static TARGET: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());
static ERASED: AtomicBool = AtomicBool::new(false);
static OBSERVED: AtomicBool = AtomicBool::new(false);

// SAFETY: allocations delegate to System. Before deallocation, the probe reads
// only a registered, fully initialized allocation with its original layout.
unsafe impl GlobalAlloc for ErasureProbe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: System receives the caller's unchanged valid layout.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if TARGET
            .compare_exchange(pointer, ptr::null_mut(), Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            // SAFETY: the registered Vec initialized every allocated byte;
            // this allocation remains live until System.dealloc below.
            let zeroed =
                unsafe { (0..layout.size()).all(|index| pointer.add(index).read_volatile() == 0) };
            ERASED.store(zeroed, Ordering::SeqCst);
            OBSERVED.store(true, Ordering::SeqCst);
        }
        // SAFETY: this allocation/layout came from this allocator's System delegate.
        unsafe { System.dealloc(pointer, layout) };
    }
}
#[global_allocator]
static ALLOCATOR: ErasureProbe = ErasureProbe;

#[test]
fn empty_client_roots_erase_owned_key() {
    let mut key = vec![0xa5; 32];
    assert_eq!(key.capacity(), key.len());
    TARGET.store(key.as_mut_ptr(), Ordering::SeqCst);
    assert!(
        TlsServerConfig::from_der_with_client_auth(Vec::new(), key, &[], &[AlpnProtocol::Http11])
            .is_err()
    );
    assert!(
        OBSERVED.load(Ordering::SeqCst),
        "private key allocation was not released"
    );
    assert!(
        ERASED.load(Ordering::SeqCst),
        "private key bytes survived the error path"
    );
}

#[test]
fn stale_error_queue_preserves_tls_progress() -> Result<()> {
    fn seed_error() {
        // SAFETY: ERR_put_error copies scalar metadata into this thread's queue.
        unsafe {
            aws_lc_sys::ERR_put_error(
                aws_lc_sys::ERR_LIB_USER,
                0,
                42,
                c"TLS boundary test".as_ptr(),
                1,
            )
        };
    }
    fn transfer(sender: &mut TlsSession, receiver: &mut TlsSession) -> Result<()> {
        let mut wire = BytesMut::new();
        sender.take_ciphertext(&mut wire)?;
        if !wire.is_empty() {
            seed_error();
            receiver.feed_ciphertext(&wire)?;
        }
        Ok(())
    }
    let alpn = [AlpnProtocol::Http11];
    let (identity, certificate) = TlsServerConfig::self_signed_for_localhost(&alpn)?;
    let policy = TlsClientConfig::with_root_certificates(&[certificate], &alpn)?;
    seed_error();
    let mut client = TlsSession::new_client(&policy, "localhost")?;
    let mut server = TlsSession::new_server(&identity)?;
    for _ in 0..16 {
        transfer(&mut client, &mut server)?;
        transfer(&mut server, &mut client)?;
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
    seed_error();
    assert_eq!(client.write_plaintext(b"queue survives")?, 14);
    transfer(&mut client, &mut server)?;
    let mut plain = BytesMut::new();
    assert_eq!(server.read_plaintext(&mut plain)?, 14);
    assert_eq!(plain.as_slice(), b"queue survives");
    seed_error();
    client.send_close_notify();
    transfer(&mut client, &mut server)?;
    assert!(!server.wants_read());
    Ok(())
}

const HTTP11: [AlpnProtocol; 1] = [AlpnProtocol::Http11];

fn deliver(sender: &mut TlsSession, receiver: &mut TlsSession) -> Result<()> {
    let mut wire = BytesMut::new();
    sender.take_ciphertext(&mut wire)?;
    receiver.feed_ciphertext(&wire)?;
    Ok(())
}

/// Exchanges flights until both peers are established or either one fails.
fn establish(client: &mut TlsSession, server: &mut TlsSession) -> Result<()> {
    for _ in 0..16 {
        deliver(client, server)?;
        deliver(server, client)?;
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    Err(ProtoError::Tls("handshake did not complete".into()))
}

fn established() -> Result<(TlsSession, TlsSession)> {
    let (identity, certificate) = TlsServerConfig::self_signed_for_localhost(&HTTP11)?;
    let policy = TlsClientConfig::with_root_certificates(&[certificate], &HTTP11)?;
    let mut client = TlsSession::new_client(&policy, "localhost")?;
    let mut server = TlsSession::new_server(&identity)?;
    establish(&mut client, &mut server)?;
    Ok((client, server))
}

#[track_caller]
fn assert_failure<T>(result: Result<T>, expected: &str) {
    match result {
        Err(ProtoError::Tls(reason)) if reason.contains(expected) => {}
        Err(other) => panic!("expected {expected}, got {other}"),
        Ok(_) => panic!("expected {expected}, but the operation succeeded"),
    }
}

#[test]
fn sessions_outlive_moved_server_policy() -> Result<()> {
    let alpn = [AlpnProtocol::Http2, AlpnProtocol::Http11];
    let (identity, certificate) = TlsServerConfig::self_signed_for_localhost(&alpn)?;
    let policy = TlsClientConfig::with_root_certificates(&[certificate], &HTTP11)?;
    let moved = Box::new([Some(identity.clone()), Some(identity)]);
    let mut servers = Vec::new();
    for identity in moved.into_iter().flatten() {
        servers.push(TlsSession::new_server(&identity)?);
    }
    for mut server in servers {
        let mut client = TlsSession::new_client(&policy, "localhost")?;
        establish(&mut client, &mut server)?;
        assert_eq!(server.alpn_protocol(), Some(AlpnProtocol::Http11));
    }
    Ok(())
}

/// Extracts the host name from a single-record ClientHello.
fn client_hello_name(wire: &[u8]) -> Option<&[u8]> {
    let be16 = |at: usize| {
        Some(usize::from(u16::from_be_bytes([
            *wire.get(at)?,
            *wire.get(at + 1)?,
        ])))
    };
    // Record header, handshake header, legacy version and random.
    let mut at = 5 + 4 + 2 + 32;
    at += 1 + usize::from(*wire.get(at)?);
    at += 2 + be16(at)?;
    at += 1 + usize::from(*wire.get(at)?);
    let end = at + 2 + be16(at)?;
    at += 2;
    while at < end {
        let (kind, len) = (be16(at)?, be16(at + 2)?);
        at += 4;
        if kind == 0 {
            // List length, name type, then the length-prefixed host name.
            return wire.get(at + 5..at + 5 + be16(at + 3)?);
        }
        at += len;
    }
    None
}

#[test]
fn trailing_dot_is_absent_from_sni_and_verification() -> Result<()> {
    let (identity, certificate) = TlsServerConfig::self_signed_for_localhost(&HTTP11)?;
    let policy = TlsClientConfig::with_root_certificates(&[certificate], &HTTP11)?;
    for name in ["localhost", "localhost."] {
        let mut client = TlsSession::new_client(&policy, name)?;
        let mut hello = BytesMut::new();
        client.take_ciphertext(&mut hello)?;
        assert_eq!(client_hello_name(&hello), Some(b"localhost".as_slice()));
        let mut server = TlsSession::new_server(&identity)?;
        server.feed_ciphertext(&hello)?;
        deliver(&mut server, &mut client)?;
        establish(&mut client, &mut server)?;
    }
    let mut client = TlsSession::new_client(&policy, "127.0.0.1")?;
    let mut hello = BytesMut::new();
    client.take_ciphertext(&mut hello)?;
    assert_eq!(client_hello_name(&hello), None);
    for name in ["", ".", "..", "example.com..", ".example.com", "127.0.0.1."] {
        assert!(
            TlsSession::new_client(&policy, name).is_err(),
            "accepted invalid name {name:?}"
        );
    }
    Ok(())
}

#[test]
fn restricted_server_alerts_client_without_alpn() -> Result<()> {
    for alpn in [
        [AlpnProtocol::Http2].as_slice(),
        &[AlpnProtocol::Http2, AlpnProtocol::Http11],
    ] {
        let (identity, certificate) = TlsServerConfig::self_signed_for_localhost(alpn)?;
        let policy = TlsClientConfig::with_root_certificates(&[certificate], &[])?;
        let mut client = TlsSession::new_client(&policy, "localhost")?;
        let mut server = TlsSession::new_server(&identity)?;
        deliver(&mut client, &mut server)?;
        deliver(&mut server, &mut client)?;
        // Application data coalesced with Finished must never become readable.
        client.write_plaintext(b"GET / HTTP/1.1\r\n\r\n")?;
        assert_failure(deliver(&mut client, &mut server), "client omitted ALPN");
        assert!(server.read_plaintext(&mut BytesMut::new()).is_err());
        assert!(server.write_plaintext(b"late").is_err());
        assert!(server.wants_write() && !server.wants_read());
        assert_failure(deliver(&mut server, &mut client), "NO_APPLICATION_PROTOCOL");
    }
    Ok(())
}

#[test]
fn unrestricted_server_accepts_client_without_alpn() -> Result<()> {
    let (identity, certificate) = TlsServerConfig::self_signed_for_localhost(&[])?;
    for alpn in [[].as_slice(), &HTTP11] {
        let policy =
            TlsClientConfig::with_root_certificates(std::slice::from_ref(&certificate), alpn)?;
        let mut client = TlsSession::new_client(&policy, "localhost")?;
        let mut server = TlsSession::new_server(&identity)?;
        establish(&mut client, &mut server)?;
        assert_eq!(client.alpn_protocol(), None);
        assert_eq!(server.alpn_protocol(), None);
    }
    Ok(())
}

/// Authenticates `leaf` through `anchor`, returning the client's verdict after
/// checking that a rejection reached the server as `bad_certificate`.
fn authenticate(leaf: &Identity, anchor: &Identity, name: &str) -> Result<()> {
    authenticate_path(leaf, &[], anchor, name, true)
}

fn authenticate_path(
    leaf: &Identity,
    issuers: &[&Identity],
    anchor: &Identity,
    name: &str,
    check_alert: bool,
) -> Result<()> {
    let mut chain = vec![leaf.der.clone()];
    chain.extend(issuers.iter().map(|cert| cert.der.clone()));
    let identity = TlsServerConfig::from_der(chain, leaf.key.clone(), &HTTP11)?;
    let policy =
        TlsClientConfig::with_root_certificates(std::slice::from_ref(&anchor.der), &HTTP11)?;
    let mut client = TlsSession::new_client(&policy, name)?;
    let mut server = TlsSession::new_server(&identity)?;
    let verdict = establish(&mut client, &mut server);
    if check_alert && verdict.is_err() {
        assert_failure(deliver(&mut client, &mut server), "BAD_CERTIFICATE");
    }
    verdict
}

const REJECTED: &str = "CERTIFICATE_VERIFY_FAILED";

#[test]
fn weak_certificate_keys_are_rejected() -> Result<()> {
    let strong = Recipe {
        key: KeyKind::Rsa(2048),
        ..Recipe::leaf("localhost")
    }
    .issue()?;
    authenticate(&strong, &strong, "localhost")?;

    let weak = Recipe {
        key: KeyKind::Rsa(1024),
        ..Recipe::leaf("localhost")
    }
    .issue()?;
    assert_failure(authenticate(&weak, &weak, "localhost"), REJECTED);

    for key in [KeyKind::Rsa(1024), KeyKind::Dsa(1024)] {
        let authority = Recipe {
            key,
            ..Recipe::authority("weak authority")
        }
        .issue()?;
        let leaf = Identity::issue("localhost", Some(&authority), false, c"serverAuth")?;
        assert_failure(authenticate(&leaf, &authority, "localhost"), REJECTED);
    }

    // The policy belongs to verified handshakes, not the explicit test bypass.
    let identity = TlsServerConfig::from_der(vec![weak.der], weak.key, &HTTP11)?;
    let mut client =
        TlsSession::new_client(&TlsClientConfig::insecure_client(&HTTP11)?, "localhost")?;
    establish(&mut client, &mut TlsSession::new_server(&identity)?)
}

#[test]
fn weak_signature_digests_are_rejected() -> Result<()> {
    // An anchor is trusted by configuration, so its own digest is irrelevant.
    let authority = Recipe {
        key: KeyKind::Rsa(2048),
        signature: Signature::Sha1,
        ..Recipe::authority("test authority")
    }
    .issue()?;
    let leaf = Identity::issue("localhost", Some(&authority), false, c"serverAuth")?;
    authenticate(&leaf, &authority, "localhost")?;

    for signature in [Signature::Sha1, Signature::PssSha1] {
        let leaf = Recipe {
            issuer: Some(&authority),
            signature,
            ..Recipe::leaf("localhost")
        }
        .issue()?;
        assert_failure(authenticate(&leaf, &authority, "localhost"), REJECTED);
    }

    let mut pinned = Recipe {
        key: KeyKind::Rsa(2048),
        signature: Signature::Sha1,
        ..Recipe::leaf("localhost")
    }
    .issue()?;
    assert_failure(authenticate(&pinned, &pinned, "localhost"), REJECTED);
    pinned.relabel_sha1_as_md5();
    assert_failure(authenticate(&pinned, &pinned, "localhost"), REJECTED);
    Ok(())
}

#[test]
fn partial_label_wildcards_are_rejected() -> Result<()> {
    let authority = Identity::issue("test authority", None, true, c"serverAuth")?;
    for (san, name, accepted) in [
        (c"DNS:*.example.com", "foo.example.com", true),
        (c"DNS:f*.example.com", "foo.example.com", false),
        // A matching sibling name does not excuse the malformed identity.
        (c"DNS:localhost,DNS:f*.example.com", "localhost", false),
        (c"DNS:localhost,DNS:a*b.example.com", "localhost", false),
    ] {
        let leaf = Recipe {
            issuer: Some(&authority),
            san: Some(san),
            ..Recipe::leaf("wildcard")
        }
        .issue()?;
        let verdict = authenticate(&leaf, &authority, name);
        if accepted {
            verdict?;
        } else {
            assert_failure(verdict, REJECTED);
        }
    }
    Ok(())
}

#[test]
fn client_certificates_follow_the_strength_policy() -> Result<()> {
    let authority = Identity::issue("test authority", None, true, c"clientAuth")?;
    let (_, unrelated) = TlsServerConfig::self_signed_for_localhost(&HTTP11)?;
    let host = Identity::issue("localhost", None, false, c"serverAuth")?;
    let identity = TlsServerConfig::from_der_with_client_auth(
        vec![host.der.clone()],
        host.key,
        &[authority.der.clone(), unrelated],
        &HTTP11,
    )?;
    for (bits, accepted) in [(2048, true), (1024, false)] {
        let user = Recipe {
            issuer: Some(&authority),
            usage: c"clientAuth",
            key: KeyKind::Rsa(bits),
            ..Recipe::leaf("client.test")
        }
        .issue()?;
        let policy =
            TlsClientConfig::with_root_certificates(std::slice::from_ref(&host.der), &HTTP11)?
                .with_client_auth(vec![user.der], user.key)?;
        let mut client = TlsSession::new_client(&policy, "localhost")?;
        let mut server = TlsSession::new_server(&identity)?;
        let verdict = establish(&mut client, &mut server);
        if accepted {
            verdict?;
        } else {
            assert_failure(verdict, REJECTED);
            assert_failure(deliver(&mut server, &mut client), "BAD_CERTIFICATE");
        }
    }
    Ok(())
}

#[test]
fn oversized_records_deliver_record_overflow() -> Result<()> {
    let oversized = [23, 3, 3, 0x41, 0x01];
    let (identity, _) = TlsServerConfig::self_signed_for_localhost(&HTTP11)?;
    let mut server = TlsSession::new_server(&identity)?;
    assert_failure(server.feed_ciphertext(&oversized), "oversized TLS record");
    let mut alert = BytesMut::new();
    server.take_ciphertext(&mut alert)?;
    // Plaintext alert record: fatal (2), record_overflow (22).
    assert_eq!(alert.first(), Some(&21));
    assert!(alert.ends_with(&[0, 2, 2, 22]));

    let (mut client, mut server) = established()?;
    // The largest permitted ciphertext header waits for its body.
    assert_eq!(server.feed_ciphertext(&[23, 3, 3, 0x41, 0x00])?, 0);
    assert!(server.wants_read() && !server.wants_write());
    assert_failure(client.feed_ciphertext(&oversized), "oversized TLS record");
    assert!(client.feed_ciphertext(&[]).is_err());
    let (mut client, mut server) = established()?;
    assert_failure(server.feed_ciphertext(&oversized), "oversized TLS record");
    assert_failure(deliver(&mut server, &mut client), "RECORD_OVERFLOW");
    Ok(())
}

#[test]
fn eof_after_close_notify_is_clean() -> Result<()> {
    let (mut client, mut server) = established()?;
    client.write_plaintext(b"complete")?;
    client.send_close_notify();
    deliver(&mut client, &mut server)?;
    server.feed_eof()?;
    server.feed_eof()?;
    // A clean EOF ends only the receiving direction.
    let mut plain = BytesMut::new();
    assert_eq!(server.read_plaintext(&mut plain)?, 8);
    assert_eq!(plain.as_slice(), b"complete");
    server.write_plaintext(b"reply")?;
    server.send_close_notify();
    deliver(&mut server, &mut client)?;
    client.feed_eof()?;
    assert_eq!(client.read_plaintext(&mut plain)?, 5);
    Ok(())
}

#[test]
fn eof_without_close_notify_is_truncation() -> Result<()> {
    let truncated = "without close_notify";
    let (identity, _) = TlsServerConfig::self_signed_for_localhost(&HTTP11)?;
    assert_failure(TlsSession::new_server(&identity)?.feed_eof(), truncated);

    let (mut client, mut server) = established()?;
    client.write_plaintext(b"partial body")?;
    deliver(&mut client, &mut server)?;
    assert_failure(server.feed_eof(), truncated);
    assert_failure(server.feed_eof(), truncated);
    assert!(server.read_plaintext(&mut BytesMut::new()).is_err());
    assert!(!server.wants_read());

    // Losing even the last byte of the closure alert is a truncation.
    let (mut client, mut server) = established()?;
    client.send_close_notify();
    let mut wire = BytesMut::new();
    client.take_ciphertext(&mut wire)?;
    server.feed_ciphertext(&wire[..wire.len() - 1])?;
    assert_failure(server.feed_eof(), truncated);
    Ok(())
}

#[test]
fn ip_peer_ignores_constrained_common_name() -> Result<()> {
    let root = Recipe::authority("root").issue()?;
    let ca = Recipe {
        issuer: Some(&root),
        constraints: Some(c"critical,permitted;DNS:.allowed.example"),
        ..Recipe::authority("issuer")
    }
    .issue()?;
    let ip = Recipe {
        issuer: Some(&ca),
        san: Some(c"IP:127.0.0.1"),
        ..Recipe::leaf("not-permitted.example")
    }
    .issue()?;
    let dns = Identity::issue("not-permitted.example", Some(&ca), false, c"serverAuth")?;
    assert_failure(
        authenticate_path(&dns, &[&ca], &root, "not-permitted.example", false),
        REJECTED,
    );
    authenticate_path(&ip, &[&ca], &root, "127.0.0.1", false)
}

fn cross_signed_chain() -> Result<(Identity, Identity, Identity, Identity)> {
    let root = Recipe::authority("trusted").issue()?;
    let unknown = Recipe::authority("unknown").issue()?;
    let first = Recipe {
        issuer: Some(&unknown),
        ..Recipe::authority("issuer")
    }
    .issue()?;
    let second = Recipe {
        issuer: Some(&root),
        reuse_key: Some(&first),
        ..Recipe::authority("issuer")
    }
    .issue()?;
    let leaf = Identity::issue("localhost", Some(&first), false, c"serverAuth")?;
    Ok((leaf, first, second, root))
}

#[test]
fn cross_signed_issuer_order_is_irrelevant() -> Result<()> {
    let (leaf, first, second, root) = cross_signed_chain()?;
    let verify = |chain: &[&Identity]| authenticate_path(&leaf, chain, &root, "localhost", false);
    assert_failure(verify(&[&first]), REJECTED);
    verify(&[&second, &first])?;
    verify(&[&first, &second])
}

#[test]
fn strong_path_supersedes_sha1_issuer() -> Result<()> {
    let root = Recipe {
        key: KeyKind::Rsa(2048),
        ..Recipe::authority("trusted")
    }
    .issue()?;
    let weak = Recipe {
        issuer: Some(&root),
        signature: Signature::Sha1,
        ..Recipe::authority("issuer")
    }
    .issue()?;
    let strong = Recipe {
        issuer: Some(&root),
        reuse_key: Some(&weak),
        ..Recipe::authority("issuer")
    }
    .issue()?;
    let leaf = Identity::issue("localhost", Some(&weak), false, c"serverAuth")?;
    assert_failure(
        authenticate_path(&leaf, &[&weak], &root, "localhost", true),
        REJECTED,
    );
    authenticate_path(&leaf, &[&weak, &strong], &root, "localhost", false)
}

#[test]
fn duplicate_issuers_count_toward_peer_limit() -> Result<()> {
    let root = Recipe::authority("trusted").issue()?;
    let ca = Recipe {
        issuer: Some(&root),
        ..Recipe::authority("issuer")
    }
    .issue()?;
    let leaf = Identity::issue("localhost", Some(&ca), false, c"serverAuth")?;
    // AWS-LC includes the leaf in the TLS untrusted stack.
    authenticate_path(&leaf, &[&ca; 63], &root, "localhost", false)?;
    assert_failure(
        authenticate_path(&leaf, &[&ca; 64], &root, "localhost", false),
        REJECTED,
    );
    Ok(())
}

#[test]
fn verification_depth_counts_only_intermediates() -> Result<()> {
    let root = Recipe::authority("root").issue()?;
    let mut issuers = Vec::new();
    for depth in 1..=11 {
        let ca = Recipe {
            issuer: issuers.last().or(Some(&root)),
            ..Recipe::authority(&format!("issuer {depth}"))
        }
        .issue()?;
        issuers.push(ca);
        if depth >= 10 {
            let leaf = Identity::issue("localhost", issuers.last(), false, c"serverAuth")?;
            let chain: Vec<_> = issuers.iter().rev().collect();
            let result = authenticate_path(&leaf, &chain, &root, "localhost", false);
            if depth == 10 {
                result?;
            } else {
                assert_failure(result, REJECTED);
            }
        }
    }
    Ok(())
}

#[test]
fn fallback_publishes_verified_issuer() -> Result<()> {
    let (leaf, first, second, root) = cross_signed_chain()?;
    let config = TlsServerConfig::from_der(vec![leaf.der, first.der, second.der], leaf.key, &[])?;
    let mut server = TlsSession::new_server(&config)?;

    struct Client(*mut ffi::SSL);
    impl Drop for Client {
        fn drop(&mut self) {
            // SAFETY: the client owns the SSL reference and both attached BIOs.
            unsafe { ffi::SSL_free(self.0) }
        }
    }

    // SAFETY: the context and decoded anchor are released after their consumers
    // retain references. The client guards both BIOs and all borrowed stacks.
    unsafe {
        let ctx = ffi::SSL_CTX_new(ffi::TLS_method());
        assert!(!ctx.is_null());
        ffi::SSL_CTX_set_verify(ctx, ffi::SSL_VERIFY_PEER, None);
        ffi::SSL_CTX_set_cert_verify_callback(ctx, Some(policy::verify_chain), ptr::null_mut());
        let client = Client(ffi::SSL_new(ctx));
        ffi::SSL_CTX_free(ctx);
        let ssl = client.0;
        assert!(!ssl.is_null());
        let store = ffi::SSL_CTX_get_cert_store(ffi::SSL_get_SSL_CTX(ssl));
        assert!(!store.is_null());
        let anchor = ffi::d2i_X509(ptr::null_mut(), &mut root.der.as_ptr(), root.der.len() as _);
        assert!(!anchor.is_null());
        let added = ffi::X509_STORE_add_cert(store, anchor);
        ffi::X509_free(anchor);
        assert_eq!(added, 1);
        assert_eq!(ffi::SSL_set1_host(ssl, c"localhost".as_ptr()), 1);

        let input = ffi::BIO_new(ffi::BIO_s_mem());
        let output = ffi::BIO_new(ffi::BIO_s_mem());
        ffi::SSL_set_bio(ssl, input, output);
        assert!(!input.is_null() && !output.is_null());
        ffi::SSL_set_connect_state(ssl);
        for _ in 0..16 {
            let status = ffi::SSL_do_handshake(ssl);
            if status != 1 {
                assert_eq!(ffi::SSL_get_error(ssl, status), ffi::SSL_ERROR_WANT_READ);
            }
            let mut flight = vec![0u8; ffi::BIO_ctrl_pending(output)];
            if !flight.is_empty() {
                let len = flight.len() as i32;
                assert_eq!(ffi::BIO_read(output, flight.as_mut_ptr().cast(), len), len);
                server.feed_ciphertext(&flight)?;
            }
            if status == 1 && !server.is_handshaking() {
                break;
            }
            let mut reply = BytesMut::new();
            let len = server.take_ciphertext(&mut reply)? as i32;
            assert_eq!(ffi::BIO_write(input, reply.as_ptr().cast(), len), len);
        }
        assert_eq!(ffi::SSL_is_init_finished(ssl), 1);
        assert!(!server.is_handshaking());
        let verified = ffi::SSL_get0_verified_chain(ssl).cast();
        let sent = ffi::SSL_get_peer_cert_chain(ssl).cast();
        assert_eq!(ffi::OPENSSL_sk_num(verified), 3);
        assert_eq!(ffi::OPENSSL_sk_num(sent), 3);
        // The session must retain the second issuer, even after the probe
        // and its temporary stack have been freed.
        assert_eq!(
            ffi::X509_cmp(
                ffi::OPENSSL_sk_value(verified, 1).cast(),
                ffi::OPENSSL_sk_value(sent, 2).cast(),
            ),
            0
        );
    }
    Ok(())
}
