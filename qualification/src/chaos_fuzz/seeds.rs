//! Deterministic seed corpora for the fuzz targets.
use std::{fs, path::Path};

use super::{
    equivalence::Random,
    harness::{Outcome, Report},
    inputs::{self, Input},
};

/// Larger inputs slow the fuzzer down without reaching new code.
pub const SEED_LIMIT: usize = 4096;

type Seeds = Vec<(String, Vec<u8>)>;

/// Prefixes each stream with its decoder selector and a plan seed.
fn streams(inputs: Vec<Input>) -> Seeds {
    inputs
        .into_iter()
        .enumerate()
        .map(|(index, input)| {
            let mut seed = vec![input.decoder.selector(), index as u8];
            seed.extend_from_slice(&input.stream);
            (input.name, seed)
        })
        .collect()
}

/// Header blocks, each preceded by its length, after a table size byte.
pub(super) fn hpack() -> Seeds {
    let blocks: [(&str, &[&[u8]]); 9] = [
        ("static-index", &[&[0x82, 0x86, 0x84]]),
        (
            "rfc7541-c3",
            &[
                b"\x82\x86\x84\x41\x0fwww.example.com",
                b"\x82\x86\x84\xbe\x58\x08no-cache",
                b"\x82\x87\x85\xbf\x40\x0acustom-key\x0ccustom-value",
            ],
        ),
        (
            "rfc7541-c4-huffman",
            &[
                b"\x82\x86\x84\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff",
                b"\x82\x86\x84\xbe\x58\x86\xa8\xeb\x10\x64\x9c\xbf",
            ],
        ),
        ("never-indexed", &[b"\x10\x08password\x06secret"]),
        (
            "size-update",
            &[&[0x3f, 0x01, 0x82], &[0x20, 0x3f, 0xe1, 0x1f, 0x82]],
        ),
        (
            "eviction",
            &[&[0x3f, 0x09], b"\x40\x01a\x01b\x40\x01c\x01d\xbe"],
        ),
        ("integer-overflow", &[&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]]),
        ("bad-huffman-padding", &[&[0x00, 0x81, 0x00, 0x01, b'x']]),
        ("index-zero", &[&[0x80]]),
    ];
    blocks
        .into_iter()
        .map(|(name, blocks)| {
            let mut seed = vec![128];
            for block in blocks {
                seed.push(block.len() as u8);
                seed.extend_from_slice(block);
            }
            (name.to_owned(), seed)
        })
        .collect()
}

/// Mode, plan seed, damage position, damage mask, then payload or raw records.
fn tls() -> Seeds {
    let mut random = Random::new(17);
    let mut seeds: Seeds = [
        ("raw-alert", 0, vec![21, 3, 3, 0, 2, 2, 40]),
        ("raw-short-record", 0, vec![22, 3, 1, 0, 5, 1, 0, 0, 1, 0]),
        ("raw-oversized-record", 0, vec![23, 3, 3, 0xff, 0xff, 0]),
        ("raw-plain-http", 0, b"GET / HTTP/1.1\r\n\r\n".to_vec()),
        ("raw-client-alert", 1, vec![21, 3, 3, 0, 2, 1, 0]),
        ("clean-exchange", 2, b"payload".to_vec()),
    ]
    .into_iter()
    .map(|(name, mode, rest)| (name.to_owned(), [vec![mode, 1, 0, 0], rest].concat()))
    .collect();
    for (index, position) in [0, 5, 40, 90, 200].into_iter().enumerate() {
        let mut seed = vec![3, index as u8, position, 0x40];
        seed.extend_from_slice(&random.bytes(300));
        seeds.push((format!("damaged-{position}"), seed));
    }
    seeds
}

pub(super) fn uri_headers() -> Seeds {
    [
        ("origin", "http://example.test/\n/next\nHost: a"),
        (
            "ipv6",
            "https://[2001:db8::1]:8443/p?q#f\n../up\nA: 1\na: 2",
        ),
        (
            "websocket",
            "wss://example.test/chat?x=%20\n?y=2\nUpgrade: websocket",
        ),
        (
            "userinfo",
            "http://user@example.test/\n//other.test/\nCookie: c",
        ),
        (
            "encoded",
            "http://example.test/%7Eabc/./b/../c\n#frag\nX-A: \tb ",
        ),
        (
            "bad-port",
            "http://example.test:99999/\nhttp:\nContent-Length: 1\nContent-Length: 1",
        ),
        (
            "no-scheme",
            "example.test/path\nhttp://b.test\nTransfer-Encoding: gzip, chunked",
        ),
        ("empty-host", "http:///path\n\n: empty"),
    ]
    .into_iter()
    .map(|(name, text)| (name.to_owned(), text.as_bytes().to_vec()))
    .collect()
}

/// Writes one directory per fuzz target and returns the number of seeds.
///
/// # Errors
/// Returns encoder or file system errors.
pub fn write(directory: &Path) -> Outcome<Report> {
    let mut written = 0;
    for (target, seeds) in [
        ("fuzz_http1", streams(inputs::http1(8))),
        ("fuzz_hpack", hpack()),
        ("fuzz_h2_connection", streams(inputs::http2(8)?)),
        ("fuzz_ws_codec", streams(inputs::websocket(8))),
        ("fuzz_tls_session", tls()),
        ("fuzz_uri_headers", uri_headers()),
    ] {
        let target = directory.join(target);
        fs::create_dir_all(&target)?;
        for (name, seed) in seeds {
            if seed.len() <= SEED_LIMIT {
                fs::write(target.join(name), seed)?;
                written += 1;
            }
        }
    }
    let mut report = Report::default();
    report.set("seeds", written);
    Ok(report)
}
