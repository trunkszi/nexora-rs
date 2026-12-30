//! Codec runs small enough for Miri, without calls into native libraries.
use super::{
    equivalence::{Decoder, Plan},
    inputs::{self, Input},
    properties, seeds,
};

/// Payloads beyond this size repeat the same word loops at Miri's speed.
const LIMIT: usize = 600;

fn divided(inputs: Vec<Input>) {
    let mut checked = 0;
    for input in inputs {
        if input.stream.len() > LIMIT {
            continue;
        }
        for plan in [Plan::HeaderBoundary, Plan::Fixed(3)] {
            let difference = input.decoder.difference(&input.stream, plan);
            assert_eq!(difference, None, "{} with {plan:?}", input.name);
        }
        checked += 1;
    }
    assert!(checked >= 10, "only {checked} inputs are small enough");
}

#[test]
fn http1_reads() {
    divided(inputs::http1(0));
}

#[test]
fn http2_reads() {
    match inputs::http2(0) {
        Ok(inputs) => divided(inputs),
        Err(error) => panic!("cannot encode the inputs: {error}"),
    }
}

#[test]
fn websocket_reads() {
    divided(inputs::websocket(0));
}

#[test]
fn unmasked_messages_round_trip() {
    // The opposite direction masks frames with native random bytes.
    let inputs = inputs::websocket(0).into_iter();
    for input in inputs.filter(|input| input.decoder == Decoder::WebSocketClient) {
        if input.stream.len() <= LIMIT {
            let mut seed = vec![input.decoder.selector(), 1];
            seed.extend_from_slice(&input.stream);
            properties::websocket(&seed);
        }
    }
}

#[test]
fn header_blocks_and_uris() {
    for (_, seed) in seeds::hpack() {
        properties::hpack(&seed);
    }
    for (_, seed) in seeds::uri_headers() {
        properties::uri_headers(&seed);
    }
}
