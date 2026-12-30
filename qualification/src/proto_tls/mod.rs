//! Drivers that expose the protocol and TLS code to external peers and corpora.

mod aws_lc;
pub mod h2_origin;
pub mod hpack_story;
pub mod http1_vectors;
pub mod loopback;
pub mod records;
pub mod tls_defect;
pub mod tls_peer;
pub mod ws_echo_client;
pub mod ws_echo_server;
pub mod x509_verifier;

/// The certificate policy of the library, compiled from its own source. The library installs it
/// in a private callback, which offers neither a validation time nor the reason of a rejection.
#[path = "../../../crates/nexora-proto/src/tls/policy.rs"]
mod library_policy;
