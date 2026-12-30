//! Runs one TLS session of the library, or validates certificate chains.
//!
//!   tls_driver client --port PORT --server-name NAME --ca FILE --alpn PROTOCOL
//!                     [--cert FILE --key FILE] [--send FILE] [--expect FILE]
//!                     [--until-peer-closes] [--mutant DEFECT]
//!   tls_driver server --cert FILE --key FILE --alpn PROTOCOL [--ca FILE]
//!   tls_driver chains FILE
//!
//! A server first prints its port, and it returns every byte of one session. Both roles end with
//! one record about the session.

use std::process::ExitCode;

use nexora_qualification::proto_tls::{
    records::{Options, replay, run, usage},
    tls_defect, tls_peer,
    x509_verifier::run_chains,
};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    run(|arguments| {
        let Some((role, rest)) = arguments.split_first() else {
            return Err(usage("the first argument is client, server or chains"));
        };
        if role == "chains" {
            return replay(rest, run_chains);
        }
        let options = Options::parse(
            rest.iter().cloned(),
            &[
                "--port",
                "--server-name",
                "--ca",
                "--alpn",
                "--cert",
                "--key",
                "--send",
                "--expect",
                "--mutant",
            ],
            &["--until-peer-closes"],
        )?;
        match role.as_str() {
            "client" if options.has("--mutant") => tls_defect::run_client(&options),
            "client" => tls_peer::run_client(&options),
            "server" => tls_peer::run_server(&options),
            _ => Err(usage(format!("unknown role {role}"))),
        }
    })
}
