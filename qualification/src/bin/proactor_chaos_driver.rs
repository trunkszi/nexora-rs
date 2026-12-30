//! Runs one ring fault case and prints its metrics as a JSON object.
//!
//! Usage: `proactor_chaos_driver CASE ROUNDS [MUTANT]`
#![feature(cfg_sanitize)]
use std::process::ExitCode;

use nexora_qualification::chaos_fuzz::{
    chaos,
    harness::{Fault, Mode, Mutant, Outcome, Report, measure},
    resilience, transfer,
};

// AddressSanitizer replaces the system allocator, so it must stay in charge.
#[cfg(not(sanitize = "address"))]
#[global_allocator]
static GLOBAL: nexora_qualification::chaos_fuzz::quarantine::Quarantine<mimalloc::MiMalloc> =
    nexora_qualification::chaos_fuzz::quarantine::Quarantine(mimalloc::MiMalloc);

fn run(case: &str, rounds: u64, mutant: Mutant) -> Outcome<Report> {
    measure(mutant, |harness| match case {
        "shutdown_with" => chaos::shutdown_with(harness, rounds),
        "in_flight_event_driven" => chaos::in_flight(harness, Mode::EventDriven, rounds),
        "in_flight_sqpoll" => chaos::in_flight(harness, Mode::SqPoll, rounds),
        "shared_ring_routes" => chaos::shared_ring_routes(harness, rounds),
        "large_https_upload" => transfer::large_https_upload(harness),
        "large_wss_frame" => transfer::large_wss_frame(harness),
        "peer_reset_sigpipe" => resilience::peer_reset_sigpipe(harness, rounds),
        "read_timeout_keeps_socket" => resilience::read_timeout_keeps_socket(harness, rounds),
        "unsolicited_response" => resilience::unsolicited_response(harness),
        other => Err(Fault::Expectation(format!("unknown case {other}"))),
    })
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let outcome = match arguments.as_slice() {
        [case, rounds, rest @ ..] if rest.len() < 2 => rounds
            .parse()
            .map_err(|_| Fault::Expectation(format!("invalid round count {rounds}")))
            .and_then(|rounds| {
                let mutant = rest.first().map_or("none", String::as_str);
                run(case, rounds, Mutant::parse(mutant)?)
            }),
        _ => Err(Fault::Expectation(String::from(
            "usage: proactor_chaos_driver CASE ROUNDS [MUTANT]",
        ))),
    };
    match outcome {
        Ok(report) => {
            println!("{}", report.json());
            ExitCode::SUCCESS
        }
        Err(fault) => {
            eprintln!("{fault}");
            ExitCode::FAILURE
        }
    }
}
