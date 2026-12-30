//! Compares decoder results across read boundaries and prints JSON metrics.
//!
//! Usage: `equiv_driver CASE SEEDS [corrupt_chunk]`, or
//! `equiv_driver write_seeds DIRECTORY` to regenerate the fuzz corpora.
#![feature(cfg_sanitize)]

use std::{path::Path, process::ExitCode};

use nexora_qualification::chaos_fuzz::{
    equivalence::{Plan, first_difference, starts_cleanly},
    exchange::{self, Damage, Identities},
    harness::{Fault, Outcome, Report, expect},
    inputs::{self, Input},
    seeds,
};

#[cfg(not(sanitize = "address"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Bit flipped by `corrupt_chunk`. It makes the first byte of every protocol
/// invalid, so each input that otherwise starts cleanly must differ.
const FLIP: u8 = 0x40;

#[derive(Default)]
struct Tally {
    inputs: u64,
    decodes: u64,
    mismatches: u64,
}
impl Tally {
    /// Compares every plan of one input with its undivided read.
    fn compare(
        &mut self,
        name: &str,
        mut difference: impl FnMut(Plan) -> Outcome<Option<String>>,
    ) -> Outcome<()> {
        self.inputs += 1;
        let mut differs = false;
        for plan in Plan::all(self.inputs) {
            self.decodes += 1;
            if let Some(difference) = difference(plan)? {
                eprintln!("{name} with {plan:?}: {difference}");
                differs = true;
            }
        }
        self.mismatches += u64::from(differs);
        Ok(())
    }

    fn report(&self) -> Report {
        let mut report = Report::default();
        report.set("inputs", self.inputs);
        report.set("plans", Plan::COUNT as u64);
        report.set("decodes", self.decodes);
        report.set("mismatches", self.mismatches);
        report
    }
}

fn codecs(inputs: Vec<Input>, corrupt: bool) -> Outcome<Report> {
    let mut tally = Tally::default();
    for Input {
        name,
        decoder,
        stream,
    } in inputs
    {
        let framing = decoder.framing();
        let whole = decoder.transcript(&Plan::Whole.cut(&stream, framing));
        expect(!whole.is_empty(), format!("{name} produced no result"))?;
        let mut divided = stream.clone();
        if corrupt {
            if !starts_cleanly(&whole) {
                continue;
            }
            divided[0] ^= FLIP;
        }
        tally.compare(&name, |plan| {
            let parts = decoder.transcript(&plan.cut(&divided, framing));
            Ok(first_difference(&whole, &parts))
        })?;
    }
    Ok(tally.report())
}

fn tls(seeds: u64, corrupt: bool) -> Outcome<Report> {
    let identities = Identities::new()?;
    let damage = corrupt.then_some(Damage { at: 0, mask: FLIP });
    let mut tally = Tally::default();
    for conversation in exchange::conversations(seeds) {
        let whole = exchange::converse(&identities, &conversation, Plan::Whole, None)?;
        if corrupt && !starts_cleanly(&whole) {
            continue;
        }
        tally.compare(&conversation.name, |plan| {
            let parts = exchange::converse(&identities, &conversation, plan, damage)?;
            Ok(first_difference(&whole, &parts))
        })?;
    }
    Ok(tally.report())
}

fn run(arguments: &[String]) -> Outcome<Report> {
    let [case, count, rest @ ..] = arguments else {
        return Err(Fault::Expectation(String::from(
            "usage: equiv_driver CASE SEEDS [corrupt_chunk]",
        )));
    };
    if case == "write_seeds" {
        return seeds::write(Path::new(count));
    }
    let count: u64 = count
        .parse()
        .map_err(|_| Fault::Expectation(format!("invalid seed count {count}")))?;
    let corrupt = match rest {
        [] => false,
        [mutant] if mutant == "corrupt_chunk" => true,
        _ => return Err(Fault::Expectation(format!("unknown mutant {rest:?}"))),
    };
    match case.as_str() {
        "equiv_http1" => codecs(inputs::http1(count), corrupt),
        "equiv_http2" => codecs(inputs::http2(count)?, corrupt),
        "equiv_websocket" => codecs(inputs::websocket(count), corrupt),
        "equiv_tls" => tls(count, corrupt),
        other => Err(Fault::Expectation(format!("unknown case {other}"))),
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match run(&arguments) {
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
