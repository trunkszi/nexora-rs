//! Announces its port, then serves HTTP/2 with prior knowledge until the runner ends it.

use std::process::ExitCode;

use nexora_qualification::proto_tls::{
    h2_origin::{Defect, serve_connection},
    loopback::serve,
    records::{Options, run},
};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    run(|arguments| {
        let options = Options::parse(
            arguments,
            &[],
            &[
                "--mutant-accept-zero-window-update",
                "--mutant-unbounded-continuation",
            ],
        )?;
        let defect = if options.has("--mutant-accept-zero-window-update") {
            Defect::AcceptZeroWindowUpdate
        } else if options.has("--mutant-unbounded-continuation") {
            Defect::UnboundedContinuation
        } else {
            Defect::None
        };
        serve(move |stream| serve_connection(stream, defect))?;
        Ok(ExitCode::SUCCESS)
    })
}
