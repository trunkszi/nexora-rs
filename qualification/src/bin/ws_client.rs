//! Runs every case of the Autobahn fuzzing server on `--port` and prints the number of cases.

use std::process::ExitCode;

use nexora_qualification::proto_tls::{
    records::{Options, print_record, run},
    ws_echo_client::FuzzingServer,
};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    run(|arguments| {
        let options = Options::parse(arguments, &["--port", "--agent"], &[])?;
        let count = FuzzingServer::new(options.port()?, options.text("--agent")?)?.run_cases()?;
        print_record(&count.to_string())?;
        Ok(ExitCode::SUCCESS)
    })
}
