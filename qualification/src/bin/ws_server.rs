//! Announces its port, then echoes WebSocket messages until the runner ends it.

use std::process::ExitCode;

use nexora_qualification::proto_tls::{
    loopback::serve,
    records::{Options, run},
    ws_echo_server::serve_connection,
};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    run(|arguments| {
        let options = Options::parse(arguments, &[], &["--mutant-unchecked-utf8"])?;
        let unchecked_utf8 = options.has("--mutant-unchecked-utf8");
        serve(move |stream| serve_connection(stream, unchecked_utf8))?;
        Ok(ExitCode::SUCCESS)
    })
}
