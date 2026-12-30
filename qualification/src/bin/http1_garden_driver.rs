//! Replays HTTP/1.1 commands from the file that the only argument names.

use std::process::ExitCode;

use nexora_qualification::proto_tls::{
    http1_vectors::run_commands,
    records::{replay, run},
};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    run(|arguments| replay(&arguments, run_commands))
}
