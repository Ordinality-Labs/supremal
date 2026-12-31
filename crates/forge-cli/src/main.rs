use std::process::ExitCode;

fn main() -> ExitCode {
    forge_cli::run(env!("CARGO_BIN_NAME"))
}
