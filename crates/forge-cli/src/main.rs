use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    const NAME: &str = env!("CARGO_BIN_NAME");
    const VERSION: &str = env!("CARGO_PKG_VERSION");

    let mut version = false;
    let mut json = false;
    for arg in env::args_os().skip(1) {
        match arg.to_str() {
            Some("--version") if !version => version = true,
            Some("--json") if !json => json = true,
            _ => {
                eprintln!("Usage: {NAME} --version [--json]");
                return ExitCode::FAILURE;
            }
        }
    }

    match (version, json) {
        (true, true) => println!(r#"{{"name":"{NAME}","version":"{VERSION}"}}"#),
        (true, false) => println!("{NAME} {VERSION}"),
        (false, false) => println!("Usage: {NAME} --version [--json]"),
        (false, true) => {
            eprintln!("Usage: {NAME} --version [--json]");
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}
