//! `sealed-gate-cli` entry point.
//!
//! SPDX-License-Identifier: Apache-2.0
//!
//! All real work lives in the library crate so it can be tested directly; this
//! file only adapts argv and exit codes to CONTRACTS §9:
//! `0` ok, `1` verification/self-test failure, `2` usage error.

use sealed_gate_cli::{cli, exit};
use std::io::Write;

fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(&argv));
}

/// Run one command line and return the process exit code.
fn run(argv: &[String]) -> i32 {
    let command = match cli::parse(argv) {
        Ok(command) => command,
        Err(err) => {
            // The usage text already went to stderr through `message`.
            eprintln!("{}", err.message);
            return err.code;
        }
    };

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    match cli::run(command, &mut out) {
        Ok(()) => {
            let _ = out.flush();
            exit::OK
        }
        Err(err) => {
            let _ = out.flush();
            // A usage error detected after parsing still exits 2; a verification
            // failure exits 1. A command that already printed its own failure
            // (e.g. `verify`) returns an empty message so it is not echoed here.
            if !err.message.is_empty() {
                eprintln!("{}", err.message);
            }
            err.code
        }
    }
}
