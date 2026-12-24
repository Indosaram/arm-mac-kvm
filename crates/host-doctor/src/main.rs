// SPDX-License-Identifier: MIT OR Apache-2.0

//! CLI entrypoint for `host-doctor` prerequisite diagnostics.

use std::process::ExitCode;

use host_doctor::{DoctorStatus, LinuxHostProbe, run_diagnostics};

fn print_usage() {
    println!(
        "Usage: host-doctor [OPTIONS]\n\n\
         Options:\n  \
         --json       Output diagnostic report as JSON\n  \
         -h, --help   Print this help message"
    );
}

fn main() -> ExitCode {
    let mut json_mode = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--json" => json_mode = true,
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("error: unknown argument `{other}`");
                print_usage();
                return ExitCode::from(2);
            }
        }
    }

    let probe = LinuxHostProbe::new();
    let report = run_diagnostics(&probe);

    if json_mode {
        println!("{}", report.to_json());
    } else {
        print!("{}", report.to_human_table());
    }

    match report.status {
        DoctorStatus::Ready | DoctorStatus::Warn => ExitCode::SUCCESS,
        DoctorStatus::Blocked => ExitCode::from(1),
    }
}
