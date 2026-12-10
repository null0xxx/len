#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let policy = len_core::CorePolicy::default();
    if policy.max_context == 0 {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
