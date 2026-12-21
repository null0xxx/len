#![forbid(unsafe_code)]

pub mod config;
pub mod engine;
pub mod provider;
pub mod store;
pub mod ui;
pub mod update;
pub mod workspace;

#[cfg(test)]
fn private_tempdir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}
