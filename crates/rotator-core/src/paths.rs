//! Where Rotator reads and writes on the local machine.

use std::path::PathBuf;

/// `~/.ssh`
pub fn ssh_dir() -> PathBuf {
    dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")).join(".ssh")
}

/// `~/.config/rotator` (XDG style on every OS, so the file is easy to find and edit by hand).
pub fn config_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config")
        .join("rotator")
}

pub fn targets_file() -> PathBuf {
    config_dir().join("targets.toml")
}

/// Platform data dir, e.g. `~/Library/Application Support/rotator` on macOS.
pub fn data_dir() -> PathBuf {
    dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("rotator")
}

pub fn audit_file() -> PathBuf {
    data_dir().join("audit.jsonl")
}
