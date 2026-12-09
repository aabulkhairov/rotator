//! Append-only audit log, one JSON object per line.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    /// Unix seconds.
    pub at: u64,
    /// `ok`, `warn` or `error`.
    pub level: String,
    pub action: String,
    pub detail: String,
}

impl Entry {
    pub fn now(level: &str, action: impl Into<String>, detail: impl Into<String>) -> Self {
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        Self { at, level: level.into(), action: action.into(), detail: detail.into() }
    }
}

pub fn append(path: &Path, entry: &Entry) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
    }
    let mut f = OpenOptions::new().create(true).append(true).open(path).map_err(|e| Error::io(path, e))?;
    let line = serde_json::to_string(entry).map_err(|e| Error::Config(e.to_string()))?;
    writeln!(f, "{line}").map_err(|e| Error::io(path, e))
}

/// Newest first, skipping lines that do not parse.
pub fn read(path: &Path, limit: usize) -> Result<Vec<Entry>> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(Error::io(path, e)),
    };
    Ok(text.lines().rev().filter_map(|l| serde_json::from_str(l).ok()).take(limit).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_and_reads_newest_first() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a/audit.jsonl");
        append(&p, &Entry::now("ok", "first", "")).unwrap();
        append(&p, &Entry::now("warn", "second", "d")).unwrap();
        let e = read(&p, 10).unwrap();
        assert_eq!(e.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(), ["second", "first"]);
        assert_eq!(read(&p, 1).unwrap().len(), 1);
    }
}
