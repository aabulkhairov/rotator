//! Pure edits of `authorized_keys` content. Remote targets read the file, call
//! these functions, and write the result back, so the risky logic is testable here.

use crate::{Error, Result};

/// Returns the base64 key blob of an authorized_keys line, skipping any options prefix.
pub fn line_blob(line: &str) -> Option<&str> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut tokens = tokenize(line).into_iter();
    while let Some(tok) = tokens.next() {
        if is_key_type(tok) {
            return tokens.next();
        }
    }
    None
}

fn is_key_type(tok: &str) -> bool {
    tok.starts_with("ssh-") || tok.starts_with("ecdsa-sha2-") || tok.starts_with("sk-")
}

/// Splits on whitespace, but keeps double-quoted option values (`command="a b"`) intact.
fn tokenize(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut start, mut in_quote) = (None, false);
    for (i, c) in line.char_indices() {
        match c {
            '"' => {
                in_quote = !in_quote;
                start.get_or_insert(i);
            }
            c if c.is_whitespace() && !in_quote => {
                if let Some(s) = start.take() {
                    out.push(&line[s..i]);
                }
            }
            _ => {
                start.get_or_insert(i);
            }
        }
    }
    if let Some(s) = start {
        out.push(&line[s..]);
    }
    out
}

pub fn contains(content: &str, blob: &str) -> bool {
    content.lines().any(|l| line_blob(l) == Some(blob))
}

/// Appends `key_line` unless a line with the same key blob is already present.
pub fn add(content: &str, key_line: &str) -> Result<(String, bool)> {
    let blob = line_blob(key_line).ok_or_else(|| Error::Config("not a public key line".into()))?;
    if contains(content, blob) {
        return Ok((content.to_string(), false));
    }
    let mut out = content.to_string();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(key_line.trim());
    out.push('\n');
    Ok((out, true))
}

/// Removes every line carrying `old_blob`.
///
/// Lockout guard: refuses unless `keep_blob` (the new key) is present in the same
/// content, so a target can never end up without the key we just verified.
pub fn remove(content: &str, old_blob: &str, keep_blob: &str) -> Result<(String, usize)> {
    if old_blob == keep_blob {
        return Err(Error::Lockout("old and new key are the same key".into()));
    }
    if !contains(content, keep_blob) {
        return Err(Error::Lockout("new key is not in authorized_keys; old key kept".into()));
    }
    let mut removed = 0;
    let mut out = String::with_capacity(content.len());
    for line in content.lines() {
        if line_blob(line) == Some(old_blob) {
            removed += 1;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    Ok((out, removed))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOLDOLDOLD laptop-2025";
    const NEW: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINEWNEWNEW rotator:2026-12-09";
    const CI: &str = r#"command="/usr/bin/deploy --flag a",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICICICI ci@runner"#;

    #[test]
    fn parses_blob_with_and_without_options() {
        assert_eq!(line_blob(OLD), Some("AAAAC3NzaC1lZDI1NTE5AAAAIOLDOLDOLD"));
        assert_eq!(line_blob(CI), Some("AAAAC3NzaC1lZDI1NTE5AAAAICICICI"));
        assert_eq!(line_blob("# comment"), None);
        assert_eq!(line_blob("   "), None);
    }

    #[test]
    fn add_is_idempotent_and_fixes_missing_newline() {
        let content = format!("{OLD}\n{CI}");
        let (once, added) = add(&content, NEW).unwrap();
        assert!(added);
        assert!(once.ends_with(&format!("{CI}\n{NEW}\n")));
        let (twice, added) = add(&once, NEW).unwrap();
        assert!(!added);
        assert_eq!(once, twice);
    }

    #[test]
    fn remove_requires_new_key_present() {
        let content = format!("{OLD}\n{CI}\n");
        let err = remove(&content, line_blob(OLD).unwrap(), line_blob(NEW).unwrap()).unwrap_err();
        assert!(matches!(err, Error::Lockout(_)));
    }

    #[test]
    fn remove_drops_only_old_key_lines() {
        let content = format!("# managed\n{OLD}\n{CI}\n{NEW}\nfrom=\"10.0.0.0/8\" {OLD}\n");
        let (out, n) = remove(&content, line_blob(OLD).unwrap(), line_blob(NEW).unwrap()).unwrap();
        assert_eq!(n, 2);
        assert_eq!(out, format!("# managed\n{CI}\n{NEW}\n"));
    }

    #[test]
    fn remove_refuses_same_key() {
        let b = line_blob(NEW).unwrap();
        assert!(remove(NEW, b, b).is_err());
    }
}
