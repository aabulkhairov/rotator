//! Pure edits of `authorized_keys` content. Remote targets read the file, call
//! these functions, and write the result back, so the risky logic is testable here.

use serde::Serialize;
use ssh_key::{HashAlg, PublicKey};

use crate::{Error, Result};

/// One key line of an authorized_keys file, for display.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    /// 1-based line number.
    pub line: usize,
    /// Restrictions before the key, e.g. `from="10.0.0.0/8",no-pty`.
    pub options: Option<String>,
    pub key_type: String,
    pub blob: String,
    pub comment: String,
    pub fingerprint: Option<String>,
}

/// Every key line in `content`, skipping comments and blanks.
pub fn entries(content: &str) -> Vec<Entry> {
    content
        .lines()
        .enumerate()
        .filter_map(|(i, raw)| {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let tokens = tokenize(line);
            let at = tokens.iter().position(|t| is_key_type(t))?;
            let blob = *tokens.get(at + 1)?;
            let fingerprint = PublicKey::from_openssh(&format!("{} {blob}", tokens[at]))
                .ok()
                .map(|k| k.fingerprint(HashAlg::Sha256).to_string());
            Some(Entry {
                line: i + 1,
                options: (at > 0).then(|| tokens[..at].join(" ")),
                key_type: tokens[at].to_string(),
                blob: blob.to_string(),
                comment: tokens[at + 2..].join(" "),
                fingerprint,
            })
        })
        .collect()
}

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
    remove_many(content, &[old_blob], keep_blob)
}

/// Removes every line whose key blob is in `remove`, with the same lockout guard:
/// `keep_blob` must be present and must not be among the keys removed.
pub fn remove_many(content: &str, remove: &[&str], keep_blob: &str) -> Result<(String, usize)> {
    if remove.contains(&keep_blob) {
        return Err(Error::Lockout("refusing to remove the key that keeps you logged in".into()));
    }
    if !contains(content, keep_blob) {
        return Err(Error::Lockout("the key that keeps you logged in is not in this file; nothing removed".into()));
    }
    let mut removed = 0;
    let mut out = String::with_capacity(content.len());
    for line in content.lines() {
        if line_blob(line).is_some_and(|b| remove.contains(&b)) {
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
    fn lists_entries_with_options_and_comments() {
        let real = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl github host key";
        let e = entries(&format!("# top\n{CI}\n\n{real}\nnot a key line\n"));
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].line, 2);
        assert_eq!(e[0].options.as_deref(), Some(r#"command="/usr/bin/deploy --flag a",no-pty"#));
        assert_eq!(e[0].comment, "ci@runner");
        assert_eq!(e[0].fingerprint, None, "fake blob does not parse");
        assert_eq!(e[1].line, 4);
        assert_eq!(e[1].comment, "github host key");
        assert_eq!(e[1].fingerprint.as_deref(), Some("SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"));
    }

    #[test]
    fn remove_many_keeps_the_login_key() {
        let content = format!("{OLD}\n{CI}\n{NEW}\n");
        let (out, n) = remove_many(&content, &[line_blob(OLD).unwrap(), line_blob(CI).unwrap()], line_blob(NEW).unwrap()).unwrap();
        assert_eq!((out, n), (format!("{NEW}\n"), 2));
        assert!(remove_many(&content, &[line_blob(NEW).unwrap()], line_blob(NEW).unwrap()).is_err());
    }

    #[test]
    fn remove_refuses_same_key() {
        let b = line_blob(NEW).unwrap();
        assert!(remove(NEW, b, b).is_err());
    }
}
