//! Minimal `~/.ssh/config` handling: find the default identity and switch it.
//! Only `IdentityFile` lines are touched; everything else is kept byte for byte.

use serde::Serialize;

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    /// 1-based line number in the original file; `None` for appended lines.
    pub line: Option<usize>,
    pub old: Option<String>,
    pub new: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SwitchPlan {
    pub new_text: String,
    pub changes: Vec<Change>,
}

/// Splits `Keyword value` / `Keyword=value`, returning the lowercase keyword and the raw value.
fn keyword(line: &str) -> Option<(String, &str)> {
    let t = line.trim_start();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let end = t.find(|c: char| c.is_whitespace() || c == '=')?;
    let value = t[end..].trim_start_matches(|c: char| c.is_whitespace() || c == '=').trim_end();
    Some((t[..end].to_ascii_lowercase(), unquote(value)))
}

fn unquote(v: &str) -> &str {
    v.strip_prefix('"').and_then(|s| s.strip_suffix('"')).unwrap_or(v)
}

/// The `IdentityFile` that applies to every host: one before any `Host`/`Match`
/// block, or inside a `Host *` block.
pub fn default_identity_file(text: &str) -> Option<String> {
    let mut global = true;
    for line in text.lines() {
        let Some((kw, value)) = keyword(line) else { continue };
        match kw.as_str() {
            "host" => global = value.split_whitespace().any(|p| p == "*"),
            "match" => global = value.trim() == "all",
            "identityfile" if global => return Some(value.to_string()),
            _ => {}
        }
    }
    None
}

/// Points every `IdentityFile` for which `is_old` is true at `new_path`. If no
/// default identity exists afterwards, appends a `Host *` block with one.
pub fn switch_identity(text: &str, is_old: impl Fn(&str) -> bool, new_path: &str) -> SwitchPlan {
    let mut changes = Vec::new();
    let mut out = String::with_capacity(text.len() + 64);
    for (i, line) in text.lines().enumerate() {
        match keyword(line) {
            Some((kw, value)) if kw == "identityfile" && is_old(value) => {
                let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
                let name = line.trim_start().split(|c: char| c.is_whitespace() || c == '=').next().unwrap_or("IdentityFile");
                let replaced = format!("{indent}{name} {}", quote(new_path));
                changes.push(Change { line: Some(i + 1), old: Some(line.to_string()), new: replaced.clone() });
                out.push_str(&replaced);
            }
            _ => out.push_str(line),
        }
        out.push('\n');
    }
    if default_identity_file(&out).is_none() {
        let block = format!("Host *\n  IdentityFile {}\n  IdentitiesOnly yes\n", quote(new_path));
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str(&block);
        for l in block.lines() {
            changes.push(Change { line: None, old: None, new: l.to_string() });
        }
    }
    SwitchPlan { new_text: out, changes }
}

fn quote(p: &str) -> String {
    if p.contains(char::is_whitespace) { format!("\"{p}\"") } else { p.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "Include ~/.orbstack/ssh/config\n\nHost github.com\n  IdentityFile ~/.ssh/id_ed25519\n\nHost *\n  AddKeysToAgent yes\n  IdentityFile=~/.ssh/id_ed25519\n  UseKeychain yes\n";

    #[test]
    fn finds_default_in_host_star() {
        assert_eq!(default_identity_file(CONF).as_deref(), Some("~/.ssh/id_ed25519"));
        assert_eq!(default_identity_file("IdentityFile ~/.ssh/a\nHost x\n IdentityFile b"), Some("~/.ssh/a".into()));
        assert_eq!(default_identity_file("Host x\n  IdentityFile ~/.ssh/b\n"), None);
    }

    #[test]
    fn switches_every_reference_and_keeps_the_rest() {
        let plan = switch_identity(CONF, |v| v == "~/.ssh/id_ed25519", "~/.ssh/id_ed25519_2026-12");
        assert_eq!(plan.changes.len(), 2);
        assert_eq!(plan.changes[0].line, Some(4));
        assert_eq!(plan.changes[1].new, "  IdentityFile ~/.ssh/id_ed25519_2026-12");
        assert!(plan.new_text.contains("Include ~/.orbstack/ssh/config\n"));
        assert!(plan.new_text.contains("  UseKeychain yes\n"));
        assert!(!plan.new_text.contains("id_ed25519\n"));
    }

    #[test]
    fn appends_host_star_when_no_default() {
        let plan = switch_identity("Host x\n  User me\n", |_| false, "/Users/me/.ssh/new key");
        assert!(plan.new_text.ends_with("Host *\n  IdentityFile \"/Users/me/.ssh/new key\"\n  IdentitiesOnly yes\n"));
        assert!(plan.changes.iter().all(|c| c.line.is_none()));
    }
}
