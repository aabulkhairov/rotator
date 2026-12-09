//! Read-only view of `known_hosts`. Lookups of hashed names go through
//! `ssh-keygen -F` (see `ssh_target`), so this module never needs the HMAC salt.

use serde::Serialize;
use ssh_key::{HashAlg, PublicKey};

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct KnownHost {
    /// 1-based line number in the file.
    pub line: usize,
    /// Host patterns as written, or `|1|salt|hash` when hashed.
    pub hosts: String,
    pub hashed: bool,
    /// `@cert-authority` or `@revoked`.
    pub marker: Option<String>,
    pub key_type: String,
    pub fingerprint: Option<String>,
    pub comment: String,
}

pub fn parse(content: &str) -> Vec<KnownHost> {
    content
        .lines()
        .enumerate()
        .filter_map(|(i, raw)| parse_line(i + 1, raw))
        .collect()
}

fn parse_line(line: usize, raw: &str) -> Option<KnownHost> {
    let raw = raw.trim();
    if raw.is_empty() || raw.starts_with('#') {
        return None;
    }
    let mut parts = raw.split_whitespace().peekable();
    let marker = parts
        .next_if(|p| p.starts_with('@'))
        .map(str::to_string);
    let hosts = parts.next()?.to_string();
    let key_type = parts.next()?.to_string();
    let blob = parts.next()?;
    let comment = parts.collect::<Vec<_>>().join(" ");
    let fingerprint = PublicKey::from_openssh(&format!("{key_type} {blob}"))
        .ok()
        .map(|k| k.fingerprint(HashAlg::Sha256).to_string());
    Some(KnownHost {
        line,
        hashed: hosts.starts_with("|1|"),
        hosts,
        marker,
        key_type,
        fingerprint,
        comment,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // GitHub's published ed25519 host key.
    const GH: &str = "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    #[test]
    fn parses_plain_hashed_and_marked_lines() {
        let text = format!(
            "# comment\n{GH}\n|1|c2FsdA==|aGFzaA== ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n@revoked * ssh-rsa AAAA bad\n\n"
        );
        let hosts = parse(&text);
        assert_eq!(hosts.len(), 3);
        assert_eq!(hosts[0].line, 2);
        assert_eq!(hosts[0].hosts, "github.com");
        assert_eq!(
            hosts[0].fingerprint.as_deref(),
            Some("SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU")
        );
        assert!(hosts[1].hashed);
        assert_eq!(hosts[2].marker.as_deref(), Some("@revoked"));
        assert_eq!(hosts[2].fingerprint, None);
        assert_eq!(hosts[2].comment, "bad");
    }
}
