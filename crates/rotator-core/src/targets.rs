//! Targets live in `~/.config/rotator/targets.toml`, a file people can also edit by hand:
//!
//! ```toml
//! [[target]]
//! id = "prod-web-01"
//! kind = "ssh"
//! host = "10.18.4.21"
//! user = "ops"
//! group = "Servers"
//!
//! [[target]]
//! id = "gh-personal"
//! name = "GitHub · personal"
//! kind = "github"
//! ```

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TargetConfig {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(flatten)]
    pub kind: TargetKind,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum TargetKind {
    /// A machine where the key lives in `~/.ssh/authorized_keys`.
    Ssh {
        host: String,
        user: String,
        #[serde(default = "default_port")]
        port: u16,
        /// Remote authorized_keys path, if sshd uses a non-default AuthorizedKeysFile.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        authorized_keys: Option<String>,
    },
    /// A GitHub account. The token comes from `token_env`, or from `gh auth token`.
    Github {
        #[serde(default)]
        token_env: Option<String>,
    },
}

fn default_port() -> u16 {
    22
}

impl TargetConfig {
    pub fn display_name(&self) -> String {
        self.name.clone().unwrap_or_else(|| self.id.clone())
    }

    pub fn address(&self) -> String {
        match &self.kind {
            TargetKind::Ssh { host, user, port, .. } => format!("{user}@{host}:{port}"),
            TargetKind::Github { .. } => "git@github.com".into(),
        }
    }
}

#[derive(Serialize, Deserialize, Default, Debug)]
struct File {
    #[serde(default, rename = "target")]
    targets: Vec<TargetConfig>,
}

pub fn load(path: &Path) -> Result<Vec<TargetConfig>> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(Error::io(path, e)),
    };
    let file: File = toml::from_str(&text).map_err(|e| Error::Config(format!("{}: {e}", path.display())))?;
    let mut seen = std::collections::HashSet::new();
    for t in &file.targets {
        if !seen.insert(&t.id) {
            return Err(Error::Config(format!("duplicate target id {:?}", t.id)));
        }
    }
    Ok(file.targets)
}

pub fn save(path: &Path, targets: &[TargetConfig]) -> Result<()> {
    let text = toml::to_string_pretty(&File { targets: targets.to_vec() })
        .map_err(|e| Error::Config(e.to_string()))?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
    }
    fs::write(path, text).map_err(|e| Error::io(path, e))
}

/// Adds a target and saves. Fails if the id is taken.
pub fn add(path: &Path, target: TargetConfig) -> Result<Vec<TargetConfig>> {
    let mut all = load(path)?;
    if all.iter().any(|t| t.id == target.id) {
        return Err(Error::Config(format!("a target with id {:?} already exists", target.id)));
    }
    all.push(target);
    save(path, &all)?;
    Ok(all)
}

/// Removes a target by id and saves. Fails if there is no such target.
pub fn remove(path: &Path, id: &str) -> Result<Vec<TargetConfig>> {
    let mut all = load(path)?;
    let before = all.len();
    all.retain(|t| t.id != id);
    if all.len() == before {
        return Err(Error::Config(format!("no target with id {id:?}")));
    }
    save(path, &all)?;
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hand_written_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("targets.toml");
        fs::write(
            &p,
            r#"
[[target]]
id = "prod-web-01"
kind = "ssh"
host = "10.18.4.21"
user = "ops"
group = "Servers"

[[target]]
id = "k8s"
kind = "ssh"
host = "192.168.50.82"
user = "ubuntu"
port = 2222

[[target]]
id = "gh"
name = "GitHub · personal"
kind = "github"
token_env = "GH_ROTATOR"
"#,
        )
        .unwrap();
        let t = load(&p).unwrap();
        assert_eq!(t.len(), 3);
        assert_eq!(t[0].address(), "ops@10.18.4.21:22");
        assert_eq!(t[1].address(), "ubuntu@192.168.50.82:2222");
        assert_eq!(t[2].kind, TargetKind::Github { token_env: Some("GH_ROTATOR".into()) });
        assert_eq!(t[2].display_name(), "GitHub · personal");
    }

    #[test]
    fn missing_file_is_empty_and_add_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub/targets.toml");
        assert!(load(&p).unwrap().is_empty());
        let t = TargetConfig {
            id: "a".into(),
            name: None,
            group: Some("Servers".into()),
            kind: TargetKind::Ssh { host: "h".into(), user: "u".into(), port: 22, authorized_keys: None },
        };
        add(&p, t.clone()).unwrap();
        assert_eq!(load(&p).unwrap(), vec![t.clone()]);
        assert!(add(&p, t).is_err());
        assert!(remove(&p, "a").unwrap().is_empty());
        assert!(load(&p).unwrap().is_empty());
        assert!(remove(&p, "a").is_err());
    }

    #[test]
    fn rejects_duplicate_ids() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t.toml");
        fs::write(&p, "[[target]]\nid='x'\nkind='github'\n[[target]]\nid='x'\nkind='github'\n").unwrap();
        assert!(load(&p).is_err());
    }
}
