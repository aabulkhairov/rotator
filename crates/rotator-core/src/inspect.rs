//! Server inspector: a step-by-step connection test that ends with the server's
//! authorized_keys, plus guarded edits of that file.

use std::time::{Duration, Instant};

use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::process::Command;

use crate::authorized_keys::{self, Entry};
use crate::keys::KeyInfo;
use crate::known_hosts;
use crate::ssh_target::SshTarget;
use crate::{Error, Result};

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Step {
    Tcp,
    HostKey,
    Auth,
    ReadKeys,
}

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum StepStatus {
    Running,
    Ok,
    Fail,
}

/// What the server presents versus what this machine has pinned.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct HostKeyCheck {
    pub host: String,
    pub pinned: Option<String>,
    pub presented: Option<String>,
    pub key_type: Option<String>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Event {
    Step { target_id: String, step: Step, status: StepStatus, detail: String, ms: u64 },
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct KeyRow {
    #[serde(flatten)]
    pub entry: Entry,
    /// Id of the local key with the same blob, if any.
    pub local_key: Option<String>,
    /// The key this inspection logged in with; it can never be removed here.
    pub is_identity: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Inspection {
    pub target_id: String,
    pub identity: String,
    pub path: String,
    /// SHA-256 of the file as read; edits are refused if it changed since.
    pub file_hash: String,
    pub host_key: HostKeyCheck,
    pub keys: Vec<KeyRow>,
}

impl From<&Entry> for crate::history::SeenKey {
    fn from(e: &Entry) -> Self {
        Self {
            fingerprint: e.fingerprint.clone().unwrap_or_else(|| format!("blob:{}", e.blob.chars().take(24).collect::<String>())),
            key_type: e.key_type.clone(),
            comment: e.comment.clone(),
        }
    }
}

pub fn hash(content: &str) -> String {
    Sha256::digest(content.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn rows(content: &str, identity: &KeyInfo, local: &[KeyInfo]) -> Vec<KeyRow> {
    authorized_keys::entries(content)
        .into_iter()
        .map(|entry| KeyRow {
            local_key: local.iter().find(|k| k.blob() == entry.blob).map(|k| k.id.clone()),
            is_identity: entry.blob == identity.blob(),
            entry,
        })
        .collect()
}

/// `[host]:port` form used by known_hosts for non-default ports.
pub fn host_spec(host: &str, port: u16) -> String {
    if port == 22 { host.to_string() } else { format!("[{host}]:{port}") }
}

/// The server's current host keys, via `ssh-keyscan`.
pub async fn scan_host(host: &str, port: u16) -> Vec<known_hosts::KnownHost> {
    let out = Command::new("ssh-keyscan")
        .args(["-T", "5", "-p", &port.to_string(), host])
        .output()
        .await;
    out.map(|o| known_hosts::parse(&String::from_utf8_lossy(&o.stdout))).unwrap_or_default()
}

/// The host key pinned in known_hosts for this target (hashed names included); no network.
pub async fn pinned(t: &SshTarget) -> Option<known_hosts::KnownHost> {
    let mut c = Command::new("ssh-keygen");
    c.args(["-F", &host_spec(&t.host, t.port)]);
    if let Some(f) = &t.known_hosts {
        c.args(["-f", f]);
    }
    let out = c.output().await.ok()?;
    known_hosts::parse(&String::from_utf8_lossy(&out.stdout)).into_iter().next()
}

/// Compares the pinned host key with what the server presents now.
pub async fn check_host_key(t: &SshTarget) -> HostKeyCheck {
    let pin = pinned(t).await;
    let scanned = scan_host(&t.host, t.port).await;
    let presented = match &pin {
        Some(p) => scanned.iter().find(|s| s.key_type == p.key_type),
        None => scanned.iter().find(|s| s.key_type == "ssh-ed25519").or(scanned.first()),
    };
    HostKeyCheck {
        host: host_spec(&t.host, t.port),
        key_type: presented.map(|p| p.key_type.clone()).or(pin.as_ref().map(|p| p.key_type.clone())),
        pinned: pin.and_then(|p| p.fingerprint),
        presented: presented.and_then(|p| p.fingerprint.clone()),
    }
}

/// Runs the four steps, emitting progress, and returns the server's key list.
pub async fn inspect(t: &SshTarget, identity: &KeyInfo, local: &[KeyInfo], emit: impl Fn(Event)) -> Result<Inspection> {
    let step = |step, status, detail: String, ms: u64| {
        emit(Event::Step { target_id: t.id.clone(), step, status, detail, ms })
    };
    let run = |s: Step, d: &str| step(s, StepStatus::Running, d.to_string(), 0);

    // 1. TCP
    run(Step::Tcp, &format!("connecting to {}:{}", t.host, t.port));
    let start = Instant::now();
    match tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((t.host.as_str(), t.port))).await {
        Ok(Ok(_)) => step(Step::Tcp, StepStatus::Ok, format!("port {} open", t.port), ms(start)),
        Ok(Err(e)) => {
            step(Step::Tcp, StepStatus::Fail, e.to_string(), ms(start));
            return Err(Error::Remote(format!("{}:{}: {e}", t.host, t.port)));
        }
        Err(_) => {
            step(Step::Tcp, StepStatus::Fail, "no answer after 5 s".into(), ms(start));
            return Err(Error::Remote(format!("{}:{}: timed out", t.host, t.port)));
        }
    }

    // 2. Host key
    run(Step::HostKey, "comparing with known_hosts");
    let start = Instant::now();
    let hk = check_host_key(t).await;
    match (&hk.pinned, &hk.presented) {
        (Some(p), Some(n)) if p == n => step(Step::HostKey, StepStatus::Ok, format!("matches pinned {p}"), ms(start)),
        (Some(p), Some(n)) => {
            step(Step::HostKey, StepStatus::Fail, format!("CHANGED: pinned {p}, server now presents {n}"), ms(start));
            return Err(Error::HostKeyChanged { host: hk.host });
        }
        (None, Some(n)) => {
            step(Step::HostKey, StepStatus::Fail, format!("not in known_hosts; server presents {n}"), ms(start));
            return Err(Error::HostKeyChanged { host: hk.host });
        }
        (Some(p), None) => step(Step::HostKey, StepStatus::Ok, format!("pinned {p} (scan returned nothing; ssh will check it)"), ms(start)),
        (None, None) => {
            step(Step::HostKey, StepStatus::Fail, "server did not present a host key".into(), ms(start));
            return Err(Error::Remote("no host key from server".into()));
        }
    }

    // 3. Authentication
    run(Step::Auth, &format!("logging in as {} with {}", t.user, identity.id));
    let start = Instant::now();
    if let Err(e) = t.ssh(&identity.path, "true", None).await {
        let hint = if identity.encrypted == Some(true) && e.to_string().contains("Permission denied") {
            format!("{e} (is {} unlocked in ssh-agent?)", identity.id)
        } else {
            e.to_string()
        };
        step(Step::Auth, StepStatus::Fail, hint, ms(start));
        return Err(e);
    }
    step(Step::Auth, StepStatus::Ok, format!("logged in as {} with {}", t.user, identity.id), ms(start));

    // 4. Read authorized_keys
    run(Step::ReadKeys, &format!("reading {}", t.authorized_keys));
    let start = Instant::now();
    let content = match t.ssh(&identity.path, &t.read_cmd(), None).await {
        Ok(c) => c,
        Err(e) => {
            step(Step::ReadKeys, StepStatus::Fail, e.to_string(), ms(start));
            return Err(e);
        }
    };
    let keys = rows(&content, identity, local);
    step(Step::ReadKeys, StepStatus::Ok, format!("{} key(s) in {}", keys.len(), t.authorized_keys), ms(start));
    Ok(Inspection {
        target_id: t.id.clone(),
        identity: identity.id.clone(),
        path: t.authorized_keys.clone(),
        file_hash: hash(&content),
        host_key: hk,
        keys,
    })
}

fn ms(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ChangeResult {
    pub removed: usize,
    /// The lines that were removed, for the key history.
    pub removed_keys: Vec<Entry>,
    pub added: bool,
    pub backup: String,
    pub inspection: Inspection,
}

/// Removes the keys in `remove` and/or installs `add`, then logs in again to prove access.
///
/// Refuses if the file changed since `expected_hash` was read, if the identity would
/// be removed, or if the identity is not in the file.
pub async fn change(
    t: &SshTarget,
    identity: &KeyInfo,
    local: &[KeyInfo],
    expected_hash: &str,
    add: Option<&KeyInfo>,
    remove: &[String],
) -> Result<ChangeResult> {
    let current = t.ssh(&identity.path, &t.read_cmd(), None).await?;
    if hash(&current) != expected_hash {
        return Err(Error::Remote("the file changed on the server since you inspected it; inspect again".into()));
    }
    let remove: Vec<&str> = remove.iter().map(String::as_str).collect();
    let removed_keys: Vec<Entry> = authorized_keys::entries(&current).into_iter().filter(|e| remove.contains(&e.blob.as_str())).collect();
    let (mut next, removed) = if remove.is_empty() {
        (current.clone(), 0)
    } else {
        authorized_keys::remove_many(&current, &remove, identity.blob())?
    };
    let mut added = false;
    if let Some(k) = add {
        (next, added) = authorized_keys::add(&next, &k.public_key)?;
    }
    if next != current {
        t.ssh(&identity.path, &t.write_cmd(), Some(&next)).await?;
        // Prove we still get in with the identity before reporting success.
        t.ssh(&identity.path, "true", None).await.map_err(|e| {
            Error::Lockout(format!("wrote the file but the check login failed: {e}. Restore {}.rotator.bak from another session", t.authorized_keys))
        })?;
    }
    let after = t.ssh(&identity.path, &t.read_cmd(), None).await?;
    Ok(ChangeResult {
        removed,
        removed_keys,
        added,
        backup: format!("{}.rotator.bak", t.authorized_keys),
        inspection: Inspection {
            target_id: t.id.clone(),
            identity: identity.id.clone(),
            path: t.authorized_keys.clone(),
            file_hash: hash(&after),
            host_key: HostKeyCheck { host: host_spec(&t.host, t.port), pinned: None, presented: None, key_type: None },
            keys: rows(&after, identity, local),
        },
    })
}

/// Pins the host key the server presents now, but only if it still has the
/// fingerprint the user confirmed. Replaces any old entry for the host
/// (`ssh-keygen -R` keeps a `.old` backup).
pub async fn trust_host_key(t: &SshTarget, confirmed: &str) -> Result<String> {
    let spec = host_spec(&t.host, t.port);
    // One scan: the lines we pin are the lines we checked.
    let out = Command::new("ssh-keyscan")
        .args(["-T", "5", "-p", &t.port.to_string(), &t.host])
        .output()
        .await
        .map_err(|e| Error::Remote(e.to_string()))?;
    let lines: String = String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| known_hosts::parse(l).first().is_some_and(|h| h.fingerprint.as_deref() == Some(confirmed)))
        .map(|l| format!("{l}\n"))
        .collect();
    if lines.is_empty() {
        return Err(Error::HostKeyChanged { host: spec });
    }
    let file = t.known_hosts.clone().unwrap_or_else(|| crate::paths::ssh_dir().join("known_hosts").display().to_string());
    let _ = Command::new("ssh-keygen").args(["-R", &spec, "-f", &file]).output().await;
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&file).map_err(|e| Error::io(&file, e))?;
    f.write_all(lines.as_bytes()).map_err(|e| Error::io(&file, e))?;
    Ok(format!("pinned {confirmed} for {spec} in {file}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_is_stable_hex() {
        assert_eq!(hash(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }

    #[test]
    fn host_spec_brackets_non_default_ports() {
        assert_eq!(host_spec("10.0.0.1", 22), "10.0.0.1");
        assert_eq!(host_spec("10.0.0.1", 2222), "[10.0.0.1]:2222");
    }
}
