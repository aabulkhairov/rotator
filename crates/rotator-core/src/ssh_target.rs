//! Servers reached over SSH. Uses the system `ssh` binary so the user's agent,
//! config and `known_hosts` apply exactly as they do in a terminal, with
//! `StrictHostKeyChecking=yes` forced on.

use std::process::Stdio;

use async_trait::async_trait;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::authorized_keys;
use crate::known_hosts;
use crate::rollout::{Ctx, Stage, Target};
use crate::{Error, Result};

pub const DEFAULT_AUTHORIZED_KEYS: &str = "~/.ssh/authorized_keys";

pub struct SshTarget {
    pub id: String,
    pub host: String,
    pub user: String,
    pub port: u16,
    /// Remote path of the authorized_keys file (`~/.ssh/authorized_keys` unless sshd is configured otherwise).
    pub authorized_keys: String,
    /// A known_hosts file to use instead of the user's (tests use a throwaway one).
    pub known_hosts: Option<String>,
    /// Extra `ssh` options, e.g. `-F none` or a custom `UserKnownHostsFile` (used by tests).
    pub extra_opts: Vec<String>,
}

/// Only plain path characters, so the path can go into a remote shell command unquoted
/// (unquoted so that a leading `~` still expands).
pub fn valid_remote_path(p: &str) -> bool {
    !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || "/._-~".contains(c))
}

impl SshTarget {
    pub fn new(id: impl Into<String>, host: impl Into<String>, user: impl Into<String>, port: u16) -> Self {
        Self {
            id: id.into(),
            host: host.into(),
            user: user.into(),
            port,
            authorized_keys: DEFAULT_AUTHORIZED_KEYS.into(),
            known_hosts: None,
            extra_opts: vec![],
        }
    }

    pub(crate) fn read_cmd(&self) -> String {
        format!("cat {} 2>/dev/null || true", self.authorized_keys)
    }

    /// Backs up, then replaces the file atomically with stdin.
    pub(crate) fn write_cmd(&self) -> String {
        let f = &self.authorized_keys;
        format!(
            "umask 077 && mkdir -p \"$(dirname {f})\" && {{ [ ! -f {f} ] || cp -p {f} {f}.rotator.bak; }} && cat > {f}.rotator.tmp && mv -f {f}.rotator.tmp {f}"
        )
    }

    fn args(&self, identity: &str) -> Vec<String> {
        [
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=yes",
            "-o", "ConnectTimeout=10",
            "-o", "IdentitiesOnly=yes",
            "-i", identity,
            "-p", &self.port.to_string(),
        ]
        .iter()
        .map(|s| s.to_string())
        .chain(self.known_hosts.iter().flat_map(|f| ["-o".to_string(), format!("UserKnownHostsFile={f}")]))
        .chain(self.extra_opts.iter().cloned())
        .chain([format!("{}@{}", self.user, self.host)])
        .collect()
    }

    pub(crate) async fn ssh(&self, identity: &str, remote: &str, stdin: Option<&str>) -> Result<String> {
        if !valid_remote_path(&self.authorized_keys) {
            return Err(Error::Config(format!("unsafe authorized_keys path {:?}", self.authorized_keys)));
        }
        run_ssh(self.args(identity), remote, stdin, &self.host).await
    }
}

pub(crate) async fn run_ssh(mut args: Vec<String>, remote: &str, stdin: Option<&str>, host: &str) -> Result<String> {
    if !remote.is_empty() {
        args.push(remote.to_string());
    }
    let mut child = Command::new("ssh")
        .args(&args)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| Error::Remote(format!("could not start ssh: {e}")))?;
    if let (Some(data), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(data.as_bytes()).await.map_err(|e| Error::Remote(e.to_string()))?;
    }
    let out = child.wait_with_output().await.map_err(|e| Error::Remote(e.to_string()))?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    Err(classify(&stderr, host))
}

/// Turns ssh's stderr into an error, singling out host key problems.
pub(crate) fn classify(stderr: &str, host: &str) -> Error {
    if stderr.contains("REMOTE HOST IDENTIFICATION HAS CHANGED") || stderr.contains("Host key verification failed") {
        return Error::HostKeyChanged { host: host.to_string() };
    }
    let last = stderr.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("ssh failed");
    Error::Remote(last.trim().to_string())
}

/// The known_hosts line for a host, via `ssh-keygen -F` (handles hashed names).
pub async fn known_host_line(host: &str, port: u16, file: Option<&str>) -> Result<Option<known_hosts::KnownHost>> {
    let name = if port == 22 { host.to_string() } else { format!("[{host}]:{port}") };
    let mut c = Command::new("ssh-keygen");
    c.args(["-F", &name]);
    if let Some(f) = file {
        c.args(["-f", f]);
    }
    let out = c
        .output()
        .await
        .map_err(|e| Error::Remote(format!("could not start ssh-keygen: {e}")))?;
    Ok(known_hosts::parse(&String::from_utf8_lossy(&out.stdout)).into_iter().next())
}

pub(crate) async fn host_key_stage(host: &str, port: u16, file: Option<&str>) -> Result<String> {
    match known_host_line(host, port, file).await? {
        Some(h) => Ok(format!(
            "{host}: host key {} {} pinned in known_hosts",
            h.key_type,
            h.fingerprint.unwrap_or_default()
        )),
        None => Err(Error::HostKeyChanged { host: host.to_string() }),
    }
}

#[async_trait]
impl Target for SshTarget {
    fn id(&self) -> &str {
        &self.id
    }

    async fn run(&self, stage: Stage, ctx: &Ctx) -> Result<String> {
        let (old, new) = (&ctx.old, &ctx.new);
        let dry = if ctx.dry_run { "[dry-run] " } else { "" };
        match stage {
            Stage::Connect => {
                self.ssh(&old.path, "true", None).await?;
                Ok(format!("{}: authenticated as {} with {}", self.id, self.user, old.id))
            }
            Stage::AddKey => {
                let current = self.ssh(&old.path, &self.read_cmd(), None).await?;
                let (next, added) = authorized_keys::add(&current, &new.public_key)?;
                if !added {
                    return Ok(format!("{}: {} already in authorized_keys", self.id, new.id));
                }
                if !ctx.dry_run {
                    self.ssh(&old.path, &self.write_cmd(), Some(&next)).await?;
                }
                Ok(format!("{dry}{}: appended {} to ~/.ssh/authorized_keys (backup .rotator.bak)", self.id, new.id))
            }
            Stage::Verify => {
                if ctx.dry_run {
                    return Ok(format!("{dry}{}: login with {} skipped, key not installed", self.id, new.id));
                }
                let who = self.ssh(&new.path, "whoami", None).await?;
                Ok(format!("{}: logged in with {} as {}", self.id, new.id, who.trim()))
            }
            Stage::RemoveOld => {
                if ctx.dry_run {
                    let current = self.ssh(&old.path, &self.read_cmd(), None).await?;
                    let n = current.lines().filter(|l| authorized_keys::line_blob(l) == Some(old.blob())).count();
                    return Ok(format!("{dry}{}: would remove {n} line(s) for {}", self.id, old.id));
                }
                // Read and write with the new key: if it can do this, it works.
                let current = self.ssh(&new.path, &self.read_cmd(), None).await?;
                let (next, n) = authorized_keys::remove(&current, old.blob(), new.blob())?;
                if n > 0 {
                    self.ssh(&new.path, &self.write_cmd(), Some(&next)).await?;
                }
                Ok(format!("{}: removed {n} line(s) for {}", self.id, old.id))
            }
            Stage::HostKey => host_key_stage(&self.host, self.port, self.known_hosts.as_deref()).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_host_key_errors() {
        let e = classify("@@@@@\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\n", "h");
        assert!(matches!(e, Error::HostKeyChanged { .. }));
        let e = classify("Host key verification failed.\n", "h");
        assert!(matches!(e, Error::HostKeyChanged { .. }));
        let e = classify("ssh: connect to host 10.0.0.1 port 22: Operation timed out\n\n", "h");
        assert_eq!(e.to_string(), "ssh: connect to host 10.0.0.1 port 22: Operation timed out");
    }

    #[test]
    fn args_force_strict_host_checking() {
        let t = SshTarget::new("x", "10.0.0.1", "ops", 2222);
        let a = t.args("/k");
        assert!(a.windows(2).any(|w| w == ["-o", "StrictHostKeyChecking=yes"]));
        assert!(a.windows(2).any(|w| w == ["-p", "2222"]));
        assert_eq!(a.last().unwrap(), "ops@10.0.0.1");
    }

    #[test]
    fn remote_paths_are_restricted() {
        assert!(valid_remote_path("~/.ssh/authorized_keys"));
        assert!(valid_remote_path("/etc/ssh/keys/ops"));
        assert!(!valid_remote_path("~/.ssh/a; rm -rf /"));
        assert!(!valid_remote_path("$(id)"));
        assert!(!valid_remote_path(""));
    }
}
