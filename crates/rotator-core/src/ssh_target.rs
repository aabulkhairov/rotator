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

const READ_CMD: &str = "cat ~/.ssh/authorized_keys 2>/dev/null || true";
/// Backs up, then replaces authorized_keys atomically with stdin.
const WRITE_CMD: &str = "umask 077 && mkdir -p ~/.ssh && \
    { [ ! -f ~/.ssh/authorized_keys ] || cp -p ~/.ssh/authorized_keys ~/.ssh/authorized_keys.rotator.bak; } && \
    cat > ~/.ssh/authorized_keys.rotator.tmp && mv -f ~/.ssh/authorized_keys.rotator.tmp ~/.ssh/authorized_keys";

pub struct SshTarget {
    pub id: String,
    pub host: String,
    pub user: String,
    pub port: u16,
}

impl SshTarget {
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
        .chain([format!("{}@{}", self.user, self.host)])
        .collect()
    }

    async fn ssh(&self, identity: &str, remote: &str, stdin: Option<&str>) -> Result<String> {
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
pub async fn known_host_line(host: &str, port: u16) -> Result<Option<known_hosts::KnownHost>> {
    let name = if port == 22 { host.to_string() } else { format!("[{host}]:{port}") };
    let out = Command::new("ssh-keygen")
        .args(["-F", &name])
        .output()
        .await
        .map_err(|e| Error::Remote(format!("could not start ssh-keygen: {e}")))?;
    Ok(known_hosts::parse(&String::from_utf8_lossy(&out.stdout)).into_iter().next())
}

pub(crate) async fn host_key_stage(host: &str, port: u16) -> Result<String> {
    match known_host_line(host, port).await? {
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
                let current = self.ssh(&old.path, READ_CMD, None).await?;
                let (next, added) = authorized_keys::add(&current, &new.public_key)?;
                if !added {
                    return Ok(format!("{}: {} already in authorized_keys", self.id, new.id));
                }
                if !ctx.dry_run {
                    self.ssh(&old.path, WRITE_CMD, Some(&next)).await?;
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
                    let current = self.ssh(&old.path, READ_CMD, None).await?;
                    let n = current.lines().filter(|l| authorized_keys::line_blob(l) == Some(old.blob())).count();
                    return Ok(format!("{dry}{}: would remove {n} line(s) for {}", self.id, old.id));
                }
                // Read and write with the new key: if it can do this, it works.
                let current = self.ssh(&new.path, READ_CMD, None).await?;
                let (next, n) = authorized_keys::remove(&current, old.blob(), new.blob())?;
                if n > 0 {
                    self.ssh(&new.path, WRITE_CMD, Some(&next)).await?;
                }
                Ok(format!("{}: removed {n} line(s) for {}", self.id, old.id))
            }
            Stage::HostKey => host_key_stage(&self.host, self.port).await,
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
        let t = SshTarget { id: "x".into(), host: "10.0.0.1".into(), user: "ops".into(), port: 2222 };
        let a = t.args("/k");
        assert!(a.windows(2).any(|w| w == ["-o", "StrictHostKeyChecking=yes"]));
        assert!(a.windows(2).any(|w| w == ["-p", "2222"]));
        assert_eq!(a.last().unwrap(), "ops@10.0.0.1");
    }
}
