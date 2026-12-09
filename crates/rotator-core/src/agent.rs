//! ssh-agent integration.
//!
//! Unlocking a key never passes its passphrase through Rotator: we run `ssh-add`
//! with `SSH_ASKPASS` pointing at a small helper that shows a native password
//! dialog, so the passphrase goes straight from that dialog to `ssh-add`.

use std::path::{Path, PathBuf};
use std::process::Stdio;

use serde::Deserialize;
use tokio::process::Command;

use crate::{Error, Result};

/// The macOS askpass helper. `ssh-add` calls it with its prompt as `$1` and reads
/// the passphrase from stdout; Cancel exits non-zero, which aborts `ssh-add`.
pub const MACOS_ASKPASS: &str = r#"#!/bin/sh
# Rotator askpass helper: native password dialog for ssh-add.
exec /usr/bin/osascript \
  -e 'on run argv' \
  -e 'display dialog (item 1 of argv) default answer "" with hidden answer with title "Rotator · unlock SSH key" with icon caution buttons {"Cancel", "Unlock"} default button "Unlock" cancel button "Cancel"' \
  -e 'text returned of result' \
  -e 'end run' -- "${1:-Enter passphrase}"
"#;

#[derive(Deserialize, Debug, Default, Clone, Copy)]
#[serde(rename_all = "camelCase")]
pub struct UnlockOpts {
    /// Also save the passphrase in the macOS login Keychain (`--apple-use-keychain`).
    pub keychain: bool,
    /// Drop the key from the agent after this many seconds (`ssh-add -t`).
    pub lifetime_secs: Option<u32>,
}

/// Apple's `ssh-add` on macOS (it alone knows the Keychain flags), `ssh-add` elsewhere.
fn ssh_add() -> &'static str {
    if cfg!(target_os = "macos") && Path::new("/usr/bin/ssh-add").exists() { "/usr/bin/ssh-add" } else { "ssh-add" }
}

fn command(sock: Option<&Path>) -> Command {
    let mut c = Command::new(ssh_add());
    if let Some(s) = sock {
        c.env("SSH_AUTH_SOCK", s);
    }
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true);
    c
}

/// SHA256 fingerprints of the keys currently in the agent. Empty if there is no agent.
pub async fn loaded_fingerprints(sock: Option<&Path>) -> Vec<String> {
    match command(sock).args(["-l", "-E", "sha256"]).output().await {
        Ok(out) => parse_list(&String::from_utf8_lossy(&out.stdout)),
        Err(_) => vec![],
    }
}

/// Parses `ssh-add -l` lines such as `256 SHA256:abc… comment (ED25519)`.
pub fn parse_list(out: &str) -> Vec<String> {
    out.lines()
        .filter_map(|l| l.split_whitespace().nth(1))
        .filter(|f| f.starts_with("SHA256:"))
        .map(str::to_string)
        .collect()
}

/// Writes the askpass helper into `dir` (mode 0700) and returns its path.
pub fn install_askpass(dir: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
    let path = dir.join("rotator-askpass");
    std::fs::write(&path, MACOS_ASKPASS).map_err(|e| Error::io(&path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).map_err(|e| Error::io(&path, e))?;
    }
    Ok(path)
}

/// Adds `key` to the agent, asking for its passphrase through `askpass`.
pub async fn add_with_askpass(key: &Path, askpass: &Path, opts: UnlockOpts, sock: Option<&Path>) -> Result<()> {
    let mut c = command(sock);
    if opts.keychain && cfg!(target_os = "macos") {
        c.arg("--apple-use-keychain");
    }
    if let Some(t) = opts.lifetime_secs {
        c.args(["-t", &t.to_string()]);
    }
    let out = c
        .arg(key)
        .env("SSH_ASKPASS", askpass)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("DISPLAY", std::env::var("DISPLAY").unwrap_or_else(|_| ":0".into()))
        .output()
        .await
        .map_err(|e| Error::Remote(format!("could not start ssh-add: {e}")))?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let last = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("ssh-add failed").trim();
    if last.contains("Could not open a connection") || last.contains("Error connecting to agent") {
        return Err(Error::Remote("no ssh-agent is running".into()));
    }
    Err(Error::Remote(if last.is_empty() { "cancelled".into() } else { last.to_string() }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{generate, GenerateRequest, KeyAlgo};

    #[test]
    fn parses_ssh_add_list() {
        let out = "256 SHA256:abcDEF+/1 laptop-2025 (ED25519)\n4096 SHA256:xyz old (RSA)\n";
        assert_eq!(parse_list(out), ["SHA256:abcDEF+/1", "SHA256:xyz"]);
        assert!(parse_list("The agent has no identities.\n").is_empty());
    }

    /// A private agent on a temp socket, killed on drop.
    struct Agent {
        _child: tokio::process::Child,
        sock: PathBuf,
    }

    async fn agent(dir: &Path) -> Agent {
        let sock = dir.join("agent.sock");
        let child = Command::new("ssh-agent").arg("-D").arg("-a").arg(&sock).stdout(Stdio::null()).kill_on_drop(true).spawn().unwrap();
        for _ in 0..100 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        Agent { _child: child, sock }
    }

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        p
    }

    #[tokio::test]
    async fn unlocks_encrypted_key_into_a_private_agent() {
        let dir = tempfile::tempdir().unwrap();
        let ag = agent(dir.path()).await;
        let key = generate(dir.path(), &GenerateRequest {
            name: "enc".into(),
            algorithm: KeyAlgo::Ed25519,
            comment: "t".into(),
            passphrase: Some("s3cret pass".into()),
        })
        .unwrap();
        assert!(loaded_fingerprints(Some(&ag.sock)).await.is_empty());

        let cancel = script(dir.path(), "cancel", "exit 1");
        assert!(add_with_askpass(Path::new(&key.path), &cancel, UnlockOpts::default(), Some(&ag.sock)).await.is_err());
        assert!(loaded_fingerprints(Some(&ag.sock)).await.is_empty());

        let ok = script(dir.path(), "ok", "echo 's3cret pass'");
        add_with_askpass(Path::new(&key.path), &ok, UnlockOpts { keychain: false, lifetime_secs: Some(60) }, Some(&ag.sock))
            .await
            .unwrap();
        assert_eq!(loaded_fingerprints(Some(&ag.sock)).await, [key.fingerprint]);
    }
}
