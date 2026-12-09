//! End-to-end test against a throwaway `sshd` on 127.0.0.1, run as the current
//! user with its own host key, authorized_keys and known_hosts in a temp dir.
//! Nothing outside that temp dir is read or written. Skips if sshd can't start.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rotator_core::inspect::{self, Event, StepStatus};
use rotator_core::keys::{generate, GenerateRequest, KeyAlgo, KeyInfo};
use rotator_core::rollout::{self, Ctx, Target};
use rotator_core::ssh_target::SshTarget;
use rotator_core::{authorized_keys, Error};

struct Sshd {
    _child: tokio::process::Child,
    port: u16,
}

fn key(dir: &Path, name: &str) -> KeyInfo {
    generate(dir, &GenerateRequest { name: name.into(), algorithm: KeyAlgo::Ed25519, comment: name.into(), passphrase: None }).unwrap()
}

async fn sshd(dir: &Path, authorized: &Path) -> Option<Sshd> {
    let bin = ["/usr/sbin/sshd", "/usr/local/sbin/sshd", "/opt/homebrew/sbin/sshd"].into_iter().find(|p| Path::new(p).exists())?;
    let port = std::net::TcpListener::bind("127.0.0.1:0").ok()?.local_addr().ok()?.port();
    let host_key = dir.join("host_ed25519");
    std::process::Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f"]).arg(&host_key).status().ok()?;
    let conf = dir.join("sshd_config");
    std::fs::write(
        &conf,
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\nAuthorizedKeysFile {}\nStrictModes no\nUsePAM no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nLogLevel ERROR\nPerSourcePenalties no\n",
            host_key.display(),
            dir.join("sshd.pid").display(),
            authorized.display()
        ),
    )
    .ok()?;
    let child = tokio::process::Command::new(bin)
        .args(["-D", "-e", "-f"])
        .arg(&conf)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return Some(Sshd { _child: child, port });
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    None
}

fn target(port: u16, authorized: &Path, known: &Path) -> SshTarget {
    let mut t = SshTarget::new("local", "127.0.0.1", std::env::var("USER").unwrap(), port);
    t.authorized_keys = authorized.display().to_string();
    t.known_hosts = Some(known.display().to_string());
    t.extra_opts = vec!["-F".into(), "none".into()];
    t
}

#[tokio::test]
async fn inspect_edit_and_rotate_against_local_sshd() {
    let tmp = tempfile::tempdir().unwrap();
    let dir: PathBuf = tmp.path().canonicalize().unwrap();
    let (a, b, stranger) = (key(&dir, "a"), key(&dir, "b"), key(&dir, "stranger"));
    let authorized = dir.join("authorized_keys");
    std::fs::write(&authorized, format!("# managed by test\n{}\n{}\n", a.public_key, stranger.public_key)).unwrap();
    let known = dir.join("known_hosts");
    std::fs::write(&known, "").unwrap();

    let Some(server) = sshd(&dir, &authorized).await else {
        eprintln!("skipping: could not start a local sshd");
        return;
    };
    let t = target(server.port, &authorized, &known);
    let local = vec![a.clone(), b.clone()];

    // Unknown host: stops at the host key step and reports what the server presents.
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let err = inspect::inspect(&t, &a, &local, move |e| sink.lock().unwrap().push(e)).await.unwrap_err();
    assert!(matches!(err, Error::HostKeyChanged { .. }));
    let hk = inspect::check_host_key(&t).await;
    assert_eq!(hk.pinned, None);
    let presented = hk.presented.clone().expect("server presents a host key");
    assert!(events.lock().unwrap().iter().any(|Event::Step { status, detail, .. }| *status == StepStatus::Fail && detail.contains(&presented)));

    // Trusting a fingerprint the server doesn't present is refused; the right one pins it.
    assert!(inspect::trust_host_key(&t, "SHA256:not-the-right-one").await.is_err());
    inspect::trust_host_key(&t, &presented).await.unwrap();
    assert_eq!(inspect::check_host_key(&t).await.pinned.as_deref(), Some(presented.as_str()));

    // Full inspection: four steps ok, keys labelled.
    let sink = events.clone();
    events.lock().unwrap().clear();
    let ins = inspect::inspect(&t, &a, &local, move |e| sink.lock().unwrap().push(e)).await.unwrap();
    let oks = events.lock().unwrap().iter().filter(|Event::Step { status, .. }| *status == StepStatus::Ok).count();
    assert_eq!(oks, 4);
    assert_eq!(ins.keys.len(), 2);
    assert!(ins.keys[0].is_identity && ins.keys[0].local_key.as_deref() == Some("a"));
    assert_eq!(ins.keys[1].local_key, None, "stranger is not a local key in this list");

    // Removing the login key is refused; removing the stranger and installing b works.
    let err = inspect::change(&t, &a, &local, &ins.file_hash, None, &[a.blob().to_string()]).await.unwrap_err();
    assert!(matches!(err, Error::Lockout(_)));
    let res = inspect::change(&t, &a, &local, &ins.file_hash, Some(&b), &[stranger.blob().to_string()]).await.unwrap();
    assert_eq!((res.removed, res.added), (1, true));
    let content = std::fs::read_to_string(&authorized).unwrap();
    assert!(content.starts_with("# managed by test\n"));
    assert!(authorized_keys::contains(&content, a.blob()) && authorized_keys::contains(&content, b.blob()));
    assert!(!authorized_keys::contains(&content, stranger.blob()));
    assert!(dir.join("authorized_keys.rotator.bak").exists());

    // A stale hash is refused.
    assert!(inspect::change(&t, &a, &local, &ins.file_hash, None, &[b.blob().to_string()]).await.is_err());

    // Full rollout a -> c through the engine.
    let c = key(&dir, "c");
    let ctx = Arc::new(Ctx { old: a.clone(), new: c.clone(), dry_run: false });
    let targets: Vec<Arc<dyn Target>> = vec![Arc::new(target(server.port, &authorized, &known))];
    let (ok, failed) = rollout::run(targets, ctx, 1, Arc::new(|_| {})).await;
    assert_eq!((ok, failed), (1, 0));
    let content = std::fs::read_to_string(&authorized).unwrap();
    assert!(!authorized_keys::contains(&content, a.blob()), "old key removed");
    assert!(authorized_keys::contains(&content, c.blob()) && authorized_keys::contains(&content, b.blob()));

    // The old key no longer gets in; the new one does.
    assert!(inspect::inspect(&t, &a, &local, |_| {}).await.is_err());
    assert!(inspect::inspect(&t, &c, &local, |_| {}).await.is_ok());
}
