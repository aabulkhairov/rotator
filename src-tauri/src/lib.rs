//! Tauri shell: thin commands that call into `rotator-core` and forward rollout events to the UI.

use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rotator_core::keys::{self, GenerateRequest, KeyInfo};
use rotator_core::rollout::{self, Ctx, Event, Target};
use rotator_core::ssh_config::{self, SwitchPlan};
use rotator_core::targets::{self, TargetConfig, TargetKind};
use rotator_core::history::{self, Change, History, KeyEvent, Placement, SeenKey};
use rotator_core::inspect::{self, ChangeResult, Inspection};
use rotator_core::{agent, audit, github::GithubTarget, known_hosts, paths, ssh_target::SshTarget};
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

/// Errors cross the bridge as plain strings.
type CmdResult<T> = Result<T, String>;

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[derive(Default)]
struct AppState {
    rolling: Arc<AtomicBool>,
    /// The askpass helper written at startup; `None` if that failed.
    askpass: Option<PathBuf>,
}

fn ssh_target(t: TargetConfig) -> Option<SshTarget> {
    match t.kind {
        TargetKind::Ssh { host, user, port, authorized_keys } => {
            let mut s = SshTarget::new(t.id, host, user, port);
            if let Some(p) = authorized_keys {
                s.authorized_keys = p;
            }
            Some(s)
        }
        TargetKind::Github { .. } => None,
    }
}

fn find_target(id: &str) -> CmdResult<TargetConfig> {
    targets::load(&paths::targets_file())
        .map_err(err)?
        .into_iter()
        .find(|t| t.id == id)
        .ok_or_else(|| format!("target {id:?} not found"))
}

fn history_store() -> History {
    History::new(paths::data_dir())
}

fn target_name(id: &str) -> String {
    find_target(id).map(|t| t.display_name()).unwrap_or_else(|_| id.to_string())
}

fn find_ssh_target(id: &str) -> CmdResult<SshTarget> {
    ssh_target(find_target(id)?).ok_or_else(|| "the inspector works with servers only for now".to_string())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TargetView {
    #[serde(flatten)]
    config: TargetConfig,
    display_name: String,
    address: String,
    via: &'static str,
}

impl From<TargetConfig> for TargetView {
    fn from(config: TargetConfig) -> Self {
        let via = match config.kind {
            TargetKind::Ssh { .. } => "authorized_keys over SSH",
            TargetKind::Github { .. } => "GitHub API",
        };
        Self { display_name: config.display_name(), address: config.address(), via, config }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Overview {
    ssh_dir: String,
    targets_file: String,
    audit_file: String,
}

fn find_key(id: &str) -> CmdResult<KeyInfo> {
    keys::scan(&paths::ssh_dir())
        .map_err(err)?
        .into_iter()
        .find(|k| k.id == id)
        .ok_or_else(|| format!("key {id:?} not found in {}", paths::ssh_dir().display()))
}

fn log_audit(level: &str, action: impl Into<String>, detail: impl Into<String>) {
    // The audit log must never break the action it records.
    let _ = audit::append(&paths::audit_file(), &audit::Entry::now(level, action, detail));
}

#[tauri::command]
fn overview() -> Overview {
    Overview {
        ssh_dir: paths::ssh_dir().display().to_string(),
        targets_file: paths::targets_file().display().to_string(),
        audit_file: paths::audit_file().display().to_string(),
    }
}

#[tauri::command]
fn scan_keys() -> CmdResult<Vec<KeyInfo>> {
    keys::scan(&paths::ssh_dir()).map_err(err)
}

#[tauri::command]
fn generate_key(req: GenerateRequest) -> CmdResult<KeyInfo> {
    let info = keys::generate(&paths::ssh_dir(), &req).map_err(err)?;
    log_audit("ok", format!("Key generated · {}", info.id), format!("{} {} {}", info.algorithm, info.bits, info.fingerprint));
    Ok(info)
}

#[tauri::command]
fn list_targets() -> CmdResult<Vec<TargetView>> {
    Ok(targets::load(&paths::targets_file()).map_err(err)?.into_iter().map(Into::into).collect())
}

#[tauri::command]
fn add_target(target: TargetConfig) -> CmdResult<Vec<TargetView>> {
    let all = targets::add(&paths::targets_file(), target.clone()).map_err(err)?;
    log_audit("ok", format!("Target added · {}", target.display_name()), target.address());
    Ok(all.into_iter().map(Into::into).collect())
}

#[tauri::command]
fn remove_target(target_id: String) -> CmdResult<Vec<TargetView>> {
    let name = target_name(&target_id);
    let all = targets::remove(&paths::targets_file(), &target_id).map_err(err)?;
    log_audit("warn", format!("Target removed · {name}"), target_id);
    Ok(all.into_iter().map(Into::into).collect())
}

#[tauri::command]
fn list_known_hosts() -> CmdResult<Vec<known_hosts::KnownHost>> {
    let path = paths::ssh_dir().join("known_hosts");
    Ok(known_hosts::parse(&fs::read_to_string(path).unwrap_or_default()))
}

#[tauri::command]
fn read_audit() -> CmdResult<Vec<audit::Entry>> {
    audit::read(&paths::audit_file(), 200).map_err(err)
}

/// Starts a rollout in the background; progress arrives as `rollout` events.
#[tauri::command]
fn start_rollout(
    app: AppHandle,
    state: State<'_, AppState>,
    old_id: String,
    new_id: String,
    target_ids: Vec<String>,
    dry_run: bool,
) -> CmdResult<()> {
    let (old, new) = (find_key(&old_id)?, find_key(&new_id)?);
    let configs = targets::load(&paths::targets_file()).map_err(err)?;
    let chosen: Vec<Arc<dyn Target>> = configs
        .into_iter()
        .filter(|t| target_ids.contains(&t.id))
        .map(|t| -> Arc<dyn Target> {
            match t.kind {
                TargetKind::Github { token_env } => Arc::new(GithubTarget::new(t.id, token_env)),
                TargetKind::Ssh { .. } => Arc::new(ssh_target(t).expect("ssh target")),
            }
        })
        .collect();
    if chosen.is_empty() {
        return Err("no targets selected".into());
    }
    if state.rolling.swap(true, Ordering::SeqCst) {
        return Err("a rollout is already running".into());
    }
    let rolling = state.rolling.clone();
    let (old_seen, new_seen) = (SeenKey::from(&old), SeenKey::from(&new));
    let local = keys::scan(&paths::ssh_dir()).unwrap_or_default();
    let ctx = Arc::new(Ctx { old, new, dry_run });
    log_audit("ok", if dry_run { "Dry run started" } else { "Rotation started" }, format!("{} → {}, {} targets", old_id, new_id, chosen.len()));
    tauri::async_runtime::spawn(async move {
        let emit_app = app.clone();
        let emit: rollout::Emit = Arc::new(move |e: Event| {
            if let Event::Failed { target_id, message, .. } = &e {
                log_audit("error", format!("Failed · {target_id}"), message.clone());
            }
            // Key history: only real changes, never dry runs or no-ops.
            if let Event::StageDone { target_id, stage, message } = &e {
                let change = match stage {
                    rollout::Stage::AddKey if !message.contains("already") => Some((Change::Added, &new_seen)),
                    rollout::Stage::RemoveOld if !message.contains("removed 0") => Some((Change::Removed, &old_seen)),
                    _ => None,
                };
                if let (false, Some((c, k))) = (dry_run, change) {
                    let _ = history_store().record(target_id, &target_name(target_id), c, k.clone(), &local);
                }
            }
            let _ = emit_app.emit("rollout", e);
        });
        let (ok, failed) = rollout::run(chosen, ctx, 3, emit).await;
        log_audit(if failed > 0 { "warn" } else { "ok" }, "Rollout finished", format!("{ok} ok · {failed} need attention"));
        rolling.store(false, Ordering::SeqCst);
    });
    Ok(())
}

fn plan(old: &KeyInfo, new: &KeyInfo) -> SwitchPlan {
    let text = fs::read_to_string(paths::ssh_dir().join("config")).unwrap_or_default();
    let old_path = std::path::PathBuf::from(&old.path);
    ssh_config::switch_identity(&text, |v| keys::expand_tilde(v) == old_path, &tilde(&new.path))
}

fn tilde(p: &str) -> String {
    match dirs_home() {
        Some(h) if p.starts_with(&h) => format!("~{}", &p[h.len()..]),
        _ => p.to_string(),
    }
}

fn dirs_home() -> Option<String> {
    std::env::var("HOME").ok()
}

#[tauri::command]
fn plan_switch(old_id: String, new_id: String) -> CmdResult<SwitchPlan> {
    Ok(plan(&find_key(&old_id)?, &find_key(&new_id)?))
}

/// Writes the new `~/.ssh/config` (after a backup) and swaps keys in ssh-agent.
#[tauri::command]
async fn apply_switch(old_id: String, new_id: String) -> CmdResult<Vec<String>> {
    let (old, new) = (find_key(&old_id)?, find_key(&new_id)?);
    let p = plan(&old, &new);
    let config = paths::ssh_dir().join("config");
    let mut log = Vec::new();
    if config.exists() {
        let bak = paths::ssh_dir().join("config.rotator.bak");
        fs::copy(&config, &bak).map_err(err)?;
        log.push(format!("backed up ~/.ssh/config to {}", bak.display()));
    }
    fs::write(&config, &p.new_text).map_err(err)?;
    log.push(format!("~/.ssh/config: {} line(s) now point at {}", p.changes.len(), new.id));

    let pub_path = format!("{}.pub", old.path);
    let removed = tokio::process::Command::new("ssh-add").args(["-d", &pub_path]).output().await;
    log.push(match removed {
        Ok(o) if o.status.success() => format!("ssh-agent: removed {}", old.id),
        _ => format!("ssh-agent: {} was not loaded", old.id),
    });
    let mut add = tokio::process::Command::new("ssh-add");
    if cfg!(target_os = "macos") {
        add.arg("--apple-use-keychain");
    }
    let added = add.arg(&new.path).stdin(std::process::Stdio::null()).output().await;
    log.push(match added {
        Ok(o) if o.status.success() => format!("ssh-agent: added {}", new.id),
        _ => format!("ssh-agent: could not add {} without a terminal; run `ssh-add {}`", new.id, tilde(&new.path)),
    });
    log_audit("ok", "Default key switched", format!("{} → {}", old.id, new.id));
    Ok(log)
}

/// SHA256 fingerprints of the keys loaded in ssh-agent.
#[tauri::command]
async fn agent_status() -> Vec<String> {
    agent::loaded_fingerprints(None).await
}

/// Loads a key into ssh-agent. The passphrase is typed into a native dialog that
/// `ssh-add` opens itself; it never reaches Rotator or the web view.
#[tauri::command]
async fn unlock_key(state: State<'_, AppState>, key_id: String, opts: agent::UnlockOpts) -> CmdResult<Vec<String>> {
    let key = find_key(&key_id)?;
    let askpass = state.askpass.clone().ok_or("password dialog helper is not available")?;
    if !cfg!(target_os = "macos") {
        return Err("unlocking from the app is macOS-only for now; run ssh-add in a terminal".into());
    }
    agent::add_with_askpass(std::path::Path::new(&key.path), &askpass, opts, None).await.map_err(err)?;
    log_audit("ok", format!("Key unlocked · {}", key.id), if opts.keychain { "added to ssh-agent, passphrase saved in Keychain" } else { "added to ssh-agent" });
    Ok(agent::loaded_fingerprints(None).await)
}

/// Step-by-step connection test; steps arrive as `inspect` events.
#[tauri::command]
async fn inspect_target(app: AppHandle, target_id: String, key_id: String) -> CmdResult<Inspection> {
    let t = find_ssh_target(&target_id)?;
    let identity = find_key(&key_id)?;
    let local = keys::scan(&paths::ssh_dir()).map_err(err)?;
    let ins = inspect::inspect(&t, &identity, &local, move |e| {
        let _ = app.emit("inspect", e);
    })
    .await
    .map_err(err)?;
    let seen = ins.keys.iter().map(|r| SeenKey::from(&r.entry)).collect();
    if let Err(e) = history_store().observe(&target_id, &target_name(&target_id), seen, &local) {
        log_audit("warn", "Key history not saved", e.to_string());
    }
    Ok(ins)
}

#[tauri::command]
async fn change_keys(
    target_id: String,
    key_id: String,
    expected_hash: String,
    add_key_id: Option<String>,
    remove: Vec<String>,
) -> CmdResult<ChangeResult> {
    let t = find_ssh_target(&target_id)?;
    let identity = find_key(&key_id)?;
    let local = keys::scan(&paths::ssh_dir()).map_err(err)?;
    let add = add_key_id.as_deref().map(find_key).transpose()?;
    let res = inspect::change(&t, &identity, &local, &expected_hash, add.as_ref(), &remove).await.map_err(err)?;
    let (h, name) = (history_store(), target_name(&target_id));
    for e in &res.removed_keys {
        let _ = h.record(&target_id, &name, Change::Removed, SeenKey::from(e), &local);
    }
    if let (true, Some(k)) = (res.added, add.as_ref()) {
        let _ = h.record(&target_id, &name, Change::Added, SeenKey::from(k), &local);
    }
    let _ = h.observe(&target_id, &name, res.inspection.keys.iter().map(|r| SeenKey::from(&r.entry)).collect(), &local);
    log_audit(
        "ok",
        format!("authorized_keys edited · {target_id}"),
        format!("removed {}, added {}, backup {}", res.removed, add.map(|k| k.id).unwrap_or_else(|| "none".into()), res.backup),
    );
    Ok(res)
}

#[tauri::command]
fn key_history() -> Vec<KeyEvent> {
    history_store().events(500)
}

#[tauri::command]
fn key_map() -> CmdResult<Vec<Placement>> {
    let local = keys::scan(&paths::ssh_dir()).map_err(err)?;
    Ok(history::placements(&history_store().snapshots(), &local))
}

#[tauri::command]
async fn check_host_key(target_id: String) -> CmdResult<inspect::HostKeyCheck> {
    Ok(inspect::check_host_key(&find_ssh_target(&target_id)?).await)
}

/// What known_hosts pins for a target, looked up locally with `ssh-keygen -F`.
#[tauri::command]
async fn pinned_host_key(target_id: String) -> CmdResult<Option<known_hosts::KnownHost>> {
    let t = match ssh_target(find_target(&target_id)?) {
        Some(t) => t,
        None => SshTarget::new(target_id, "github.com", "git", 22),
    };
    Ok(inspect::pinned(&t).await)
}

#[tauri::command]
async fn trust_host(target_id: String, fingerprint: String) -> CmdResult<String> {
    let t = find_ssh_target(&target_id)?;
    let msg = inspect::trust_host_key(&t, &fingerprint).await.map_err(err)?;
    log_audit("warn", format!("Host key trusted · {target_id}"), msg.clone());
    Ok(msg)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState {
            askpass: agent::install_askpass(&paths::data_dir()).ok(),
            ..Default::default()
        })
        .invoke_handler(tauri::generate_handler![
            overview,
            scan_keys,
            generate_key,
            list_targets,
            add_target,
            remove_target,
            pinned_host_key,
            list_known_hosts,
            read_audit,
            start_rollout,
            plan_switch,
            apply_switch,
            agent_status,
            unlock_key,
            inspect_target,
            change_keys,
            check_host_key,
            trust_host,
            key_history,
            key_map
        ])
        .run(tauri::generate_context!())
        .expect("error while running Rotator");
}
