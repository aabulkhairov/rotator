//! Tauri shell: thin commands that call into `rotator-core` and forward rollout events to the UI.

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rotator_core::keys::{self, GenerateRequest, KeyInfo};
use rotator_core::rollout::{self, Ctx, Event, Target};
use rotator_core::ssh_config::{self, SwitchPlan};
use rotator_core::targets::{self, TargetConfig, TargetKind};
use rotator_core::{audit, github::GithubTarget, known_hosts, paths, ssh_target::SshTarget};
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
                TargetKind::Ssh { host, user, port } => Arc::new(SshTarget { id: t.id, host, user, port }),
                TargetKind::Github { token_env } => Arc::new(GithubTarget::new(t.id, token_env)),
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
    let ctx = Arc::new(Ctx { old, new, dry_run });
    log_audit("ok", if dry_run { "Dry run started" } else { "Rotation started" }, format!("{} → {}, {} targets", old_id, new_id, chosen.len()));
    tauri::async_runtime::spawn(async move {
        let emit_app = app.clone();
        let emit: rollout::Emit = Arc::new(move |e: Event| {
            if let Event::Failed { target_id, message, .. } = &e {
                log_audit("error", format!("Failed · {target_id}"), message.clone());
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            overview,
            scan_keys,
            generate_key,
            list_targets,
            add_target,
            list_known_hosts,
            read_audit,
            start_rollout,
            plan_switch,
            apply_switch
        ])
        .run(tauri::generate_context!())
        .expect("error while running Rotator");
}
