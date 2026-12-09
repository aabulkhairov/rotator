//! The rollout engine: runs every stage on every target, a few targets at a time,
//! and reports progress as events. A target that fails stops at that stage and
//! keeps its old key; the other targets carry on.

use std::sync::Arc;

use async_trait::async_trait;
use serde::Serialize;

use crate::keys::KeyInfo;
use crate::{Error, Result};

#[derive(Serialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Stage {
    Connect,
    AddKey,
    Verify,
    RemoveOld,
    HostKey,
}

pub const STAGES: [Stage; 5] = [Stage::Connect, Stage::AddKey, Stage::Verify, Stage::RemoveOld, Stage::HostKey];

/// What a rollout is swapping, shared by every target.
#[derive(Clone, Debug)]
pub struct Ctx {
    pub old: KeyInfo,
    pub new: KeyInfo,
    /// Read and connect, but never write anything anywhere.
    pub dry_run: bool,
}

#[async_trait]
pub trait Target: Send + Sync {
    fn id(&self) -> &str;
    /// Runs one stage and returns a line for the console.
    async fn run(&self, stage: Stage, ctx: &Ctx) -> Result<String>;
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Event {
    Started { targets: Vec<String>, dry_run: bool },
    StageStarted { target_id: String, stage: Stage },
    StageDone { target_id: String, stage: Stage, message: String },
    Failed { target_id: String, stage: Stage, message: String, host_key_changed: bool, lockout: bool },
    TargetDone { target_id: String },
    Finished { ok: usize, failed: usize, dry_run: bool },
}

pub type Emit = Arc<dyn Fn(Event) + Send + Sync>;

/// Runs the rollout and returns `(ok, failed)`.
pub async fn run(targets: Vec<Arc<dyn Target>>, ctx: Arc<Ctx>, parallel: usize, emit: Emit) -> (usize, usize) {
    if ctx.old.blob() == ctx.new.blob() {
        emit(Event::Finished { ok: 0, failed: targets.len(), dry_run: ctx.dry_run });
        return (0, targets.len());
    }
    emit(Event::Started { targets: targets.iter().map(|t| t.id().to_string()).collect(), dry_run: ctx.dry_run });
    // One task per target; the semaphore keeps at most `parallel` of them talking to hosts.
    let sem = Arc::new(tokio::sync::Semaphore::new(parallel.max(1)));
    let mut set = tokio::task::JoinSet::new();
    for t in targets {
        let (ctx, emit, sem) = (ctx.clone(), emit.clone(), sem.clone());
        set.spawn(async move {
            let _permit = sem.acquire_owned().await.expect("semaphore is never closed");
            run_target(t.as_ref(), &ctx, &emit).await
        });
    }
    let (mut ok, mut failed) = (0, 0);
    while let Some(res) = set.join_next().await {
        if matches!(res, Ok(true)) { ok += 1 } else { failed += 1 }
    }
    emit(Event::Finished { ok, failed, dry_run: ctx.dry_run });
    (ok, failed)
}

async fn run_target(t: &dyn Target, ctx: &Ctx, emit: &Emit) -> bool {
    let id = t.id().to_string();
    for stage in STAGES {
        emit(Event::StageStarted { target_id: id.clone(), stage });
        match t.run(stage, ctx).await {
            Ok(message) => emit(Event::StageDone { target_id: id.clone(), stage, message }),
            Err(e) => {
                emit(Event::Failed {
                    target_id: id.clone(),
                    stage,
                    host_key_changed: matches!(e, Error::HostKeyChanged { .. }),
                    lockout: matches!(e, Error::Lockout(_)),
                    message: e.to_string(),
                });
                return false;
            }
        }
    }
    emit(Event::TargetDone { target_id: id });
    true
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    pub(crate) fn key(id: &str, blob: &str) -> KeyInfo {
        KeyInfo {
            id: id.into(),
            path: format!("/tmp/{id}"),
            algorithm: "ED25519".into(),
            bits: 256,
            fingerprint: format!("SHA256:{id}"),
            comment: id.into(),
            created: None,
            age_days: None,
            is_default: false,
            encrypted: Some(false),
            randomart: String::new(),
            public_key: format!("ssh-ed25519 {blob} {id}"),
        }
    }

    struct Scripted {
        id: String,
        fail_at: Option<Stage>,
        host_key: bool,
        live: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl Target for Scripted {
        fn id(&self) -> &str {
            &self.id
        }
        async fn run(&self, stage: Stage, _ctx: &Ctx) -> Result<String> {
            let now = self.live.fetch_add(1, Ordering::SeqCst) + 1;
            self.peak.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(5)).await;
            self.live.fetch_sub(1, Ordering::SeqCst);
            match self.fail_at {
                Some(s) if s == stage && self.host_key => Err(Error::HostKeyChanged { host: self.id.clone() }),
                Some(s) if s == stage => Err(Error::Remote("timeout".into())),
                _ => Ok(format!("{} {stage:?}", self.id)),
            }
        }
    }

    #[tokio::test]
    async fn runs_all_stages_and_stops_failed_targets() {
        let live = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let mk = |id: &str, fail_at, host_key| -> Arc<dyn Target> {
            Arc::new(Scripted { id: id.into(), fail_at, host_key, live: live.clone(), peak: peak.clone() })
        };
        let targets = vec![
            mk("a", None, false),
            mk("b", Some(Stage::Connect), true),
            mk("c", Some(Stage::Verify), false),
            mk("d", None, false),
            mk("e", None, false),
        ];
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        let ctx = Arc::new(Ctx { old: key("old", "AAAAold"), new: key("new", "AAAAnew"), dry_run: false });
        let (ok, failed) = run(targets, ctx, 2, Arc::new(move |e| sink.lock().unwrap().push(e))).await;
        assert_eq!((ok, failed), (3, 2));
        assert!(peak.load(Ordering::SeqCst) <= 2, "parallelism must be bounded");

        let ev = events.lock().unwrap();
        assert!(matches!(ev.first(), Some(Event::Started { .. })));
        assert!(matches!(ev.last(), Some(Event::Finished { ok: 3, failed: 2, .. })));
        assert!(ev.contains(&Event::Failed {
            target_id: "b".into(),
            stage: Stage::Connect,
            message: "host key for b changed or is unknown; refusing to connect".into(),
            host_key_changed: true,
            lockout: false,
        }));
        // c never got past Verify.
        assert!(!ev.iter().any(|e| matches!(e, Event::StageStarted { target_id, stage: Stage::RemoveOld } if target_id == "c")));
        let a_done = ev.iter().filter(|e| matches!(e, Event::StageDone { target_id, .. } if target_id == "a")).count();
        assert_eq!(a_done, STAGES.len());
    }

    #[tokio::test]
    async fn refuses_to_rotate_a_key_into_itself() {
        let ctx = Arc::new(Ctx { old: key("k", "AAAAsame"), new: key("k2", "AAAAsame"), dry_run: false });
        let t: Arc<dyn Target> = Arc::new(Scripted {
            id: "a".into(),
            fail_at: None,
            host_key: false,
            live: Default::default(),
            peak: Default::default(),
        });
        assert_eq!(run(vec![t], ctx, 1, Arc::new(|_| {})).await, (0, 1));
    }

    #[test]
    fn events_serialize_for_the_ui() {
        let e = Event::StageDone { target_id: "a".into(), stage: Stage::AddKey, message: "m".into() };
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"type":"stageDone","targetId":"a","stage":"addKey","message":"m"}"#
        );
    }
}
