//! Key history: which keys were on which target, and when that changed.
//!
//! Two files in the data dir:
//! - `key_history.jsonl`: one event per line (key first seen, added or removed by
//!   Rotator, or found added/removed by someone else between two inspections).
//! - `key_snapshots.json`: the last key list seen per target, used to spot those
//!   outside changes and to answer "where is this key installed".

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::keys::KeyInfo;
use crate::{Error, Result};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SeenKey {
    pub fingerprint: String,
    pub key_type: String,
    pub comment: String,
}

impl From<&KeyInfo> for SeenKey {
    fn from(k: &KeyInfo) -> Self {
        Self {
            fingerprint: k.fingerprint.clone(),
            key_type: k.public_key.split_whitespace().next().unwrap_or_default().to_string(),
            comment: k.comment.clone(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Change {
    /// Present the first time Rotator looked at this target.
    FirstSeen,
    /// Installed by Rotator.
    Added,
    /// Removed by Rotator.
    Removed,
    /// Showed up between two inspections without Rotator doing it.
    Appeared,
    /// Went away between two inspections without Rotator doing it.
    Disappeared,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct KeyEvent {
    pub at: u64,
    pub target_id: String,
    pub target_name: String,
    pub change: Change,
    #[serde(flatten)]
    pub key: SeenKey,
    /// Name of the matching local key, if there is one.
    pub local_key: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub at: u64,
    pub target_name: String,
    pub keys: Vec<SeenKey>,
}

pub type Snapshots = BTreeMap<String, Snapshot>;

/// What changed from `prev` to `now`, by fingerprint. No snapshot yet means every key is first seen.
pub fn diff(prev: Option<&[SeenKey]>, now: &[SeenKey]) -> Vec<(Change, SeenKey)> {
    let Some(prev) = prev else {
        return dedup(now).into_iter().map(|k| (Change::FirstSeen, k)).collect();
    };
    let has = |list: &[SeenKey], k: &SeenKey| list.iter().any(|x| x.fingerprint == k.fingerprint);
    let mut out: Vec<(Change, SeenKey)> = dedup(now).into_iter().filter(|k| !has(prev, k)).map(|k| (Change::Appeared, k)).collect();
    out.extend(dedup(prev).into_iter().filter(|k| !has(now, k)).map(|k| (Change::Disappeared, k)));
    out
}

fn dedup(keys: &[SeenKey]) -> Vec<SeenKey> {
    let mut out: Vec<SeenKey> = Vec::new();
    for k in keys {
        if !out.iter().any(|x| x.fingerprint == k.fingerprint) {
            out.push(k.clone());
        }
    }
    out
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Rollouts write from several tasks at once.
static LOCK: Mutex<()> = Mutex::new(());

pub struct History {
    dir: PathBuf,
}

impl History {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn events_path(&self) -> PathBuf {
        self.dir.join("key_history.jsonl")
    }

    fn snaps_path(&self) -> PathBuf {
        self.dir.join("key_snapshots.json")
    }

    pub fn snapshots(&self) -> Snapshots {
        fs::read_to_string(self.snaps_path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
    }

    fn save_snapshots(&self, s: &Snapshots) -> Result<()> {
        let p = self.snaps_path();
        fs::create_dir_all(&self.dir).map_err(|e| Error::io(&self.dir, e))?;
        let tmp = p.with_extension("json.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(s).map_err(|e| Error::Config(e.to_string()))?).map_err(|e| Error::io(&tmp, e))?;
        fs::rename(&tmp, &p).map_err(|e| Error::io(&p, e))
    }

    fn append(&self, events: &[KeyEvent]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let p = self.events_path();
        fs::create_dir_all(&self.dir).map_err(|e| Error::io(&self.dir, e))?;
        let mut f = OpenOptions::new().create(true).append(true).open(&p).map_err(|e| Error::io(&p, e))?;
        for e in events {
            let line = serde_json::to_string(e).map_err(|e| Error::Config(e.to_string()))?;
            writeln!(f, "{line}").map_err(|e| Error::io(&p, e))?;
        }
        Ok(())
    }

    /// Records the key list just read from a target: logs what changed since last time and keeps it as the new snapshot.
    pub fn observe(&self, target_id: &str, target_name: &str, keys: Vec<SeenKey>, local: &[KeyInfo]) -> Result<Vec<KeyEvent>> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut snaps = self.snapshots();
        let at = now();
        let events: Vec<KeyEvent> = diff(snaps.get(target_id).map(|s| s.keys.as_slice()), &keys)
            .into_iter()
            .map(|(change, key)| event(at, target_id, target_name, change, key, local))
            .collect();
        self.append(&events)?;
        snaps.insert(target_id.to_string(), Snapshot { at, target_name: target_name.to_string(), keys: dedup(&keys) });
        self.save_snapshots(&snaps)?;
        Ok(events)
    }

    /// Records a change Rotator made itself, and keeps the snapshot in step so the
    /// next inspection doesn't report it as an outside change.
    pub fn record(&self, target_id: &str, target_name: &str, change: Change, key: SeenKey, local: &[KeyInfo]) -> Result<()> {
        let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let at = now();
        self.append(&[event(at, target_id, target_name, change, key.clone(), local)])?;
        let mut snaps = self.snapshots();
        if let Some(s) = snaps.get_mut(target_id) {
            s.keys.retain(|k| k.fingerprint != key.fingerprint);
            if change == Change::Added {
                s.keys.push(key);
            }
            s.at = at;
            self.save_snapshots(&snaps)?;
        }
        Ok(())
    }

    /// Newest first.
    pub fn events(&self, limit: usize) -> Vec<KeyEvent> {
        fs::read_to_string(self.events_path())
            .unwrap_or_default()
            .lines()
            .rev()
            .filter_map(|l| serde_json::from_str(l).ok())
            .take(limit)
            .collect()
    }
}

fn event(at: u64, target_id: &str, target_name: &str, change: Change, key: SeenKey, local: &[KeyInfo]) -> KeyEvent {
    KeyEvent {
        at,
        target_id: target_id.to_string(),
        target_name: target_name.to_string(),
        change,
        local_key: local.iter().find(|k| k.fingerprint == key.fingerprint).map(|k| k.id.clone()),
        key,
    }
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Placement {
    #[serde(flatten)]
    pub key: SeenKey,
    pub local_key: Option<String>,
    /// `(target id, target name, when last seen there)`.
    pub targets: Vec<(String, String, u64)>,
}

/// For every key seen anywhere: which targets had it at their last inspection.
pub fn placements(snaps: &Snapshots, local: &[KeyInfo]) -> Vec<Placement> {
    let mut out: Vec<Placement> = Vec::new();
    for (id, s) in snaps {
        for k in &s.keys {
            let entry = match out.iter_mut().position(|p| p.key.fingerprint == k.fingerprint) {
                Some(i) => &mut out[i],
                None => {
                    out.push(Placement {
                        key: k.clone(),
                        local_key: local.iter().find(|l| l.fingerprint == k.fingerprint).map(|l| l.id.clone()),
                        targets: vec![],
                    });
                    out.last_mut().expect("just pushed")
                }
            };
            entry.targets.push((id.clone(), s.target_name.clone(), s.at));
        }
    }
    // Your own keys first, then by how widely installed.
    out.sort_by(|a, b| b.local_key.is_some().cmp(&a.local_key.is_some()).then(b.targets.len().cmp(&a.targets.len())));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(fp: &str) -> SeenKey {
        SeenKey { fingerprint: format!("SHA256:{fp}"), key_type: "ssh-ed25519".into(), comment: fp.into() }
    }

    #[test]
    fn diff_first_seen_then_outside_changes() {
        assert_eq!(diff(None, &[k("a"), k("a"), k("b")]).len(), 2);
        let d = diff(Some(&[k("a"), k("b")]), &[k("b"), k("c")]);
        assert_eq!(d, vec![(Change::Appeared, k("c")), (Change::Disappeared, k("a"))]);
        assert!(diff(Some(&[k("a")]), &[k("a")]).is_empty());
    }

    #[test]
    fn observe_record_and_placements() {
        let dir = tempfile::tempdir().unwrap();
        let h = History::new(dir.path());
        let first = h.observe("web", "prod-web", vec![k("a"), k("b")], &[]).unwrap();
        assert!(first.iter().all(|e| e.change == Change::FirstSeen));

        // Rotator adds c and removes a: logged as its own changes, not outside ones.
        h.record("web", "prod-web", Change::Added, k("c"), &[]).unwrap();
        h.record("web", "prod-web", Change::Removed, k("a"), &[]).unwrap();
        assert!(h.observe("web", "prod-web", vec![k("b"), k("c")], &[]).unwrap().is_empty());

        // Someone else adds d.
        let outside = h.observe("web", "prod-web", vec![k("b"), k("c"), k("d")], &[]).unwrap();
        assert_eq!(outside.len(), 1);
        assert_eq!(outside[0].change, Change::Appeared);

        h.observe("db", "db-1", vec![k("b")], &[]).unwrap();
        let ev = h.events(100);
        assert_eq!(ev.first().unwrap().target_id, "db", "newest first");
        assert_eq!(ev.len(), 2 + 2 + 1 + 1);

        let p = placements(&h.snapshots(), &[]);
        let b = p.iter().find(|p| p.key.fingerprint == "SHA256:b").unwrap();
        assert_eq!(b.targets.len(), 2);
        assert_eq!(p[0].key.fingerprint, "SHA256:b", "most widely installed first");
    }
}
