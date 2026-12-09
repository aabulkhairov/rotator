// Typed bridge to the Rust commands in src-tauri/src/lib.rs.
// Outside Tauri (plain `pnpm dev` in a browser) it falls back to sample data so the UI can be worked on alone.

import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import * as mock from "./mock";

export type KeyAlgo = "ed25519" | "ecdsa-p256" | "rsa4096";

export interface KeyInfo {
  id: string;
  path: string;
  algorithm: string;
  bits: number;
  fingerprint: string;
  comment: string;
  created: string | null;
  ageDays: number | null;
  isDefault: boolean;
  encrypted: boolean | null;
  randomart: string;
  publicKey: string;
}

export type TargetKind =
  | { kind: "ssh"; host: string; user: string; port: number; authorized_keys?: string | null }
  | { kind: "github"; token_env?: string | null };

export type TargetConfig = { id: string; name?: string | null; group?: string | null } & TargetKind;
export type Target = TargetConfig & { displayName: string; address: string; via: string };

export interface KnownHost {
  line: number;
  hosts: string;
  hashed: boolean;
  marker: string | null;
  keyType: string;
  fingerprint: string | null;
  comment: string;
}

export interface AuditEntry {
  at: number;
  level: "ok" | "warn" | "error";
  action: string;
  detail: string;
}

export interface Change {
  line: number | null;
  old: string | null;
  new: string;
}

export interface SwitchPlan {
  newText: string;
  changes: Change[];
}

export interface Overview {
  sshDir: string;
  targetsFile: string;
  auditFile: string;
}

export type Stage = "connect" | "addKey" | "verify" | "removeOld" | "hostKey";
export const STAGES: Stage[] = ["connect", "addKey", "verify", "removeOld", "hostKey"];
export const STAGE_LABEL: Record<Stage, string> = {
  connect: "Connect",
  addKey: "Add new key",
  verify: "Verify login",
  removeOld: "Remove old",
  hostKey: "Host key",
};

export type RolloutEvent =
  | { type: "started"; targets: string[]; dryRun: boolean }
  | { type: "stageStarted"; targetId: string; stage: Stage }
  | { type: "stageDone"; targetId: string; stage: Stage; message: string }
  | { type: "failed"; targetId: string; stage: Stage; message: string; hostKeyChanged: boolean; lockout: boolean }
  | { type: "targetDone"; targetId: string }
  | { type: "finished"; ok: number; failed: number; dryRun: boolean };

export interface UnlockOpts {
  keychain: boolean;
  lifetimeSecs: number | null;
}

export type InspectStep = "tcp" | "hostKey" | "auth" | "readKeys";
export const INSPECT_STEPS: InspectStep[] = ["tcp", "hostKey", "auth", "readKeys"];
export const INSPECT_LABEL: Record<InspectStep, string> = {
  tcp: "Reach port",
  hostKey: "Host key",
  auth: "Log in",
  readKeys: "Read keys",
};
export type InspectEvent = {
  type: "step";
  targetId: string;
  step: InspectStep;
  status: "running" | "ok" | "fail";
  detail: string;
  ms: number;
};

export interface HostKeyCheck {
  host: string;
  pinned: string | null;
  presented: string | null;
  keyType: string | null;
}

export interface KeyRow {
  line: number;
  options: string | null;
  keyType: string;
  blob: string;
  comment: string;
  fingerprint: string | null;
  localKey: string | null;
  isIdentity: boolean;
}

export interface Inspection {
  targetId: string;
  identity: string;
  path: string;
  fileHash: string;
  hostKey: HostKeyCheck;
  keys: KeyRow[];
}

export interface ChangeResult {
  removed: number;
  added: boolean;
  backup: string;
  inspection: Inspection;
}

export type KeyChange = "firstSeen" | "added" | "removed" | "appeared" | "disappeared";

export interface KeyEvent {
  at: number;
  targetId: string;
  targetName: string;
  change: KeyChange;
  fingerprint: string;
  keyType: string;
  comment: string;
  localKey: string | null;
}

export interface Placement {
  fingerprint: string;
  keyType: string;
  comment: string;
  localKey: string | null;
  /** [target id, target name, last seen (unix seconds)] */
  targets: [string, string, number][];
}

export const inTauri = "__TAURI_INTERNALS__" in window;

function call<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  return inTauri ? invoke<T>(cmd, args) : mock.call<T>(cmd, args);
}

export const api = {
  overview: () => call<Overview>("overview"),
  scanKeys: () => call<KeyInfo[]>("scan_keys"),
  generateKey: (req: { name: string; algorithm: KeyAlgo; comment: string; passphrase: string | null }) =>
    call<KeyInfo>("generate_key", { req }),
  listTargets: () => call<Target[]>("list_targets"),
  addTarget: (target: TargetConfig) => call<Target[]>("add_target", { target }),
  removeTarget: (targetId: string) => call<Target[]>("remove_target", { targetId }),
  pinnedHostKey: (targetId: string) => call<KnownHost | null>("pinned_host_key", { targetId }),
  listKnownHosts: () => call<KnownHost[]>("list_known_hosts"),
  readAudit: () => call<AuditEntry[]>("read_audit"),
  startRollout: (oldId: string, newId: string, targetIds: string[], dryRun: boolean) =>
    call<void>("start_rollout", { oldId, newId, targetIds, dryRun }),
  planSwitch: (oldId: string, newId: string) => call<SwitchPlan>("plan_switch", { oldId, newId }),
  applySwitch: (oldId: string, newId: string) => call<string[]>("apply_switch", { oldId, newId }),
  agentStatus: () => call<string[]>("agent_status"),
  unlockKey: (keyId: string, opts: UnlockOpts) => call<string[]>("unlock_key", { keyId, opts }),
  inspectTarget: (targetId: string, keyId: string) => call<Inspection>("inspect_target", { targetId, keyId }),
  changeKeys: (targetId: string, keyId: string, expectedHash: string, addKeyId: string | null, remove: string[]) =>
    call<ChangeResult>("change_keys", { targetId, keyId, expectedHash, addKeyId, remove }),
  trustHost: (targetId: string, fingerprint: string) => call<string>("trust_host", { targetId, fingerprint }),
  keyHistory: () => call<KeyEvent[]>("key_history"),
  keyMap: () => call<Placement[]>("key_map"),
  checkHostKey: (targetId: string) => call<HostKeyCheck>("check_host_key", { targetId }),
};

export function onInspect(cb: (e: InspectEvent) => void): Promise<() => void> {
  if (!inTauri) return Promise.resolve(mock.onInspect(cb));
  return listen<InspectEvent>("inspect", (e) => cb(e.payload));
}

export function onRollout(cb: (e: RolloutEvent) => void): Promise<() => void> {
  if (!inTauri) return Promise.resolve(mock.onRollout(cb));
  return listen<RolloutEvent>("rollout", (e) => cb(e.payload));
}
