// Sample data for running the UI in a plain browser. Never used inside the Tauri app.

import type { AuditEntry, KeyInfo, KnownHost, RolloutEvent, Stage, Target, TargetConfig } from "./api";

const STAGES: Stage[] = ["connect", "addKey", "verify", "removeOld", "hostKey"];
const listeners = new Set<(e: RolloutEvent) => void>();
const emit = (e: RolloutEvent) => listeners.forEach((l) => l(e));
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
let k8sTries = 0;

const fp = (s: string) => "SHA256:" + btoa(s.repeat(8)).replace(/=/g, "").slice(0, 43);
const ART = "+--[ED25519 256]--+\n|       .o+.      |\n|      ..=o+      |\n|     . +.B.o     |\n|      o S.* .    |\n|       o.+ o     |\n|        +.E      |\n|       . o.      |\n|                 |\n+----[SHA256]-----+";

function key(id: string, algorithm: string, bits: number, created: string, ageDays: number, comment: string, isDefault = false): KeyInfo {
  return {
    id, algorithm, bits, created, ageDays, comment, isDefault,
    path: `/Users/you/.ssh/${id}`,
    fingerprint: fp(id),
    encrypted: true,
    randomart: ART,
    publicKey: `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${btoa(id).slice(0, 12)} ${comment}`,
  };
}

const keys: KeyInfo[] = [
  key("id_ed25519", "ED25519", 256, "2025-03-06", 643, "laptop-2025", true),
  key("deploy_ci", "ED25519", 256, "2026-10-01", 69, "ci@runner"),
  key("id_rsa", "RSA", 2048, "2021-08-14", 1943, "old-macbook"),
];

const view = (t: TargetConfig): Target => ({
  ...t,
  displayName: t.name ?? t.id,
  address: t.kind === "ssh" ? `${t.user}@${t.host}:${t.port}` : "git@github.com",
  via: t.kind === "ssh" ? "authorized_keys over SSH" : "GitHub API",
});

const targets: Target[] = [
  view({ id: "gh-personal", name: "GitHub · personal", group: "Git hosts", kind: "github" }),
  view({ id: "prod-web-01", group: "Servers", kind: "ssh", host: "10.18.4.21", user: "ops", port: 22 }),
  view({ id: "db-master-hk", group: "Servers", kind: "ssh", host: "10.18.6.15", user: "postgres", port: 22 }),
  view({ id: "edge-gateway", group: "Servers", kind: "ssh", host: "172.16.2.10", user: "root", port: 22 }),
  view({ id: "k8s-worker-02", group: "Servers", kind: "ssh", host: "192.168.50.82", user: "ubuntu", port: 2222 }),
  view({ id: "staging-bastion", group: "Servers", kind: "ssh", host: "10.20.0.5", user: "deploy", port: 22 }),
];

const knownHosts: KnownHost[] = [
  { line: 1, hosts: "github.com", hashed: false, marker: null, keyType: "ssh-ed25519", fingerprint: "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU", comment: "" },
  ...targets.filter((t) => t.kind === "ssh").map((t, i) => ({
    line: i + 2, hosts: t.kind === "ssh" ? t.host : "", hashed: false, marker: null, keyType: "ssh-ed25519", fingerprint: fp(t.id + "host"), comment: "",
  })),
  { line: 9, hosts: "|1|c2FsdHNhbHQ=|aGFzaGhhc2g=", hashed: true, marker: null, keyType: "ssh-ed25519", fingerprint: fp("hashed"), comment: "" },
];

const audit: AuditEntry[] = [
  { at: Date.now() / 1000 - 3600, level: "warn", action: "Policy check", detail: "id_ed25519 is 643 days old, past the 180-day policy." },
  { at: Date.parse("2026-10-01") / 1000, level: "ok", action: "Key generated · deploy_ci", detail: "ED25519 256" },
];

async function rollout(oldId: string, newId: string, ids: string[], dryRun: boolean) {
  emit({ type: "started", targets: ids, dryRun });
  let ok = 0;
  let failed = 0;
  const queue = [...ids];
  const worker = async () => {
    for (let id = queue.shift(); id; id = queue.shift()) {
      let good = true;
      for (const stage of STAGES) {
        emit({ type: "stageStarted", targetId: id, stage });
        await wait(300 + Math.random() * 600);
        if (stage === "connect" && id === "edge-gateway") {
          emit({ type: "failed", targetId: id, stage, message: "host key for 172.16.2.10 changed or is unknown; refusing to connect", hostKeyChanged: true, lockout: false });
          good = false;
          break;
        }
        if (stage === "connect" && id === "k8s-worker-02" && k8sTries++ === 0) {
          emit({ type: "failed", targetId: id, stage, message: "ssh: connect to host 192.168.50.82 port 2222: Operation timed out", hostKeyChanged: false, lockout: false });
          good = false;
          break;
        }
        const d = dryRun ? "[dry-run] " : "";
        const msg: Record<Stage, string> = {
          connect: `${id}: authenticated with ${oldId}`,
          addKey: `${d}${id}: appended ${newId} to ~/.ssh/authorized_keys (backup .rotator.bak)`,
          verify: dryRun ? `${d}${id}: login with ${newId} skipped, key not installed` : `${id}: logged in with ${newId}`,
          removeOld: `${d}${id}: removed 1 line(s) for ${oldId}`,
          hostKey: `${id}: host key ssh-ed25519 ${fp(id + "host")} pinned in known_hosts`,
        };
        emit({ type: "stageDone", targetId: id, stage, message: msg[stage] });
      }
      if (good) {
        emit({ type: "targetDone", targetId: id });
        ok++;
      } else failed++;
    }
  };
  await Promise.all([worker(), worker(), worker()]);
  emit({ type: "finished", ok, failed, dryRun });
}

export async function call<T>(cmd: string, args: Record<string, any> = {}): Promise<T> {
  await wait(80);
  const r = (v: unknown) => v as T;
  switch (cmd) {
    case "overview":
      return r({ sshDir: "~/.ssh", targetsFile: "~/.config/rotator/targets.toml", auditFile: "~/Library/Application Support/rotator/audit.jsonl" });
    case "scan_keys":
      return r(keys.map((k) => ({ ...k })));
    case "generate_key": {
      const q = args.req;
      if (keys.some((k) => k.id === q.name)) throw `${q.name} already exists; pick another name`;
      const k = key(q.name, q.algorithm === "rsa4096" ? "RSA" : q.algorithm === "ecdsa-p256" ? "ECDSA" : "ED25519", q.algorithm === "rsa4096" ? 4096 : 256, "2026-12-09", 0, q.comment);
      k.encrypted = !!q.passphrase;
      keys.push(k);
      audit.unshift({ at: Date.now() / 1000, level: "ok", action: `Key generated · ${k.id}`, detail: k.fingerprint });
      return r(k);
    }
    case "list_targets":
      return r([...targets]);
    case "add_target": {
      if (targets.some((t) => t.id === args.target.id)) throw `a target with id "${args.target.id}" already exists`;
      targets.push(view(args.target));
      return r([...targets]);
    }
    case "list_known_hosts":
      return r(knownHosts);
    case "read_audit":
      return r([...audit]);
    case "start_rollout":
      void rollout(args.oldId, args.newId, args.targetIds, args.dryRun);
      return r(undefined);
    case "plan_switch":
    case "apply_switch": {
      const plan = {
        newText: "",
        changes: [
          { line: 4, old: "  IdentityFile ~/.ssh/id_ed25519", new: `  IdentityFile ~/.ssh/${args.newId}` },
          { line: 8, old: "  IdentityFile ~/.ssh/id_ed25519", new: `  IdentityFile ~/.ssh/${args.newId}` },
        ],
      };
      if (cmd === "plan_switch") return r(plan);
      keys.forEach((k) => (k.isDefault = k.id === args.newId));
      return r(["backed up ~/.ssh/config to ~/.ssh/config.rotator.bak", `~/.ssh/config: 2 line(s) now point at ${args.newId}`, `ssh-agent: removed ${args.oldId}`, `ssh-agent: added ${args.newId}`]);
    }
  }
  throw `unknown command ${cmd}`;
}

export function onRollout(cb: (e: RolloutEvent) => void) {
  listeners.add(cb);
  return () => listeners.delete(cb);
}
