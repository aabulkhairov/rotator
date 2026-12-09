// Sample data for running the UI in a plain browser. Never used inside the Tauri app.

import type { AuditEntry, InspectEvent, InspectStep, Inspection, KeyInfo, KeyRow, KnownHost, RolloutEvent, Stage, Target, TargetConfig } from "./api";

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
    case "remove_target": {
      const i = targets.findIndex((t) => t.id === args.targetId);
      if (i < 0) throw `no target with id "${args.targetId}"`;
      targets.splice(i, 1);
      return r([...targets]);
    }
    case "pinned_host_key": {
      const t = targets.find((x) => x.id === args.targetId);
      if (!t || (t.id === "edge-gateway" && !edgeTrusted)) return r(null);
      return r({ line: 0, hosts: t.kind === "ssh" ? t.host : "github.com", hashed: true, marker: null, keyType: "ssh-ed25519", fingerprint: fp(t.id + "host"), comment: "" });
    }
    case "list_known_hosts":
      return r(knownHosts);
    case "read_audit":
      return r([...audit]);
    case "start_rollout":
      void rollout(args.oldId, args.newId, args.targetIds, args.dryRun);
      return r(undefined);
    case "key_history": {
      const day = 86400, now = Date.now() / 1000;
      const ev = (d: number, targetId: string, change: string, comment: string, localKey: string | null) => ({
        at: now - d * day, targetId, targetName: targetId, change, fingerprint: fp(comment), keyType: "ssh-ed25519", comment, localKey,
      });
      return r([
        ev(0.01, "prod-web-01", "removed", "contractor@2023", null),
        ev(0.01, "prod-web-01", "removed", "old-macbook", "id_rsa"),
        ev(2, "db-master-hk", "appeared", "deploy@github-actions", null),
        ev(9, "prod-web-01", "firstSeen", "laptop-2025", "id_ed25519"),
        ev(9, "prod-web-01", "firstSeen", "ci@runner", "deploy_ci"),
        ev(9, "prod-web-01", "firstSeen", "contractor@2023", null),
        ev(9, "db-master-hk", "firstSeen", "laptop-2025", "id_ed25519"),
        ev(9, "staging-bastion", "firstSeen", "laptop-2025", "id_ed25519"),
        ev(9, "staging-bastion", "disappeared", "intern-2024", null),
      ]);
    }
    case "key_map": {
      const at = Date.now() / 1000 - 3600;
      const p = (comment: string, localKey: string | null, ts: string[]) => ({ fingerprint: fp(comment), keyType: "ssh-ed25519", comment, localKey, targets: ts.map((t) => [t, t, at]) });
      return r([
        p("laptop-2025", "id_ed25519", ["prod-web-01", "db-master-hk", "staging-bastion", "edge-gateway"]),
        p("ci@runner", "deploy_ci", ["prod-web-01", "db-master-hk"]),
        p("deploy@github-actions", null, ["db-master-hk"]),
      ]);
    }
    case "agent_status":
      return r([...agentLoaded]);
    case "unlock_key": {
      await wait(1200);
      const k = keys.find((x) => x.id === args.keyId)!;
      agentLoaded = [...new Set([...agentLoaded, k.fingerprint])];
      audit.unshift({ at: Date.now() / 1000, level: "ok", action: `Key unlocked · ${k.id}`, detail: "added to ssh-agent" });
      return r([...agentLoaded]);
    }
    case "inspect_target":
      return r(await inspect(args.targetId, args.keyId));
    case "check_host_key": {
      const t = targets.find((x) => x.id === args.targetId)!;
      const edge = t.id === "edge-gateway" && !edgeTrusted;
      return r({ host: t.kind === "ssh" ? t.host : "github.com", pinned: fp(t.id + "host"), presented: edge ? EDGE_NEW : fp(t.id + "host"), keyType: "ssh-ed25519" });
    }
    case "trust_host": {
      if (args.fingerprint !== EDGE_NEW) throw "host key for 172.16.2.10 changed or is unknown; refusing to connect";
      edgeTrusted = true;
      return r(`pinned ${EDGE_NEW} for 172.16.2.10 in ~/.ssh/known_hosts`);
    }
    case "change_keys": {
      await wait(700);
      const file = fileFor(args.targetId);
      if (file.join("|") !== args.expectedHash) throw "the file changed on the server since you inspected it; inspect again";
      const identity = keys.find((k) => k.id === args.keyId)!;
      const idBlob = identity.publicKey.split(" ")[1];
      if (args.remove.includes(idBlob)) throw "lockout guard: refusing to remove the key that keeps you logged in";
      const before = file.length;
      let next = file.filter((l) => !args.remove.some((b: string) => l.includes(b)));
      const removed = before - next.length;
      const add = args.addKeyId ? keys.find((k) => k.id === args.addKeyId) : null;
      let added = false;
      if (add && !next.some((l) => l.includes(add.publicKey.split(" ")[1]))) { next = [...next, add.publicKey]; added = true; }
      serverFiles[args.targetId] = next;
      const rows = rowsFor(args.targetId, identity);
      return r({ removed, added, backup: "~/.ssh/authorized_keys.rotator.bak", inspection: { targetId: args.targetId, identity: args.keyId, path: "~/.ssh/authorized_keys", fileHash: next.join("|"), hostKey: { host: "", pinned: null, presented: null, keyType: null }, keys: rows } });
    }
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

const inspectListeners = new Set<(e: InspectEvent) => void>();
export function onInspect(cb: (e: InspectEvent) => void) {
  inspectListeners.add(cb);
  return () => inspectListeners.delete(cb);
}

let agentLoaded = [fp("deploy_ci")];
let edgeTrusted = false;
const EDGE_NEW = fp("edge-new-host");
const serverFiles: Record<string, string[]> = {};
const stranger = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIStrangerKey0001 contractor@2023";
const rsaLine = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCold old-macbook";

function fileFor(id: string): string[] {
  const k = (n: string) => keys.find((x) => x.id === n)!.publicKey;
  serverFiles[id] ??= [
    k("id_ed25519"),
    `command="/usr/local/bin/deploy",no-pty ${k("deploy_ci")}`,
    ...(id === "prod-web-01" ? [rsaLine, stranger] : []),
  ];
  return serverFiles[id];
}

function rowsFor(id: string, identity: KeyInfo): KeyRow[] {
  return fileFor(id).map((raw, i) => {
    const toks = raw.split(" ");
    const at = toks.findIndex((t) => t.startsWith("ssh-"));
    const blob = toks[at + 1];
    const local = keys.find((k) => k.publicKey.split(" ")[1] === blob);
    return {
      line: i + 1,
      options: at > 0 ? toks.slice(0, at).join(" ") : null,
      keyType: toks[at],
      blob,
      comment: toks.slice(at + 2).join(" "),
      fingerprint: local?.fingerprint ?? fp(blob),
      localKey: local?.id ?? null,
      isIdentity: blob === identity.publicKey.split(" ")[1],
    };
  });
}

async function inspect(targetId: string, keyId: string): Promise<Inspection> {
  const t = targets.find((x) => x.id === targetId)!;
  const identity = keys.find((k) => k.id === keyId)!;
  const step = (step: InspectStep, status: InspectEvent["status"], detail: string, ms = 0) =>
    inspectListeners.forEach((l) => l({ type: "step", targetId, step, status, detail, ms }));
  if (t.kind !== "ssh") throw "the inspector works with servers only for now";
  step("tcp", "running", `connecting to ${t.host}:${t.port}`);
  await wait(500);
  if (t.id === "k8s-worker-02") {
    step("tcp", "fail", "no answer after 5 s", 5000);
    throw `${t.host}:${t.port}: timed out`;
  }
  step("tcp", "ok", `port ${t.port} open`, 31);
  step("hostKey", "running", "comparing with known_hosts");
  await wait(450);
  if (t.id === "edge-gateway" && !edgeTrusted) {
    step("hostKey", "fail", `CHANGED: pinned ${fp(t.id + "host")}, server now presents ${EDGE_NEW}`, 212);
    throw `host key for ${t.host} changed or is unknown; refusing to connect`;
  }
  step("hostKey", "ok", `matches pinned ${t.id === "edge-gateway" ? EDGE_NEW : fp(t.id + "host")}`, 188);
  step("auth", "running", `logging in as ${t.user} with ${identity.id}`);
  await wait(600);
  if (identity.encrypted && !agentLoaded.includes(identity.fingerprint)) {
    step("auth", "fail", `Permission denied (publickey) (is ${identity.id} unlocked in ssh-agent?)`, 402);
    throw "Permission denied (publickey).";
  }
  step("auth", "ok", `logged in as ${t.user} with ${identity.id}`, 377);
  step("readKeys", "running", "reading ~/.ssh/authorized_keys");
  await wait(350);
  const rows = rowsFor(t.id, identity);
  step("readKeys", "ok", `${rows.length} key(s) in ~/.ssh/authorized_keys`, 96);
  return { targetId, identity: keyId, path: "~/.ssh/authorized_keys", fileHash: fileFor(t.id).join("|"), hostKey: { host: t.host, pinned: null, presented: null, keyType: "ssh-ed25519" }, keys: rows };
}

export function onRollout(cb: (e: RolloutEvent) => void) {
  listeners.add(cb);
  return () => listeners.delete(cb);
}
