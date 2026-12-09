import { STAGES, STAGE_LABEL, type RolloutEvent, type Stage } from "./api";

export const POLICY_DAYS = 180;

export type RowStatus = "idle" | "queued" | "run" | "ok" | "dry" | "fail" | "block" | "skip";
export interface Row {
  /** Number of stages completed. */
  stage: number;
  st: RowStatus;
  msg: string;
}
export type Rows = Record<string, Row>;
export type Phase = "plan" | "running" | "done" | "switched";
export interface LogLine {
  t: string;
  c: "ok" | "warn" | "err" | "cmd" | "mut";
  txt: string;
}

export const idle = (): Row => ({ stage: 0, st: "idle", msg: "Waiting" });
const idx = (s: Stage) => STAGES.indexOf(s);

/** Folds one rollout event into the per-target rows. */
export function applyEvent(rows: Rows, e: RolloutEvent, dryRun: boolean): Rows {
  const next = { ...rows };
  const set = (id: string, r: Partial<Row>) => (next[id] = { ...(next[id] ?? idle()), ...r });
  switch (e.type) {
    case "started":
      e.targets.forEach((id) => set(id, { stage: 0, st: "queued", msg: "Queued" }));
      break;
    case "stageStarted":
      set(e.targetId, { stage: idx(e.stage), st: "run", msg: `${STAGE_LABEL[e.stage]}…` });
      break;
    case "stageDone":
      set(e.targetId, { stage: idx(e.stage) + 1 });
      break;
    case "failed":
      set(e.targetId, {
        stage: idx(e.stage),
        st: e.hostKeyChanged ? "block" : "fail",
        msg: e.hostKeyChanged ? "Host key changed" : e.lockout ? "Lockout guard" : "Failed",
      });
      break;
    case "targetDone":
      set(e.targetId, { stage: STAGES.length, st: dryRun ? "dry" : "ok", msg: dryRun ? "Dry run passed" : "Rotated" });
      break;
  }
  return next;
}

export function cellState(r: Row, i: number): string {
  if (r.st === "skip") return "skip";
  if (i < r.stage) return r.st === "dry" ? "dry" : "ok";
  if (i === r.stage) {
    if (r.st === "run") return "run";
    if (r.st === "fail") return "fail";
    if (r.st === "block") return "block";
  }
  return "";
}

export function counts(rows: Rows, ids: string[]) {
  const v = ids.map((id) => rows[id] ?? idle());
  return {
    ok: v.filter((r) => r.st === "ok" || r.st === "dry").length,
    bad: v.filter((r) => r.st === "fail" || r.st === "block").length,
    run: v.filter((r) => r.st === "run" || r.st === "queued").length,
    skip: v.filter((r) => r.st === "skip").length,
    total: v.length,
  };
}

export const clock = () => new Date().toTimeString().slice(0, 8);

export function suggestedName(algo: string) {
  const ym = new Date().toISOString().slice(0, 7);
  return algo === "rsa4096" ? `id_rsa_${ym}` : algo === "ecdsa-p256" ? `id_ecdsa_${ym}` : `id_ed25519_${ym}`;
}

export const short = (f: string) => (f.length > 24 ? `${f.slice(0, 15)}…${f.slice(-4)}` : f);
