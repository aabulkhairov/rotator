import { useCallback, useEffect, useRef, useState } from "react";
import {
  api, inTauri, onRollout, STAGES,
  type AuditEntry, type KeyAlgo, type KeyInfo, type KnownHost, type Overview, type SwitchPlan, type Target,
} from "./api";
import { Cell, Icon, type IconName } from "./icons";
import { applyEvent, cellState, clock, counts, idle, POLICY_DAYS, short, suggestedName, type LogLine, type Phase, type Rows } from "./state";
import { STAGE_LABEL } from "./api";
import { RotateView } from "./views/Rotate";
import { KeysView } from "./views/Keys";
import { TargetsView } from "./views/Targets";
import { HostsView } from "./views/Hosts";
import { AuditView } from "./views/Audit";
import { ServerView } from "./views/Server";
import { HistoryView } from "./views/History";

export type View = "rotate" | "server" | "keys" | "targets" | "hosts" | "history" | "audit";

function useApp() {
  const [overview, setOverview] = useState<Overview | null>(null);
  const [keys, setKeys] = useState<KeyInfo[]>([]);
  const [targets, setTargets] = useState<Target[]>([]);
  const [hosts, setHosts] = useState<KnownHost[]>([]);
  const [audit, setAudit] = useState<AuditEntry[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [agent, setAgent] = useState<string[]>([]);
  const [unlockFor, setUnlockFor] = useState<string | null>(null);

  const [view, setView] = useState<View>("rotate");
  const [sel, setSel] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [exclude, setExclude] = useState<Record<string, boolean>>({});

  const [oldId, setOldId] = useState<string | null>(null);
  const [newId, setNewId] = useState<string | null>(null);
  const [algo, setAlgo] = useState<KeyAlgo>("ed25519");
  const [name, setName] = useState(suggestedName("ed25519"));
  const [pass, setPass] = useState("");
  const [busy, setBusy] = useState(false);

  const [dry, setDry] = useState(false);
  const dryRef = useRef(dry);
  dryRef.current = dry;
  const [phase, setPhase] = useState<Phase>("plan");
  const [rows, setRows] = useState<Rows>({});
  const [hostIssues, setHostIssues] = useState<Record<string, string>>({});
  const [plan, setPlan] = useState<SwitchPlan | null>(null);
  const [log, setLog] = useState<LogLine[]>([]);

  const push = useCallback((c: LogLine["c"], txt: string) => setLog((l) => [...l.slice(-400), { t: clock(), c, txt }]), []);
  const fail = useCallback((e: unknown) => { setError(String(e)); push("err", String(e)); }, [push]);

  const reload = useCallback(async () => {
    try {
      const [o, k, t, h, a, ag] = await Promise.all([api.overview(), api.scanKeys(), api.listTargets(), api.listKnownHosts(), api.readAudit(), api.agentStatus()]);
      setOverview(o); setKeys(k); setTargets(t); setHosts(h); setAudit(a); setAgent(ag);
      return { k, t };
    } catch (e) { fail(e); return null; }
  }, [fail]);

  useEffect(() => {
    reload().then((r) => {
      if (!r) return;
      const def = r.k.find((k) => k.isDefault) ?? r.k[0];
      setOldId(def?.id ?? null);
      setSel(r.t[0]?.id ?? null);
      push("mut", `scanned ${r.k.length} keys, ${r.t.length} targets`);
      if (def?.ageDays != null && def.ageDays > POLICY_DAYS) push("warn", `policy: ${def.id} is ${def.ageDays} days old (limit ${POLICY_DAYS})`);
    });
    const off = onRollout((e) => {
      setRows((r) => applyEvent(r, e, dryRef.current));
      if (e.type === "started") { setPhase("running"); push("cmd", `$ rotator rollout ${e.targets.length} target(s)${e.dryRun ? " --dry-run" : ""}`); }
      if (e.type === "stageDone") push(e.stage === "removeOld" && e.message.includes("dry") ? "mut" : "ok", e.message);
      if (e.type === "failed") {
        push(e.hostKeyChanged ? "warn" : "err", `${e.targetId}: ${STAGE_LABEL[e.stage]} failed: ${e.message}`);
        if (e.hostKeyChanged) setHostIssues((h) => ({ ...h, [e.targetId]: e.message }));
      }
      if (e.type === "finished") {
        setPhase("done");
        push(e.failed ? "warn" : "ok", `rollout ${e.dryRun ? "(dry run) " : ""}finished: ${e.ok} ok, ${e.failed} need attention`);
        api.readAudit().then(setAudit).catch(() => {});
      }
    });
    return () => { off.then((f) => f()); };
  }, [reload, push]);

  /** Has a passphrase and isn't in ssh-agent, so non-interactive ssh can't use it. */
  const isLocked = (k: KeyInfo) => k.encrypted === true && !agent.includes(k.fingerprint);
  const oldKey = keys.find((k) => k.id === oldId) ?? null;
  const newKey = keys.find((k) => k.id === newId) ?? null;
  const ids = targets.map((t) => t.id);
  const c = counts(rows, ids);

  useEffect(() => {
    if (phase === "done" && !dry && c.ok > 0 && oldId && newId) api.planSwitch(oldId, newId).then(setPlan).catch(fail);
  }, [phase, dry, c.ok, oldId, newId, fail]);

  const generate = async () => {
    setBusy(true); setError(null);
    try {
      push("cmd", `$ ssh-keygen -t ${algo} -C "rotator:${new Date().toISOString().slice(0, 10)}" -f ~/.ssh/${name}`);
      const k = await api.generateKey({ name, algorithm: algo, comment: `rotator:${new Date().toISOString().slice(0, 10)}`, passphrase: pass || null });
      push("ok", `generated ${k.id} ${k.fingerprint}${k.encrypted ? " (passphrase set)" : ""}`);
      setPass("");
      const r = await reload();
      if (r) setNewId(k.id);
    } catch (e) { fail(e); } finally { setBusy(false); }
  };

  const start = async (only?: string[]) => {
    if (!oldId || !newId) return;
    const chosen = only ?? ids.filter((id) => !exclude[id]);
    setError(null);
    if (!only) setRows(Object.fromEntries(ids.map((id) => [id, exclude[id] ? { stage: 0, st: "skip", msg: "Excluded" } : idle()])));
    try { await api.startRollout(oldId, newId, chosen, dry); } catch (e) { fail(e); }
  };

  const removeTarget = async (id: string) => {
    const t = targets.find((x) => x.id === id);
    const left = await api.removeTarget(id);
    setTargets(left);
    setExclude(({ [id]: _, ...rest }) => rest);
    setRows(({ [id]: _, ...rest }) => rest);
    push("mut", `removed target ${t?.displayName ?? id} from targets.toml`);
    api.readAudit().then(setAudit).catch(() => {});
    return left;
  };

  const applySwitch = async () => {
    if (!oldId || !newId) return;
    try {
      const out = await api.applySwitch(oldId, newId);
      out.forEach((l) => push(l.includes("could not") ? "warn" : "ok", l));
      setPhase("switched");
      const r = await reload();
      if (r) setOldId(newId);
    } catch (e) { fail(e); }
  };

  const primary = ((): { label: string; icon: IconName; run?: () => void } => {
    if (!oldKey) return { label: "No key to rotate", icon: "key" };
    if (phase === "running") return { label: "Rotating…", icon: "rot" };
    if (phase === "switched") return { label: "Rotation complete", icon: "check" };
    if (phase === "done" && !dry && c.ok > 0) return { label: "Switch default key", icon: "shield", run: applySwitch };
    if (phase === "done" && dry) return { label: "Run for real", icon: "play", run: () => { setDry(false); setPhase("plan"); setRows({}); } };
    if (!newKey) return { label: "", icon: "key" };
    return { label: dry ? "Start dry run" : "Start rotation", icon: "play", run: () => start() };
  })();

  return {
    overview, keys, targets, hosts, audit, error, setError, view, setView, sel, setSel, q, setQ, exclude, setExclude,
    oldId, setOldId, newId, setNewId, oldKey, newKey, algo, setAlgo, name, setName, pass, setPass, busy,
    dry, setDry, phase, rows, c, hostIssues, plan, log, push, reload, generate, start, applySwitch, primary, fail,
    setTargets, removeTarget, agent, setAgent, isLocked, unlockFor, setUnlockFor,
  };
}

export type AppModel = ReturnType<typeof useApp>;

export default function App() {
  const a = useApp();
  const [side, setSide] = useState(false);
  const [insp, setInsp] = useState(false);

  useEffect(() => {
    if (inTauri && navigator.userAgent.includes("Mac")) document.documentElement.classList.add("mac");
  }, []);

  const select = (id: string) => { a.setSel(id); setSide(false); setInsp(window.innerWidth <= 1180); };

  return (
    <div className="app">
      <header className="tb" data-tauri-drag-region>
        <button className="ib menu" onClick={() => setSide(!side)} aria-label="Open sidebar"><Icon name="menu" /></button>
        <div className="brand" data-tauri-drag-region><b><Icon name="rot" /></b>Rotator</div>
        <div style={{ flex: 1, alignSelf: "stretch" }} data-tauri-drag-region />
        <span className="chip hide"><Icon name="clock" />Policy · rotate every {POLICY_DAYS}d</span>
        <button className="chip g" onClick={() => a.setView("keys")}><Icon name="key" />{a.keys.length} local keys</button>
      </header>
      <Sidebar a={a} open={side} onSelect={select} />
      <main className="main">
        {!inTauri && <div className="preview">Browser preview with sample data. Run <code>pnpm tauri dev</code> for the real app.</div>}
        <Header a={a} />
        <div className="view">
          {a.error && <div className="errbar"><Icon name="alert" />{a.error}<button className="btn sm" onClick={() => a.setError(null)}>Dismiss</button></div>}
          {a.view === "rotate" && <RotateView a={a} onSelect={select} />}
          {a.view === "server" && <ServerView a={a} />}
          {a.view === "keys" && <KeysView a={a} />}
          {a.view === "targets" && <TargetsView a={a} onSelect={select} />}
          {a.view === "hosts" && <HostsView a={a} />}
          {a.view === "history" && <HistoryView a={a} />}
          {a.view === "audit" && <AuditView a={a} />}
        </div>
      </main>
      <Inspector a={a} open={insp} onClose={() => setInsp(false)} />
      <footer className="sb">
        <span><span className={`dot ${a.phase === "running" ? "run" : a.c.bad ? "warn" : "ok"}`} />
          {a.phase === "running" ? `Rotating · ${a.c.run} in flight · ${a.c.ok} done` : a.phase === "done" ? `Rollout finished · ${a.c.ok} ok · ${a.c.bad} need attention` : a.phase === "switched" ? "Default key switched" : "Ready"}
        </span>
        <span className="sp" />
        <span className="hm">{a.overview?.sshDir}</span>
        <span className="hm">{a.keys.length} keys · {a.targets.length} targets</span>
        <span>v0.1.0</span>
      </footer>
      {a.unlockFor && <UnlockModal a={a} keyId={a.unlockFor} />}
      <div className={`scrim ${side || insp ? "on" : ""}`} onClick={() => { setSide(false); setInsp(false); }} />
    </div>
  );
}

function rowDot(a: AppModel, id: string) {
  if (a.exclude[id]) return "ex";
  const r = a.rows[id];
  if (!r) return a.hostIssues[id] ? "warn" : "";
  return { ok: "ok", dry: "ok", run: "run", queued: "run", fail: "fail", block: "block", skip: "ex", idle: "" }[r.st];
}

function Sidebar({ a, open, onSelect }: { a: AppModel; open: boolean; onSelect: (id: string) => void }) {
  const m = (s: string) => !a.q || s.toLowerCase().includes(a.q.toLowerCase());
  const groups = [...new Set(a.targets.map((t) => t.group ?? (t.kind === "ssh" ? "Servers" : "Git hosts")))];
  return (
    <aside className={`side ${open ? "open" : ""}`}>
      <div className="sc">
        <label className="srch"><Icon name="search" /><input value={a.q} onChange={(e) => a.setQ(e.target.value)} placeholder="Filter keys and targets" aria-label="Filter" /></label>
        <div className="gh">Local keys</div>
        {a.keys.filter((k) => m(k.id + k.comment)).map((k) => {
          const age = k.ageDays ?? 0;
          const st = k.algorithm === "RSA" && k.bits < 3072 ? "bad" : age > POLICY_DAYS ? "bad" : age > POLICY_DAYS - 30 ? "warn" : "ok";
          return (
            <button key={k.id} className="it" onClick={() => a.setView("keys")}>
              <span className="ico"><Icon name="key" /></span>
              <span className="tx"><span className="t1">{k.id}</span><span className="t2">{k.isDefault ? "default · " : ""}{k.algorithm} · {age}d</span></span>
              <span className={`dot ${st}`} />
            </button>
          );
        })}
        <div className="gh" style={{ marginTop: 20 }}>Targets <button onClick={() => a.setView("targets")} aria-label="Add target"><Icon name="plus" /></button></div>
        {a.targets.length === 0 && <p className="sample">No targets yet.</p>}
        {groups.map((g) => {
          const items = a.targets.filter((t) => (t.group ?? (t.kind === "ssh" ? "Servers" : "Git hosts")) === g && m(t.displayName + t.address));
          if (!items.length) return null;
          return (
            <div key={g}>
              <div className="gh">{g} <span className="dim">{items.length}</span></div>
              {items.map((t) => (
                <button key={t.id} className={`it ${a.sel === t.id ? "on" : ""}`} onClick={() => onSelect(t.id)}>
                  <span className="ico"><Icon name={t.kind === "ssh" ? "server" : "git"} /></span>
                  <span className="tx"><span className="t1">{t.displayName}</span><span className="t2">{t.address}</span></span>
                  <span className={`dot ${rowDot(a, t.id)}`} />
                </button>
              ))}
            </div>
          );
        })}
      </div>
      <div className="agent">
        <div><span className={`dot ${a.agent.length ? "ok" : "warn"}`} />ssh-agent: {a.agent.length ? `${a.agent.length} key${a.agent.length > 1 ? "s" : ""} loaded` : "no keys loaded"}</div>
        <div className="dim">Private keys never leave this machine</div>
      </div>
    </aside>
  );
}

function Header({ a }: { a: AppModel }) {
  const age = a.oldKey?.ageDays ?? 0;
  const pill =
    a.phase === "switched" ? <span className="pill ok"><Icon name="check" />Rotated</span>
    : a.phase === "running" ? <span className="pill ok"><Icon name="rot" />Rolling out</span>
    : a.phase === "done" && a.c.bad ? <span className="pill warn"><Icon name="alert" />{a.c.bad} need attention</span>
    : age > POLICY_DAYS ? <span className="pill bad"><Icon name="alert" />Rotation overdue</span>
    : <span className="pill mut"><Icon name="clock" />Due in {Math.max(0, POLICY_DAYS - age)}d</span>;
  const nav: [View, IconName, string][] = [["rotate", "rot", "Rotate"], ["server", "search", "Inspect"], ["keys", "key", "Keys"], ["targets", "server", "Targets"], ["hosts", "globe", "Known hosts"], ["history", "clock", "Key history"], ["audit", "list", "Audit log"]];
  const issues = Object.keys(a.hostIssues).length;
  return (
    <div className="mh">
      {pill}
      <div>
        <h1>{a.oldKey?.id ?? "no key"} → {a.newKey?.id ?? "new key"}</h1>
        <div className="sub">{a.oldKey ? `${age} days old · policy ${POLICY_DAYS} days · ` : ""}{a.targets.length} targets</div>
      </div>
      <nav className="seg" aria-label="Views">
        {nav.map(([v, i, l]) => (
          <button key={v} className={a.view === v ? "on" : ""} onClick={() => a.setView(v)}>
            <Icon name={i} />{l}{v === "hosts" && issues > 0 && <span className="n">{issues}</span>}
          </button>
        ))}
      </nav>
      {a.view === "rotate" && a.newKey && (
        <div className="acts">
          <button className={`tg ${a.dry ? "on" : ""}`} disabled={a.phase !== "plan"} aria-pressed={a.dry} onClick={() => a.setDry(!a.dry)}><i />Dry run</button>
          <button className="btn pri" disabled={!a.primary.run || a.busy} onClick={() => a.primary.run?.()}><Icon name={a.primary.icon} />{a.primary.label}</button>
        </div>
      )}
    </div>
  );
}

function Inspector({ a, open, onClose }: { a: AppModel; open: boolean; onClose: () => void }) {
  const t = a.targets.find((x) => x.id === a.sel);
  const [pin, setPin] = useState<KnownHost | null | undefined>(undefined);
  const [removing, setRemoving] = useState(false);
  useEffect(() => {
    setPin(undefined); setRemoving(false);
    if (!t) return;
    let live = true;
    api.pinnedHostKey(t.id).then((p) => live && setPin(p)).catch(() => live && setPin(null));
    return () => { live = false; };
  }, [t?.id, a.hosts]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!t) return <aside className={`insp ${open ? "open" : ""}`}><div className="empty">Select a target</div></aside>;
  const r = a.exclude[t.id] ? { stage: 0, st: "skip" as const, msg: "Excluded" } : a.rows[t.id] ?? idle();
  const remove = async () => {
    try {
      const left = await a.removeTarget(t.id);
      a.setSel(left[0]?.id ?? null);
      onClose();
    } catch (e) { a.fail(e); }
  };
  return (
    <aside className={`insp ${open ? "open" : ""}`}>
      <div className="ih">
        <span className="ico"><Icon name={t.kind === "ssh" ? "server" : "git"} /></span>
        <div><h2>{t.displayName}</h2><small>{t.address}</small></div>
        <button className="ib x" onClick={onClose} aria-label="Close"><Icon name="x" /></button>
      </div>
      <div className="is">
        <h4>Rotation <span className={`pill ${r.st === "ok" ? "ok" : r.st === "fail" ? "bad" : r.st === "block" ? "warn" : "mut"}`}>{r.st === "idle" ? "Not run yet" : r.msg}</span></h4>
        <div className="stg">{STAGES.map((s, i) => <div key={s}><Cell s={cellState(r, i)} /><span>{STAGE_LABEL[s]}</span></div>)}</div>
      </div>
      <div className="is">
        <h4>Connection</h4>
        <dl className="kvs">
          <dt>Method</dt><dd>{t.via}</dd>
          {t.kind === "ssh" && <><dt>User</dt><dd>{t.user}</dd><dt>Port</dt><dd>{t.port}</dd><dt>Keys file</dt><dd>{t.authorized_keys ?? "~/.ssh/authorized_keys"}</dd></>}
          {t.kind === "github" && <><dt>Token</dt><dd>{t.token_env ? `$${t.token_env}` : "gh auth token"}</dd></>}
          <dt>Host key</dt>
          <dd style={{ color: a.hostIssues[t.id] || pin === null ? "var(--a)" : undefined }} title={pin?.fingerprint ?? undefined}>
            {a.hostIssues[t.id] ? "changed, inspect to compare" : pin === undefined ? "checking…" : pin === null ? "not trusted yet" : `${pin.keyType.replace("ssh-", "")} ${short(pin.fingerprint ?? "")}`}
          </dd>
        </dl>
      </div>
      <div className="is">
        <h4>Actions</h4>
        <div className="ibt">
          {t.kind === "ssh" && <button className="btn sm pri" onClick={() => { a.setView("server"); onClose(); }}><Icon name="search" />Inspect server</button>}
          <button className={`tg ${!a.exclude[t.id] ? "on" : ""}`} disabled={a.phase === "running"} onClick={() => a.setExclude({ ...a.exclude, [t.id]: !a.exclude[t.id] })}><i />Include in rotation</button>
          {(r.st === "fail" || r.st === "block") && <button className="btn sm" disabled={a.phase === "running"} onClick={() => a.start([t.id])}><Icon name="rot" />Retry</button>}
        </div>
        <div className="ibt" style={{ marginTop: 14 }}>
          {removing ? (
            <>
              <button className="btn sm bad" onClick={remove}>Remove from Rotator</button>
              <button className="btn sm" onClick={() => setRemoving(false)}>Cancel</button>
            </>
          ) : (
            <button className="btn sm" disabled={a.phase === "running"} onClick={() => setRemoving(true)}><Icon name="x" />Remove target</button>
          )}
        </div>
        {removing && <p className="dim" style={{ fontSize: 12.5, margin: "8px 0 0" }}>Deletes it from targets.toml only. Nothing on the server changes.</p>}
      </div>
    </aside>
  );
}

const LIFETIMES: [string, number | null][] = [["Until logout", null], ["1 hour", 3600], ["8 hours", 28800]];

function UnlockModal({ a, keyId }: { a: AppModel; keyId: string }) {
  const k = a.keys.find((x) => x.id === keyId);
  const [keychain, setKeychain] = useState(false);
  const [life, setLife] = useState(0);
  const [waiting, setWaiting] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  if (!k) return null;
  const close = () => a.setUnlockFor(null);
  const go = async () => {
    setWaiting(true); setErr(null);
    try {
      const loaded = await api.unlockKey(k.id, { keychain, lifetimeSecs: LIFETIMES[life][1] });
      a.setAgent(loaded);
      a.push("ok", `ssh-agent: ${k.id} unlocked${keychain ? ", passphrase saved in Keychain" : ""}`);
      close();
    } catch (e) { setErr(String(e)); } finally { setWaiting(false); }
  };
  return (
    <div className="ov" onClick={(e) => e.target === e.currentTarget && !waiting && close()}>
      <div className="modal" role="dialog" aria-labelledby="unlock-h">
        <h3 id="unlock-h">Unlock {k.id}</h3>
        <p>macOS will show its own password dialog. The passphrase goes from that dialog straight to ssh-add and into ssh-agent; Rotator never sees it and stores nothing.</p>
        <div className="fld"><label>Key</label><div className="mono">{k.algorithm} {k.bits} · {k.fingerprint}</div></div>
        <div className="fld"><label htmlFor="life">Keep it loaded</label>
          <select id="life" value={life} onChange={(e) => setLife(Number(e.target.value))}>{LIFETIMES.map(([l], i) => <option key={l} value={i}>{l}</option>)}</select>
        </div>
        <button className={`tg ${keychain ? "on" : ""}`} onClick={() => setKeychain(!keychain)} aria-pressed={keychain}><i />Also save the passphrase in the macOS Keychain</button>
        {err && <div className="errbar" style={{ marginTop: 14, marginBottom: 0 }}><Icon name="alert" />{err}</div>}
        <div className="mf" style={{ marginTop: 18 }}>
          <button className="btn" disabled={waiting} onClick={close}>Cancel</button>
          <button className="btn pri" disabled={waiting} onClick={go}><Icon name="lock" />{waiting ? "Waiting for the password dialog…" : "Unlock…"}</button>
        </div>
      </div>
    </div>
  );
}
