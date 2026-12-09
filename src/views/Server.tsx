import { useEffect, useRef, useState } from "react";
import {
  api, INSPECT_LABEL, INSPECT_STEPS, onInspect,
  type HostKeyCheck, type InspectEvent, type InspectStep, type Inspection, type KeyRow,
} from "../api";
import type { AppModel } from "../App";
import { Cell, Icon } from "../icons";
import { short } from "../state";

type StepState = { status: "" | InspectEvent["status"]; detail: string; ms: number };
const blank = (): Record<InspectStep, StepState> =>
  Object.fromEntries(INSPECT_STEPS.map((s) => [s, { status: "", detail: "", ms: 0 }])) as Record<InspectStep, StepState>;

export function ServerView({ a }: { a: AppModel }) {
  const t = a.targets.find((x) => x.id === a.sel);
  const [keyId, setKeyId] = useState<string | null>(a.oldId);
  const [steps, setSteps] = useState(blank);
  const [running, setRunning] = useState(false);
  const [ins, setIns] = useState<Inspection | null>(null);
  const [hk, setHk] = useState<HostKeyCheck | null>(null);
  const [failed, setFailed] = useState<string | null>(null);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [addId, setAddId] = useState("");
  const [confirm, setConfirm] = useState(false);
  const [saving, setSaving] = useState(false);
  const [done, setDone] = useState<string | null>(null);
  const runId = useRef(0);

  useEffect(() => {
    const off = onInspect((e) => {
      if (e.targetId !== a.sel) return;
      setSteps((s) => ({ ...s, [e.step]: { status: e.status, detail: e.detail, ms: e.ms } }));
      a.push(e.status === "fail" ? "err" : e.status === "ok" ? "ok" : "mut", `${e.targetId}: ${INSPECT_LABEL[e.step]} · ${e.detail}${e.ms ? ` (${e.ms} ms)` : ""}`);
    });
    return () => { off.then((f) => f()); };
  }, [a.sel]); // eslint-disable-line react-hooks/exhaustive-deps

  // A different target starts from a clean slate.
  useEffect(() => { setIns(null); setSteps(blank()); setFailed(null); setHk(null); setPicked(new Set()); setConfirm(false); setDone(null); }, [a.sel]);

  if (!t) return <section className="card"><div className="empty">Pick a server in the sidebar.</div></section>;
  if (t.kind !== "ssh") return <section className="card"><div className="empty">The inspector works with servers for now. GitHub keys are handled by the rollout.</div></section>;

  const identity = a.keys.find((k) => k.id === keyId) ?? null;
  const locked = identity ? a.isLocked(identity) : false;

  const run = async () => {
    if (!keyId) return;
    const my = ++runId.current;
    setRunning(true); setSteps(blank()); setIns(null); setFailed(null); setHk(null); setPicked(new Set()); setConfirm(false); setDone(null);
    try {
      const res = await api.inspectTarget(t.id, keyId);
      if (my === runId.current) setIns(res);
    } catch (e) {
      if (my !== runId.current) return;
      setFailed(String(e));
      if (String(e).includes("host key")) api.checkHostKey(t.id).then(setHk).catch(() => {});
    } finally {
      if (my === runId.current) setRunning(false);
    }
  };

  const trust = async () => {
    if (!hk?.presented) return;
    try {
      const msg = await api.trustHost(t.id, hk.presented);
      a.push("ok", msg);
      a.reload();
      run();
    } catch (e) { a.fail(e); }
  };

  const apply = async () => {
    if (!ins || !keyId) return;
    setSaving(true);
    try {
      const res = await api.changeKeys(t.id, keyId, ins.fileHash, addId || null, [...picked]);
      setIns({ ...res.inspection, hostKey: ins.hostKey });
      const msg = `${t.displayName}: removed ${res.removed} key(s)${res.added ? `, installed ${addId}` : ""}. Backup at ${res.backup}; logged in again to confirm access.`;
      a.push("ok", msg);
      setDone(msg);
      setPicked(new Set()); setAddId(""); setConfirm(false);
    } catch (e) { a.fail(e); setConfirm(false); } finally { setSaving(false); }
  };

  const toggle = (blob: string) => setPicked((p) => { const n = new Set(p); if (n.has(blob)) n.delete(blob); else n.add(blob); return n; });
  const removing = ins?.keys.filter((k) => picked.has(k.blob)) ?? [];
  const addable = a.keys.filter((k) => !ins?.keys.some((r) => r.localKey === k.id));
  const authFailed = steps.auth.status === "fail";

  return (
    <>
      <section className="card">
        <div className="ch">
          <div className="tn"><span className="ico"><Icon name="server" /></span><span><b>{t.displayName}</b><small>{t.address}</small></span></div>
          <div className="r">
            <span className="muted" style={{ fontSize: 13 }}>Log in with</span>
            <select className="sel" value={keyId ?? ""} disabled={running} onChange={(e) => setKeyId(e.target.value)} aria-label="Key to log in with">
              {a.keys.map((k) => <option key={k.id} value={k.id}>{k.id}{a.isLocked(k) ? " (locked)" : ""}</option>)}
            </select>
            <button className="btn pri sm" disabled={running || !keyId} onClick={run}><Icon name={running ? "rot" : "play"} />{running ? "Testing…" : ins ? "Test again" : "Test connection"}</button>
          </div>
        </div>
        <div className="steps">
          {INSPECT_STEPS.map((s, i) => {
            const st = steps[s];
            const cs = st.status === "running" ? "run" : st.status === "ok" ? "ok" : st.status === "fail" ? "fail" : "";
            return (
              <div key={s} className={`step ${st.status}`}>
                <div className="sh"><Cell s={cs} /><b>{i + 1}. {INSPECT_LABEL[s]}</b>{st.ms > 0 && <small>{st.ms} ms</small>}</div>
                <p>{st.detail || <span className="dim">{STEP_HINT[s]}</span>}</p>
              </div>
            );
          })}
        </div>
        {locked && !running && (
          <p className="note warnnote"><Icon name="lock" /><span>{identity!.id} has a passphrase and isn't loaded in ssh-agent, so the login step will fail.</span><button className="btn sm warn" onClick={() => a.setUnlockFor(identity!.id)}>Unlock key</button></p>
        )}
        {failed && !hk?.presented && (
          <p className="note errnote"><Icon name="alert" /><span>{failed}</span>{authFailed && identity && a.isLocked(identity) && <button className="btn sm warn" onClick={() => a.setUnlockFor(identity.id)}>Unlock key</button>}</p>
        )}
      </section>

      {hk && hk.presented && hk.pinned !== hk.presented && (
        <div className="alert"><Icon name="alert" /><div>
          <h3>{hk.pinned ? "This server's host key changed" : "This server isn't in known_hosts yet"}</h3>
          <p>Rotator stopped before logging in, so no key was sent. Trust it only if the fingerprint matches what the server's own console shows for <code className="inl">ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code>.</p>
          <div className="cmp">
            <div><span>Pinned on this machine</span><code>{hk.pinned ? `${hk.keyType} ${hk.pinned}` : "nothing"}</code></div>
            <div><span>Server presents now</span><code style={{ color: "var(--a)" }}>{hk.keyType} {hk.presented}</code></div>
          </div>
        </div>
        <div className="btns"><button className="btn warn" onClick={trust}><Icon name="check" />It matches · trust this key</button><button className="btn" onClick={() => setHk(null)}>Keep blocked</button></div></div>
      )}

      {done && <div className="alert ok"><Icon name="shield" /><div><h3>authorized_keys updated</h3><p>{done}</p></div></div>}

      {ins && (
        <section className="card">
          <div className="ch">
            <h3>{ins.path}</h3><span className="muted" style={{ fontSize: 13 }}>{ins.keys.length} key(s) on the server</span>
            <div className="r">
              <select className="sel" value={addId} onChange={(e) => setAddId(e.target.value)} aria-label="Local key to install">
                <option value="">Install a local key…</option>
                {addable.map((k) => <option key={k.id} value={k.id}>{k.id}</option>)}
              </select>
              <button className="btn sm bad" disabled={!picked.size && !addId} onClick={() => setConfirm(true)}>Review {picked.size ? `${picked.size} removal(s)` : ""}{picked.size && addId ? " + " : ""}{addId ? "install" : ""}{!picked.size && !addId ? "changes" : ""}</button>
            </div>
          </div>
          <div className="scroll"><table className="tbl">
            <thead><tr><th style={{ width: 36 }} /><th>Line</th><th>Key</th><th>Comment</th><th>Restrictions</th><th>On this machine</th></tr></thead>
            <tbody>
              {ins.keys.map((k) => <KeyLine key={k.line + k.blob} k={k} checked={picked.has(k.blob)} onToggle={() => toggle(k.blob)} />)}
            </tbody>
          </table></div>
          {confirm && (
            <div className="confirm">
              <h4>Confirm changes to {ins.path}</h4>
              <div className="diff">
                {removing.map((k) => <div key={k.line} className="d">- {k.options ? `${k.options} ` : ""}{k.keyType} {short(k.blob)} {k.comment}</div>)}
                {addId && <div className="a">+ {a.keys.find((k) => k.id === addId)?.publicKey.replace(/ (\S{12})\S+(\S{4}) /, " $1…$2 ")}</div>}
              </div>
              <ul className="chk">
                <li><Icon name="check" /><span>Rotator re-reads the file and stops if it changed since this inspection.</span></li>
                <li><Icon name="check" /><span>The current file is copied to {ins.path}.rotator.bak, then replaced in one step.</span></li>
                <li><Icon name="check" /><span>It logs in again with {ins.identity} to prove you still have access.</span></li>
              </ul>
              <div className="ibt"><button className="btn bad" disabled={saving} onClick={apply}>{saving ? "Applying…" : "Apply changes"}</button><button className="btn" onClick={() => setConfirm(false)}>Cancel</button></div>
            </div>
          )}
          <p className="note"><Icon name="shield" /><span>The key you logged in with can't be selected, so an edit here can't lock you out of this server.</span></p>
        </section>
      )}
    </>
  );
}

const STEP_HINT: Record<InspectStep, string> = {
  tcp: "TCP connection to the SSH port",
  hostKey: "server identity vs known_hosts",
  auth: "log in with the chosen key",
  readKeys: "list authorized_keys",
};

function KeyLine({ k, checked, onToggle }: { k: KeyRow; checked: boolean; onToggle: () => void }) {
  return (
    <tr className={checked ? "picked" : ""}>
      <td>{k.isIdentity ? <span title="You are logged in with this key"><Icon name="lock" /></span> : <input type="checkbox" checked={checked} onChange={onToggle} aria-label={`Remove key on line ${k.line}`} />}</td>
      <td className="mono dim">{k.line}</td>
      <td><div className="mono">{k.keyType}</div><div className="fpc">{k.fingerprint ? short(k.fingerprint) : short(k.blob)}</div></td>
      <td className="mono">{k.comment || <span className="dim">none</span>}</td>
      <td className="mono" style={{ maxWidth: 220, overflowWrap: "anywhere" }}>{k.options ?? <span className="dim">none</span>}</td>
      <td>
        {k.isIdentity && <span className="tag g">logged in with {k.localKey}</span>}
        {!k.isIdentity && k.localKey && <span className="tag">{k.localKey}</span>}
        {!k.localKey && <span className="tag a">unknown</span>}
        {k.keyType === "ssh-rsa" && <> <span className="tag r">RSA</span></>}
      </td>
    </tr>
  );
}
