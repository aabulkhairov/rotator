import { useEffect, useRef } from "react";
import { STAGES, STAGE_LABEL, type KeyAlgo, type KeyInfo } from "../api";
import type { AppModel } from "../App";
import { Cell, Icon } from "../icons";
import { cellState, idle, POLICY_DAYS, suggestedName } from "../state";

const ALGOS: [KeyAlgo, string][] = [["ed25519", "ED25519"], ["ecdsa-p256", "ECDSA P-256"], ["rsa4096", "RSA 4096"]];

function KeyCard({ k, label, kind, tag }: { k: KeyInfo; label: string; kind: "old" | "new"; tag?: string }) {
  const age = k.ageDays ?? 0;
  const col = age > POLICY_DAYS ? "var(--r)" : age > POLICY_DAYS - 30 ? "var(--a)" : "var(--g)";
  return (
    <div className={`kc ${kind}`}>
      <div className="lab">{label} {tag && <span className={`tag ${kind === "old" ? "r" : "g"}`}>{tag}</span>}</div>
      <pre className="art" aria-label="Randomart">{k.randomart}</pre>
      <div className="nm">{k.id}</div>
      <div className="fp">{k.fingerprint}</div>
      <dl>
        <dt>Type</dt><dd>{k.algorithm} {k.bits}</dd>
        <dt>Comment</dt><dd>{k.comment || "—"}</dd>
        <dt>Created</dt><dd>{k.created ?? "unknown"}</dd>
        <dt>Passphrase</dt><dd>{k.encrypted == null ? "unknown format" : k.encrypted ? "yes" : "none"}</dd>
      </dl>
      {kind === "old" && (
        <div className="meter" title={`Age against the ${POLICY_DAYS}-day policy`}>
          <i style={{ width: `${Math.min(100, (age / (POLICY_DAYS * 4)) * 100)}%`, background: col }} />
          <b style={{ left: "25%" }} />
        </div>
      )}
    </div>
  );
}

export function RotateView({ a, onSelect }: { a: AppModel; onSelect: (id: string) => void }) {
  const locked = a.phase !== "plan";
  const others = a.keys.filter((k) => k.id !== a.oldId);
  const n = a.c.total - a.c.skip;
  const term = useRef<HTMLDivElement>(null);
  useEffect(() => { term.current?.scrollTo(0, term.current.scrollHeight); }, [a.log.length]);

  if (!a.oldKey) {
    return (
      <section className="card"><div className="empty">
        <b style={{ color: "var(--ink)" }}>No SSH keys found in {a.overview?.sshDir}</b>
        <p>Generate your first key on the Keys tab, or create one with ssh-keygen and press Rescan.</p>
        <button className="btn" onClick={() => a.reload()}><Icon name="refresh" />Rescan</button>
      </div></section>
    );
  }

  return (
    <>
      {a.phase === "switched" && a.newKey && (
        <div className="alert ok"><Icon name="shield" /><div>
          <h3>Rotation complete</h3>
          <p>{a.newKey.id} is now the default key in ~/.ssh/config and is installed on {a.c.ok} target(s). The old private key is still in ~/.ssh; delete it once nothing needs it.</p>
        </div></div>
      )}

      {a.phase === "done" && !a.dry && a.c.ok > 0 && a.plan && <SwitchCard a={a} />}

      <section className="card">
        <div className="ch"><h3>Key swap</h3><span className="muted" style={{ fontSize: 13 }}>The old key stays valid until the new one is verified on each target.</span></div>
        <div className="swap">
          <div style={{ display: "grid", gap: 10 }}>
            <KeyCard k={a.oldKey} kind="old" label={a.oldKey.isDefault ? "Current default" : "Old key"} tag={`${a.oldKey.ageDays ?? 0}d old`} />
            {a.isLocked(a.oldKey) && (
              <div className="lockbar"><Icon name="lock" /><span>Locked: Rotator logs in with this key, so load it into ssh-agent first.</span><button className="btn sm warn" onClick={() => a.setUnlockFor(a.oldKey!.id)}>Unlock</button></div>
            )}
          </div>
          <div className="arr"><Icon name="arrow" /></div>
          {a.newKey ? (
            <KeyCard k={a.newKey} kind="new" label="New key" tag={a.newKey.encrypted ? "passphrase set" : "no passphrase"} />
          ) : (
            <div className="kc empty">
              <Icon name="key" />
              <div><b style={{ color: "var(--ink)" }}>No replacement key yet</b><br />It is written to ~/.ssh. Nothing leaves this machine until you start the rollout.</div>
              <div className="inrow" style={{ justifyContent: "center" }}>
                <input aria-label="Key file name" value={a.name} onChange={(e) => a.setName(e.target.value)} style={{ width: 190 }} />
                <input aria-label="Passphrase" type="password" placeholder="Passphrase (recommended)" value={a.pass} onChange={(e) => a.setPass(e.target.value)} style={{ width: 210 }} />
              </div>
              <button className="btn pri" disabled={a.busy || !a.name} onClick={a.generate}><Icon name="key" />Generate {ALGOS.find((x) => x[0] === a.algo)?.[1]} key</button>
            </div>
          )}
          <div className="opts">
            <div className="grp"><span>Rotate</span>
              <select className="sel" value={a.oldId ?? ""} disabled={locked} onChange={(e) => { a.setOldId(e.target.value); if (a.newId === e.target.value) a.setNewId(null); }}>
                {a.keys.map((k) => <option key={k.id} value={k.id}>{k.id}</option>)}
              </select>
            </div>
            <div className="grp"><span>Algorithm</span>
              <div className="mini">{ALGOS.map(([v, l]) => (
                <button key={v} className={a.algo === v ? "on" : ""} disabled={!!a.newKey} onClick={() => { a.setAlgo(v); a.setName(suggestedName(v)); }}>{l}</button>
              ))}</div>
            </div>
            <div className="grp"><span>Or use existing</span>
              <select className="sel" value={a.newId ?? ""} disabled={locked} onChange={(e) => a.setNewId(e.target.value || null)}>
                <option value="">— generate new —</option>
                {others.map((k) => <option key={k.id} value={k.id}>{k.id}</option>)}
              </select>
            </div>
          </div>
        </div>
      </section>

      <section className="card">
        <div className="ch">
          <h3>Rollout</h3>
          <span className="prog"><span>{a.c.ok} / {n}</span><span className="bar"><i style={{ width: `${n ? (a.c.ok / n) * 100 : 0}%` }} /></span></span>
          <div className="r">{a.dry && <span className="pill mut">dry run · nothing is written</span>}</div>
        </div>
        {a.targets.length === 0 ? (
          <div className="empty">No targets yet. Add servers and Git hosts on the Targets tab.</div>
        ) : (
          <div className="scroll"><table className="mx">
            <thead><tr><th>Target</th><th style={{ textAlign: "left" }}>Method</th>{STAGES.map((s) => <th key={s}>{STAGE_LABEL[s]}</th>)}<th /></tr></thead>
            <tbody>
              {a.targets.map((t) => {
                const r = a.exclude[t.id] ? { stage: 0, st: "skip" as const, msg: "Excluded" } : a.rows[t.id] ?? idle();
                const pc = r.st === "ok" ? "ok" : r.st === "fail" ? "bad" : r.st === "block" ? "warn" : "mut";
                return (
                  <tr key={t.id} className={a.sel === t.id ? "sel" : ""} onClick={() => onSelect(t.id)}>
                    <td className="tg0"><div className="tn"><span className="ico"><Icon name={t.kind === "ssh" ? "server" : "git"} /></span><span><b>{t.displayName}</b><small>{t.address}</small></span></div></td>
                    <td className="via">{t.via}</td>
                    {STAGES.map((s, i) => {
                      const cs = cellState(r, i);
                      return <td key={s} className={`st ${i === 0 ? "f" : ""} ${i === STAGES.length - 1 ? "l" : ""} ${cs === "ok" || cs === "dry" ? "dn" : ""}`}><Cell s={cs} /></td>;
                    })}
                    <td className="rs">
                      {r.st === "fail" || r.st === "block" ? (
                        <>
                          {r.st === "block" && <button className="btn sm warn" onClick={(e) => { e.stopPropagation(); a.setSel(t.id); a.setView(t.kind === "ssh" ? "server" : "hosts"); }}>Review host key</button>}{" "}
                          <button className="btn sm" disabled={a.phase === "running"} onClick={(e) => { e.stopPropagation(); a.start([t.id]); }}><Icon name="rot" />Retry</button>
                        </>
                      ) : <span className={`pill ${pc}`}>{r.msg}</span>}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table></div>
        )}
        <p className="note"><Icon name="shield" /><span>Lockout guard: the old key is removed from a target only after the new key has logged in there, and Rotator refuses to remove it if the new key is missing. authorized_keys is backed up before every write; 3 targets run in parallel.</span></p>
      </section>

      <section className="card">
        <div className="ch"><h3>Console</h3><div className="r"><span className="dim mono">{a.overview?.auditFile}</span></div></div>
        <div className="term" ref={term}>
          {a.log.map((l, i) => <div key={i}><span className="t">{l.t}</span>  <span className={l.c}>{l.txt}</span></div>)}
          <div><span className="cur" /></div>
        </div>
      </section>
    </>
  );
}

function SwitchCard({ a }: { a: AppModel }) {
  const p = a.plan!;
  return (
    <section className="card" style={{ borderColor: "var(--gd)" }}>
      <div className="ch"><h3>Switch this machine to the new key</h3><div className="r"><button className="btn pri sm" onClick={a.applySwitch}><Icon name="shield" />Apply and reload agent</button></div></div>
      <div className="swc">
        <div>
          <div className="sum">
            <div><b style={{ color: "var(--g)" }}>{a.c.ok}</b><span>targets verified</span></div>
            <div><b style={{ color: a.c.bad ? "var(--a)" : "var(--mut)" }}>{a.c.bad}</b><span>need attention</span></div>
            <div><b>{a.c.skip}</b><span>excluded</span></div>
          </div>
          <h4>~/.ssh/config</h4>
          <div className="diff">
            {p.changes.length === 0 && <div className="h">no IdentityFile lines to change</div>}
            {p.changes.map((ch, i) => (
              <div key={i}>
                <div className="h">{ch.line ? `@@ line ${ch.line} @@` : "@@ appended @@"}</div>
                {ch.old && <div className="d">- {ch.old}</div>}
                <div className="a">+ {ch.new}</div>
              </div>
            ))}
          </div>
        </div>
        <div>
          <h4>On apply</h4>
          <ul className="chk">
            <li><Icon name="check" /><span>Back up ~/.ssh/config to config.rotator.bak, then write the change</span></li>
            <li><Icon name="check" /><span>ssh-agent: drop {a.oldKey?.id}, add {a.newKey?.id}</span></li>
            {a.c.bad > 0 && <li style={{ color: "var(--a)" }}><Icon name="alert" /><span>{a.c.bad} target(s) still accept only the old key. Keep it until you fix them.</span></li>}
          </ul>
        </div>
      </div>
    </section>
  );
}
