import type { AppModel } from "../App";
import { Icon } from "../icons";
import { POLICY_DAYS, short } from "../state";

export function KeysView({ a }: { a: AppModel }) {
  const weak = (k: { algorithm: string; bits: number }) => k.algorithm === "RSA" && k.bits < 3072;
  const bad = a.keys.filter((k) => weak(k) || (k.ageDays ?? 0) > POLICY_DAYS);
  return (
    <>
      {bad.length > 0 && (
        <div className="alert"><Icon name="alert" /><div>
          <h3>{bad.length} key{bad.length > 1 ? "s" : ""} break policy</h3>
          <p>{bad.map((k) => `${k.id} (${weak(k) ? `RSA ${k.bits}` : `${k.ageDays} days old`})`).join(", ")}. Rotate them from the Rotate tab.</p>
        </div></div>
      )}
      <section className="card">
        <div className="ch"><h3>Local keys</h3><span className="muted" style={{ fontSize: 13 }}>Key pairs in {a.overview?.sshDir}</span>
          <div className="r"><button className="btn sm" onClick={() => a.reload()}><Icon name="refresh" />Rescan</button><button className="btn sm" onClick={() => { a.setNewId(null); a.setView("rotate"); }}><Icon name="key" />New key</button></div>
        </div>
        {a.keys.length === 0 ? <div className="empty">No key pairs with a .pub file were found.</div> : (
          <div className="scroll"><table className="tbl stack">
            <thead><tr><th>Key</th><th>Fingerprint</th><th>Age vs {POLICY_DAYS}-day policy</th><th>Passphrase · ssh-agent</th><th /></tr></thead>
            <tbody>
              {a.keys.map((k) => {
                const age = k.ageDays ?? 0;
                const col = age > POLICY_DAYS ? "var(--r)" : age > POLICY_DAYS - 30 ? "var(--a)" : "var(--g)";
                const st = weak(k) ? <span className="tag r">weak · RSA {k.bits}</span>
                  : age > POLICY_DAYS ? <span className="tag r">overdue</span>
                  : age > POLICY_DAYS - 30 ? <span className="tag a">due in {POLICY_DAYS - age}d</span>
                  : <span className="tag g">healthy</span>;
                return (
                  <tr key={k.id}>
                    <td data-l="Key"><div className="tn"><span className="ico"><Icon name="key" /></span><span><b>{k.id} {k.isDefault && <span className="tag g">default</span>}</b><small>{k.algorithm} {k.bits} · {k.comment || k.path}</small></span></div></td>
                    <td data-l="Fingerprint" className="fpc" title={k.fingerprint}>{short(k.fingerprint)}</td>
                    <td data-l="Age"><div className="age"><div className="meter"><i style={{ width: `${Math.min(100, (age / (POLICY_DAYS * 2)) * 100)}%`, background: col }} /><b style={{ left: "50%" }} /></div><span>{k.ageDays ?? "?"}d</span></div><div style={{ marginTop: 6 }}>{st}</div></td>
                    <td data-l="ssh-agent">
                      {k.encrypted === false && <span className="tag a">no passphrase</span>}{" "}
                      {a.agent.includes(k.fingerprint) ? <span className="tag g">loaded</span> : a.isLocked(k) ? <button className="btn sm warn" onClick={() => a.setUnlockFor(k.id)}><Icon name="lock" />Unlock</button> : <span className="dim">not loaded</span>}
                    </td>
                    <td data-l=""><button className="btn sm" disabled={a.phase !== "plan"} onClick={() => { a.setOldId(k.id); if (a.newId === k.id) a.setNewId(null); a.setView("rotate"); }}><Icon name="rot" />Rotate</button></td>
                  </tr>
                );
              })}
            </tbody>
          </table></div>
        )}
        <p className="note"><Icon name="clock" /><span>The tick on each bar is the {POLICY_DAYS}-day limit. Age comes from the private key file's creation time.</span></p>
      </section>
    </>
  );
}
