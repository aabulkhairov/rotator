import { useEffect, useMemo, useState } from "react";
import { api, type KeyChange, type KeyEvent, type Placement } from "../api";
import type { AppModel } from "../App";
import { Icon } from "../icons";
import { short } from "../state";

const LABEL: Record<KeyChange, [string, string]> = {
  firstSeen: ["first seen", ""],
  added: ["added by Rotator", "g"],
  removed: ["removed by Rotator", "r"],
  appeared: ["appeared (not Rotator)", "a"],
  disappeared: ["disappeared (not Rotator)", "a"],
};

const when = (s: number) => {
  const d = new Date(s * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
};

export function HistoryView({ a }: { a: AppModel }) {
  const [events, setEvents] = useState<KeyEvent[]>([]);
  const [map, setMap] = useState<Placement[]>([]);
  const [server, setServer] = useState("");
  const [q, setQ] = useState("");
  const [onlyChanges, setOnlyChanges] = useState(false);

  const load = () => Promise.all([api.keyHistory(), api.keyMap()]).then(([e, m]) => { setEvents(e); setMap(m); }).catch(a.fail);
  useEffect(() => { load(); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const servers = useMemo(() => [...new Map(events.map((e) => [e.targetId, e.targetName])).entries()], [events]);
  const match = (comment: string, local: string | null, f: string) => !q || `${comment} ${local ?? ""} ${f}`.toLowerCase().includes(q.toLowerCase());
  const shown = events.filter((e) => (!server || e.targetId === server) && (!onlyChanges || e.change !== "firstSeen") && match(e.comment, e.localKey, e.fingerprint));
  const outside = events.filter((e) => e.change === "appeared" || e.change === "disappeared").length;

  return (
    <>
      {outside > 0 && (
        <div className="alert"><Icon name="alert" /><div>
          <h3>{outside} change{outside > 1 ? "s" : ""} made outside Rotator</h3>
          <p>Keys appeared or disappeared on a server between two inspections. If you didn't make them, check who did.</p>
        </div></div>
      )}
      <section className="card">
        <div className="ch"><h3>Where each key is installed</h3><span className="muted" style={{ fontSize: 13 }}>As of each server's last inspection</span>
          <div className="r"><button className="btn sm" onClick={load}><Icon name="refresh" />Reload</button></div>
        </div>
        {map.length === 0 ? <div className="empty">Nothing yet. Inspect a server and its keys show up here.</div> : (
          <div className="scroll"><table className="tbl">
            <thead><tr><th>Key</th><th>Fingerprint</th><th>Installed on</th></tr></thead>
            <tbody>
              {map.filter((p) => match(p.comment, p.localKey, p.fingerprint)).map((p) => (
                <tr key={p.fingerprint}>
                  <td><b>{p.localKey ?? (p.comment || "no comment")}</b>{p.localKey ? <div className="dim mono" style={{ fontSize: 12.5 }}>{p.comment}</div> : <div><span className="tag a">not one of your keys</span></div>}</td>
                  <td className="fpc" title={p.fingerprint}>{short(p.fingerprint)}</td>
                  <td><div className="ks" style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>{p.targets.map(([id, name]) => <span key={id} className="tag">{name}</span>)}</div></td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </section>
      <section className="card">
        <div className="ch"><h3>Key history</h3><span className="muted" style={{ fontSize: 13 }}>{shown.length} of {events.length} events</span>
          <div className="r inrow">
            <select value={server} onChange={(e) => setServer(e.target.value)} aria-label="Server">
              <option value="">All servers</option>
              {servers.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
            </select>
            <input placeholder="Key, comment or fingerprint" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Filter keys" />
            <button className={`tg ${onlyChanges ? "on" : ""}`} onClick={() => setOnlyChanges(!onlyChanges)}><i />Changes only</button>
          </div>
        </div>
        {shown.length === 0 ? <div className="empty">{events.length ? "No events match." : "No history yet. It starts with your first inspection or rotation."}</div> : (
          <div className="scroll"><table className="tbl stack">
            <thead><tr><th>When</th><th>Server</th><th>What happened</th><th>Key</th><th>Fingerprint</th></tr></thead>
            <tbody>
              {shown.map((e, i) => (
                <tr key={i}>
                  <td data-l="When" className="mono dim" style={{ whiteSpace: "nowrap" }}>{when(e.at)}</td>
                  <td data-l="Server">{e.targetName}</td>
                  <td data-l="What"><span className={`tag ${LABEL[e.change][1]}`}>{LABEL[e.change][0]}</span></td>
                  <td data-l="Key"><b>{e.localKey ?? (e.comment || "no comment")}</b>{e.localKey && <span className="dim mono" style={{ fontSize: 12.5 }}> {e.comment}</span>}</td>
                  <td data-l="Fingerprint" className="fpc" title={e.fingerprint}>{short(e.fingerprint)}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
        <p className="note"><Icon name="clock" /><span>Recorded when Rotator inspects a server (first seen, or changes since last time) and when it adds or removes a key itself. Dry runs are not recorded.</span></p>
      </section>
    </>
  );
}
