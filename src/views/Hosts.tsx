import type { AppModel } from "../App";
import { Icon } from "../icons";

export function HostsView({ a }: { a: AppModel }) {
  const issues = Object.entries(a.hostIssues);
  const hashed = a.hosts.filter((h) => h.hashed).length;
  return (
    <>
      {issues.map(([id, msg]) => {
        const t = a.targets.find((x) => x.id === id);
        const host = t?.kind === "ssh" ? (t.port === 22 ? t.host : `[${t.host}]:${t.port}`) : "github.com";
        return (
          <div className="alert" key={id}><Icon name="alert" /><div>
            <h3>{t?.displayName ?? id}: host key changed or unknown</h3>
            <p>{msg}. Rotator stopped before authenticating, so no key was sent. Either the server was rebuilt or the connection is being intercepted.</p>
            <p style={{ marginTop: 8 }}>On the server's own console run <code className="inl">ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub</code>. If it matches what <code className="inl">ssh-keyscan {host}</code> shows, replace the entry with <code className="inl">ssh-keygen -R {host}</code> and connect once, then retry the target.</p>
          </div>
          {t?.kind === "ssh" && <div className="btns"><button className="btn warn" onClick={() => { a.setSel(t.id); a.setView("server"); }}><Icon name="search" />Compare and trust in the inspector</button></div>}
          </div>
        );
      })}
      <section className="card">
        <div className="ch"><h3>~/.ssh/known_hosts</h3><span className="muted" style={{ fontSize: 13 }}>{a.hosts.length} entries · {hashed} hashed</span>
          <div className="r"><button className="btn sm" onClick={() => a.reload()}><Icon name="refresh" />Reload</button></div>
        </div>
        {a.hosts.length === 0 ? <div className="empty">known_hosts is empty or missing.</div> : (
          <div className="scroll"><table className="tbl stack">
            <thead><tr><th>Line</th><th>Host</th><th>Key</th><th>Fingerprint</th><th>Marker</th></tr></thead>
            <tbody>
              {a.hosts.map((h) => (
                <tr key={h.line}>
                  <td data-l="Line" className="mono dim">{h.line}</td>
                  <td data-l="Host" className="mono">{h.hashed ? <span className="dim">hashed {h.hosts.slice(0, 14)}…</span> : h.hosts}</td>
                  <td data-l="Key" className="mono">{h.keyType}</td>
                  <td data-l="Fingerprint" className="fpc">{h.fingerprint ?? "unparsed"}</td>
                  <td data-l="Marker">{h.marker ? <span className="tag a">{h.marker}</span> : ""}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
        <p className="note"><Icon name="shield" /><span>Rotator always connects with StrictHostKeyChecking=yes. A changed or unknown host key stops the rollout for that target; you can compare and trust it from a server's inspector.</span></p>
      </section>
    </>
  );
}
