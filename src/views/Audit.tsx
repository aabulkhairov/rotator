import type { AppModel } from "../App";
import { Icon } from "../icons";

const fmt = (s: number) => {
  const d = new Date(s * 1000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
};

export function AuditView({ a }: { a: AppModel }) {
  return (
    <section className="card">
      <div className="ch"><h3>Audit log</h3><span className="muted" style={{ fontSize: 13 }}>Append-only · {a.overview?.auditFile}</span></div>
      {a.audit.length === 0 ? <div className="empty">Nothing recorded yet. Generating keys, adding targets and rollouts are logged here.</div> : (
        <ul className="tl">
          {a.audit.map((e, i) => (
            <li key={i}>
              <time>{fmt(e.at)}</time>
              <span className={`c ${e.level === "ok" ? "ok" : e.level === "warn" ? "block" : "fail"}`}>{e.level === "ok" ? <Icon name="check" /> : e.level === "warn" ? "!" : <Icon name="x" />}</span>
              <div><b>{e.action}</b><p>{e.detail}</p></div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
