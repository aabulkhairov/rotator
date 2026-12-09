import { useState, type FormEvent } from "react";
import { api, type TargetConfig } from "../api";
import type { AppModel } from "../App";
import { Icon } from "../icons";

const EXAMPLE = `[[target]]
id = "prod-web-01"
kind = "ssh"
host = "10.18.4.21"
user = "ops"
group = "Servers"

[[target]]
id = "gh-personal"
name = "GitHub · personal"
kind = "github"    # token from \`gh auth token\``;

export function TargetsView({ a, onSelect }: { a: AppModel; onSelect: (id: string) => void }) {
  const [kind, setKind] = useState<"ssh" | "github">("ssh");
  const [id, setId] = useState("");
  const [addr, setAddr] = useState("");
  const [tokenEnv, setTokenEnv] = useState("");
  const [err, setErr] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    let target: TargetConfig;
    if (kind === "ssh") {
      const m = addr.trim().match(/^([^@\s]+)@([^:\s]+)(?::(\d+))?$/);
      if (!m) return setErr("Address must look like user@host or user@host:port");
      target = { id: id.trim(), group: "Servers", kind: "ssh", user: m[1], host: m[2], port: m[3] ? Number(m[3]) : 22 };
    } else {
      target = { id: id.trim(), group: "Git hosts", kind: "github", token_env: tokenEnv.trim() || null };
    }
    try {
      a.setTargets(await api.addTarget(target));
      a.push("ok", `added target ${target.id}`);
      setId(""); setAddr(""); setTokenEnv("");
      // A new server goes straight to the inspector so you can watch the first connection.
      if (target.kind === "ssh") { a.setSel(target.id); a.setView("server"); }
    } catch (e) { setErr(String(e)); }
  };

  return (
    <>
      <section className="card">
        <div className="ch"><h3>Add target</h3><span className="muted" style={{ fontSize: 13 }}>Saved to {a.overview?.targetsFile}</span></div>
        <form className="inrow" style={{ padding: 16 }} onSubmit={submit}>
          <select value={kind} onChange={(e) => setKind(e.target.value as "ssh" | "github")} aria-label="Type">
            <option value="ssh">Server · authorized_keys</option>
            <option value="github">GitHub account</option>
          </select>
          <input required placeholder="id, e.g. api-worker-03" value={id} onChange={(e) => setId(e.target.value)} aria-label="Id" />
          {kind === "ssh"
            ? <input required placeholder="ubuntu@10.18.4.40:22" value={addr} onChange={(e) => setAddr(e.target.value)} aria-label="Address" style={{ flex: 1, minWidth: 200 }} />
            : <input placeholder="Token env var (optional, else gh auth token)" value={tokenEnv} onChange={(e) => setTokenEnv(e.target.value)} aria-label="Token environment variable" style={{ flex: 1, minWidth: 200 }} />}
          <button className="btn pri"><Icon name="plus" />Add</button>
        </form>
        {err && <div className="errbar" style={{ margin: "0 16px 16px" }}><Icon name="alert" />{err}</div>}
      </section>

      {a.targets.length === 0 ? (
        <section className="card"><div className="empty">
          <b style={{ color: "var(--ink)" }}>No targets yet</b>
          <p>Add them above, or write the file by hand:</p>
          <pre>{EXAMPLE}</pre>
        </div></section>
      ) : (
        <div className="tgrid">
          {a.targets.map((t) => {
            const r = a.rows[t.id];
            return (
              <div key={t.id} className={`tc ${a.sel === t.id ? "on" : ""}`} role="button" tabIndex={0} onClick={() => onSelect(t.id)} onKeyDown={(e) => e.key === "Enter" && onSelect(t.id)}>
                <div className="top"><span className="tn"><span className="ico"><Icon name={t.kind === "ssh" ? "server" : "git"} /></span><span><b>{t.displayName}</b><small>{t.address}</small></span></span></div>
                <div className="ks">
                  {t.group && <span className="tag">{t.group}</span>}
                  {a.exclude[t.id] && <span className="tag">excluded</span>}
                  {a.hostIssues[t.id] && <span className="tag a">host key changed</span>}
                  {r?.st === "ok" && <span className="tag g">rotated</span>}
                </div>
                <div className="kv"><span>{t.via}</span><span>{r?.msg ?? "not rotated this session"}</span></div>
              </div>
            );
          })}
        </div>
      )}
    </>
  );
}
