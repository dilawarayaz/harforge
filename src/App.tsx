import { useMemo, useRef, useState } from "react";
import {
  fmtBytes, fmtMs, markdownReport, normalize, parseHar, sampleHar, sanitize, summarize,
  type Entry, type HarFile,
} from "./har";

type Sort = "start" | "slowest" | "largest";

function download(name: string, text: string, type = "application/json") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([text], { type }));
  a.download = name; a.click(); URL.revokeObjectURL(a.href);
}

function statusClass(s: number) { return s >= 500 || s === 0 ? "bad" : s >= 400 ? "warn" : s >= 300 ? "redir" : "ok"; }

export default function App() {
  const [har, setHar] = useState<HarFile | null>(null);
  const [fileName, setFileName] = useState("");
  const [error, setError] = useState("");
  const [paste, setPaste] = useState("");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<Sort>("start");
  const [onlyErrors, setOnlyErrors] = useState(false);
  const [selected, setSelected] = useState<Entry | null>(null);
  const [copied, setCopied] = useState(false);
  const [drag, setDrag] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  const entries = useMemo(() => (har ? normalize(har) : []), [har]);
  const summary = useMemo(() => (har && entries.length ? summarize(entries, har) : null), [har, entries]);
  const visible = useMemo(() => {
    let list = entries.filter((e) =>
      (!onlyErrors || e.status >= 400 || e.status === 0) &&
      (e.url + e.method + e.status).toLowerCase().includes(query.toLowerCase()));
    if (sort === "slowest") list = [...list].sort((a, b) => b.timeMs - a.timeMs);
    if (sort === "largest") list = [...list].sort((a, b) => b.sizeBytes - a.sizeBytes);
    return list;
  }, [entries, query, sort, onlyErrors]);

  function load(text: string, name: string) {
    try { setHar(parseHar(text)); setFileName(name); setError(""); setSelected(null); }
    catch (e) { setError(e instanceof Error ? e.message : "Could not read that file."); }
  }
  async function onFile(f: File) { load(await f.text(), f.name); }

  return (
    <div className="page">
      <header>
        <div className="logo">🔨 HAR<span>Forge</span></div>
        <a className="gh" href="https://github.com/dilawarayaz/harforge" target="_blank" rel="noreferrer">GitHub ↗</a>
      </header>

      <section className="hero">
        <h1>Your HAR file is full of secrets.<br />Analyze it without uploading it.</h1>
        <p>Support teams ask for HAR files — but they contain cookies, auth tokens and session IDs.
          HARForge finds your slow requests, errors and heavy assets, then strips the secrets so you can share it safely.
          <strong> Everything runs in your browser. Nothing is uploaded, ever.</strong></p>
      </section>

      <div className={`drop ${drag ? "drag" : ""}`}
        onDragOver={(e) => { e.preventDefault(); setDrag(true); }}
        onDragLeave={() => setDrag(false)}
        onDrop={(e) => { e.preventDefault(); setDrag(false); const f = e.dataTransfer.files[0]; if (f) void onFile(f); }}>
        <p><strong>Drop a .har file here</strong> — DevTools → Network → right-click → “Save all as HAR”</p>
        <div className="row">
          <button className="primary" onClick={() => fileRef.current?.click()}>Choose .har file</button>
          <button onClick={() => { setHar(sampleHar()); setFileName("sample.har"); setError(""); }}>Try the sample</button>
          <input ref={fileRef} type="file" accept=".har,application/json" hidden
            onChange={(e) => { const f = e.target.files?.[0]; if (f) void onFile(f); }} />
        </div>
        <details>
          <summary>…or paste HAR JSON</summary>
          <textarea value={paste} onChange={(e) => setPaste(e.target.value)} placeholder='{"log": {"entries": [...]}}' rows={4} />
          <button onClick={() => load(paste, "pasted.har")}>Analyze pasted HAR</button>
        </details>
        {error && <p className="error" role="alert">{error}</p>}
      </div>

      {summary && har && (
        <>
          <p className="fileline">{fileName} · {summary.count} requests</p>
          {summary.secretsFound > 0 && (
            <div className="alert">⚠️ <strong>{summary.secretsFound} sensitive values</strong> detected (cookies, auth headers, tokens).
              Do not share this file as-is — download the sanitized copy below.</div>
          )}
          <section className="cards">
            <div className="card"><span>Requests</span><strong>{summary.count}</strong><small>{summary.errors} errors</small></div>
            <div className="card"><span>Total span</span><strong>{fmtMs(summary.spanMs)}</strong><small>first → last byte</small></div>
            <div className="card"><span>Transferred</span><strong>{fmtBytes(summary.totalBytes)}</strong><small>largest {fmtBytes(summary.largest.sizeBytes)}</small></div>
            <div className="card"><span>Avg / p95</span><strong>{fmtMs(summary.avgMs)}</strong><small>p95 {fmtMs(summary.p95Ms)}</small></div>
            <div className="card"><span>Slowest</span><strong>{fmtMs(summary.slowest.timeMs)}</strong><small>{summary.slowest.method} {summary.slowest.host}{summary.slowest.path.split("?")[0]}</small></div>
          </section>

          <section className="breakdowns">
            {([["By type", summary.byType], ["By host", summary.byHost], ["By status", summary.byStatus]] as const).map(([title, rows]) => (
              <div className="panel" key={title}><h3>{title}</h3>
                {rows.slice(0, 6).map(([k, v]) => (
                  <div className="bar-row" key={k}><span>{k}</span>
                    <div className="bar"><i style={{ width: `${(v / summary.count) * 100}%` }} /></div><b>{v}</b></div>
                ))}
              </div>
            ))}
          </section>

          <div className="actions">
            <button className="primary" onClick={() => download(fileName.replace(/\.har$/i, "") + "-sanitized.har", JSON.stringify(sanitize(har), null, 2))}>
              ⬇ Download sanitized .har
            </button>
            <button onClick={() => download("har-report.md", markdownReport(entries, summary), "text/markdown")}>⬇ Markdown report</button>
            <button onClick={() => { void navigator.clipboard.writeText(markdownReport(entries, summary)); setCopied(true); setTimeout(() => setCopied(false), 2000); }}>
              {copied ? "Copied ✓" : "Copy summary"}
            </button>
          </div>

          <div className="toolbar">
            <input placeholder="Filter by URL, method, status…" value={query} onChange={(e) => setQuery(e.target.value)} />
            <select value={sort} onChange={(e) => setSort(e.target.value as Sort)}>
              <option value="start">Waterfall order</option><option value="slowest">Slowest first</option><option value="largest">Largest first</option>
            </select>
            <label><input type="checkbox" checked={onlyErrors} onChange={(e) => setOnlyErrors(e.target.checked)} /> Errors only</label>
          </div>

          <section className="list">
            {visible.map((e) => (
              <button className="req" key={e.id} onClick={() => setSelected(selected?.id === e.id ? null : e)}>
                <span className={`status ${statusClass(e.status)}`}>{e.status || "ERR"}</span>
                <span className="method">{e.method}</span>
                <span className="url" title={e.url}><b>{e.host}</b>{e.path}</span>
                <span className="type">{e.type}</span>
                <span className="size">{fmtBytes(e.sizeBytes)}</span>
                <span className="wf"><i style={{ left: `${(e.startMs / summary.spanMs) * 100}%`, width: `${Math.max(0.6, (e.timeMs / summary.spanMs) * 100)}%` }} /></span>
                <span className="time">{fmtMs(e.timeMs)}</span>
              </button>
            ))}
            {visible.length === 0 && <p className="empty">No requests match that filter.</p>}
          </section>

          {selected && (
            <section className="panel detail">
              <h3>{selected.method} {selected.host}{selected.path.split("?")[0]} — {selected.status} {selected.statusText}</h3>
              <p>{fmtMs(selected.timeMs)} · {fmtBytes(selected.sizeBytes)} · {selected.mime || selected.type}</p>
              <div className="timings">
                {Object.entries(selected.timings).filter(([, v]) => v > 0).map(([k, v]) => (
                  <span key={k}>{k} <b>{fmtMs(v)}</b></span>))}
              </div>
              <h4>Request headers</h4>
              <pre>{selected.requestHeaders.map((h) => `${h.name}: ${["cookie", "authorization"].includes(h.name.toLowerCase()) ? "••• (redacted in sanitized export)" : h.value}`).join("\n") || "(none)"}</pre>
              <h4>Response headers</h4>
              <pre>{selected.responseHeaders.map((h) => `${h.name}: ${h.name.toLowerCase() === "set-cookie" ? "••• (redacted in sanitized export)" : h.value}`).join("\n") || "(none)"}</pre>
            </section>
          )}
        </>
      )}

      <footer>Built by <a href="https://github.com/dilawarayaz" target="_blank" rel="noreferrer">Dilawar Ayaz</a> · HARForge runs 100% client-side — your files never leave this tab.</footer>
    </div>
  );
}
