export interface HarHeader { name: string; value: string }
export interface HarEntryRaw {
  startedDateTime: string;
  time: number;
  request: {
    method: string; url: string; headers?: HarHeader[]; cookies?: unknown[];
    queryString?: { name: string; value: string }[];
    postData?: { mimeType?: string; text?: string; params?: { name: string; value?: string }[] };
    headersSize?: number; bodySize?: number;
  };
  response: {
    status: number; statusText?: string; headers?: HarHeader[]; cookies?: unknown[];
    content?: { size?: number; mimeType?: string; text?: string };
    headersSize?: number; bodySize?: number; redirectURL?: string;
  };
  timings?: Record<string, number>;
  _resourceType?: string;
}
export interface HarFile { log: { version?: string; creator?: { name?: string }; entries: HarEntryRaw[]; pages?: unknown[] } }

export interface Entry {
  id: number; method: string; url: string; host: string; path: string;
  status: number; statusText: string; type: string; mime: string;
  startMs: number; timeMs: number; sizeBytes: number;
  requestHeaders: HarHeader[]; responseHeaders: HarHeader[];
  timings: Record<string, number>; raw: HarEntryRaw;
}

export const SENSITIVE_HEADERS = new Set([
  "cookie", "set-cookie", "authorization", "proxy-authorization",
  "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
]);
const SENSITIVE_KEYS = /(token|secret|password|passwd|api[-_]?key|auth|session|cookie|signature|credential)/i;

export function parseHar(text: string): HarFile {
  let data: unknown;
  try { data = JSON.parse(text); } catch { throw new Error("That is not valid JSON. Export a .har file from your browser's Network tab and try again."); }
  const log = (data as HarFile)?.log;
  if (!log || !Array.isArray(log.entries)) throw new Error("No log.entries found — this does not look like a HAR file.");
  if (log.entries.length === 0) throw new Error("This HAR file contains zero requests.");
  return data as HarFile;
}

function typeOf(e: HarEntryRaw): string {
  if (e._resourceType) return e._resourceType;
  const mime = e.response.content?.mimeType ?? "";
  if (mime.includes("html")) return "document";
  if (mime.includes("javascript") || mime.includes("ecmascript")) return "script";
  if (mime.includes("css")) return "stylesheet";
  if (mime.startsWith("image/")) return "image";
  if (mime.includes("font")) return "font";
  if (mime.includes("json")) return "fetch/xhr";
  return mime ? mime.split("/")[0] : "other";
}

export function normalize(har: HarFile): Entry[] {
  const entries = har.log.entries;
  const t0 = Math.min(...entries.map((e) => Date.parse(e.startedDateTime) || 0));
  return entries.map((e, i) => {
    let host = "", path = e.request.url;
    try { const u = new URL(e.request.url); host = u.host; path = u.pathname + u.search; } catch { /* keep raw */ }
    const size = Math.max(0, e.response.bodySize ?? 0) || Math.max(0, e.response.content?.size ?? 0);
    return {
      id: i, method: e.request.method, url: e.request.url, host, path,
      status: e.response.status, statusText: e.response.statusText ?? "",
      type: typeOf(e), mime: e.response.content?.mimeType ?? "",
      startMs: (Date.parse(e.startedDateTime) || t0) - t0,
      timeMs: Math.max(0, e.time || 0), sizeBytes: size,
      requestHeaders: e.request.headers ?? [], responseHeaders: e.response.headers ?? [],
      timings: e.timings ?? {}, raw: e,
    };
  }).sort((a, b) => a.startMs - b.startMs);
}

export interface Summary {
  count: number; spanMs: number; totalBytes: number; errors: number;
  avgMs: number; p95Ms: number; slowest: Entry; largest: Entry;
  byType: [string, number][]; byHost: [string, number][]; byStatus: [string, number][];
  secretsFound: number;
}

function group(entries: Entry[], key: (e: Entry) => string): [string, number][] {
  const m = new Map<string, number>();
  for (const e of entries) m.set(key(e), (m.get(key(e)) ?? 0) + 1);
  return [...m.entries()].sort((a, b) => b[1] - a[1]);
}

export function countSecrets(har: HarFile): number {
  let n = 0;
  for (const e of har.log.entries) {
    for (const h of [...(e.request.headers ?? []), ...(e.response.headers ?? [])])
      if (SENSITIVE_HEADERS.has(h.name.toLowerCase())) n++;
    n += (e.request.cookies?.length ?? 0) + (e.response.cookies?.length ?? 0);
    for (const q of e.request.queryString ?? []) if (SENSITIVE_KEYS.test(q.name)) n++;
    for (const p of e.request.postData?.params ?? []) if (SENSITIVE_KEYS.test(p.name)) n++;
  }
  return n;
}

export function summarize(entries: Entry[], har: HarFile): Summary {
  const times = entries.map((e) => e.timeMs).sort((a, b) => a - b);
  const span = Math.max(...entries.map((e) => e.startMs + e.timeMs));
  return {
    count: entries.length, spanMs: span,
    totalBytes: entries.reduce((s, e) => s + e.sizeBytes, 0),
    errors: entries.filter((e) => e.status >= 400 || e.status === 0).length,
    avgMs: times.reduce((s, t) => s + t, 0) / times.length,
    p95Ms: times[Math.min(times.length - 1, Math.floor(times.length * 0.95))],
    slowest: [...entries].sort((a, b) => b.timeMs - a.timeMs)[0],
    largest: [...entries].sort((a, b) => b.sizeBytes - a.sizeBytes)[0],
    byType: group(entries, (e) => e.type),
    byHost: group(entries, (e) => e.host || "(unknown)"),
    byStatus: group(entries, (e) => (e.status === 0 ? "failed" : `${Math.floor(e.status / 100)}xx`)),
    secretsFound: countSecrets(har),
  };
}

const REDACTED = "[REDACTED by HARForge]";

function scrubUrl(url: string): string {
  try {
    const u = new URL(url);
    for (const k of [...u.searchParams.keys()]) if (SENSITIVE_KEYS.test(k)) u.searchParams.set(k, REDACTED);
    if (u.username) u.username = REDACTED;
    if (u.password) u.password = REDACTED;
    return u.toString();
  } catch { return url; }
}

function scrubText(text: string): string {
  return text
    .replace(/("(?:token|secret|password|api[_-]?key|authorization|session)[^"]*"\s*:\s*")[^"]*(")/gi, `$1${REDACTED}$2`)
    .replace(/((?:token|secret|password|api[_-]?key)=)[^&\s"']+/gi, `$1${REDACTED}`)
    .replace(/Bearer\s+[A-Za-z0-9._\-+/=]+/g, `Bearer ${REDACTED}`);
}

export interface SanitizeOptions { stripResponseBodies: boolean }

export function sanitize(har: HarFile, opts: SanitizeOptions = { stripResponseBodies: true }): HarFile {
  const clone: HarFile = JSON.parse(JSON.stringify(har));
  for (const e of clone.log.entries) {
    e.request.url = scrubUrl(e.request.url);
    e.request.headers = (e.request.headers ?? []).map((h) =>
      SENSITIVE_HEADERS.has(h.name.toLowerCase()) ? { ...h, value: REDACTED } : h);
    e.response.headers = (e.response.headers ?? []).map((h) =>
      SENSITIVE_HEADERS.has(h.name.toLowerCase()) ? { ...h, value: REDACTED } : h);
    e.request.cookies = [];
    e.response.cookies = [];
    e.request.queryString = (e.request.queryString ?? []).map((q) =>
      SENSITIVE_KEYS.test(q.name) ? { ...q, value: REDACTED } : q);
    if (e.request.postData) {
      if (e.request.postData.text) e.request.postData.text = scrubText(e.request.postData.text);
      e.request.postData.params = (e.request.postData.params ?? []).map((p) =>
        SENSITIVE_KEYS.test(p.name) ? { ...p, value: REDACTED } : p);
    }
    if (e.response.content) {
      if (opts.stripResponseBodies) delete e.response.content.text;
      else if (e.response.content.text) e.response.content.text = scrubText(e.response.content.text);
    }
    if (e.response.redirectURL) e.response.redirectURL = scrubUrl(e.response.redirectURL);
  }
  return clone;
}

export function fmtBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 ** 2).toFixed(2)} MB`;
}
export function fmtMs(n: number): string {
  return n < 1000 ? `${Math.round(n)} ms` : `${(n / 1000).toFixed(2)} s`;
}

export function markdownReport(entries: Entry[], s: Summary): string {
  const top = [...entries].sort((a, b) => b.timeMs - a.timeMs).slice(0, 10);
  return [
    `# HAR report (HARForge)`, ``,
    `- Requests: **${s.count}**  ·  Span: **${fmtMs(s.spanMs)}**  ·  Transferred: **${fmtBytes(s.totalBytes)}**`,
    `- Errors (4xx/5xx/failed): **${s.errors}**  ·  Avg: **${fmtMs(s.avgMs)}**  ·  p95: **${fmtMs(s.p95Ms)}**`,
    `- Sensitive values detected: **${s.secretsFound}** (strip them with HARForge before sharing)`, ``,
    `## Slowest requests`, ``,
    `| Time | Status | Method | URL |`, `|---|---|---|---|`,
    ...top.map((e) => `| ${fmtMs(e.timeMs)} | ${e.status} | ${e.method} | ${e.host}${e.path.split("?")[0]} |`),
    ``, `Generated locally by HARForge — no data was uploaded.`,
  ].join("\n");
}

export function sampleHar(): HarFile {
  const base = Date.parse("2026-12-25T10:00:00.000Z");
  const mk = (i: number, method: string, url: string, status: number, mime: string, time: number, size: number, type: string): HarEntryRaw => ({
    startedDateTime: new Date(base + i * 180).toISOString(), time, _resourceType: type,
    request: { method, url, headers: [
      { name: "accept", value: "*/*" },
      ...(url.includes("api") ? [{ name: "authorization", value: "Bearer demo-token-123" }, { name: "cookie", value: "session=demo-session-id" }] : []),
    ], cookies: url.includes("api") ? [{ name: "session", value: "demo" }] : [], queryString: [] },
    response: { status, statusText: status === 200 ? "OK" : "Error",
      headers: [{ name: "content-type", value: mime }, ...(status === 200 ? [{ name: "set-cookie", value: "session=demo; HttpOnly" }] : [])],
      cookies: [], content: { size, mimeType: mime, text: "{}" }, bodySize: size },
    timings: { blocked: 4, dns: 12, connect: 30, ssl: 45, send: 2, wait: Math.max(10, time - 120), receive: 27 },
  });
  return { log: { version: "1.2", creator: { name: "HARForge sample" }, entries: [
    mk(0, "GET", "https://shop.example.com/", 200, "text/html", 420, 18432, "document"),
    mk(1, "GET", "https://shop.example.com/assets/app.css", 200, "text/css", 180, 42100, "stylesheet"),
    mk(2, "GET", "https://shop.example.com/assets/app.js", 200, "application/javascript", 640, 312000, "script"),
    mk(3, "GET", "https://api.example.com/v1/products?page=1", 200, "application/json", 890, 96400, "fetch"),
    mk(4, "GET", "https://api.example.com/v1/cart?token=demo-secret", 200, "application/json", 1240, 8200, "fetch"),
    mk(5, "GET", "https://cdn.example.com/hero.webp", 200, "image/webp", 2100, 842000, "image"),
    mk(6, "POST", "https://api.example.com/v1/checkout", 500, "application/json", 3400, 640, "fetch"),
    mk(7, "GET", "https://shop.example.com/favicon.ico", 404, "image/x-icon", 95, 0, "other"),
    mk(8, "GET", "https://fonts.example.com/inter.woff2", 200, "font/woff2", 310, 118000, "font"),
    mk(9, "GET", "https://api.example.com/v1/recommendations", 200, "application/json", 1750, 23100, "fetch"),
  ] } };
}
