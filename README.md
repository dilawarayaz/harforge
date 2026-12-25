# 🔨 HARForge

**Analyze and sanitize HAR files — 100% in your browser. Nothing is uploaded.**

Support teams constantly ask for HAR files, but a HAR capture contains cookies, `Authorization` headers, session IDs and API tokens. Sharing one as-is is sharing your logged-in session. HARForge fixes that:

1. **Drop a `.har` file** (DevTools → Network → right-click → "Save all as HAR")
2. **See what happened** — request count, total span, transferred bytes, error count, avg/p95 timing, slowest & largest requests, breakdowns by type/host/status, and a clickable waterfall
3. **See the risk** — HARForge counts sensitive values (cookies, auth headers, query tokens) hiding in the file
4. **Download a sanitized `.har`** — cookies cleared, auth headers redacted, tokens scrubbed from URLs/query/post data, response bodies stripped — safe to send to support or attach to a GitHub issue
5. **Export a Markdown report** of the slowest requests for your issue/PR description

## Screenshots

> _Screenshot description:_ dark dashboard with five stat cards (requests, span, transferred, avg/p95, slowest), an amber warning banner counting detected secrets, type/host/status bar breakdowns, and a request waterfall where each row shows status, method, host + path, type, size and a timing bar. Clicking a row opens headers (secrets masked) and per-phase timings (DNS/connect/SSL/wait/receive).

## Privacy

All parsing happens client-side. There is no backend, no analytics, no upload. Close the tab and the data is gone.

## Tech

React 19 + TypeScript + Vite. Core logic (`src/har.ts`) is framework-free and unit-tested with Vitest.

## Run locally

```bash
npm install
npm run dev      # local dev server
npm test         # unit tests
npm run build    # typecheck + production build
```

## How sanitizing works

- `Cookie`, `Set-Cookie`, `Authorization`, `X-Api-Key`, CSRF headers → value replaced with `[REDACTED by HARForge]`
- Cookie arrays emptied; URL credentials removed
- Query/post parameters matching `token|secret|password|api-key|auth|session|signature|credential` → redacted
- `Bearer …` tokens and JSON secret fields in request bodies → scrubbed
- Response bodies stripped by default (they often contain personal data)

Built by [Dilawar Ayaz](https://github.com/dilawarayaz).
