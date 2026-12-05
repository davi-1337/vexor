# Vexor Features Reference

A complete tour of Vexor's desktop and proxy capabilities.

---

## 1. Proxy Workspace (`Ctrl/Cmd + 1`)

- **HTTP History**:
  - Full-row color-coded table (`#`, Source/Browser, Method, Host with TLS Lock/Unlock icon, Status, Req/Resp Content-Length, MIME, Latency, Title/Tags, Path + Query).
  - Click any column header to sort across all matching flows (ascending / descending).
  - **Double-click** any row to open it straight in **Repeater**.
  - **Right-click anywhere on a row** for rich actions:
    - Send to Repeater (`Ctrl/Cmd+R`), Intruder (`Ctrl/Cmd+I`), Extension, Comparer (Left/Right), Decoder
    - Dynamic **`Extensions ▸`** submenu automatically populated from every loaded extension's `manifest.json` & `operations`
    - **Copy as…**: URL, cURL, Python `requests`, JS `fetch()`, Raw Request, Raw Response
    - **Filter & Scope**: `host:`, `-host:`, `browser:`, Add/Exclude Scope, Highlight color, Delete flow
- **VQL Query Bar + Caido-Style Search Presets + Autocomplete**:
  - Expressive filter syntax (`host:`, `method:`, `status:2xx`, `status:>=400`, `mime:json`, `source:`, `browser:`, `req:`, `resp:`, `has:params`, `ws:true`, `error:true`, `-ext:png`, `and / or / not`, regex `~`).
  - **Presets dropdown**: built-in presets (*API & JSON*, *Errors 4xx/5xx*, *Auth & Cookies*, *Mutations*, *Hide Static Assets*) plus save/delete your own custom presets.
  - **VQL Autocomplete**: contextual popup suggesting fields, values, captured hosts, and active browsers (`Tab` or click to accept; toggleable in **Settings → UI & Search Experience**).
- **Intercept**: pause live requests/responses, edit raw wire bytes, Forward, Drop, or send to Repeater (`Ctrl/Cmd+Shift+I` toggles Intercept ON/OFF).
- **Site Map**: hierarchical host/path tree built from captured traffic.
- **Match & Replace**: wire-level request/response rewrite rules (literal or regex).
- **Patterns**: global regex/literal search across captured traffic + live auto-tag & highlight rules (`Ctrl/Cmd+P`).
- **AutoRepeater (Live, Lightweight)**:
  - Toggle ON/OFF live background differential replaying (`X -> Y` across Raw, Header Value, Set/Add Header, Remove Header, Path/Query, or Body).
  - Zero overhead when OFF; only replays requests actually mutated by a rule; `Semaphore`-throttled concurrency (1–8), optional deduplication, Scope & VQL condition, 400-entry ring buffer, side-by-side diff, and 1-click **-> Comparer** / **-> Repeater**.

---

## 2. Repeater (`Ctrl/Cmd + 2`)

- **Browser-style draggable open tab strip** with color-coded HTTP methods, middle-click to close, and `+` button (`Ctrl/Cmd+T`).
- **Duplicate tab** (`Ctrl/Cmd+R`) opens the current request, including unsent edits, in the same collection with a fresh history. Nothing is sent.
- **History → Previous / Next** shows each sent request alongside its response. **Back to draft** keeps unsent edits. **Edit as new tab** keeps both versions; **Restore in this tab…** asks before replacing the draft. Neither sends traffic. Both restore the target and send options; entries saved by older versions use defaults for their recorded protocol.
- **Persistent Collections** sidebar so closed tabs remain organized and reopenable.
- **Raw / Escaped / Hex** wire byte views with optional exact line-ending preservation, `Content-Length` toggle, and HTTP/2 support.
- **Right-click Request Editor** transforms:
  - `Send Request` (`Ctrl/Cmd+Space` or `Ctrl/Cmd+Enter`)
  - **Transform Request**: `GET <-> POST`, `Form <-> JSON`, `Beautify JSON Body`, `Strip Cookie Header`, `Strip Cache Headers`
  - **Copy as…**: Raw, Target URL, cURL, Python `requests`, JS `fetch()`
  - Send to Intruder, Extension, Decoder, Comparer (Left/Right), or Duplicate Tab.

---

## 3. Intruder (`Ctrl/Cmd + 3`)

- Parameterized batch testing with `§payload§` markers, Sniper / Battering Ram / Pitchfork / Cluster Bomb modes, Regex Grep/Extract columns, and sortable results table.

---

## 4. Extensions & Extension Logging

- **Extensions**: searchable card catalog (`All / Built-in / Local`), `+ New` templates (*Blank Active Scanner*, *Header Differential Probe*, *Race Condition Burst*), inline manifest & JS editor with live validation, `Import from Proxy`, operation selector, and inline SDK docs.
- **Extension Logging**: isolated traffic view (`source=extension`) keeping HTTP History clean while preserving full evidence, live logs, and extension-published custom tabs (`table`, `key_values`, `code`, `status`, `text`).

---

## 5. Shared Human + AI Browsers (`Browsers` tab)

- Auto-detects Chrome, Chromium, Brave, and Edge; launches headless instances rendered live inside Vexor via off-thread JPEG screencasts.
- **Persistent per-project profiles**: defaults to `<project>/browsers/default` so logins, cookies, and `localStorage` persist across sessions, with inline `+ Create` to manage multiple named profiles (`admin`, `user-b`, etc.) or opt into an ephemeral session.
- Dedicated per-browser proxy port (`browser:<id>` attribution) and shared human + AI/MCP control.

---

## 6. Findings, Decoder, Comparer & Desktop UX

- **Findings**: structured security reports with severity badges, evidence, and **Jump to Flow** (automatically opens HTTP History or Extension Logging).
- **Decoder & Comparer**: smart chained decode/encode (URL, Base64, Hex, Gzip, HTML, JWT) and line/word diff viewer.
- **Command Palette (`Ctrl/Cmd + K`)**: instant keyboard launcher for tabs, projects, themes, zoom, intercept, proxy, and shortcuts.
- **Drag-and-Drop Main Tabs**: reorder top navigation tabs freely (persisted across restarts; right-click to reset).
- **Native Fonts, Themes & Zoom**: auto-loaded system fonts (SF Pro / Inter + JetBrains Mono / SF Mono), Light / Dark / Midnight / Custom themes, `Ctrl/Cmd + / - / 0` UI zoom, and smooth floating auto-dismiss toasts.
