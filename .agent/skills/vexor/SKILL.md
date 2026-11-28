---
name: vexor
description: Operate the Vexor intercepting web proxy, headless browser controller, VQL traffic search, Repeater, Intruder, Intercept queue, and passive scanner via MCP or the `vexor` CLI. Use whenever inspecting web traffic, automating or collaborating with a human in a proxied headless browser, replaying/editing HTTP requests, or conducting authorized web security testing and bug bounty research.
---

# Vexor — AI + Human Web Proxy & Browser Controller Skill

Vexor is a Burp Suite / Caido-class intercepting HTTP/WebSocket proxy written in Rust + `mitmproxy`, designed from the ground up so **an AI agent and a human operator share the exact same live session**:

- **Per-Browser Proxy Attribution**: Every managed headless Chrome instance (`b1`, `b2`, …) gets its own ephemeral `mitmproxy` listen port, so every flow in HTTP History is automatically attributed (`browser:b1`).
- **Customizable `data_dir` with Guaranteed Proxy Routing**: Launch or hot-swap any `--user-data-dir` profile folder while keeping 100% of browser traffic (including `localhost`) routed through Vexor.
- **Live Human <-> AI Handover**: Browsers run headless with live CDP screencasting inside `vexor-gui`. Switch control between `ai` and `human` anytime (e.g., hand `b1` to the human in the desktop app to log in, then switch back to `ai`).
- **Shared Live Engine**: Both `vexor-gui` and `vexor serve` write `~/.vexor/api.json`. All `vexor` CLI commands and `vexor mcp` tool calls attach to that live instance automatically.

---

## 1. Connecting to or Starting Vexor

Check whether Vexor is already running:

```bash
vexor status
```

If Vexor is not running yet:
- **With Desktop UI** (recommended when collaborating with a human): run `vexor gui` (or launch `vexor-gui`).
- **Headless daemon**: run `vexor serve` in the background.
- **MCP Server**: configure `vexor mcp` as an MCP stdio server — it attaches to the running GUI/daemon via `~/.vexor/api.json`, or starts an embedded engine automatically.

---

## 2. Launching & Controlling Proxied Headless Browsers

### Via MCP Tools
1. `vexor_browser_launch` — `{ "name": "Auth Session", "url": "https://example.com", "data_dir": "/optional/custom/profile", "control": "ai" }` -> returns `"id": "b1"`.
2. `vexor_browser_snapshot` — `{ "id": "b1" }` -> returns URL, title, visible text excerpt, and interactive DOM elements with CSS selectors and coordinates (`ref`, `selector`, `x`, `y`).
3. `vexor_browser_click` — `{ "id": "b1", "selector": "button[type=\"submit\"]" }` (or `{ "id": "b1", "x": 420, "y": 310 }`).
4. `vexor_browser_type` — `{ "id": "b1", "selector": "input[name=\"email\"]", "text": "alice@example.com", "clear": true, "submit": false }`.
5. `vexor_browser_eval` — `{ "id": "b1", "expression": "window.__INITIAL_STATE__" }`.
6. `vexor_browser_screenshot` — `{ "id": "b1" }` -> captures a PNG screenshot of the active tab.
7. `vexor_browser_change_data_dir` — `{ "id": "b1", "data_dir": "/path/to/another/profile" }` -> hot-swaps the Chrome profile folder while preserving `b1` and its dedicated proxy port.
8. `vexor_browser_control` — `{ "id": "b1", "control": "human" }` -> hands mouse/keyboard control to the human in the `Browsers` tab of `vexor-gui` (switch back to `"ai"` when ready).

### Via `vexor` CLI
```bash
vexor browser launch --name "Buyer" --url "https://target.example.com" --control ai
vexor browser launch --name "Admin" --data-dir ~/.vexor/profiles/admin --url "https://target.example.com"
vexor browser snapshot b1
vexor browser click b1 "#login-btn"
vexor browser type b1 "input[name=username]" "testuser" --submit
vexor browser eval b1 "localStorage.getItem('token')"
vexor browser data-dir b1 /new/profile/dir
vexor browser control b1 human   # Let human interact in Desktop UI
vexor browser control b1 ai      # Resume AI automation
```

---

## 3. Searching & Inspecting HTTP/WebSocket Traffic (VQL)

Never dump all flows blindly — slice traffic cleanly with **VQL** (see [references/vql.md](references/vql.md) for the full syntax):

```bash
# API calls from browser b1 excluding static assets
vexor flows 'browser:b1 -ext:png -ext:js -ext:css -ext:woff2' --limit 50

# Search for JSON POST/PUT endpoints or specific response body tokens
vexor flows 'host:api.target.com (method:POST or method:PUT) mime:json'
vexor flows 'resp:"access_token" or respheader:"set-cookie"'

# Inspect full raw request + decoded response (gzip/br/zstd automatically unwrapped)
vexor flow 42
vexor flow 42 --curl
```

MCP equivalents:
- `vexor_flows_search` (`query`, `limit`, `offset`, `scope_only`)
- `vexor_flow_get` (`id`)
- `vexor_flow_ws_messages` (`id`)
- `vexor_flow_annotate` (`id`, `tags`, `notes`, `highlight` in `red|orange|yellow|green|blue|purple`)
- `vexor_sitemap` (`scope_only`)

---

## 4. Scope, Repeater, Intruder, Intercept & Passive Findings

### Scope First
Define scope early so history, sitemap, and intercept stay focused:
```bash
vexor scope add "*.target.example.com"
vexor scope exclude "telemetry.target.example.com"
```
(MCP: `vexor_scope_set`)

### Repeater (Byte-Exact Raw HTTP/1.x Replay)
Replay or mutate a captured flow without browser restrictions (supports custom headers, raw bodies, SNI overrides, and optional manual `Content-Length`):
- MCP: `vexor_repeater_send` with `{ "target": { "host": "api.target.com", "port": 443, "tls": true }, "raw_request": "POST /v1/check HTTP/1.1\r\nHost: api.target.com\r\n\r\n{}" }`
- CLI: `vexor repeater --from-flow 42` or `vexor repeater https://api.target.com req.http`

### Intruder (Parameterized Batch Testing)
Mark insertion points with `§default§` and run `sniper`, `battering_ram`, `pitchfork`, or `cluster_bomb`:
- MCP: `vexor_intruder_start` -> poll/inspect via `vexor_intruder_status`.

### Live Intercept Queue
Pause live requests/responses, inspect or edit them, then forward or drop:
```bash
vexor intercept on --responses
vexor intercept list
vexor intercept forward <rid>
vexor intercept off
```
(MCP: `vexor_intercept_toggle`, `vexor_intercept_list`, `vexor_intercept_resolve`)

### Passive Scanner & Smart Decoder
- Check passive findings (CORS misconfigurations, cookie flags, JWTs/secrets in URLs, leaked keys, SQL/stack errors, missing security headers): `vexor findings` / `vexor_findings_list`.
- Unwrap layered encodings (JWT, URL, Base64, Hex, HTML, Unicode): `vexor decode smart "<input>"` / `vexor_decode`.

---

## Recommended Workflow for Authorized Bug Bounty / App Analysis

1. **Set Scope**: `vexor_scope_set` for the authorized target domains.
2. **Open Multi-Role Browsers**: Launch `b1` (e.g. unauthenticated or User A with `--data-dir .../userA`) and `b2` (User B with `--data-dir .../userB`). If login requires human interaction, switch `vexor_browser_control` to `"human"` and ask the user to log in via the Vexor `Browsers` tab, then switch back to `"ai"`.
3. **Map Attack Surface**: Browse key flows, then call `vexor_sitemap` and `vexor_flows_search` (`scope:true -ext:js -ext:css -ext:png`) to inventory state-changing endpoints and parameters.
4. **Check Passive Findings**: Call `vexor_findings_list` for immediate header, cookie, CORS, and token exposure leads.
5. **Verify Hypotheses Precisely**: Use `vexor_repeater_send` and `vexor_compare` (e.g., comparing User A vs User B tokens on object endpoints for IDOR/BOLA verification) and annotate confirmed flows with `vexor_flow_annotate`.
