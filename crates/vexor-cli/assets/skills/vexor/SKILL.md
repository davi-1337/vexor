---
name: vexor
description: Operate Vexor, the shared human+AI intercepting proxy and managed-browser workspace, through MCP or CLI. Use whenever a task involves web browsing, authenticated browser sessions, inspecting the current Vexor HTTP History, JavaScript-heavy sites, raw HTTP requests, Logger, Repeater, Intercept, Intruder, VQL, or creating security findings. ALWAYS use Vexor-managed browsers for browser work instead of Playwright, Puppeteer, Selenium, Chrome DevTools, or a personal browser.
---

# Vexor Operator Skill

Vexor is an AI-first intercepting HTTP/WebSocket proxy and a manager for Chromium-family browsers. A human and one or more AI agents share the same live engine, project, browsers, traffic, Repeater, and findings. The AI must behave like a careful co-pilot in a live workspace, not like an isolated scanner.

This skill is intentionally operational. Read the sections relevant to the task, then use the linked references for exact tool schemas, workflows, troubleshooting, VQL, and CLI/REST details.

## Install or update this skill

Install the CLI, then install the version-matched skill snapshot embedded in the binary:

```bash
# Current published pre-release (Cargo does not select pre-releases without a version):
cargo install vexor-proxy --version 1.0.3-beta
vexor skills install

# Once a stable release exists:
# cargo install vexor-proxy
```

- Project install (default): `./.agents/skills/vexor/`
- User-wide install: `vexor skills install --global`, under `~/.agents/skills/vexor/`
- Custom skills root: `vexor skills install --target /path/to/skills`, creating `/path/to/skills/vexor/`
- Update after a CLI upgrade: `vexor skills install --force`

The installer is self-contained, does not start Vexor, and never reads or writes API tokens. It bundles this `SKILL.md` plus every reference file. Details and troubleshooting: [references/skills-installation.md](references/skills-installation.md).

## Mandatory rules

These rules override convenient alternatives.

1. **Always use a Vexor-managed browser for browser work.** If the task requires browsing, logging in, interacting with a web UI, executing page JavaScript, testing an XSS/CSRF/OAuth flow, observing browser traffic, or using an authenticated session, use the `vexor_browser_*` tools. Do not silently switch to Playwright, Puppeteer, Selenium, a raw remote-debugging Chrome, `open`, or the user's personal browser. Vexor browsers are the only browsers whose traffic is attributed to the active project and captured by its proxy.
2. **Managed browsers are always headless.** Never request, expect, or attempt to open a desktop Chrome window. The human sees and interacts with the page only through the live Vexor Browsers viewport; the AI uses MCP/CLI against the same headless session.
3. **Reuse the live session before starting another engine.** The user normally has Vexor open. `vexor_status` is the first call. MCP attaches to the running GUI/daemon through `~/.vexor/api.json`. Do not start a second daemon, change `VEXOR_HOME`, or create a separate embedded session unless the user explicitly wants one.
4. **Check the active project before collecting or writing evidence.** Projects isolate flows, findings, Repeater tabs, settings, and browser profiles. A project switch closes active browsers by design. Never switch projects casually, and never create a finding in the wrong project.
5. **Prefer an existing browser for the same role/profile.** Call `vexor_browser_list` before `vexor_browser_launch`. Reuse a running browser if it matches the intended identity/profile. Do not open duplicate browsers or stop a browser the human may be using.
6. **Human and AI share control simultaneously.** There is no human/AI control mode and no handoff tool. The human can use the live viewport while the AI calls browser tools. Do not close tabs, navigate away, submit destructive forms, or stop a browser while a human may be working unless the task requires it; coordinate first for risky actions.
7. **Evidence is project-local and must be reproducible.** Capture the exact flow IDs that prove the behavior. Create findings only after verification, and only with confirmed `flow_ids`.
8. **Logger is the default for raw one-off requests.** Use `vexor_http_send` for probes and verification. It records the exchange in HTTP History with `source=logger` and creates no Repeater tab. Use Repeater only for important persistent work.
9. **No passive scanner exists.** Findings are authored by the AI/operator after verification, never generated automatically from ordinary traffic. Missing headers or a single suspicious response are leads, not findings.
10. **Do not invent tools or parameters.** The current MCP catalog has browser, project, traffic, Logger, Repeater, findings, intercept, Intruder, decode, compare, scope, and match/replace tools. If a tool is missing, call `tools/list` or the CLI and report the mismatch. Never use the removed `vexor_browser_control` or obsolete `force` arguments.
11. **Stay authorized and non-destructive.** Test only explicitly authorized targets. Avoid denial-of-service, destructive writes, mass exploitation, credential theft, or exfiltration. Do not place real secrets or customer data into findings.
12. **Keep outputs focused.** Search history with narrow VQL and small limits before fetching full bodies. Do not dump thousands of flows or screenshots into the conversation.
13. **Do not leak the API token or CA private material.** `~/.vexor/api.json` contains a bearer token. Use it in local clients; never print it into reports, findings, commits, or chat.

## Make Vexor usable first

The current live engine, when present, has an API record in `~/.vexor/api.json` and usually looks like this:

```json
{
  "addr": "127.0.0.1:<port>",
  "token": "<local bearer token>",
  "pid": 12345,
  "project": "current-project",
  "ca_cert": "/Users/<user>/.vexor/mitmproxy/mitmproxy-ca-cert.pem"
}
```

Do not print the token. The CLI and MCP client read this file automatically.

**MCP fallback trap:** `vexor mcp` attaches only when the file's API answers its health check. If `api.json` exists but that engine is dead, MCP can start an embedded engine for the resolved project and overwrite `api.json`, creating a second session that does not contain the human's browsers or current tabs. Before starting/restarting an MCP client, verify the intended engine with `vexor status`/the CLI. If it is dead, report and restart the real GUI/daemon; do not assume a successful MCP start means you attached to the human's session. This exact failure mode is covered in [references/troubleshooting.md](references/troubleshooting.md).

### First calls for every new task

1. `vexor_status` with `{}`.
2. Confirm `proxy.running` is true, note the active `project`, available browsers, and total flows.
3. `vexor_projects_list` if the task needs a different project, but switch only with explicit intent.
4. `vexor_browser_list`; reuse an appropriate browser. If none matches, `vexor_browser_detect`, then `vexor_browser_launch`.
5. Set scope early: `vexor_scope_set` with include/exclude domains for the authorized target.
6. If the browser is blank or not on the target, `vexor_browser_navigate` or open a new tab.
7. Run `vexor_browser_snapshot` before clicking. Use the returned selectors, not guesses.
8. After actions, verify traffic with `vexor_flows_search` and inspect the exact flow with `vexor_flow_get`.

A healthy live check might return:

- project `att` or another active project;
- `proxy.running: true` on `127.0.0.1:8080` or another port;
- one or more managed browsers with IDs such as `b2`;
- browser proxy port separate from the main proxy port;
- flows with `browser: "b2"` for browser traffic;
- findings array available (possibly empty).

If the engine is not running, ask/start `vexor serve` or `vexor gui`; if an MCP client has a stale catalog, restart that MCP server. See [references/troubleshooting.md](references/troubleshooting.md).

## Mental model

```text
Human / AI
   |  MCP or CLI
   v
VexorEngine (one live project at a time)
   |-- SQLite: project flows, history, findings, Repeater state
   |-- mitmproxy: shared proxy + per-browser proxy ports
   |-- BrowserManager: Chromium-family browsers, profiles, CDP
   |-- Intercept queue, Intruder jobs, Logger, Site Map
```

- Browser traffic is tagged with its browser ID (`browser:b1`, `browser:b2`).
- Browser profiles are usually project-relative names such as `user-a` or `admin`, stored under the active project's `browsers/` directory. An absolute `data_dir` is an explicit external profile.
- Changing a browser profile relaunches that browser with the same ID and dedicated proxy port.
- Switching projects stops all active browsers, reloads settings/flows/Repeater/findings, and can restart the proxy if its bind changed.
- Logger and Repeater exchanges are recorded in the same HTTP History but have different `source` values.
- Human UI actions and AI MCP actions operate on the same state. There is no hidden AI-only copy.

## Tool catalog: choose the right surface

Always inspect the live schema with `tools/list` or [references/mcp-tools.md](references/mcp-tools.md). The current 53-tool catalog is grouped below.

### Session, projects, proxy

| Tool | Use |
|---|---|
| `vexor_status` | First check: project, proxy, browsers, pending intercepts, total flows |
| `vexor_projects_list` | List project names and active project |
| `vexor_project_switch` | Change the active project; closes browsers |
| `vexor_project_delete` | Destructive; only with explicit confirmation |
| `vexor_proxy_control` | Start/stop proxy when explicitly needed |
| `vexor_logs_list` | Engine/proxy/browser diagnostics |

### Managed browsers

| Tool | Use |
|---|---|
| `vexor_browser_list` | Recover IDs, tabs, ports, and profiles |
| `vexor_browser_detect` | Discover Chrome/Chromium/Brave/Edge executables and project profiles |
| `vexor_browser_launch` | Launch/reuse a role-specific browser; auto-detect executable |
| `vexor_browser_navigate` | Navigate the active tab |
| `vexor_browser_snapshot` | Mandatory DOM/selector/coordinate inspection |
| `vexor_browser_click` | Click selector or viewport coordinates |
| `vexor_browser_type` | Fill input; optionally clear/submit |
| `vexor_browser_eval` | Page JavaScript; use sparingly and purposefully |
| `vexor_browser_screenshot` | Visual proof when DOM/state is ambiguous |
| `vexor_browser_cookies` | Inspect browser cookies for the current page/context |
| `vexor_browser_tabs` | new, activate, close |
| `vexor_browser_change_data_dir` | Switch project profile/custom dir; same browser ID |
| `vexor_browser_stop` | Close a browser; coordinate if the human is using it |

### Traffic and history

| Tool | Use |
|---|---|
| `vexor_flows_search` | VQL query over HTTP/WS history with limit/offset/scope |
| `vexor_flow_get` | Full raw/decoded request and response, headers, cURL |
| `vexor_flow_ws_messages` | WebSocket frames for a captured WS flow |
| `vexor_flow_annotate` | Tags, notes, and highlight on a flow |
| `vexor_sitemap` | Host/path inventory |
| `vexor_scope_set` | Include/exclude scope for target work |
| `vexor_match_replace_set` | Wire-level rewrite rules; use with caution |

### Logger, Repeater, Intercept, Intruder

| Tool | Use |
|---|---|
| `vexor_http_send` | Ad-hoc raw HTTP request; source=logger; no tab |
| `vexor_repeater_create` | Persistent Repeater tab for important reusable work |
| `vexor_repeater_send` | Send via an existing tab and capture history |
| `vexor_repeater_tabs` | List persistent tabs and their histories |
| `vexor_intercept_toggle` | Pause requests/responses |
| `vexor_intercept_list` | Inspect queued intercepted traffic |
| `vexor_intercept_resolve` | Forward/drop, optionally with edited request/response |
| `vexor_intruder_start` | Parameterized batch attack |
| `vexor_intruder_status` | Poll job/results |

### Findings and utility

| Tool | Use |
|---|---|
| `vexor_findings_list` | Read existing project reports |
| `vexor_findings_create` | Create a verified report with evidence flow IDs |
| `vexor_findings_update` | Replace a report's complete content |
| `vexor_findings_delete` | Destructive; only on explicit intent |
| `vexor_decode` | Smart/JWT/URL/Base64/hex/hash transforms |
| `vexor_compare` | Line diff between responses/payloads |

Detailed arguments, return shapes, and gotchas: [references/mcp-tools.md](references/mcp-tools.md). CLI and REST equivalents: [references/cli-and-api.md](references/cli-and-api.md). VQL: [references/vql.md](references/vql.md). End-to-end playbooks: [references/workflows.md](references/workflows.md).

## Extensions and active scanners

Vexor ships sandboxed JavaScript extensions. They are active: they send real requests through the engine and can change application state. Use them only inside authorized scope and with isolated test accounts/data. Ordinary captured traffic remains passive-only; these scanners run only when explicitly started.

Full manifest schema, hooks, Suite Tabs, context menus, Store workflows, debugging, and trust model: [references/extensions.md](references/extensions.md).

### Extension Logging is separate from HTTP History

Extension requests are persisted for evidence but do **not** appear in ordinary HTTP History. Use the **Extension Logging** desktop tab or `vexor_extension_logging`. Flow IDs from extension evidence are valid for findings and can be opened with `vexor_flow_get`.

Default extensions and operations:

| Extension | Operation | Purpose |
|---|---|---|
| `request-smuggler` | `differential` | Fast CL.TE/TE.CL timing differentials with controls |
| `request-smuggler` | `classic` | CL.TE/TE.CL with repeated confirmation and same-connection proof |
| `request-smuggler` | `full` | All TE permutations, H2.CL differentials, connection-state checks, pipeline proof and matrix |
| `authorization-matrix` | `matrix` | Full role × object-variant IDOR/BOLA matrix |
| `authorization-matrix` | `horizontal` | Cross-user/cross-tenant object replay |
| `authorization-matrix` | `vertical` | Lower-privilege and unauthenticated role escalation |
| `authorization-matrix` | `unauthenticated` | Strip cookies/authorization and verify authentication enforcement |
| `race-condition` | `single-use` | Concurrent one-time action abuse |
| `race-condition` | `toctou` | Conflicting-object race windows |
| `race-condition` | `differential` | Explicit race-only response differential |

Discover operations before calling:

```json
{ "tool": "vexor_extension_get", "arguments": { "id": "request-smuggler" } }
```

The document's `manifest.operations[]` contains each operation's description, default configuration and schema. Run a named operation:

```json
{
  "tool": "vexor_extension_run",
  "arguments": {
    "extension_id": "request-smuggler",
    "operation": "full",
    "target": { "host": "target.example", "port": 443, "tls": true },
    "raw_request": "POST /checkout HTTP/1.1\r\nHost: target.example\r\n\r\nx=y",
    "config": { "timeout_ms": 4000, "confirmations": 2 }
  }
}
```

Poll `vexor_extension_status` with the job ID. The job contains state, logs, raw exchanges, `custom_tabs` and persisted `finding_ids`. Cancellation is immediate through `vexor_extension_cancel`.

The desktop right-click menu also exposes **Extensions → Run Request Smuggler → Differential probes / Full smuggling scan** and **Configure Authorization Matrix**.

### Authorization Matrix

The privileged request you supply is the baseline. Configure roles explicitly; object placeholders are `{{value}}`, `{{index}}`, and `{{role}}`:

```json
{
  "extension_id": "authorization-matrix",
  "operation": "horizontal",
  "target": { "host": "api.target.example", "port": 443, "tls": true },
  "raw_request": "GET /accounts/{{value}} HTTP/1.1\r\nHost: api.target.example\r\nCookie: session=ADMIN\r\n\r\n",
  "config": {
    "roles": [
      {
        "name": "user-b",
        "expected": "denied",
        "headers": { "Cookie": "session=USER_B" }
      },
      {
        "name": "tenant-c",
        "expected": "denied",
        "headers": { "Authorization": "Bearer TENANT_C_TOKEN" }
      }
    ],
    "variants": ["42", "43"],
    "confirmations": 2,
    "similarity_threshold": 90
  }
}
```

Rules:

- Use separate real test users/tenants; never place credentials in findings or chat.
- `expected: "denied"` is required for bypass findings. `expected: "allowed"` produces matrix context but is not a bypass.
- Enforcement statuses default to `401/403/404`; customize `success_statuses`, `deny_statuses`, `success_marker` and `failure_marker` when the application uses different authorization semantics.
- The extension requires the same allowed content (or configured success marker) repeatedly. A 200 login page with low body similarity is not enough to report.
- Findings link the privileged baseline plus all confirmation flows.

### Request Smuggler

The scanner combines synchronized control requests, malformed controls, repeated timeout differentials, TE permutations, and same-connection CL.TE pipeline proof. The `full` operation also performs connection-state contamination checks. A latency-only result is never enough when pipeline confirmation is enabled.

Rules:

- Prefer `differential` for a quick lead, then `classic`/`full` for confirmation.
- Shared connections can be affected. Keep concurrency low; do not run against production without explicit authorization.
- Inspect `Smuggler matrix` under Extension Logging; it shows timing, pipeline proof and verdict per family/permutation.
- A pipelined follow-up response such as `GPOST`/invalid method is stronger evidence than a timeout alone.

### Managing extensions

```bash
vexor extension list
vexor extension operations request-smuggler
vexor extension run authorization-matrix https://api.target.example request.http \
  --operation horizontal --config @roles.json --wait
vexor extension logs --limit 100
vexor extension logs --job-id <job-id>
vexor extension logs --clear
```

Use `vexor_extension_get`, `vexor_extension_validate`, `vexor_extension_save`, `vexor_extension_duplicate`, and `vexor_extension_delete` for local customization. Local definitions override embedded defaults; deleting the override restores the default. Extension JavaScript is sandboxed and can only perform network actions through the Vexor runner. Custom tabs are published through callback `tabs` blocks (`text`, `code`, `key_values`, `table`, `status`).

## Browser operating procedure

This is the most important part of the skill. If a task involves a browser, use this loop.

### 1. Decide whether to reuse or launch

Call `vexor_browser_list`.

- If a browser is already running with the right user/profile and is not visibly busy, reuse its ID.
- If the user needs to log in or interact, prefer an existing visible browser and leave the live viewport available.
- If a different identity is needed, launch a separate browser with a distinct `data_dir` such as `user-a`, `user-b`, or `admin`. Never reuse one profile for two identities in the same test.
- If no compatible executable exists, call `vexor_browser_detect`, then either select one of the detected paths or report that no Chromium-family browser is available.

Launch example:

```json
{
  "name": "User A",
  "data_dir": "user-a",
  "url": "https://target.example.com/login",
  "width": 1440,
  "height": 1000
}
```

Call `vexor_browser_launch` with that object.

- Omit `executable` to auto-detect.
- `data_dir` relative to the project is preferred. Use an absolute path only for an intentional external profile.
- Managed browsers are **always headless**. The window is rendered exclusively in the Vexor Browsers viewport; never ask for or expect a desktop Chrome window. The human interacts through the live viewport while the AI uses MCP/CLI simultaneously.
- The response contains `browser.id`, `proxy_port`, `data_dir`, tabs, and executable. Record the browser ID.

### 2. Inspect before acting

Call `vexor_browser_snapshot` with `{ "id": "b2" }`. Expect:

```json
{
  "url": "https://target.example.com/login",
  "title": "Login Screen",
  "text": "visible page text excerpt",
  "elements": [
    {
      "ref": "e1",
      "selector": "#userID",
      "tag": "input",
      "type": "email",
      "name": "userID",
      "text": "",
      "x": 640,
      "y": 338
    }
  ]
}
```

Use the returned `selector` when available. Fall back to `x`/`y` only when no stable selector exists. Coordinates are CSS viewport pixels. Do not guess selectors from memory after the page changes; take a fresh snapshot.

### 3. Interact in small verified steps

- Navigate: `vexor_browser_navigate` with `{ "id": "b2", "url": "https://target.example.com/account" }`.
- Click: `vexor_browser_click` with `{ "id": "b2", "selector": "#login" }` or `{ "id": "b2", "x": 640, "y": 338 }`.
- Type: `vexor_browser_type` with `{ "id": "b2", "selector": "#userID", "text": "alice@example.com", "clear": true, "submit": false }`.
- Submit buttons can be clicked separately or via `submit: true` on the input.
- Tabs: `vexor_browser_tabs` supports `new`, `activate`, and `close`; `url` applies to new tabs; `tab_id` is required for activate/close.
- Evaluate JavaScript only for a clear purpose, for example reading page state, invoking a known UI action, or checking `document.location.href`.
- Cookies: `vexor_browser_cookies` returns browser cookies; do not expose secrets in chat or reports.

After each navigation or asynchronous action:

1. Wait briefly using a small client-side delay or repeated controlled checks; do not busy-loop thousands of times.
2. Take a fresh snapshot and compare URL/title/text.
3. If DOM is ambiguous, take a screenshot and inspect the returned image.
4. Check HTTP History for the expected request.

### 4. Verify the browser is actually instrumented

Browser actions must generate traffic in the project. Query:

```text
vexor_flows_search
{ "query": "browser:b2", "limit": 5, "offset": 0, "scope_only": false }
```

If no browser-tagged flows exist:

- Confirm the browser is running in `vexor_browser_list`.
- Confirm its `proxy_port` and `data_dir`; it must be managed by Vexor.
- Confirm the proxy is running in `vexor_status`.
- Check `vexor_logs_list` for startup or TLS errors.
- Do not fall back to a non-Vexor browser; diagnose the managed browser.

### 5. Finish safely

- Close tabs only when they belong to your task.
- Stop a browser with `vexor_browser_stop` only when you launched it or the user agrees.
- Do not close the human's active login session.
- Annotate important flows with `vexor_flow_annotate` before creating findings.
- Keep browser/profile attribution in notes so evidence remains understandable.

## Inspecting HTTP History correctly

Never begin with an unrestricted dump. Use VQL and pagination.

Recommended sequence:

1. Set scope.
2. Run a narrow search.
3. Read the summary fields.
4. Fetch one or a few flows fully.
5. Inspect request/response bodies and headers.
6. Annotate confirmed evidence.
7. Link exact flow IDs to findings.

Example queries:

```text
browser:b2 status:2xx -ext:png -ext:jpg -ext:css -ext:js -ext:woff2 -ext:svg
host:api.target.example.com method:POST mime:json
source:logger path:/v1/account
resp:"access_token" or respheader:"set-cookie"
has:params (method:PUT or method:POST)
error:true
```

Tool calls:

```json
{ "query": "browser:b2 host:api.target.example.com status:2xx", "limit": 20, "offset": 0, "scope_only": true }
```

Then inspect the chosen result:

```json
{ "id": 2255 }
```

`vexor_flow_get` returns the flow metadata plus:

- `req_raw`: HTTP/1.1-style raw request;
- `resp_raw`: decoded response with headers;
- `req_body_decoded`;
- `resp_body_decoded`;
- `curl`: a ready-to-use cURL rendering.

Use `vexor_flow_ws_messages` for WebSocket frames. Use `vexor_sitemap` to inventory hosts and paths, but remember the sitemap is not proof of a vulnerability.

Do not treat traffic from other projects as evidence. Confirm `vexor_status.project` before creating a finding.

## Logger versus Repeater

Both send byte-exact HTTP/1.1 requests through Vexor's raw client. The difference is persistence and intent.

### Logger: default for probes

Use `vexor_http_send` for:

- one-off requests;
- verifying a browser observation;
- testing a header/cookie/body mutation;
- checking authorization with a captured token;
- quick reproducible evidence that does not need a persistent tab.

Payload:

```json
{
  "target": { "host": "api.target.example.com", "port": 443, "tls": true },
  "raw_request": "GET /v1/account/123 HTTP/1.1\r\nHost: api.target.example.com\r\nAuthorization: Bearer USER_B_TOKEN\r\nAccept: application/json\r\n\r\n",
  "options": { "timeout_ms": 30000, "normalize_line_endings": true, "update_content_length": true, "max_response_bytes": 67108864 }
}
```

The response includes `entry` and `resp_raw`; `entry.flow_id` is the evidence flow ID. Search it later with `source:logger`.

Logger records the exchange and never creates a Repeater tab. Do not create a Repeater tab just to make a request.

### Repeater: only for important reusable work

Create a tab only for requests that deserve persistent human/AI iteration:

- a baseline/mutated request pair at the core of an authorization or tenant-isolation hypothesis;
- a security-sensitive state transition;
- a verified exploit chain that needs byte-level modifications;
- an unusual endpoint requiring repeated header/body iteration.

Do not create tabs for static assets, ordinary navigation, routine probes, or broad fuzzing.

Create from a captured flow:

```json
{ "name": "Cross-user account read", "from_flow": 42 }
```

Or create a custom tab with `target`, `raw_request`, and optional `options`.

Send with the returned tab ID:

```json
{
  "tab_id": "TAB_ID",
  "target": { "host": "api.target.example.com", "port": 443, "tls": true },
  "raw_request": "GET /v1/account/123 HTTP/1.1\r\nHost: api.target.example.com\r\nAuthorization: Bearer USER_B_TOKEN\r\n\r\n",
  "options": { "timeout_ms": 30000, "normalize_line_endings": true, "update_content_length": true }
}
```

List saved tabs with `vexor_repeater_tabs`. Keep tab names meaningful; they are project artifacts.

### Raw request checklist

- Start with `METHOD /path?query HTTP/1.1\r\n`.
- Include `Host:`; use the authority with a port when it is not default.
- Use CRLF line endings in JSON as `\r\n`.
- Include required `Authorization`, `Cookie`, `Content-Type`, `Accept`, and CSRF headers from the captured flow.
- Include the body exactly; let `update_content_length` recalculate unless testing a malformed length.
- Choose line-ending behavior explicitly: `normalize_line_endings: true` for conventional CRLF requests; `false` to preserve LF-only or mixed bytes.
- Match `target.tls` and port to the URL scheme.
- Use `options.sni` when TLS SNI must differ from the target host.
- Raw Repeater defaults to HTTP/1.1; HTTP/2 is an explicit experimental mode controlled by `http2` (or `--http2`). Do not claim HTTP/2 support when the flag is off.

### Experimental HTTP/2 mode

HTTP/2 is **off by default** and must be enabled per send/tab with:

- GUI Repeater: **HTTP/2 (experimental)** checkbox;
- MCP/API `options.http2: true`;
- CLI `--http2`.

Over TLS it negotiates ALPN `h2`; over cleartext it uses HTTP/2 prior knowledge (h2c). The HTTP/1.1-shaped editor is converted into `:method`, `:scheme`, `:authority`, and `:path` pseudo-headers plus DATA. Connection-specific headers are dropped. With `update_content_length:false`, existing Content-Length values are preserved for H2.CL mutation cases; with it true, the body length is written once.

This is a protocol client, not a raw HPACK/frame editor. It cannot create malformed frame boundaries, custom HPACK tables, or arbitrary pseudo-headers. The Escaped/Hex views show the HTTP/1.1 source request, not the generated HTTP/2 frames. Use isolated authorized targets, low concurrency, and verify the response/error in the Repeater. See [references/http2.md](references/http2.md).

### Exact wire and request-smuggling mode

The GUI Repeater exposes **Raw**, **Escaped**, and **Hex** request views. Use Escaped to see `\r`, `\n`, `\0`, `\t`, and non-printable `\xNN` bytes; use Hex to inspect the full byte sequence. The History `Hex` tabs show full request/response bytes, and the `Req CL` / `Resp CL` columns surface Content-Length and Transfer-Encoding anomalies.

For ordinary requests, use **Safe auto**: normalize CRLF and recalculate Content-Length. For smuggling, parser-differential, or deliberately malformed requests, use **Exact wire** or MCP:

```json
"options": {
  "timeout_ms": 30000,
  "normalize_line_endings": false,
  "update_content_length": false,
  "max_response_bytes": 67108864
}
```

With both options false, the raw client writes precisely the supplied bytes. With only normalization false, existing line endings are preserved while Content-Length is updated. With only Content-Length false, headers are normalized but the length stays as written. Rows with duplicate CL or a present Transfer-Encoding are highlighted amber in History.

The CLI equivalents are `vexor http --exact` and `vexor repeater ... --exact`. Exact mode bypasses the safety normalization; use it only on authorized targets and keep the request rate controlled. A malformed request may not produce a citable flow if it cannot be parsed for history, so inspect `entry.flow_id` and `entry.error`.

Full details: [references/mcp-tools.md](references/mcp-tools.md).

## Findings: verified reports only

Findings are the project's submission-ready security records. They are not scanner alerts and not a place for speculative notes.

### Verification standard

Create a finding only after you have:

1. Identified a concrete security behavior.
2. Reproduced it.
3. Captured the exact request/response evidence as flow IDs.
4. Confirmed the impact and affected identity/object.
5. Removed noise, duplicates, and unrelated flows.

For IDOR/BOLA, confirm with separate profiles/tokens controlled by different users. A missing authorization check on your own object is not enough.

### Required content

The generated markdown has exactly:

```markdown
## Summary
...

## Steps to Reproduce
...

## Impact
...
```

Keep each section concise and complete. Do not add unrelated sections inside the report body.

- **Summary**: what is vulnerable, where, and why.
- **Steps to Reproduce**: numbered actions, exact endpoint/parameters/identity, observed result, evidence flow IDs.
- **Impact**: concrete attacker consequence, scope, and affected data/actions.

Metadata (`severity`, `title`, `host`, `path`, `flow_ids`) is separate.

### Create

```json
{
  "severity": "high",
  "title": "User B can read User A account records",
  "host": "api.target.example.com",
  "path": "/v1/account/123",
  "summary": "The account endpoint authorizes by session validity but does not verify object ownership.",
  "steps_to_reproduce": "1. Authenticate as User B.\n2. Send GET /v1/account/123 with User B's session, where 123 belongs to User A.\n3. Observe User A's private record in the 200 response. Evidence: flows 42 and 57.",
  "impact": "Any authenticated user can read other users' private account records by changing the account ID.",
  "flow_ids": [42, 57]
}
```

Call `vexor_findings_create`. Use one or more confirmed flow IDs; ideally include baseline and exploit requests. The response includes `finding` and `markdown`.

### Review, update, delete

- `vexor_findings_list` reads current project findings.
- `vexor_findings_update` requires `id` **and the complete set of finding fields**, including confirmed `flow_ids`. It replaces the report; fetch the existing finding first if you only want to change one field.
- `vexor_findings_delete` is destructive and requires explicit intent.

Never invent flow IDs. Never attach a flow you have not inspected. Never create a finding merely because a passive observation looks suspicious. If something is only a lead, annotate a flow with `vexor_flow_annotate` and continue verification.

## Intercept and Intruder caution

### Intercept

`vexor_intercept_toggle` can pause live requests/responses. A human may be waiting on a request. Before enabling interception:

- confirm the human is not mid-navigation on a critical flow;
- state which requests/responses you are pausing;
- resolve queued items promptly with `vexor_intercept_resolve` (`forward` or `drop`);
- inspect `vexor_intercept_list` before editing.

Use edits only when the task requires on-wire modification; preserve headers and body integrity.

### Intruder

Use `vexor_intruder_start` only for authorized, bounded parameter testing. Provide a clear target, template, `§marker§` payload sets, attack type, concurrency, and optional grep. Do not launch large jobs without resource limits. Poll with `vexor_intruder_status`; inspect relevant flows afterward.

## Project and browser profile model

Profile resolution, concurrent `data_dir` isolation, `runtime_dir`, proxy attribution, and launch-failure diagnostics are covered in depth in [references/browser-profiles.md](references/browser-profiles.md).

- The active project is authoritative for flows, findings, Repeater, scope, and profiles.
- A project name is a folder under `~/.vexor/projects/<name>/`.
- `data_dir` relative values resolve inside the active project's `browsers/` directory.
- Multiple browsers can use different profiles concurrently; this is how to test multiple roles.
- `vexor_browser_change_data_dir` relaunches a browser with a new profile and preserves its ID and dedicated proxy port. It may lose the current tab or login state.
- `vexor_project_switch` stops all browsers. Do not use it as a casual filter; use VQL for filtering within a project.
- Findings created in project A do not exist in project B.

## Quick CLI fallback

If MCP is unavailable but the Vexor API is live, the `vexor` CLI is a valid local client. It attaches through `~/.vexor/api.json`:

```bash
vexor status
vexor browser list
vexor browser detect
vexor browser snapshot b2
vexor browser screenshot b2 /tmp/page.png
vexor flows 'browser:b2 status:2xx' --limit 20 --json
vexor flow 2255 --json
vexor http https://api.example.com request.http
vexor repeater https://api.example.com request.http --save --name "Important request"
vexor findings
vexor logs
```

CLI is a fallback for diagnostics and simple calls, not a reason to abandon the Vexor browser. More: [references/cli-and-api.md](references/cli-and-api.md).

## Debugging: first checks

When something seems broken, run:

```text
vexor_status {}
vexor_projects_list {}
vexor_browser_list {}
vexor_browser_detect {}
vexor_logs_list {}
vexor_flows_search {"query":"browser:b2","limit":5,"offset":0,"scope_only":false}
```

Then read [references/troubleshooting.md](references/troubleshooting.md). Key distinctions:

- No browser traffic: check the managed browser's proxy port, proxy state, and browser ID.
- TLS handshake errors in logs: external clients may not trust the Vexor CA; managed Chrome is launched with certificate-ignore behavior. Do not confuse this with browser failure.
- No flows match: VQL, scope, browser ID, source, status, and pagination can all hide results.
- `flow_get` has no response: the flow may be pending, errored, a WebSocket, or a failed tunnel; inspect `flow.error` and WS frames.
- Browser launch fails: use `vexor_browser_detect`, check profiles, logs, and whether another Chrome process holds the data dir.
- MCP tool missing or 404: the running binary is older than the client/docs, or the MCP client has a stale catalog; restart the client and Vexor, then call `tools/list`.
- Project unexpectedly changed: `vexor_status`, then decide; do not create findings across projects.

## Workflow selection

Use the right playbook rather than improvising:

- First connection, browser reuse, login, tabs, screenshots: [references/workflows.md](references/workflows.md#browser-and-session-workflows)
- Authenticated API capture and Logger verification: [references/workflows.md](references/workflows.md#api-and-logger-workflows)
- IDOR/BOLA with two profiles and findings: [references/workflows.md](references/workflows.md#multi-role-idorbola-workflow)
- Repeater persistence: [references/workflows.md](references/workflows.md#repeater-workflow)
- WebSocket inspection: [references/workflows.md](references/workflows.md#websocket-workflow)
- Intercept/Intruder: [references/workflows.md](references/workflows.md#intercept-and-intruder-workflows)
- Finding quality gate: [references/workflows.md](references/workflows.md#finding-quality-gate)
- Exact MCP arguments and returns: [references/mcp-tools.md](references/mcp-tools.md)
- Experimental HTTP/2 and smuggling limits: [references/http2.md](references/http2.md)
- HTTP/1.1 smuggling and parser differentials: [references/smuggling.md](references/smuggling.md)
- VQL fields and operators: [references/vql.md](references/vql.md)
- Browser profiles, isolation, and attribution: [references/browser-profiles.md](references/browser-profiles.md)
- Extension manifests, hooks, Store, and debugging: [references/extensions.md](references/extensions.md)
- Install/release/crates.io operations: [references/release-and-installation.md](references/release-and-installation.md)
- Skill installation and updates: [references/skills-installation.md](references/skills-installation.md)
- Live diagnostics: [references/troubleshooting.md](references/troubleshooting.md)
- REST/CLI: [references/cli-and-api.md](references/cli-and-api.md)

## Completion checklist

Before finishing a Vexor task:

- [ ] Confirmed the active project with `vexor_status`.
- [ ] Used a Vexor-managed browser for browser work.
- [ ] Reused an appropriate existing browser/profile where possible.
- [ ] Set or respected authorized scope.
- [ ] Inspected a snapshot before interacting.
- [ ] Verified expected traffic appears in HTTP History with the correct `browser:<id>`.
- [ ] Used Logger for ad-hoc raw requests and Repeater only for important persistent work.
- [ ] Inspected exact flow content before citing it.
- [ ] Annotated confirmed evidence.
- [ ] Created findings only with verified behavior and valid evidence `flow_ids`.
- [ ] Left the human's browser/session usable and did not close their tabs without need.
- [ ] Reported any live-engine limitation or stale-tool mismatch instead of silently falling back to another browser.

Follow these rules and use the linked playbooks. The goal is not merely to call tools; it is to leave a human with reproducible, project-isolated evidence and an intact live session.
