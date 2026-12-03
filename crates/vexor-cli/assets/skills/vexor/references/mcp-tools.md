# Vexor MCP Tool Reference (53 tools)

This is the operational catalog for the Vexor MCP server. It documents the exact tool names, arguments, return shapes, preconditions, and gotchas for the 53 tools exposed by `tools/list`.

Source of truth in the repository:

- `crates/vexor-server/src/mcp.rs` — tool schemas and MCP→REST dispatch.
- `crates/vexor-server/src/lib.rs` — REST handlers, request/response types, auth.
- `crates/vexor-core/src/` — actual engine behavior.

If a live client shows a different catalog, call `tools/list`, compare it with this file, and report the mismatch. Do not invent tools or parameters.

## Contents

- [Connecting to the live engine](#connecting-to-the-live-engine)
- [Shared conventions](#shared-conventions)
  - [Target and raw HTTP requests](#target-and-raw-http-requests)
  - [Identifiers and flow sources](#identifiers-and-flow-sources)
  - [Pagination and history search](#pagination-and-history-search)
  - [JSON bodies and raw text](#json-bodies-and-raw-text)
  - [Projects, browsers, and shared state](#projects-browsers-and-shared-state)
- [Choosing the right tool](#choosing-the-right-tool)
- [System, projects, and diagnostics](#system-projects-and-diagnostics)
- [Managed browsers](#managed-browsers)
- [Traffic, history, scope, and rewrites](#traffic-history-scope-and-rewrites)
- [Logger](#logger)
- [Repeater](#repeater)
- [Intercept](#intercept)
- [Intruder](#intruder)
- [Findings](#findings)
- [Utility](#utility)
- [Extensions and active scanners](#extensions-and-active-scanners)
- [Browser REST endpoints without MCP tools](#browser-rest-endpoints-without-mcp-tools)
- [Removed and nonexistent features](#removed-and-nonexistent-features)
- [Related references](#related-references)

---

## Connecting to the live engine

The MCP server is a stdio JSON-RPC 2.0 server started by `vexor mcp` (or by an MCP client that runs that command). It reads `~/.vexor/api.json` and attaches to the already-running GUI/daemon, so MCP and the human share one engine, one active project, one set of browsers, and one history.

`$VEXOR_HOME/api.json` (default `~/.vexor/api.json`) contains:

```json
{
  "addr": "127.0.0.1:49152",
  "token": "<local bearer token>",
  "pid": 12345,
  "project": "current-project",
  "ca_cert": "/path/to/.vexor/mitmproxy/mitmproxy-ca-cert.pem"
}
```

Never print the token into chat, a finding, a report, a commit, or a log you will share.

Protocol methods:

| Method | Purpose |
|---|---|
| `initialize` | Handshake; returns protocol `2024-11-05`, server `vexor` |
| `ping` | Liveness |
| `tools/list` | Current tool schemas |
| `tools/call` | Invoke `{ "name": "...", "arguments": { ... } }` |

Call shape:

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "method": "tools/call",
  "params": {
    "name": "vexor_flows_search",
    "arguments": { "query": "browser:b1 status:2xx", "limit": 5, "offset": 0 }
  }
}
```

Successful results contain one or more MCP content items. Almost every tool returns a single `text` item containing pretty-printed JSON. `vexor_browser_screenshot` returns an `image` item with base64 PNG data instead. Engine/REST failures are returned as `isError: true` with text beginning `Error: ...`; MCP clients should surface that rather than pretending the call succeeded.

If `api.json` is absent or unreadable, `vexor mcp` starts an **embedded** engine and API server for the resolved project. It also does this when the file is readable but the API health check fails, and the new server rewrites `api.json`. That is a fallback, not the normal shared-session model, and it can leave two engines fighting over one home. Prefer starting/using `vexor gui` or `vexor serve`, verify `/health` through `vexor status` before starting/restarting an MCP client, and let MCP attach. A stale MCP client catalog or a restarted API token requires restarting that MCP server.

## Shared conventions

### Target and raw HTTP requests

Every raw-send tool uses the same `Target` object:

```json
{ "host": "api.example.test", "port": 443, "tls": true }
```

| Field | Required | Meaning |
|---|---|---|
| `host` | yes | Hostname/IP only, no scheme, no path. IPv6 literals should be bracketed. |
| `port` | yes | Destination port, e.g. `443`, `80`, `8443`. |
| `tls` | yes | `true` for TLS (HTTPS/WSS), `false` for cleartext HTTP. |

MCP does not parse a URL for you. `vexor_http_send`, `vexor_repeater_send`, `vexor_repeater_create`, and `vexor_intruder_start` need an explicit `Target`; derive it from the captured flow (`flow.request.scheme/host/port`) rather than guessing.

`raw_request` is a raw **HTTP/1.1** request string:

```text
GET /v1/account/123 HTTP/1.1\r\nHost: api.example.test\r\nAccept: application/json\r\nAuthorization: Bearer USER_B_TOKEN\r\n\r\n
```

Rules and behavior:

- Start with `METHOD /path?query HTTP/1.1`.
- Include a `Host` header. The raw client does not add one.
- Use CRLF (`\r\n`) in JSON for conventional requests. By default the sender normalizes header line endings to CRLF; disable `options.normalize_line_endings` to preserve typed LF/CRLF bytes.
- Put the body after the blank line. Binary bodies cannot be represented safely as JSON text; base64/encode them deliberately if the endpoint expects that.
- `options.update_content_length` defaults to `true`, which recomputes `Content-Length` from the body unless `Transfer-Encoding: chunked` is present. Set it to `false` when testing a deliberately wrong, duplicated, or missing length.
- **Exact wire mode:** set both `normalize_line_endings: false` and `update_content_length: false`. The raw client then writes the provided bytes verbatim (headers, malformed separators, duplicate lengths, body). This is the mode for request-smuggling and parser-differential tests. Setting only one false is also supported for controlled mutations.
- The reader supports `Content-Encoding` decoding for gzip/deflate/br/zstd in captured responses.
- Raw replay defaults to HTTP/1.1 over TCP/TLS. Set `options.http2:true` for the experimental HTTP/2 transport (ALPN h2 over TLS, prior knowledge on cleartext). It does not expose HPACK or malformed frame construction.
- HTTP/2 mode is off by default; it never negotiates h2 when `http2` is false.
- TLS certificate verification is disabled for the raw client (through Vexor's local tooling); this is not proof that a target's certificate is valid to normal clients.
- `options.sni` overrides TLS SNI; the default SNI is `target.host`.
- `options.timeout_ms` defaults to `30000`; `max_response_bytes` defaults to `67108864` (64 MiB).

`options` shape shared by Logger, Repeater, and Intruder:

| Field | Default | Meaning |
|---|---|---|
| `timeout_ms` | `30000` | Whole exchange timeout. |
| `http2` | `false` | Experimental HTTP/2 transport: ALPN h2 over TLS or h2c prior knowledge. Not default. |
| `normalize_line_endings` | `true` | Rebuild headers with CRLF (HTTP/1.1 only). `false` preserves typed line endings. |
| `update_content_length` | `true` | Recompute body length in the prepared request. `false` preserves a wrong, duplicated, or missing length (unless chunked, where CL is never synthesized). |
| `sni` | target host | Override TLS server name. |
| `max_response_bytes` | `67108864` | Truncate/limit response body reading. |

With `normalize_line_endings:false` and `update_content_length:false`, no byte reconstruction occurs. When normalization is false but CL update is true, CRLF/LF layout is preserved and only `Content-Length` lines are rewritten (or one inserted).

### Identifiers and flow sources

| Identifier | Shape | Where it comes from |
|---|---|---|
| Flow ID | integer, monotonically increasing per project | `vexor_flows_search` → `flows[].id`, `entry.flow_id` |
| Browser ID | string such as `b1`, `b2` | `vexor_browser_list` / `vexor_browser_launch` |
| Repeater tab ID | UUID string | `vexor_repeater_create` → `tab.id`, `vexor_repeater_tabs` |
| Intercept request ID (`rid`) | string | `vexor_intercept_list` → `items[].rid` |
| Intruder job ID | UUID string | `vexor_intruder_start` → `job.id` |
| WebSocket flow | ordinary flow ID with `is_websocket: true` | flows search |

Flow sources:

| `source` | Produced by |
|---|---|
| `proxy` | Ordinary proxied traffic, including managed-browser traffic |
| `logger` | `vexor_http_send` |
| `repeater` | `vexor_repeater_send` |
| `intruder` | Intruder jobs (when flow recording is enabled) |

Browser-originated proxy flows also carry `browser: "b1"` (or another ID). Raw Logger/Repeater/Intruder flows have no browser tag because they bypass the browser. A browser ID is not an authentication identity by itself; it identifies the browser/profile instance that generated traffic.

### Pagination and history search

`vexor_flows_search` is the only paginated MCP tool:

```json
{
  "query": "browser:b2 host:api.example.test status:2xx -ext:png -ext:css",
  "limit": 20,
  "offset": 0,
  "scope_only": true
}
```

| Field | Default | Notes |
|---|---|---|
| `query` | `""` | VQL filter. Empty matches everything. See [vql.md](vql.md). |
| `limit` | `50` MCP / `100` REST | REST clamps to `2000`; keep it small. |
| `offset` | `0` | Skips matches after filtering. |
| `scope_only` | `false` | Drops out-of-scope summaries before matching/paging. |

Results are newest-first. The response's `total` is the number of matches before `offset`/`limit`, not the number returned. Pagination is offset-based and can shift while new traffic arrives; for evidence, prefer stable filters and record exact IDs.

Do not start with an unrestricted dump. Use narrow VQL, small limits, and fetch full bodies only for chosen IDs.

### JSON bodies and raw text

- `HttpRequest`/`HttpResponse` `body` fields in flow JSON are **base64 strings**.
- `FlowSummary` exposes `req_content_length` and `resp_content_length` as the raw header value(s), joined with `" | "` when duplicated; `req_transfer_encoding`, `resp_transfer_encoding`, and `resp_content_encoding` are also available. `req_len` and `resp_len` are decoded body byte lengths, not header values. Amber CL cells in the GUI indicate duplicate lengths or a present Transfer-Encoding.
- `vexor_flow_get` adds decoded conveniences: `req_raw`, `resp_raw`, `req_body_decoded`, `resp_body_decoded`, `curl`.
- `req_raw` is rendered as HTTP/1.1 with CRLF, even for captured HTTP/2 traffic.
- `resp_raw` is decoded (content-encoding removed when possible) and includes headers.
- `curl` is a convenience shell command, not evidence by itself. It uses `-i -s -k` and omits `Content-Length`.
- `WsMessage.content` is base64.
- Logger/Repeater entries embed `response` in `HttpResponse` form, so its body is base64 too.
- Screenshot payloads are base64 PNG data, returned as MCP image content by the MCP tool and as `png_base64` by REST.

### Projects, browsers, and shared state

- One engine serves one active project at a time. `vexor_status.project` is authoritative.
- Project switch stops all browsers, forwards pending intercepts, cancels running Intruder jobs, and reloads settings, flows, Repeater tabs, findings, and profiles. It may restart the proxy if the bind/upstream changed.
- There is no human/AI control mode and no handoff tool. Both operate the same browser, queue, and history simultaneously.
- Browser profile names are project-local (`<project>/browsers/<name>`). A different profile does not provide process-level isolation from Vexor; it provides a different browser identity/session.
- Findings, flows, Repeater tabs, scope, and settings are project-local. A flow ID from another project is meaningless.

## Side-effect convention

Every tool entry below documents its arguments, important returns, preconditions, and gotchas. A **Side effects** paragraph is included where the call mutates project state or the live browser/proxy. If a tool entry has no Side effects paragraph, it is read-only with respect to Vexor state (it may still read live browser/page data or cause the browser to render/navigate where explicitly described).

## Choosing the right tool

| Need | Tool | Why |
|---|---|---|
| Quick raw probe or verification request | `vexor_http_send` | Records `source=logger`, no tab, returns flow ID |
| Important reusable request | `vexor_repeater_create` then `vexor_repeater_send` | Persistent tab and history |
| Find captured traffic | `vexor_flows_search` | VQL + pagination |
| Inspect one exchange | `vexor_flow_get` | Full request/response, decoded bodies, cURL |
| Inspect WebSocket frames | `vexor_flow_ws_messages` | Frames are separate from HTTP body |
| Mark evidence | `vexor_flow_annotate` | Tags/notes/highlight on the exact flow |
| Host/path inventory | `vexor_sitemap` | Hierarchical captured endpoints |
| Pause live traffic | `vexor_intercept_toggle` / `_list` / `_resolve` | Human and AI share the queue |
| Bounded parameter fuzzing | `vexor_intruder_start` / `_status` | Async jobs, results, optional flows |
| Browser action | `vexor_browser_snapshot` first, then click/type/eval | Use returned selectors/coordinates |
| Verified report | `vexor_findings_create` | Requires confirmed flow IDs |

### Logger vs Repeater in one line

**Logger is the default** for one-off raw requests and probes. **Repeater is only for security-relevant, reusable requests** that deserve a persistent tab. Neither creates the other's artifact.

## System, projects, and diagnostics

### `vexor_status`

Args: none (`{}`).

Returns the top-level engine snapshot:

| Field | Meaning |
|---|---|
| `home` | Vexor home directory |
| `project`, `project_dir` | Active project name and directory |
| `ca_cert` | mitmproxy CA certificate path |
| `proxy` | `{running, listen, pid?, error?, mitmdump?}` |
| `intercept_requests`, `intercept_responses` | Current interception switches |
| `intercept_pending` | Number of queued intercepted items |
| `browsers` | Active browser objects (same shape as `vexor_browser_list.browsers`) |
| `total_flows` | Total captured flows in the active project |

Preconditions: none. This is the first call for every task.

Side effects: none. The proxy may not be running; inspect `proxy.running` before blaming capture.

Gotchas:

- `total_flows` is project-local and includes Logger/Repeater/Intruder and browser traffic.
- `intercept_pending > 0` means live traffic (possibly the human's browser) is blocked until resolved.
- Do not print `ca_cert` paths with usernames into public reports if the path is sensitive.

### `vexor_projects_list`

Args: none.

Returns:

```json
{
  "active": "current-project",
  "home": "/path/.vexor",
  "projects_root": "/path/.vexor/projects",
  "projects": [
    { "name": "current-project", "dir": "...", "db_path": "...", "size_bytes": 12345, "active": true, "updated_ts": 1700000000 }
  ]
}
```

Preconditions: none.

Gotchas: project names are sanitized folder names; a listed project may be empty or otherwise stale. Do not switch projects merely to filter traffic (use VQL).

### `vexor_project_switch`

Args: `{ "name": "project-name" }` — `name` required.

Returns: `{ "project": ProjectInfo }` for the newly active project.

Preconditions: the name must sanitize to a valid project folder. It may create the project directory/database if it does not exist.

Side effects (significant):

- Stops **all** running managed browsers.
- Forwards all pending intercepted items.
- Cancels running Intruder jobs from the previous project.
- Loads the new project's database, settings, Repeater tabs, findings, flows, scope, and profiles.
- May restart the proxy if bind/upstream settings differ; restores the old bind on failure.
- Updates `api.json` `project` metadata.

Gotchas: never switch casually mid-session; browser IDs and login state do not carry over. Do not create findings in the new project based on old-project flows.

### `vexor_project_delete`

Args: `{ "name": "project-name" }` — `name` required.

Returns: `{ "ok": true }`.

Preconditions: the project must exist as a directory; deleting a nonexistent name is effectively a no-op. The **active** project cannot be deleted (`cannot delete the currently active project`).

Side effects: recursively deletes `~/.vexor/projects/<name>` including its database, findings, Repeater state, and browser profiles. Irreversible.

Gotchas: destructive. Require explicit human confirmation; never delete as cleanup without intent.

### `vexor_proxy_control`

Args: `{ "action": "start" | "stop" }` — `action` required.

Returns: `{ "proxy": {running, listen, pid?, error?, mitmdump?} }` for both actions.

Preconditions: `start` needs `mitmdump` available and a free bind address; `stop` is safe when already stopped.

Side effects: starts/stops the mitmproxy process that serves the main proxy port and all per-browser proxy ports. Stopping the proxy leaves browser processes running but their traffic can no longer be captured or forwarded through Vexor. Starting picks up current settings and browser ports.

Gotchas: do not restart the proxy while a human is mid-login unless necessary. A failed start returns an error or a status with `running:false` and `error`.

### `vexor_logs_list`

Args: none.

Returns: `{ "logs": [{ "ts": 1700000000.0, "level": "info", "source": "browser", "msg": "..." }] }`.

The engine keeps the most recent 500 log entries in memory per process. They are not a durable audit log and reset on restart.

Preconditions: none.

Use it for browser launch/CDP, proxy startup/TLS, project switching, and request-processing errors. Do not dump the whole log when a targeted status/browser query answers the question.

Gotchas: the buffer is in-memory and per engine process; it resets on restart and is not a durable audit trail. It has no query/filter argument, so search the returned lines client-side.

## Managed browsers

All browser tools require an existing browser ID except `vexor_browser_list`, `vexor_browser_detect`, and `vexor_browser_launch`. Most act on the **active tab**.

### `vexor_browser_list`

Args: none.

Returns:

```json
{
  "browsers": [
    {
      "id": "b1",
      "name": "User A",
      "executable": "/path/to/Chromium",
      "data_dir": "/path/.vexor/projects/p/browsers/user-a",
      "proxy_port": 52143,
      "cdp_port": 52144,
      "headless": true,
      "width": 1280,
      "height": 800,
      "running": true,
      "active_tab": "TARGET_ID",
      "tabs": [{ "id": "TARGET_ID", "title": "Login", "url": "https://...", "active": true }]
    }
  ],
  "profiles": ["user-a", "user-b", "b1"]
}
```

`profiles` lists directory names under the active project's `browsers/` folder, including browser IDs used without an explicit profile.

Preconditions: none.

Gotchas: `browsers` are live processes; `profiles` are directories and may include stale or not-currently-running profiles. Use this before launching to avoid duplicate browsers/identities.

### `vexor_browser_detect`

Args: none.

Returns: `{ "detected": [{ "name": "Google Chrome", "path": "..." }], "profiles": ["..."] }`.

Detection considers `VEXOR_BROWSER` first, then platform-specific Chromium-family install locations (Chrome, Chromium, Brave, Edge, and additional variants), deduplicating paths.

Preconditions: none; does not launch anything.

Gotchas: `vexor_browser_launch` without `executable` auto-detects and uses the first detected browser, so detection order matters. If none is found, launching fails. Do not point `executable` at a non-Chromium browser.

### `vexor_browser_launch`

Args (all optional):

| Field | Type | Default |
|---|---|---|
| `name` | string | `Browser <id>` |
| `executable` | string | auto-detect (or Settings `browser_executable`) |
| `data_dir` | string | `<project>/browsers/<id>` |
| `url` | string | starts at `about:blank`, then navigates to `url` if provided |
| `width` | integer | Settings `browser_width` (default `1280`), min `320` |
| `height` | integer | Settings `browser_height` (default `800`), min `240` |

Managed browsers are always headless; there is no visible-desktop mode. Any legacy `headless` field is ignored and `BrowserInfo.headless` is always `true`. The human sees and interacts with the page only through the Vexor Browsers viewport.

Returns: `{ "browser": BrowserInfo }` with the allocated `id` (`b1`, `b2`, ...), `proxy_port`, `cdp_port`, `data_dir`, `runtime_dir`, `isolated`, executable, tabs.

Preconditions: a compatible executable exists (explicit or detected); the dedicated proxy port can be reserved; Vexor's proxy can be configured for the new port. Browser launch involves starting mitmproxy-side routing, so proxy/config errors can fail the call.

Side effects: allocates a new browser ID and dedicated proxy port, creates the profile directory if needed, starts the browser process, and registers it with the engine.

Gotchas:

- There is **no reuse mode** in `launch`: every successful call creates a new browser ID. Reuse by ID after `vexor_browser_list`; do not launch duplicates.
- A `data_dir` already active in another browser is accepted. The new browser gets a temporary snapshot of that profile (`runtime_dir`, `isolated:true`) because Chromium cannot share one user-data-dir across processes. Changes in the isolated copy are discarded when it stops.
- `data_dir` rules:
  - omitted → `<project>/browsers/<new-id>` (e.g. `b3`);
  - a single relative name (`user-a`) → `<project>/browsers/user-a`;
  - an absolute path **or any path containing `/` or `\`** → used directly as a filesystem path. A relative multi-segment path is **not** rebased under the project.
- Omit `executable` unless a specific detected binary is required. A supplied path that does not exist is not a hard error: `find_browser` falls back to `which`/the first detected browser, so check the returned `browser.executable`.
- Browsers are always headless and are displayed only inside Vexor; do not look for a desktop Chrome window.
- Never launch a second browser for the same identity to "check something"; it creates a different session and may confuse evidence.

### `vexor_browser_stop`

Args: `{ "id": "b1" }` — `id` required.

Returns: `{ "ok": true }`.

Preconditions: browser ID exists; otherwise `browser b1 not found`.

Side effects: removes the browser from the active list and port map, kills the process, and frees its proxy port. The profile directory and its cookies/session remain on disk unless deleted externally.

Gotchas: do not stop a browser the human is using without coordination. Stopping does not delete evidence, tabs, or history.

### `vexor_browser_change_data_dir`

Args: `{ "id": "b1", "data_dir": "user-b" }` — both required.

Returns: `{ "browser": BrowserInfo }` for the same browser ID.

Behavior: stops the browser and relaunches it with the new `--user-data-dir`, preserving ID, name, executable, dedicated proxy port, always-headless mode, dimensions, and the previous active-tab URL. The profile is resolved with the same rules as launch (single relative name under project; absolute/multi-segment used directly).

Preconditions: browser ID exists and the new profile directory is creatable; executable still available.

Side effects: current page/process is destroyed; cookies, local storage, and login state belong to the selected profile and may be absent.

Gotchas: this is the supported way to switch roles while keeping browser attribution/port stable. Do not use it to merge two identities into one profile. It may reopen the same URL but does not restore form state.

### `vexor_browser_navigate`

Args: `{ "id": "b1", "url": "https://example.test/account" }` — both required.

Returns: the CDP `Page.navigate` result value (typically `frameId`, `loaderId`, and possibly `errorText`); it is not a Vexor-specific status object.

Preconditions: browser has an attached active tab.

Side effects: navigates the active tab. Does not wait for load, JavaScript, or redirects to finish.

Gotchas: immediately snapshot/poll for the expected URL/title. A returned navigation result does not prove the page loaded. For a new tab, use `vexor_browser_tabs` with `action:"new"` and `url`.

### `vexor_browser_snapshot`

Args: `{ "id": "b1" }` — `id` required.

Returns:

```json
{
  "url": "https://example.test/login",
  "title": "Login",
  "text": "visible page text excerpt",
  "elements": [
    {
      "ref": "e1",
      "selector": "#user",
      "tag": "input",
      "text": "",
      "type": "email",
      "name": "user",
      "x": 640,
      "y": 338,
      "href": "https://example.test/help"
    }
  ]
}
```

`text` is the first 4000 characters of visible `document.body.innerText`. `elements` contains up to 150 visible interactive nodes (`a`, `button`, `input`, `textarea`, `select`, `[role=button]`, `[onclick]`), with `ref` like `e1`, generated CSS selector, tag, optional `type`, `name`, `placeholder`, `href`, `role`, trimmed text/value/aria-label (max 120 chars), and center coordinates in CSS viewport pixels. `href` is present for links; optional fields may be absent.

Preconditions: browser exists and has an attached tab. Snapshot only inspects the active tab and does not scroll.

Gotchas:

- Prefer `selector`; use `x`/`y` only when no stable selector exists.
- Selectors are derived from DOM structure and can be brittle; re-snapshot after DOM changes/navigation.
- Coordinates are viewport-relative, not page-relative. An element can appear in `elements` with coordinates outside the currently visible viewport; a selector-based click scrolls it into view, coordinate clicks do not.
- Snapshot is not a security proof; it only reflects the current rendered DOM.

### `vexor_browser_screenshot`

Args: `{ "id": "b1" }` — `id` required.

Returns: an MCP `image` content item with `mimeType: "image/png"` and base64 data. REST returns `{ "png_base64": "..." }`.

Preconditions: browser active tab exists.

Side effects: captures the current viewport/tab; no navigation.

Gotchas: images are large; use them for visual disambiguation, not routine evidence dumps. The CLI saves to a file; MCP does not accept a filename.

### `vexor_browser_click`

Args: `{ "id": "b1", "selector": "#login" }` or `{ "id": "b1", "x": 640, "y": 338 }` — `id` required; supply a `selector`, or **both** `x` and `y`. A lone coordinate is not enough.

Returns: `{ "clicked": { "x": 640, "y": 338 } }`.

Behavior: if both coordinates and a selector are provided, coordinates win. A selector is scrolled into view and its center computed. A left mouse move/press/release sequence is dispatched.

Preconditions: browser/tab exists; selector resolves to an element if used.

Side effects: real click in the shared browser. It may submit forms, navigate, open tabs, or mutate server state.

Gotchas: no implicit wait; snapshot after clicking. Selector not found is an error. Do not click destructive controls unless the task requires it and the human is informed.

### `vexor_browser_type`

Args:

| Field | Required | Default | Meaning |
|---|---|---|---|
| `id` | yes | — | Browser ID |
| `text` | yes | — | Text to insert |
| `selector` | no | focused element | Focus target; selector not found is an error |
| `clear` | no | `false` | With `selector`, set the element's `value` to empty before typing; ignored when typing into focus |
| `submit` | no | `false` | Press Enter after typing |

Returns: `{ "ok": true }`.

Preconditions: browser/tab exists; selector must resolve if provided.

Side effects: inserts text into the page and may submit/navigate when `submit: true`.

Gotchas: if `selector` is omitted, text goes to whatever is focused; verify focus first. Clearing via JavaScript assignment may not fire framework change events. `submit: true` sends Enter, not a click on a specific submit button. Snapshot and check the result; do not assume a React/Vue-controlled field committed.

### `vexor_browser_eval`

Args: `{ "id": "b1", "expression": "document.title" }` — both required.

Returns: `{ "result": <JSON value or null> }` from `Runtime.evaluate` with `returnByValue:true` and `awaitPromise:true`.

Preconditions: browser/tab exists; expression must be valid JavaScript.

Side effects: arbitrary JavaScript in the live page, with the page's privileges and session. It can navigate, fetch, mutate DOM, or read secrets.

Gotchas: JavaScript exceptions become tool errors. Values that cannot serialize by value may yield `null`/lossy data. Use eval purposefully (read state, invoke a known action); do not script state changes merely to make a verification look successful. Cookies/tokens read here must not be printed into reports.

### `vexor_browser_cookies`

Args: `{ "id": "b1" }` — `id` required.

Returns: `{ "cookies": [ ... ] }` — all cookies from the browser context via CDP `Network.getAllCookies`, not just the current URL. Cookie objects include names such as `name`, `value`, `domain`, `path`, `expires`, `httpOnly`, `secure`, `sameSite`.

Preconditions: browser/tab exists.

Gotchas: this is sensitive session material. Never paste values into findings, chats, logs, or commits. Use it to reason about session scope/attributes; redact values when reporting.

### `vexor_browser_tabs`

Args:

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Browser ID |
| `action` | yes | `new`, `activate`, or `close` |
| `url` | only meaningful for `new` | Target URL; defaults to `about:blank` |
| `tab_id` | required for `activate` and `close` | Tab target ID from `BrowserInfo.tabs[].id` |

Returns: `{ "browser": BrowserInfo }` reflecting the updated tab set.

Preconditions: browser exists; `new` can create another tab; `activate`/`close` need an existing `tab_id`.

Side effects: creates/activates/closes a real tab. Closing the last tab may leave the browser with no active page; subsequent active-tab tools can error.

Gotchas: never close a human's tab without need. `tab_id` is a CDP target ID, not the `ref` from a snapshot or a tab index. Re-list after changes.

## Traffic, history, scope, and rewrites

### `vexor_flows_search`

Args: `query`, `limit`, `offset`, `scope_only`; all optional. See [Pagination and history search](#pagination-and-history-search).

Returns: `{ "total": <matched count>, "flows": [FlowSummary] }`.

Important `FlowSummary` fields: `id`, `ts`, `source`, `browser?`, `method`, `scheme`, `host`, `port`, `path`, `url`, `http_version`, `status?`, `req_len`, `resp_len?`, `mime?`, `mime_kind`, `ext?`, `title?`, `duration_ms?`, `error?`, `edited`, `is_websocket`, `params`, `tags[]`, `has_notes`, `highlight?`, `in_scope`.

Preconditions: active project; VQL must parse.

Gotchas: a syntax error is returned as an error, not an empty list. Searching request/response text (`req:`, `resp:`, `body:`) can be slower than summary fields. `scope_only` filters before VQL matching, so it changes both results and totals.

Example:

```json
{ "query": "source:logger path:/v1/account status:2xx", "limit": 10, "offset": 0, "scope_only": true }
```

### `vexor_flow_get`

Args: `{ "id": 42 }` — `id` required.

Returns:

```json
{
  "flow": {
    "id": 42,
    "uid": "...",
    "ts": 1700000000.0,
    "source": "proxy",
    "browser": "b2",
    "request": { "scheme": "https", "host": "...", "port": 443, "method": "GET", "path": "/...", "http_version": "HTTP/2.0", "headers": [["host", "..."]], "body": "" },
    "response": { "status": 200, "reason": "OK", "http_version": "HTTP/2.0", "headers": [["content-type", "application/json"]], "body": "<base64>" },
    "error": null,
    "duration_ms": 123.4,
    "edited": false,
    "is_websocket": false,
    "tags": [],
    "notes": "",
    "highlight": null,
    "client": "..."
  },
  "req_raw": "GET /... HTTP/1.1\r\n...",
  "resp_raw": "HTTP/2.0 200 OK\r\n...",
  "req_body_decoded": "...",
  "resp_body_decoded": "...",
  "curl": "curl -i -s -k -X 'GET' ..."
}
```

Preconditions: flow ID exists in the active project; otherwise not found.

Gotchas: `response` is `null` for pending, errored, or failed-tunnel flows; inspect `flow.error`. `req_raw`/`resp_raw` are text-converted with lossy UTF-8 for binary bodies. `curl` is generated from the decoded body and may not reproduce binary multipart or HTTP/2-specific behavior.

### `vexor_flow_ws_messages`

Args: `{ "id": 42 }` — `id` required.

Returns: `{ "messages": [{ "id": 1, "flow_id": 42, "ts": 1700000000.0, "from_client": true, "is_text": true, "content": "<base64>" }] }`.

The engine returns at most the 500 most recent frames for that flow, ordered chronologically within that recent window (oldest to newest). Older frames outside the window are unavailable through this tool.

Preconditions: flow ID exists; if it is not a WebSocket flow, expect an empty list.

Gotchas: `content` is base64 even for text frames; decode deliberately. HTTP `resp_raw` does not contain the WebSocket conversation. Frame content can contain secrets; redact.

### `vexor_flow_annotate`

Args:

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Flow ID |
| `tags` | no | Full replacement tag array |
| `notes` | no | Full replacement note string |
| `highlight` | no | Highlight color/name string |

Returns: `{ "flow": FlowSummary }` for the updated flow.

Preconditions: flow ID exists.

Side effects: writes metadata to the flow. **Replacement semantics:** omitted `tags` becomes `[]`, omitted `notes` becomes `""`, and omitted `highlight` becomes `null`. This is not a merge/patch.

Gotchas: to add one tag, first fetch the flow (or search result) and send the complete intended tag list; otherwise you erase existing tags/notes. Annotate confirmed evidence, not every interesting flow.

### `vexor_sitemap`

Args: `{ "scope_only": false }` — optional; default `false`.

Returns: `{ "roots": [SiteMapNode] }` where each node has:

| Field | Meaning |
|---|---|
| `name` | Host label such as `https://api.example.test` |
| `path` | Path segment represented by the node |
| `methods` | Observed methods (serialized as an array) |
| `statuses` | Observed statuses (serialized as an array) |
| `flow_ids` | Flow IDs contributing to the node |
| `count` | Observation count |
| `in_scope` | Whether the node's flow was in scope |
| `children` | Object mapping child segment → SiteMapNode |

Preconditions: captured flows exist.

Gotchas: the tree is built from in-memory summaries and is not proof of reachability or vulnerability. `children` is a JSON object, not an array. Host roots and path segments are deduplicated; use flow IDs to inspect actual exchanges.

### `vexor_scope_set`

Args: `{ "include": ["*.example.test"], "exclude": ["cdn.example.test"] }` — **both arrays required**.

Returns: the accepted `Scope` object `{include, exclude}`.

Behavior: replaces the entire scope in the active project's settings and immediately pushes config to the proxy. Scope patterns:

- `example.test` — host glob (no wildcard unless supplied)
- `*.example.test` — subdomains and the bare domain
- `example.test:8443/v1` — host/port/path prefix
- `re:<regex>` — case-insensitive regex against the full URL

`include: []` means everything is included; `exclude` always wins. Scope affects `in_scope` flags, `scope_only` searches, sitemap filtering, and any settings that depend on scope (for example intercept-only-in-scope); it does not delete or hide already-stored flows.

Preconditions: none, but set scope for authorized targets before collecting evidence.

Side effects: persists the new scope in project settings, recomputes `in_scope` on existing summaries, and pushes proxy config immediately.

Gotchas: `vexor_scope_set` is a full replace; to add one pattern, fetch current scope (CLI `vexor scope show` / `GET /api/v1/settings`) and send both arrays. Empty include is broad, not "deny all". A malformed regex is silently non-matching at scope evaluation; verify patterns.

### `vexor_match_replace_set`

Args: `{ "rules": [ ... ] }` — `rules` required array, may be empty to clear.

Each rule object:

| Field | Type | Meaning |
|---|---|---|
| `enabled` | boolean | Only enabled rules are pushed to mitmproxy |
| `target` | string | `req_header`, `req_body`, `req_first_line`, `resp_header`, or `resp_body` |
| `pattern` | string | Literal text or regex |
| `replace` | string | Replacement text |
| `regex` | boolean | `true` treats `pattern` as a Python regex; `false` escapes it as a literal |
| `comment` | string | Optional human note; not sent to the proxy |

The settings model requires `enabled`, `target`, `pattern`, `replace`, and `regex`; `comment` is optional. `enabled:false` rules are stored but not pushed.

Returns: the accepted rule array.

Behavior: replaces the whole rule list and pushes config to mitmproxy. Rules run on proxied requests/responses before interception, so an intercepted item may already contain rewrites. `req_header`/`resp_header` operate line-by-line; an empty pattern with a replacement appends a header line. `req_first_line` can rewrite method/path. `*_body` only edits decodable text bodies.

Preconditions: proxy running for rules to take effect.

Side effects: persists the complete rule list in project settings and pushes it to the live proxy, immediately rewriting matching proxied traffic.

Gotchas: this is wire-level modification of live traffic, including the human's browser. **It does not affect Logger or Repeater raw sends**, which bypass mitmproxy. Rules are global to the active project and persist. A bad regex is skipped rather than erroring the whole set. Clear with `{"rules":[]}` when done.

## Logger

### `vexor_http_send`

Args:

| Field | Required | Meaning |
|---|---|---|
| `target` | yes | `Target` object |
| `raw_request` | yes | Raw HTTP/1.1 request |
| `options` | no | Send options |

Returns: `{ "entry": RepeaterEntry, "resp_raw": "<decoded response text or null>" }`.

`entry` fields: `id`, `ts`, `flow_id?`, `target`, `request_raw`, `protocol` (`http1` or `http2`), `response?` (HttpResponse with base64 body), `elapsed_ms?`, `ttfb_ms?`, `error?`.

Preconditions: target reachable; raw request parseable. This path does **not** go through the proxy, so it ignores scope, match/replace, and browser proxy settings (but still subject to authorization).

Side effects: connects directly to the target, records the exchange in the active project as `source=logger`, and returns the new flow ID. **No Repeater tab is created.**

Gotchas:

- Transport failures do not make the MCP call fail: they return an entry with `error` and `resp_raw: null`. Always inspect `entry.error`, `entry.flow_id`, and `resp_raw`.
- If the raw request cannot be parsed into a request for history, the bytes may still be sent but `entry.flow_id` can be `null`; there is no evidence flow to cite.
- `entry.flow_id` is the evidence handle; search with `source:logger`.
- Raw HTTP/1.1 by default; set `options.http2:true` for the experimental HTTP/2 transport.
- HTTP/2 uses ALPN h2 (TLS) or h2c prior knowledge (cleartext); `normalize_line_endings` is irrelevant there, while `update_content_length` still controls Content-Length mutation.
- HTTP/2 is a high-level client, not a raw frame/HPACK editor.
- `normalize_line_endings` defaults to true, so headers are rebuilt with CRLF. Set false to preserve typed LF/CRLF bytes.
- `update_content_length` defaults to true, so the wire request is normalized. Set false to test a stale, duplicate, or missing length.
- With both false, bytes are sent exactly as supplied. This is the smuggling/parser-differential mode; use it only against authorized targets and capture the resulting `entry.flow_id` when parsing permits.
- Supply `Host` and all required auth/CSRF headers from the captured request. Do not paste real secrets into chat.

Example:

```json
{
  "target": { "host": "api.example.test", "port": 443, "tls": true },
  "raw_request": "GET /v1/me HTTP/1.1\r\nHost: api.example.test\r\nAccept: application/json\r\nAuthorization: Bearer USER_B_TOKEN\r\n\r\n",
  "options": { "timeout_ms": 30000, "normalize_line_endings": true, "update_content_length": true }
}
```

## Repeater

### `vexor_repeater_create`

Args (all optional):

| Field | Meaning |
|---|---|
| `name` | Tab name |
| `from_flow` | Flow ID to seed target/request from |
| `target` | `Target` for a custom request |
| `raw_request` | Raw request for a custom request |
| `options` | Send options stored on the tab |

Returns: `{ "tab": RepeaterTab }` where the tab has `id`, `name`, `target`, `request_raw`, `options`, and `history` (usually empty).

Behavior:

- `from_flow` present → create from the captured request; `target`/`raw_request` are ignored. An optional `name` renames it.
- Otherwise, both `target` and `raw_request` present → create a custom named tab (default name `Tab <host>`).
- Neither pair → create a blank persistent tab (`Tab N`), which is rarely appropriate.

Preconditions: `from_flow` must exist; custom sends need a valid target.

Side effects: persists a tab in the active project's Repeater state. This is visible to the human immediately.

Gotchas: create tabs only for important reusable/security-relevant requests, not routine probes or static assets. `from_flow` takes the flow's raw request as rendered (HTTP/1.1 normalization). Do not use this as a substitute for Logger.

Example:

```json
{ "name": "Cross-user account read", "from_flow": 42 }
```

### `vexor_repeater_send`

Args:

| Field | Required | Meaning |
|---|---|---|
| `tab_id` | no | Existing tab to update/append history to |
| `target` | yes | Destination target |
| `raw_request` | yes | Raw request to send |
| `options` | no | Send options |

Returns: `{ "entry": RepeaterEntry, "resp_raw": "<decoded response or null>" }`.

Behavior: sends the raw request directly (not through mitmproxy), records a `source=repeater` flow in history, and returns the entry. If `tab_id` matches an existing tab, the tab's `target`, `request_raw`, and `options` are updated and the entry is appended to its history (history is capped at the most recent 50 entries).

Preconditions: target reachable; `tab_id` need not exist, but an unknown ID silently skips tab update/history while still recording the flow.

Side effects: creates a flow and potentially mutates persistent Repeater state.

Gotchas:

- A missing `tab_id` still sends and records `source=repeater`, but leaves no tab artifact. If you intended persistent work, create/use a tab.
- Tab update is a full replacement of target/request/options; the tab no longer remembers its old seed request.
- Transport errors are represented in `entry.error`; check `entry.flow_id`.
- Match & Replace does not apply to this direct send.

### `vexor_repeater_tabs`

Args: none.

Returns: `{ "tabs": [RepeaterTab] }` including each tab's full `history` of entries. Entries contain request/response bodies in base64 and can be large.

Preconditions: none.

Gotchas: no pagination/limit. On a busy project, inspect tab IDs/names via a narrow client-side view rather than dumping everything. Repeater state is project-local and persists across restarts.

## Intercept

### `vexor_intercept_list`

Args: none.

Returns:

```json
{
  "items": [
    {
      "rid": "uuid",
      "uid": "flow-uuid",
      "phase": "request",
      "browser": "b1",
      "ts": 1700000000.0,
      "request": { "scheme": "https", "host": "...", "port": 443, "method": "GET", "path": "/...", "http_version": "HTTP/1.1", "headers": [["host", "..."]], "body": "" },
      "response": null
    }
  ]
}
```

`phase` is `request` or `response`; `response` is present for response-phase items. Bodies are base64.

Preconditions: interception may be disabled and the queue empty. Interception only queues traffic that passes the configured intercept filters/settings.

Gotchas: every queued item is live traffic waiting on a human/AI decision; resolve promptly. Snapshot/inspect before editing. `rid` is ephemeral and changes per item.

### `vexor_intercept_toggle`

Args: `{ "requests": true, "responses": false }` — both optional; omitted switches stay unchanged.

Returns: `{ "intercept_requests": true, "intercept_responses": false }`.

Preconditions: none.

Side effects: immediately changes live proxy interception. Existing queued items are **not** resolved or dropped by toggling off.

Gotchas: enabling request interception can freeze the human's browsing. State the intent and keep the window short. Use `vexor_intercept_list` then resolve; turning interception off does not flush the queue.

### `vexor_intercept_resolve`

Args:

| Field | Required | Meaning |
|---|---|---|
| `rid` | yes | Queued item ID |
| `action` | yes | `forward` or `drop` |
| `request` | no | Full edited request object |
| `response` | no | Full edited response object |

Returns: `{ "resolved": true|false }`; `false` means the rid was not pending (already resolved, timed out, or wrong project).

Edit object shapes (deserialized by REST):

Request:

```json
{
  "scheme": "https",
  "host": "api.example.test",
  "port": 443,
  "method": "POST",
  "path": "/v1/account",
  "http_version": "HTTP/1.1",
  "headers": [["host", "api.example.test"], ["content-type", "application/json"]],
  "body": "<base64>"
}
```

Response:

```json
{
  "status": 200,
  "reason": "OK",
  "http_version": "HTTP/1.1",
  "headers": [["content-type", "application/json"]],
  "body": "<base64>"
}
```

`body` is optional (defaults empty) on both. Headers are an array of `[name, value]` pairs, not an object.

Behavior: `forward` releases the item into the proxy path; `drop` kills it. If an edit object is supplied, the proxy applies the provided fields.

Preconditions: item still pending; `forward`/`drop` valid enum.

Side effects: releases or terminates live traffic; edited traffic is marked edited in capture.

Gotchas: these are full objects for REST deserialization — supply all required fields, not a partial patch. Supply `request` only for a request-phase item and `response` only for a response-phase item; edits are ignored when the action is `drop`. Do not drop a human's in-flight request casually. If you edit, preserve header integrity and recompute lengths in the body you provide. A queued item can time out while you are reasoning; handle `resolved:false` without retrying blindly.

## Intruder

### `vexor_intruder_start`

Args:

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | Job name |
| `target` | yes | `Target` object (schema shows generic object) |
| `template` | yes | Raw HTTP/1.1 request containing `§...§` markers |
| `attack_type` | yes | `sniper`, `battering_ram`, `pitchfork`, `cluster_bomb` |
| `payload_sets` | yes | Array of arrays of payload strings |
| `concurrency` | no | Default `8`; engine clamps `1..64` |
| `grep` | no | Literal substring to flag in decoded response body |

Additional fields accepted by REST (not advertised in the MCP schema): `delay_ms`, `options` (SendOptions), and `record_flows` (default true). The MCP dispatch passes the arguments object through, but prefer the documented fields.

Template syntax: each pair of `§...§` markers is one payload position; the marker content is the default value.

Attack semantics (from the engine):

- `sniper`: uses payload set 1; for each position and each payload, replaces only that position, leaving other defaults.
- `battering_ram`: uses payload set 1; the same payload is placed in every position.
- `pitchfork`: needs at least one set per position; walks sets in parallel to the shortest length.
- `cluster_bomb`: needs one set per position; Cartesian product with a 25,000-request safety cap.

Returns: `{ "job": JobStatus }` immediately. JobStatus fields: `id`, `name`, `attack_type`, `running`, `cancelled`, `done`, `total`, `started_at`, `finished_at?`, `error?`.

Preconditions: template parses and has at least one `§...§`; required payload sets are non-empty; target reachable; authorization/bounds confirmed.

Side effects: asynchronously sends many requests (bounded by concurrency), records flows as `source=intruder` when `record_flows` is true, and persists job status/results (most recent 30 jobs on reload). Jobs can be cancelled only via REST/UI (`POST /api/v1/intruder/jobs/{id}/cancel`), not an MCP tool.

Gotchas: this is real traffic and can be destructive/expensive. Do not launch large jobs without explicit authorization and rate limits. Empty payload strings are filtered out. `grep` is a case-sensitive literal substring, not regex. Results are appended as workers finish, then sorted by index at completion; poll status.

Example:

```json
{
  "name": "IDOR sweep",
  "target": { "host": "api.example.test", "port": 443, "tls": true },
  "template": "GET /v1/account/§1§ HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer USER_B_TOKEN\r\n\r\n",
  "attack_type": "sniper",
  "payload_sets": [["100", "101", "102"]],
  "concurrency": 4,
  "grep": "private"
}
```

### `vexor_intruder_status`

Args: `{ "id": "job-uuid" }` — `id` optional.

Returns:

- Without `id`: `{ "jobs": [JobStatus] }`, newest first.
- With `id`: `{ "status": JobStatus, "results": [IntruderResult] }`.

IntruderResult fields: `index`, `payloads[]`, `status?`, `length?`, `words?`, `lines?`, `elapsed_ms?`, `ttfb_ms?`, `grep_match`, `error?`, `flow_id?`.

Preconditions: unknown job ID returns not found.

Gotchas: results appear incrementally; `done`/`total` and `running` indicate progress. Only recent jobs are persisted across reload; in-memory jobs may include more. Inspect `flow_id` to tie a hit to captured evidence, and verify manually before reporting.

## Findings

### `vexor_findings_list`

Args: none.

Returns: `{ "findings": [Finding] }`. Finding fields: `id`, `ts`, `severity`, `title`, `host`, `path`, `summary`, `steps_to_reproduce`, `impact`, `flow_ids[]`.

Preconditions: active project.

Gotchas: no pagination. Findings are project-local, AI/operator-authored reports, not scanner output. Read before creating to avoid duplicates.

### `vexor_findings_create`

Args:

| Field | Required | Meaning |
|---|---|---|
| `severity` | yes | `info`, `low`, `medium`, `high`, `critical` |
| `title` | yes | Short finding title |
| `host` | no | Affected host; defaults empty |
| `path` | no | Affected path; defaults empty |
| `summary` | yes | `## Summary` content |
| `steps_to_reproduce` | yes | `## Steps to Reproduce` content |
| `impact` | yes | `## Impact` content |
| `flow_ids` | yes | Non-empty array of confirmed flow IDs |

Returns: `{ "finding": Finding, "markdown": "## Summary\n..." }`.

Preconditions: verification complete; exact evidence inspected; active project is the intended one.

Side effects: inserts a project finding and emits a findings-changed event. The markdown contains exactly Summary, Steps to Reproduce, and Impact.

Gotchas:

- The engine does **not** verify that `flow_ids` exist or belong to this project. You must.
- `host`/`path` are metadata; the body sections must still identify the endpoint/identity.
- Do not include real secrets, customer data, or unrelated observations. Findings are not leads.
- Severity values are lowercase; title/summary must be concrete.

Example:

```json
{
  "severity": "high",
  "title": "Cross-user account read",
  "host": "api.example.test",
  "path": "/v1/account/123",
  "summary": "The account endpoint checks session validity but not object ownership.",
  "steps_to_reproduce": "1. Authenticate as User B.\n2. GET /v1/account/123.\n3. Observe User A's record in the 200 response. Evidence: flows 42 and 57.",
  "impact": "Any authenticated user can read another user's private account record by changing the ID.",
  "flow_ids": [42, 57]
}
```

### `vexor_findings_update`

Args: `id` plus the complete create-field set: `severity`, `title`, `summary`, `steps_to_reproduce`, `impact`, `flow_ids`; `host`/`path` optional.

Returns: `{ "finding": Finding, "markdown": "..." }`.

Preconditions: finding ID exists.

Side effects: replaces the finding's content while preserving its original `ts`/id.

Gotchas: full replacement, not a patch. Fetch the existing finding first if changing one field; omitted host/path reset to empty, and the supplied `flow_ids` replace the old list. Keep the same verification standard.

### `vexor_findings_delete`

Args: `{ "id": 3 }` — `id` required.

Returns: `{ "ok": true }`.

Preconditions: none enforced; deleting a nonexistent ID is still `ok`.

Side effects: permanently removes the finding from the project.

Gotchas: destructive. Use only on explicit intent. It does not delete the underlying flow evidence.

## Utility

### `vexor_decode`

Args: `{ "transform": "smart", "input": "..." }` — both required.

Available transforms (exact strings):

`smart`, `url_encode`, `url_encode_all`, `url_decode`, `base64_encode`, `base64_decode`, `hex_encode`, `hex_decode`, `html_encode`, `html_decode`, `unicode_escape`, `unicode_unescape`, `jwt_decode`, `md5`, `sha1`, `sha256`, `sha512`.

Returns: `{ "output": "<transformed text>" }`.

Behavior: `smart` repeatedly detects/decodes the most likely layer (JWT, URL, base64, hex, HTML) until stable. `jwt_decode` prints the decoded header/payload; it does not verify a signature. Hashes are computed over the UTF-8 bytes of `input`.

Preconditions: valid input for the transform.

Gotchas: invalid base64/hex/JWT returns an error, not a best-effort output. Do not treat JWT decoding as signature validation. Never print decoded tokens into reports.

### `vexor_compare`

Args: `{ "left": "...", "right": "..." }` — both required.

Returns:

```json
{
  "added": 1,
  "removed": 2,
  "unchanged": 10,
  "lines": [
    { "kind": "equal", "text": "...", "left_line": 1, "right_line": 1 },
    { "kind": "delete", "text": "...", "left_line": 2, "right_line": null },
    { "kind": "insert", "text": "...", "left_line": null, "right_line": 2 }
  ]
}
```

`kind` is `equal`, `insert`, or `delete`. Line numbers are 1-based when present.

Preconditions: none.

Gotchas: line-based diff; whitespace/order changes can produce noisy results. It is a comparison helper, not proof of semantic difference. Summarize the relevant lines instead of dumping huge diffs.

## Extensions and active scanners

Extensions are sandboxed JavaScript state machines executed by the Rust runner. They send real requests only when explicitly started. Their traffic is stored under `source=extension` and is intentionally **not returned by ordinary HTTP History queries**. Use the extension logging tool for that traffic; the flow IDs remain valid evidence for `vexor_findings_create` and can be fetched with `vexor_flow_get`.

| Tool | Arguments | Behavior |
|---|---|---|
| `vexor_extensions_list` | none | Embedded/local extensions, manifests, operations, schemas, load errors |
| `vexor_extensions_reload` | none | Reload `./extensions` and project extensions |
| `vexor_extension_get` | `id` | Complete editable manifest and JavaScript source |
| `vexor_extension_validate` | `manifest`, `source` | Parse and validate the `start`/`onResult` contract without traffic |
| `vexor_extension_save` | `manifest`, `source` | Validate and create/replace a local override |
| `vexor_extension_duplicate` | `id`, `new_id`, optional `name` | Copy an installed extension as a local override |
| `vexor_extension_delete` | `id` | Delete only the local manifest/entry; restores embedded defaults |
| `vexor_extension_run` | `extension_id`, `target`, `raw_request`, optional `operation`, `config` | Start an active extension job |
| `vexor_extension_status` | optional `id` | List jobs or inspect state, logs, exchanges, `custom_tabs`, `finding_ids` |
| `vexor_extension_cancel` | `id` | Cancel and close in-flight operations |
| `vexor_extension_logging` | `limit`, `offset`, optional `job_id`, optional `clear` | List or clear extension-only traffic |

### Operations

A manifest may declare named operations. Inspect `manifest.operations[]` with `vexor_extension_get`; pass the chosen ID as `operation`. Operation defaults merge under the run `config`.

Bundled operations:

- `request-smuggler`: `differential`, `classic`, `full`. `full` includes TE permutations, H2.CL differential leads, connection-state checks and same-connection CL.TE pipeline confirmation.
- `authorization-matrix`: `matrix`, `horizontal`, `vertical`, `unauthenticated`.
- `race-condition`: `single-use`, `toctou`, `differential`.

`vexor_extension_run` example:

```json
{
  "extension_id": "request-smuggler",
  "operation": "full",
  "target": { "host": "target.example", "port": 443, "tls": true },
  "raw_request": "POST /checkout HTTP/1.1\r\nHost: target.example\r\n\r\nx=y",
  "config": { "timeout_ms": 4000, "confirmations": 2 }
}
```

### Authorization Matrix

The supplied request is the privileged baseline. Object placeholders are `{{value}}`, `{{index}}`, and `{{role}}`. Roles carry injected headers/cookies and an expectation:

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
        "headers": { "Cookie": "session=USER_B" },
        "remove_headers": []
      }
    ],
    "variants": ["42"],
    "confirmations": 2,
    "similarity_threshold": 90,
    "deny_statuses": [401, 403, 404]
  }
}
```

Only `expected: "denied"` roles can produce bypass findings. The privileged and repeated role responses must both be allowed and sufficiently similar (or contain the configured success marker). Tokens are never emitted in custom tabs or reports.

### Custom tabs

Extension callbacks may return `tabs: [{ id, title, blocks }]`. Supported block types are `text`, `code`, `key_values`, `table`, and `status`. The Extension Logging desktop tab renders them; MCP clients receive them in the job's `custom_tabs`. This is how Request Smuggler publishes its technique matrix and Authorization Matrix publishes role/object results.

## Browser REST endpoints without MCP tools

The managed-browser REST API has endpoints that are intentionally not exposed as MCP tools. They are available to the GUI, CLI, and direct API clients, but there is no `vexor_browser_*` MCP wrapper for them:

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/browsers/{id}/reload` | Reload the active tab |
| POST | `/api/v1/browsers/{id}/back` | Navigate history back |
| POST | `/api/v1/browsers/{id}/forward` | Navigate history forward |
| POST | `/api/v1/browsers/{id}/press` | Press a single key (`{ "key": "Enter" }`) |
| POST | `/api/v1/browsers/{id}/scroll` | Scroll (`{ "dx": 0, "dy": 600 }`) |
| POST | `/api/v1/browsers/{id}/mouse` | Low-level mouse event (`kind`: `move`, `down`, `up`, `wheel`) |
| POST | `/api/v1/browsers/{id}/key` | Low-level key event (`kind`, `key`, `code`, optional `text`, `modifiers`) |

Use the MCP browser toolset for normal work; use these only when a task genuinely requires the missing primitive and you are calling the REST API directly. See [cli-and-api.md](cli-and-api.md).

## Removed and nonexistent features

The current catalog has **no**:

- `vexor_browser_control` tool;
- human/AI “control mode” or handoff tool;
- `force` arguments on browser/navigation/proxy tools;
- passive scanner or automatic traffic-derived findings;
- MCP tools for flow delete/clear, Intercept “resolve all”, Repeater tab delete, Intruder cancel, settings get/put, or the events WebSocket.

Those operations may exist in REST/CLI (see [cli-and-api.md](cli-and-api.md)), but do not invent MCP tool names for them. If an old prompt or client emits `vexor_browser_control` or `force`, it is stale.

## Related references

- [../SKILL.md](../SKILL.md) — mandatory operating rules and browser workflow.
- [vql.md](vql.md) — query fields, operators, and examples.
- [http2.md](http2.md) — experimental HTTP/2 activation, capabilities, and smuggling limits.
- [cli-and-api.md](cli-and-api.md) — CLI command tree, REST routes, auth, and safe diagnostics.
- [workflows.md](workflows.md) — end-to-end playbooks.
- [http2.md](http2.md) — experimental HTTP/2 behavior, H2.CL limits, and troubleshooting.
- [smuggling.md](smuggling.md) — exact-wire HTTP/1.1 smuggling and parser-differential validation.
- [troubleshooting.md](troubleshooting.md) — live-engine and browser diagnostics.
