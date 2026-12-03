# Vexor Workflows

Operational playbooks for the 41-tool Vexor MCP surface. Each playbook states the exact
tool calls, what a healthy result looks like, and how to branch when it fails.

Conventions used below:

- `b1`, `b2` are managed browser IDs, not flow IDs. Flow `id` values are integers and are
  **project-local**.
- `target.example.com` and `api.target.example.com` are placeholders. Replace them with
  the authorized target.
- `<...>` marks a value the operator must supply, capture, or redact.
- Tool arguments are JSON objects. Omit optional fields unless the step needs them.
- Never print the local API token, cookies, bearer tokens, passwords, CA private
  material, or customer data into chat, notes, findings, or reports.

## First connection and new task

### 1. Attach to the live engine, do not start another one

Call:

```json
{}
```

to `vexor_status`.

Expected fields:

- `project`: the active project name;
- `home` and `project_dir`: the live Vexor home and project directory;
- `proxy.running: true`, with `proxy.listen` and `proxy.mitmdump`;
- `browsers`: currently running managed browsers;
- `intercept_requests`, `intercept_responses`, `intercept_pending`;
- `total_flows`;
- `ca_cert`.

Checks:

1. The project matches the task. If not, see [Project handover](#project-handover).
2. `proxy.running` is true. If false, check `proxy.error` and `vexor_logs_list` before
   starting it.
3. `intercept_pending` is 0. A non-zero queue can make browsers hang.
4. Record `proxy.listen`, browser IDs, and `total_flows` as the task baseline.

Failure branches:

- **Connection refused / no API record**: the live engine is not running. Ask the human
  to start the GUI or `vexor serve`; do not start a second daemon or set `VEXOR_HOME`.
- **Status reports a different home/project than expected**: an MCP client attached to a
  different engine or project. Stop and restart that MCP server after confirming the
  live engine. Do not switch projects to "fix" it.
- **`proxy.error` mentions the bridge or port**: see
  [troubleshooting.md](troubleshooting.md#blank-page-and-proxy-failures).

### 2. Inspect projects without switching

```json
{}
```

to `vexor_projects_list`. It returns `active`, `home`, `projects_root`, and a `projects`
array of `{name, dir, db_path, size_bytes, active, updated_ts}`.

Only call `vexor_project_switch` with explicit intent. It stops all browsers, forwards
pending intercepts, cancels running Intruder jobs, and changes which flows, findings,
Repeater tabs, scope, and profiles are visible. Never switch merely to filter traffic;
use VQL.

### 3. Recover the browser surface

```json
{}
```

to `vexor_browser_list`. It returns `browsers` and saved `profiles`.

For each browser, note:

- `id`, `name`, `running`;
- `data_dir` (the identity/profile);
- `proxy_port` (must be a separate port from `proxy.listen`);
- `headless`;
- `tabs` and `active_tab`.

If no browser is running and browser work is required, call `vexor_browser_detect` before
launching. If detection returns no executables, report that no Chromium-family browser is
available; do not fall back to Playwright, Puppeteer, Selenium, raw CDP Chrome, `open`, or
the user's personal browser.

### 4. Set or confirm scope early

`vexor_scope_set` replaces the complete scope; it is not additive. Read the existing scope
first with the CLI:

```bash
vexor scope show
```

Then send the full object:

```json
{
  "include": ["*.target.example.com", "target.example.com"],
  "exclude": ["cdn.target.example.com", "*.static.target.example.com"]
}
```

to `vexor_scope_set`.

Checks:

- Empty `include` means everything is in scope; `exclude` still removes matches.
- Patterns support `host`, `*.host` (apex included), `host:port/path-prefix`, and
  `re:<regex>` against the full URL.
- Setting scope does not delete or hide already-recorded flows. It recomputes `in_scope`.
- If you only need to hide noise, prefer a narrow VQL query over rewriting the human's
  scope.

Failure branch: malformed JSON is rejected as a bad request, and missing fields are
rejected during JSON deserialization. Both `include` and `exclude` arrays are required by
the tool schema.

### 5. Establish the evidence baseline

```json
{ "query": "", "limit": 5, "offset": 0, "scope_only": false }
```

to `vexor_flows_search`. Expect `{total, flows}` with the newest five summaries. If
`total` is zero, the session has no traffic yet; that is a baseline, not an error.

## Browser and session workflows

**Mandatory rule:** all browser work uses `vexor_browser_*`. Vexor-managed browsers are
the only browsers whose traffic is attributed to the active project and captured by its
proxy. A raw Chrome window, Playwright, Puppeteer, Selenium, or the user's personal
browser produces unattributed traffic and is not acceptable.

### Decide whether to reuse or launch

Call `vexor_browser_list` first.

Reuse an existing browser when:

- its `data_dir`/name matches the intended identity;
- it is `running` and has a usable tab;
- the human is not actively using that exact tab for something unrelated.

Launch a new browser when:

- no browser matches the identity;
- you need a second identity for authorization testing;
- you need a clean profile or a specific executable;
- the existing browser is the human's session and changing it would disrupt them.

Critical detail: **`vexor_browser_launch` always creates a new browser ID and a new
dedicated proxy port.** There is no "reuse" flag. Reuse means using the existing `id` with
the other browser tools, not launching again.

### Launch a managed browser

If needed:

```json
{}
```

to `vexor_browser_detect`. It returns `{detected: [{name, path}], profiles}`. If `detected`
is empty, stop and report the limitation.

Then launch:

```json
{
  "name": "User A",
  "data_dir": "user-a",
  "url": "https://target.example.com/login",
  "width": 1440,
  "height": 1000
}
```

to `vexor_browser_launch`.

- Omit `executable` to auto-detect. Supply it only to pin a detected binary.
- `data_dir` is a project-relative profile name when it is a single name, or an absolute
  path for an intentional external profile. Prefer profile names such as `user-a`,
  `user-b`, `admin`.
- Managed browsers are always headless and displayed only through the Vexor Browsers viewport. Use that viewport for human interaction and real login/MFA flows; never look for a desktop Chrome window.
- Never point two identities at the same profile in one test.
- Never point Vexor at the human's everyday Chrome profile while their browser is open;
  Chrome's profile lock will break the launch and the profile contains personal data.

Expected response: `{ "browser": { id, name, executable, data_dir, proxy_port,
cdp_port, headless, width, height, running, active_tab, tabs } }`.

Record `browser.id` and `browser.proxy_port`. Do not expose `cdp_port` as an automation
backdoor; use the MCP tools.

Failure branches:

- **"No compatible Chromium/Chrome/Brave/Edge browser found"**: install a Chromium-family
  browser, set the executable explicitly, or have the human configure
  `browser_executable` in Vexor settings. Do not install software silently.
- **"timed out waiting for Chrome DevTools endpoint"**: the profile is locked by another
  Chrome process, the executable is wrong, or Chrome crashed. Use a distinct `data_dir`
  and verify the executable. Do not delete the profile.
- **Browser appears in the list but `running` is false**: it failed after registration.
  Re-list, check logs, and relaunch with a new profile if necessary.

### Login workflow (human and AI)

1. If a browser already shows the login page, take a snapshot before touching anything:

   ```json
   { "id": "b1" }
   ```

   to `vexor_browser_snapshot`.

2. Read `url`, `title`, `text`, and `elements`. Use a returned `selector`; do not guess
   selectors from memory. Coordinates are CSS viewport pixels and are a fallback.

3. Navigate if needed:

   ```json
   { "id": "b1", "url": "https://target.example.com/login" }
   ```

   to `vexor_browser_navigate`. Navigation returns before the page is necessarily loaded;
   wait briefly and snapshot again.

4. Fill the username:

   ```json
   { "id": "b1", "selector": "#userID", "text": "user-a@example.test", "clear": true, "submit": false }
   ```

   to `vexor_browser_type`.

5. Fill the password. Prefer having the human type it into a visible browser. If the AI
   must type it, use one-time test credentials supplied for the task, never production
   secrets. Do not echo it, store it in notes, or include it in a finding.

6. Submit with a separate click on the returned submit selector, or `"submit": true` on
   the password field. Then snapshot.

7. If MFA/CAPTCHA/consent appears, stop automating. Leave the visible browser for the
   human, state what is needed, and continue only after they confirm. Do not attempt to
   bypass MFA.

8. Confirm authentication: the snapshot `url`/`title`/`text` should show the authenticated
   surface, and the browser should have a `Set-Cookie` response in history.

9. Verify attribution:

   ```json
   { "query": "browser:b1", "limit": 5, "offset": 0, "scope_only": false }
   ```

   to `vexor_flows_search`. Expect browser-tagged flows. If not, see
   [Verify the browser is instrumented](#verify-the-browser-is-instrumented).

Failure branches:

- **Selector not found**: the page changed, the element is hidden, or it is inside an
  iframe/shadow DOM. Take a fresh snapshot; try a different returned selector; use
  coordinates as a last resort. Snapshot only sees the top document and visible
  interactive elements.
- **Login rejected**: verify the profile/identity, check the request/response in history,
  and distinguish bad credentials from a proxy/TLS failure. Never retry passwords
  repeatedly; that locks accounts.
- **Session does not stick**: confirm cookies are being set for the right domain/path and
  that `data_dir` is the same profile. `vexor_browser_change_data_dir` relaunches with a
  different profile and **loses the current login state**.
- **MFA blocks progress**: hand off to the human. This is a normal branch, not a failure
  to work around.

### Snapshot, act, verify loop

Use this loop for every interaction:

1. `vexor_browser_snapshot { "id": "b1" }`.
2. Choose an element by `ref`/`selector`; note its `tag`, `type`, `name`, `text`, `href`.
3. Act with `vexor_browser_click` or `vexor_browser_type` in one small step.
4. Wait briefly (short client-side delay; do not busy-loop thousands of times).
5. Snapshot again and compare `url`, `title`, and relevant `text`.
6. Check history for the expected request:

   ```json
   { "query": "browser:b1 method:POST path:/login", "limit": 5, "offset": 0, "scope_only": false }
   ```

7. If the DOM is ambiguous, take `vexor_browser_screenshot` and inspect the image.

Each `elements[]` entry contains:

| Field | Meaning |
|---|---|
| `ref` | Short reference such as `e1` for this snapshot only |
| `selector` | Generated CSS selector, preferred for actions |
| `tag` | Lowercase tag name |
| `type` | Input type when present |
| `name` | `name` attribute when present |
| `text` | Visible text/value/aria-label, up to 120 chars |
| `x`, `y` | CSS viewport pixel center coordinates |
| `href` | Link target when present |

Additional attributes such as `role` or `placeholder` may appear. Treat `ref` as
snapshot-scoped; re-snapshot after the DOM changes.

Snapshot limitations:

- Returns at most 150 visible interactive elements (`a`, `button`, `input`, `textarea`,
  `select`, `[role=button]`, `[onclick]`).
- `text` is capped at 4000 characters.
- Hidden, off-screen (zero-size), iframe, and shadow-DOM content may be absent.
- Selectors are generated from IDs, names, and sibling position; they can go stale after
  a re-render. Always use a fresh snapshot after navigation or a major UI change.

Click/type details:

- `vexor_browser_click` accepts `selector` **or** `x`/`y`; returns `{clicked:{x,y}}`.
- `vexor_browser_type` requires `text`; `selector` is optional (focused element); `clear`
  writes the value directly and may not notify JavaScript frameworks; `submit` presses
  Enter.
- `vexor_browser_eval` returns `{result:<JSON value>}`. JavaScript exceptions surface as
  errors; `undefined` becomes null. Use it for reading state, not for faking UI steps.

### Verify the browser is instrumented

After the first navigation or login:

```json
{ "query": "browser:b1", "limit": 5, "offset": 0, "scope_only": false }
```

to `vexor_flows_search`.

Expected: one or more flows with `browser: "b1"`, `source: "proxy"`, and the expected
host. Browser traffic is attributed through the browser's dedicated `proxy_port`.

Failure branches:

- No flows at all: check `vexor_status.proxy.running`, the browser's `proxy_port`, and
  `vexor_logs_list`. Navigate the managed browser to a simple in-scope URL and retry.
- Flows exist but `browser` is null: the request did not arrive on the browser's
  dedicated port. It may have come from another client, the main proxy port, an ignored
  host, or a second engine. Do not claim it as browser evidence.
- Browser flows exist but `source` is `logger`/`repeater`: those tools are direct clients,
  not browser traffic.
- All flows are out of scope: check `scope_only` and the scope object; scope does not stop
  recording.

### Tabs

List tabs by reading `browsers[].tabs` and `active_tab` from `vexor_browser_list`.
`vexor_browser_tabs` performs an action (`new`, `activate`, `close`) and returns the
updated browser object.

```json
{ "id": "b1", "action": "new", "url": "https://target.example.com/account" }
```

```json
{ "id": "b1", "action": "activate", "tab_id": "<tab_id>" }
```

```json
{ "id": "b1", "action": "close", "tab_id": "<tab_id>" }
```

Expected: `{ "browser": <BrowserInfo> }` with updated `tabs` and `active_tab`.

Rules:

- `url` applies only to `new`; `tab_id` is required for `activate` and `close`.
- Close only tabs you created for the task. Never close the human's active login tab.
- After `activate`, take a snapshot; the new active tab may still be loading.
- If a tab is reported but tools say it is not attached, navigate/reload the active tab or
  activate another tab, then retry.

### Capture and inspect browser traffic

1. Set scope (see above).
2. Run a narrow VQL search, not an unrestricted dump:

   ```json
   {
     "query": "browser:b1 status:2xx -ext:png -ext:jpg -ext:css -ext:js -ext:woff2",
     "limit": 20,
     "offset": 0,
     "scope_only": true
   }
   ```

3. Read the summaries. Useful fields: `id`, `method`, `host`, `path`, `status`, `mime`,
   `len`, `time`, `browser`, `source`, `in_scope`, `tags`.
4. Fetch only the interesting flows:

   ```json
   { "id": 2255 }
   ```

   to `vexor_flow_get`. It returns `flow`, `req_raw`, `resp_raw` (decoded),
   `req_body_decoded`, `resp_body_decoded`, and `curl`. Note that `flow.request.body` and
   `flow.response.body` in the raw JSON are base64; prefer the decoded convenience fields.
5. Use `vexor_compare { "left": "<baseline body>", "right": "<mutated body>" }` for a
   line diff and `vexor_decode` for JWT/URL/Base64/HTML/hex transforms.
6. Annotate confirmed evidence:

   ```json
   {
     "id": 2255,
     "tags": ["idor", "baseline", "confirmed"],
     "notes": "User A reads own account 123",
     "highlight": "blue"
   }
   ```

   `vexor_flow_annotate` replaces all metadata. Read `flow.tags`, `flow.notes`, and
   `flow.highlight` first and resend the complete desired set; omitting `tags`/`notes`
   clears them, and omitting `highlight` clears the highlight.
7. Use `vexor_sitemap { "scope_only": true }` for a host/path inventory. It is a map of
   observed endpoints, not proof of vulnerability, and can be large; inspect selectively.

Failure branches:

- Zero results: re-check the browser ID, source, scope, and selectors in
  [troubleshooting.md](troubleshooting.md#no-flows-vql-pagination-and-scope).
- `flow_get` 404: wrong project or deleted flow. Flow IDs do not travel between projects.
- `flow_get` has no response: pending request, error flow, WebSocket, or tunnel. Inspect
  `flow.error` and use `vexor_flow_ws_messages` for WebSockets.
- Response appears truncated: the flow was captured that way or the body is large. Check
  `len`, `resp_raw`, and the response headers before concluding the server truncated it.

### XSS UI workflow

Use browser tools for reflected, stored, and DOM XSS checks. Do not use a scanner.

1. Identify an input from a browser flow: search form, query parameter, JSON field, or
   fragment. Fetch the flow and record the exact request.
2. Submit a unique, benign marker such as `vx<7f3a>probe` (not a real exploit payload, no
   destructive JavaScript). Capture the request flow.
3. Snapshot the result. Search `text` for the marker; use `vexor_browser_eval` to read
   only the relevant DOM state, for example whether the marker is inserted as text or as
   markup. Do not dump entire pages into chat.
4. If reflected, capture the response flow that contains the marker. Determine the
   context (HTML text, attribute, script string, URL) and whether encoding prevents
   execution. A reflected marker alone is not XSS.
5. If stored, reload the page and check from a second browser/profile with a different
   role. Capture the flow that serves the stored marker.
6. Only if executable behavior is demonstrated with a non-destructive payload and the
   exact input/output are captured should this become a finding. Otherwise annotate a lead
   and continue.
7. For DOM XSS, trace the source (URL, `postMessage`, storage) and sink in the page
   script; verify with read-only evaluation. Do not insert controls or rewrite the page
   to make a step look successful.

Failure branches:

- Marker is encoded or stripped: not a finding; note the sanitization.
- CSP blocks the payload but the sink is still unsafe: classify accurately; CSP is
  mitigation, not proof of absence.
- Only self-XSS: normally a lead, not a reportable vulnerability, unless a realistic
  victim interaction is demonstrated.
- Marker lands in a different context than expected: re-snapshot and re-check; do not
  escalate payloads blindly.

### CSRF UI workflow

1. Choose a **reversible, non-destructive** state-changing action (for example a display
   preference, not password/email/payment changes).
2. Capture the request with the browser. Note method, content type, custom headers,
   CSRF token, `Origin`/`Referer`, and cookie attributes.
3. Inspect cookies:

   ```json
   { "query": "respheader:\"set-cookie\" path:/<safe-endpoint>", "limit": 10, "offset": 0, "scope_only": true }
   ```

   Fetch the flow and check `SameSite`, `Secure`, `HttpOnly`, and domain/path.
4. Replay the same state change through Logger with the CSRF token removed **while
   keeping the user's cookies**. If the server accepts it, token validation may be
   absent, but this alone does not prove cross-site forgery.
5. Test the browser-enforced cross-origin behavior only from an authorized test origin
   that you control, with the human's agreement. Do not use a random third-party site.
6. Confirm the state actually changed, then reverse it. Capture the request/response
   flows for the accepted and rejected cases.
7. Report CSRF only when a cross-site request is accepted without a token/unpredictable
   value, or when the cookie/Origin policy clearly permits it and you have demonstrated
   the state change. Otherwise record a lead.

Failure branches:

- 403 without token: token validation is present; not a finding.
- `SameSite=Lax/Strict` blocks the cross-site request: mitigation present; adjust the
  impact claim or stop.
- The action requires re-authentication: not CSRF-exploitable as tested.
- You cannot test a cross-site origin safely: do not claim CSRF; report the missing-token
  observation as a hardening lead.

### OAuth/OIDC UI workflow

1. Capture the authorization request. Inspect `client_id`, `redirect_uri`,
   `response_type`, `scope`, `state`, `nonce`, and PKCE parameters.
2. Test `redirect_uri` handling with an **authorized** variation on the same registered
   domain first. Use Logger for precise mutations; use the browser to follow the redirect
   and capture the callback flow.
3. Check whether `state` is required, validated, and bound to the session. Replay an
   authorize/callback sequence with a changed or missing `state` only in an authorized
   test account.
4. Check the token exchange and whether the code is single-use, client-bound, and
   PKCE-protected.
5. Capture the exact authorize request, redirect response, and callback/token flows. Do
   not test or attack a third-party identity provider without explicit authorization.
6. A finding requires a concrete consequence: account takeover, code/token theft,
   cross-client token acceptance, or authorization bypass. A permissive-looking parameter
   without exploitation is a lead.

Failure branches:

- Provider rejects the redirect: validation works; stop.
- Login/MFA interrupts the flow: hand off to the human and resume with the same browser.
- Token exchange happens server-side and is not observable: use browser flows plus
  application behavior; do not guess at hidden requests.
- Testing would require a real victim account or third-party target: stop and report the
  limitation.

### Screenshots, cookies, and evaluation

- `vexor_browser_screenshot { "id": "b1" }` returns an image content block in MCP (the
  CLI writes a PNG). Use it when DOM/text is ambiguous or for human handoff. A screenshot
  is supporting evidence, not a substitute for flow IDs.
- `vexor_browser_cookies { "id": "b1" }` returns `{cookies:[...]}` for the browser
  context (not only the current page). Treat values as secrets. Do not paste them into
  notes, findings, or chat; summarize attributes and domain scope only.
- `vexor_browser_eval { "id": "b1", "expression": "<expression>" }` returns
  `{result:<value>}`. Keep expressions small and read-only unless the user explicitly
  asked for a page action. Do not inject controls, rewrite application state, or hide
  elements to make a test appear successful.

## API and Logger workflows

Logger (`vexor_http_send`) is the default for raw one-off requests. It sends bytes
directly to the target, records the exchange in HTTP History with `source=logger`, and
creates **no Repeater tab**. It does not go through the proxy, so Intercept, Match &
Replace, and browser cookies/scripts do not apply; include every required header
explicitly.

### 1. Discover the API call

In the managed browser, perform the action and find the request:

```json
{
  "query": "browser:b1 host:api.target.example.com mime:json status:2xx",
  "limit": 10,
  "offset": 0,
  "scope_only": true
}
```

Then fetch the chosen flow with `vexor_flow_get { "id": <flow_id> }`. Copy:

- method and path (including query);
- host, port, scheme;
- all security-relevant headers (`Authorization`, `Cookie`, `Content-Type`,
  `Accept`, CSRF headers, custom API headers);
- the exact body.

### 2. Build the Logger request

Target object: `{host, port, tls}`. `tls` is true for `https`/`wss` and false for
`http`/`ws`. Port must match the scheme.

Raw request rules:

- Start with `METHOD /path?query HTTP/1.1\r\n`.
- Use CRLF (`\r\n`) line endings.
- Include `Host:`; include the port when it is not the default.
- Include the body exactly; keep `Content-Type`.
- Leave `update_content_length: true` unless you are deliberately testing a malformed
  length.
- Leave `normalize_line_endings: true` for conventional CRLF requests. Set it false to
  preserve LF-only or mixed line endings.
- Raw mode defaults to HTTP/1.1. For experimental HTTP/2 (ALPN h2 or h2c prior
  knowledge), set `options.http2:true`; this is off by default. See
  [http2.md](http2.md) for capabilities and limits.
- For virtual hosts or IP targets where the certificate/SNI name differs, set
  `options.sni`.

Example:

```json
{
  "target": { "host": "api.target.example.com", "port": 443, "tls": true },
  "raw_request": "GET /v1/account/123 HTTP/1.1\r\nHost: api.target.example.com\r\nAuthorization: Bearer <USER_B_TOKEN>\r\nAccept: application/json\r\n\r\n",
  "options": {
    "timeout_ms": 30000,
    "normalize_line_endings": true,
    "update_content_length": true,
    "max_response_bytes": 67108864
  }
}
```

to `vexor_http_send`.

### Wire-level and request-smuggling tests

For smuggler/parser-differential work, do not rely on a normalized request. Use the
Repeater GUI's **Raw**, **Escaped**, and **Hex** views to inspect the rendered bytes, or
send through MCP with both normalization controls off:

```json
"options": {
  "normalize_line_endings": false,
  "update_content_length": false,
  "timeout_ms": 30000
}
```

This preserves exact LF/CRLF/header/body bytes. If you only want to preserve line endings
but repair the length, set `normalize_line_endings:false, update_content_length:true`.
If you only want to test a stale or duplicate length, keep normalization true and set
`update_content_length:false`. The CLI exposes the same full mutation as `--exact` on
`vexor http` and `vexor repeater`.

Use dedicated, authorized test infrastructure for CL.TE/TE.CL or desync experiments.
Record the prepared bytes (Raw/Escaped/Hex) and the resulting flow IDs; a malformed
request that cannot be parsed may not yield a citable flow. Keep concurrency and request
rate low, and stop if the server or shared proxy becomes unstable.

### 3. Verify the result

Expected response: `{ "entry": {...}, "resp_raw": "HTTP/1.1 ..." }`.

- `entry.flow_id` is the evidence ID. If it is null, the request did not parse into a
  flow; fix the raw request.
- `entry.error` is null for a completed exchange; otherwise inspect it.
- `resp_raw` is decoded (content encoding removed when it changed the body).
- `entry.response.body` in JSON is base64 of the raw response body; prefer `resp_raw`
  for reading.

Then confirm it is searchable:

```json
{ "query": "source:logger path:/v1/account/123", "limit": 5, "offset": 0, "scope_only": true }
```

Expected: a flow with `source: "logger"`, `browser: null`, and the returned ID.

### 4. Baseline and mutation matrix

Send one controlled variation at a time:

- identity: User A baseline, User B replay;
- object: caller-owned object, other user's object;
- method: read vs write;
- headers: with/without CSRF or authorization header;
- body fields: one field changed at a time.

For each pair, fetch both flows, compare with `vexor_compare`, and annotate the confirmed
pair with distinct tags. Keep the number of live mutations small; do not mass-enumerate
identifiers.

### Failure branches

- **`connect <host>:<port>`**: wrong host/port, target down, or `tls` mismatch. Check with
  `vexor_status` and a simple browser navigation; do not assume the API is broken.
- **`TLS handshake`**: wrong port/scheme, IP target without the right SNI, or an
  h2-only endpoint. Set `options.sni`; retry with the correct hostname. Logger disables
  certificate verification, so a self-signed server certificate is not the cause.
- **Timeout**: slow endpoint, streaming/SSE response, or an incorrect Content-Length
  causing the server to wait. Increase `timeout_ms` only within reason; do not create
  unbounded jobs.
- **400 from the target**: malformed request line, missing `Host`, stale
  `Content-Length`, or an invalid body. Compare byte-for-byte with the captured flow.
- **401/403**: wrong/expired token, missing cookie, or a genuinely secure authorization
  check. Verify the identity before calling it a vulnerability.
- **Empty body / truncated**: `max_response_bytes` reached, HEAD/204/304 semantics, or
  server-side behavior. Check the status and headers.
- **No flow recorded**: raw request failed to parse (for example missing request line).
  The response may still contain an `entry`; fix the request and resend.

## Repeater workflow

Repeater is for **selective, persistent, security-relevant** work. Logger is for probes.
Do not create tabs for static assets, ordinary navigation, routine probes, or broad
fuzzing.

### When a tab is justified

Create a tab when at least one is true:

- a baseline/mutated pair is the core of an authorization or tenant-isolation hypothesis;
- a security-sensitive state transition needs byte-level iteration;
- a verified exploit chain must remain human-reviewable;
- an unusual endpoint needs repeated header/body changes across sessions.

### Create a tab

From a captured flow:

```json
{ "name": "Cross-user account read", "from_flow": 42 }
```

to `vexor_repeater_create`. Or create a custom tab:

```json
{
  "name": "Account object replay",
  "target": { "host": "api.target.example.com", "port": 443, "tls": true },
  "raw_request": "GET /v1/account/123 HTTP/1.1\r\nHost: api.target.example.com\r\nAuthorization: Bearer <TOKEN>\r\n\r\n",
  "options": { "timeout_ms": 30000, "normalize_line_endings": true, "update_content_length": true }
}
```

Expected: `{ "tab": { id, name, target, request_raw, options, history } }`. Use a
meaningful name; tabs are project artifacts and persist across restarts.

`from_flow` wins if both `from_flow` and `target`/`raw_request` are supplied. With neither,
the tool creates a blank tab. `from_flow` normalizes HTTP/2/3 to an HTTP/1.1-shaped
request and preserves the raw body; check compressed bodies and headers before replaying.

### Send and iterate

```json
{
  "tab_id": "<TAB_ID>",
  "target": { "host": "api.target.example.com", "port": 443, "tls": true },
  "raw_request": "GET /v1/account/123 HTTP/1.1\r\nHost: api.target.example.com\r\nAuthorization: Bearer <USER_B_TOKEN>\r\n\r\n",
  "options": { "timeout_ms": 30000, "normalize_line_endings": true, "update_content_length": true }
}
```

to `vexor_repeater_send`.

Expected: `{entry, resp_raw}`; `entry.flow_id` is the evidence ID, and the tab's history
gains an entry. Verify with:

```json
{ "query": "source:repeater path:/v1/account/123", "limit": 10, "offset": 0, "scope_only": true }
```

List tabs with `vexor_repeater_tabs` (`{tabs:[...]}`).

### Failure branches

- **No new history entry**: `tab_id` was unknown or stale. The send still went out and
  returned an entry, but it was not persisted to a tab. Re-list tabs and use a valid ID.
- **`flow 42 not found`**: wrong project or deleted flow. Confirm `vexor_status.project`.
- **Response differs from the browser**: Repeater is a raw HTTP/1.1 client. It does not
  execute JavaScript, follow redirects automatically, apply browser cookies implicitly,
  send `Origin`/`Referer` automatically, or honor Intercept/Match & Replace. Add headers
  and cookies explicitly.
- **HTTP/2 endpoint fails**: enable `options.http2` for an h2-capable endpoint. TLS
  requires ALPN `h2`; cleartext uses prior knowledge (h2c), not Upgrade. HTTP/1.1 remains
  the default and h2-only servers reject it. See [http2.md](http2.md).
- **Raw request rejected**: see the Logger raw-request checklist; the same rules apply.
- **Do not leave abandoned tabs**: keep only tabs that support a hypothesis or finding.
  Removing tabs is done in the UI/API; the MCP catalog has no delete-tab tool.

## Multi-role IDOR/BOLA workflow

Goal: prove that an authenticated identity can read or modify an object or function it
should not access, with reproducible flow evidence from separate identities.

### 1. Prepare the project and roles

1. `vexor_status {}`; confirm the active project and that the proxy is running.
2. `vexor_browser_list {}`; identify or launch two distinct profiles:
   - `user-a` for the object owner;
   - `user-b` for the attacker identity.
   Use `vexor_browser_launch` with distinct `data_dir` values. Never share a profile.
3. Log in both identities (see the login workflow). Prefer visible browsers when MFA is
   involved. Record browser IDs (`b1`, `b2`) and which identity each represents.
4. Set scope to the authorized target only.

### 2. Establish the object and the baseline

1. As User A, create or open a **non-destructive** object owned by A. Record its
   identifier (for example account `123`).
2. Capture the browser flow for A's own read:

   ```json
   { "query": "browser:b1 path:/v1/account/123", "limit": 5, "offset": 0, "scope_only": true }
   ```

3. `vexor_flow_get { "id": <A_FLOW> }`; verify the response contains A's data and note
   the exact request shape, headers, and identity.
4. Optionally replay A's request through Logger to establish a byte-exact baseline; this
   isolates the authorization variable from browser behavior.
5. Annotate the baseline flow with `tags: ["idor", "baseline", "confirmed"]` and a note
   naming the identity and object. Preserve any existing metadata.

### 3. Replay as User B

Use Logger with B's token/cookie and the exact A-object path:

```json
{
  "target": { "host": "api.target.example.com", "port": 443, "tls": true },
  "raw_request": "GET /v1/account/123 HTTP/1.1\r\nHost: api.target.example.com\r\nAuthorization: Bearer <USER_B_TOKEN>\r\nAccept: application/json\r\n\r\n",
  "options": { "timeout_ms": 30000, "normalize_line_endings": true, "update_content_length": true }
}
```

to `vexor_http_send`.

For write/function-level BOLA, replay the same protected method with B's identity and a
body that changes only a reversible field. Do not use destructive writes.

### 4. Verify, do not infer

Confirm all of the following:

1. The request was sent with B's identity, not A's. Check `req_raw` in the logger flow.
2. The response is a success (`2xx`) and contains A-only data or performs the privileged
   action. Compare against A's baseline with `vexor_compare`.
3. A negative control behaves correctly:
   - B accessing B's own object succeeds;
   - B accessing a nonexistent or unauthorized object is denied when the app is secure.
4. The object/tenant identifier is the only meaningful change. If many parameters
   changed, you cannot attribute the result.
5. The same behavior is reproducible from B's browser, not only Logger, when feasible.
   This rules out a stale token or a Logger-specific artifact.

Annotate the exploit flow:

```json
{
  "id": <B_FLOW>,
  "tags": ["idor", "exploit", "confirmed"],
  "notes": "User B request to User A object 123 returned User A data",
  "highlight": "red"
}
```

### 5. Decide

- **2xx with A's private data or a successful privileged action**: confirmed IDOR/BOLA.
  Continue to the finding gate.
- **403/404, or only public/shared data**: not a finding. Annotate the lead, record the
  negative result, and stop.
- **Inconsistent results**: token expiry, WAF, rate limiting, or object state. Re-login,
  reduce request volume, and retry once. Do not brute-force identifiers.
- **Function-level BOLA**: repeat with the privileged role/endpoint, not just object IDs.
  A user-level account calling an admin function is the same evidence standard.

### 6. Report and clean up

Create the finding only through the [finding quality gate](#finding-quality-gate). Include
baseline and exploit flow IDs. Leave both browser sessions usable if the human needs them;
stop only browsers you launched and only after confirming they are not in use.

## WebSocket workflow

Vexor captures WebSocket handshakes as flows and stores frames separately. There is no
raw WebSocket replay tool; use the managed browser for interaction.

1. Find a handshake:

   ```json
   { "query": "ws:true host:target.example.com", "limit": 10, "offset": 0, "scope_only": true }
   ```

2. `vexor_flow_get { "id": <WS_FLOW> }`; inspect the upgrade request and the `101`
   response. Check `Upgrade`, `Connection`, `Sec-WebSocket-*`, `Origin`, cookies, and any
   token in the URL or subprotocol.
3. Fetch frames:

   ```json
   { "id": <WS_FLOW> }
   ```

   to `vexor_flow_ws_messages`. Expected: `{ "messages": [ { id, flow_id, ts,
   from_client, is_text, content } ] }`, up to 500 messages. `content` is base64.
4. Decode text frames with `vexor_decode { "transform": "base64_decode", "input": "<content>" }`.
   Binary frames are not meaningfully printable; summarize metadata instead of dumping.
5. To test authorization, use the managed browser page to perform the action that sends
   frames, or evaluate a small expression that uses the application's existing socket.
   Do not invent frames the application would never send. Capture the resulting frames
   with another `vexor_flow_ws_messages` call.
6. Check:
   - origin validation on the handshake;
   - per-message authorization and tenant scoping;
   - token leakage in URLs/logs;
   - cross-user subscriptions or broadcast data.
7. Cite the handshake flow ID and quote only the minimal redacted frame text. Frames are
   not separate flow IDs.

Failure branches:

- **No messages**: connection still open, no frames yet, or the flow is not a completed
  WebSocket. Re-check `ws`, wait, and interact through the page.
- **`flow_get` has no response**: the handshake may have failed or is pending. Inspect
  `flow.error`; a failed upgrade is not a WebSocket.
- **500-message cap**: older frames are truncated by the API. Do not claim a complete
  transcript.
- **WebSocket closed**: the handshake flow and captured frames remain, but the close
  code/reason is not surfaced as a separate flow field. Reconnect through the browser if
  more frames are needed.
- **No replay tool**: do not use an external WebSocket client against the target unless
  the task authorizes it; use the managed browser.

## Intercept and Intruder workflows

### Intercept

Intercept pauses live traffic. A human may be waiting on the browser; coordinate before
enabling it.

1. Confirm the human is not mid-navigation on a critical flow.
2. Enable explicitly; an empty call changes nothing:

   ```json
   { "requests": true, "responses": false }
   ```

   to `vexor_intercept_toggle`. Both fields are optional but pass both to avoid ambiguity.
3. Trigger the action in the managed browser.
4. Inspect the queue:

   ```json
   {}
   ```

   to `vexor_intercept_list`. Expected: `{ "items": [ { rid, uid, phase, browser, ts,
   request, response } ] }`. `request`/`response` are structured; bodies are base64.
5. Resolve promptly with `vexor_intercept_resolve`. Forward unchanged:

   ```json
   { "rid": "<RID>", "action": "forward" }
   ```

   Drop (kills the flow and records an error):

   ```json
   { "rid": "<RID>", "action": "drop" }
   ```

   Edit on the wire only when required:

   ```json
   {
     "rid": "<RID>",
     "action": "forward",
     "request": {
       "scheme": "https",
       "host": "target.example.com",
       "port": 443,
       "method": "POST",
       "path": "/api/action",
       "http_version": "HTTP/1.1",
       "headers": [["Host", "target.example.com"], ["Content-Type", "application/json"]],
       "body": "<BASE64_BODY>"
     }
   }
   ```

   A response edit uses `{status, reason, http_version, headers, body}`. Include the
   complete headers array and base64 body; partial field edits are merged by the addon,
   but a headers array replaces all headers.
6. Disable interception when done:

   ```json
   { "requests": false, "responses": false }
   ```

7. Verify `intercept_pending` is 0 in `vexor_status` and that the browser resumes.

Failure branches:

- **Browser hangs/blank**: check `vexor_intercept_list`; a queued request is waiting.
  Resolve it or (with human agreement) forward all queued items via
  `vexor intercept forward-all` in the CLI.
- **Toggle appears to do nothing**: you sent no booleans, or the settings already matched.
  Send explicit `true`/`false`.
- **`resolved: false`**: the `rid` was already resolved or is wrong. Re-list.
- **Edit rejected**: wrong JSON shape, missing base64 body, or invalid method/port. Use
  the full `HttpRequest`/`HttpResponse` shape.
- **Never leave Intercept on**. It persists in project settings and can freeze the human's
  browser long after the AI task ends. Do not use interception as a diagnostic probe.

### Intruder

Intruder is for authorized, bounded parameter testing. It sends raw HTTP/1.1 requests
directly (not through the proxy), records flows as `source=intruder` when enabled, and has
no MCP cancel tool.

1. Choose a small template with explicit `§default§` markers:

   ```json
   {
     "name": "Object id sweep",
     "target": { "host": "api.target.example.com", "port": 443, "tls": true },
     "template": "GET /v1/account/§123§ HTTP/1.1\r\nHost: api.target.example.com\r\nAuthorization: Bearer <TOKEN>\r\n\r\n",
     "attack_type": "sniper",
     "payload_sets": [["123", "124"]],
     "concurrency": 2,
     "grep": "private"
   }
   ```

2. Attack type semantics:
   - `sniper`: payload set 1 is tried at each marker position in turn; other positions keep
     their defaults. Total = positions × payloads.
   - `battering_ram`: each payload replaces all markers. Total = payloads.
   - `pitchfork`: one payload set per position, iterated in parallel and truncated to the
     shortest set. Requires at least one set per position.
   - `cluster_bomb`: Cartesian product of the first *positions* sets, capped at 25,000
     generated requests. Requires one set per position.
3. Keep `concurrency` small (1-4 for authorization testing). Do not run large jobs; there
   is no MCP cancellation and the job consumes target capacity.
4. Start with `vexor_intruder_start`. Expected `{ "job": { id, name, attack_type, running,
   done, total, started_at, ... } }`.
5. Poll with `vexor_intruder_status`:

   ```json
   { "id": "<JOB_ID>" }
   ```

   Expected `{status, results}` where each result has `index`, `payloads`, `status`,
   `length`, `words`, `lines`, `elapsed_ms`, `grep_match`, `error`, `flow_id`.
   Without `id`, it lists jobs as `{jobs:[...]}`.
6. Inspect only the interesting `flow_id`s; do not dump every result. Confirm the payload
   and response manually before treating a hit as evidence.
7. Rate-limit and stop when the hypothesis is answered. If you need to cancel, use the UI
   or API; the MCP surface does not expose a cancel tool.

Failure branches:

- **"template has no §...§ payload positions"**: add at least one balanced marker pair.
- **"payload set 1 is empty"**: sniper/battering ram need a non-empty first set; empty
  strings are filtered out.
- **Pitchfork/ClusterBomb set-count error**: supply at least one set per marker position.
- **ClusterBomb 25,000 cap**: split the hypothesis into smaller, justified jobs; do not
  bypass the cap.
- **All results 401/403**: token/identity problem, not evidence of absence.
- **`record_flows`**: default true in the engine; MCP does not expose the flag. Results
  should carry `flow_id`; if not, inspect before citing.

## Finding quality gate

A finding is a verified, submission-ready security record, not a scanner alert, a lead, or
a place for speculation.

### Gate: all must be true

- [ ] A concrete security behavior was observed, not inferred.
- [ ] It was reproduced at least once, ideally from the same identity/context twice.
- [ ] The exact request and response were captured as flow IDs in the **active** project.
- [ ] The affected identity, role, object, and tenant are known.
- [ ] A negative control behaves as expected (own object succeeds; unauthorized object
      fails when secure).
- [ ] Impact is concrete: what data/action, for whom, under what conditions.
- [ ] Noise, duplicates, static assets, and unrelated flows are excluded.
- [ ] No real secrets, cookies, tokens, personal data, or customer data are in the text.
- [ ] The report is reproducible by a human with the stated identities and steps.
- [ ] Every cited flow ID was fetched and inspected with `vexor_flow_get`.

If any box is unchecked, annotate a flow and keep investigating. Do not create the
finding "for later".

### Severity guidance

| Severity | Typical bar |
|---|---|
| `critical` | Unauthenticated or cross-tenant mass access, auth bypass with broad impact, RCE, full account takeover at scale |
| `high` | Cross-user PII read/write, privilege escalation, stored XSS affecting other users/admins, sensitive token theft |
| `medium` | Limited-scope authorization flaw, reflected XSS requiring interaction, CSRF on a meaningful but reversible action |
| `low` | Minor information disclosure, self-only impact, hardening gap with limited exploitability |
| `info` | Best-practice observation with no demonstrated security consequence; often should stay a note, not a finding |

Do not inflate severity because a payload is interesting. Match the demonstrated
consequence.

### Required report content

The generated Markdown contains exactly three sections:

```markdown
## Summary
...

## Steps to Reproduce
...

## Impact
...
```

- **Summary**: what is vulnerable, where (host/path/endpoint), and why.
- **Steps to Reproduce**: numbered actions, exact endpoint/parameters, identities/profiles,
  observed result, and evidence flow IDs. Include the tool used (browser/Logger/Repeater)
  when it matters.
- **Impact**: concrete attacker consequence, scope, affected data/actions, and any
  preconditions.

Metadata (`severity`, `title`, `host`, `path`, `flow_ids`) is separate. Do not add extra
headings or sections inside the body; embedded `##` headings will break the report shape.

### Create the finding

```json
{
  "severity": "high",
  "title": "User B can read User A account records",
  "host": "api.target.example.com",
  "path": "/v1/account/123",
  "summary": "The account endpoint authorizes any valid session but does not verify object ownership.",
  "steps_to_reproduce": "1. Authenticate as User A in browser b1 and open account 123.\n2. Authenticate as User B in browser b2.\n3. Send GET /v1/account/123 with User B's bearer token using Logger.\n4. Observe User A's private record in the 200 JSON response. Evidence: flows 42 (baseline) and 57 (exploit).",
  "impact": "Any authenticated user can read another user's private account record by changing the numeric account ID. The response includes name, email, and balance.",
  "flow_ids": [42, 57]
}
```

to `vexor_findings_create`.

Expected: `{ "finding": {...}, "markdown": "## Summary\n...\n\n## Steps to Reproduce\n...\n\n## Impact\n...\n" }`.

- The MCP schema requires at least one flow ID. The server does not verify that IDs exist
  or belong to the described issue; that is your responsibility.
- `host` and `path` are optional in the schema but should be set to the affected endpoint.
- Flow IDs are project-local integers. Never reuse IDs from another project.

### Review, update, delete

- `vexor_findings_list {}` returns `{findings:[...]}`. Check for duplicates before
  creating.
- `vexor_findings_update` requires `id` **and the complete field set** (severity, title,
  summary, steps, impact, flow_ids). It replaces the report; partial updates fail or
  silently clear omitted optional fields.
- Omitting `host`/`path` on update sends empty strings and clears them. Fetch the current
  finding and resend every field you want to keep.
- `vexor_findings_delete` is destructive and only on explicit intent. Deleting a finding
  does not delete its evidence flows.

### Example: reflected XSS

- Summary: a query parameter is rendered unescaped into an HTML attribute.
- Steps: as an authenticated user, navigate to the URL with a benign marker; observe the
  marker break out of the attribute; cite the request flow and the response flow.
- Impact: script execution in the victim's session when they open a crafted URL; state
  the required interaction and any CSP mitigation.
- Do not cite a screenshot as the only evidence.

### Example: stored XSS

- Steps must include storing the marker as one identity and viewing it as a **different**
  identity/role, plus a reload. Cite the store request, the render response, and the
  second-identity view flow.
- If only the author can see it, self-XSS applies; do not claim cross-user impact.

### Example: OAuth redirect_uri

- Summary: the authorization server accepts a redirect URI on an unregistered path/host.
- Steps: authorize request with the mutated `redirect_uri`, observe the redirect and
  callback, show code/token delivery to the attacker-controlled (authorized test) origin.
- Impact: account takeover requires the victim to complete the flow; state that
  precondition.
- If the provider rejects the mutation, there is no finding.

### Example: WebSocket authorization

- Summary: an authenticated socket can subscribe to another tenant's channel.
- Steps: open the socket as User B, send the subscribe frame with User A's channel, observe
  A's messages; cite the handshake flow ID and quote the minimal redacted frames.
- Frames are not flow IDs; the handshake is the citable flow.

### Do not create a finding for

- missing security headers, cookie flags, or verbose errors with no demonstrated impact;
- a single suspicious response that was not reproduced;
- a self-only issue unless a realistic victim path is shown;
- public data, intended sharing, or admin-only behavior that matches the role design;
- a hypothesis that needs a flow you have not inspected;
- a duplicate of an existing finding;
- anything containing live credentials, tokens, cookies, or customer data in the report.

## Project handover

Use this when another human or agent will continue the work, or when the session must
move to a different project.

### Before handover

1. `vexor_status {}`; record project, proxy state, browser IDs, intercept state, pending
   count, and total flows.
2. `vexor_projects_list {}`; confirm the active project and the intended destination.
3. `vexor_findings_list {}`; list findings with IDs, severity, and titles.
4. `vexor_browser_list {}`; record each browser's ID, name, `data_dir`, `headless`,
   `active_tab`, and which identity it represents. Never copy cookies or tokens into the
   handover notes.
5. `vexor_repeater_tabs {}`; record persistent tab names/IDs that matter.
6. Confirm Intercept is off and `intercept_pending` is 0.
7. Check `vexor_intruder_status {}`; note any running/finished jobs and their IDs.
8. Summarize scope (use `vexor scope show` if needed), annotations/tags, confirmed
   evidence flow IDs, and open leads.

### Handover note template

```text
Project: <project>
Engine: proxy <listen>, running=<true/false>
Browsers: b1=<identity/profile/headless/tab>, b2=...
Intercept: requests=<bool> responses=<bool> pending=0
Scope: include=[...] exclude=[...]
Findings: <id/severity/title>...
Evidence: <flow IDs and what each proves>
Leads: <unconfirmed observations, with flow IDs>
Limitations: <stale tools, pinned client, h2-only endpoint, MFA handoff, ...>
```

### Switching projects deliberately

1. Get explicit confirmation; switching stops all browsers and forwards pending intercepts.
2. Note any unsaved browser state; the human may lose a login session.
3. `vexor_project_switch { "name": "<project>" }`; expect `{project: ProjectInfo}`.
4. Re-run `vexor_status`, `vexor_browser_list`, and `vexor_findings_list` to confirm the
   new project's state.
5. Re-launch browsers with **that project's** profiles. Browser profiles are
   project-relative; findings and flows do not migrate.
6. Never cite a flow ID from the previous project in the new project's findings.

Failure branches:

- Switch fails: the name may be invalid or the project database locked. Do not delete the
  project or database. Report the error.
- Browser profiles missing after switch: profiles are per project; use the new project's
  `browsers/` profiles or create new ones.
- Human reports a lost tab: project switch closed browsers by design; apologize, re-login
  only with their consent, and do not attempt to recover cookies.

## Cleanup and completion

Before ending any Vexor task:

- [ ] Intercept is off (`requests:false`, `responses:false`) and `intercept_pending` is 0.
- [ ] No Intruder job is still running; results are inspected or the job is cancelled in
      the UI/API.
- [ ] Tabs you opened for the task are closed; the human's tabs are untouched.
- [ ] Browsers you launched are stopped only if they are not needed for handoff. Never
      stop a browser the human is using without asking.
- [ ] Evidence flows are annotated with clear tags/notes and remain in the project.
- [ ] Findings pass the quality gate, cite inspected flow IDs, and contain no secrets.
- [ ] Match & Replace rules you added are removed or reported. The tool replaces the whole
      rule set; do not blindly send `[]` if the human has rules you did not author.
- [ ] Scope changes are reported; do not silently restore or overwrite the human's scope.
- [ ] No flows, findings, projects, or browser profiles were deleted as "cleanup" unless
      explicitly requested.
- [ ] Final `vexor_status` confirms project, proxy state, browser list, and zero pending
      intercepts.
- [ ] The final report states what was verified, what was not, and any tool/engine version
      mismatch.

## Decision rules and anti-patterns

### Decision rules

| Situation | Use | Why |
|---|---|---|
| Need to see or interact with a web UI | Existing managed browser, else `vexor_browser_launch` | Only managed browsers are attributed and proxied |
| Need a quick raw request/probe | `vexor_http_send` (Logger) | Records `source=logger`, no tab |
| Need a persistent, security-relevant request | `vexor_repeater_create` + `vexor_repeater_send` | Human-reviewable tab and history |
| Need to compare two responses | `vexor_compare` | Deterministic line diff |
| Need to decode a token/parameter | `vexor_decode` | JWT/URL/Base64/hex/HTML |
| Need a bounded parameter sweep | `vexor_intruder_start` with a small template | Structured results and flow IDs |
| Need to pause/edit live traffic | `vexor_intercept_toggle` briefly | Real on-wire modification; coordinate with human |
| Need to filter history | VQL via `vexor_flows_search` | Project-local and non-destructive |
| Need to test another identity | New browser with a distinct `data_dir` | Separate session and cookies |
| Need to change project | `vexor_project_switch` only with explicit intent | Closes browsers, changes all state |
| Need a permanent rule on all proxy traffic | `vexor_match_replace_set` cautiously | Wire-level rewrite; affects the human too |
| Need to report a bug | Finding after the quality gate | Evidence-backed, reproducible record |

### Anti-patterns

- Launching a second Vexor engine or changing `VEXOR_HOME` because the first call was slow.
- Calling `vexor_browser_launch` to "reuse" a browser; it always allocates a new ID/port.
- Using Playwright/Puppeteer/Selenium/raw CDP/user browser for browser work.
- Guessing selectors instead of taking a snapshot.
- Using coordinates when a stable selector exists.
- Dumping the full flow history or whole page text into the conversation.
- Creating a Repeater tab for every probe.
- Using Logger/Repeater and assuming browser cookies, redirects, JavaScript, Intercept, or
  Match & Replace apply.
- Enabling Intercept and walking away, or toggling it with no explicit booleans.
- Treating a 200 response as authorization proof without a second identity and a negative
  control.
- Mass-enumerating object IDs or launching unbounded Intruder jobs.
- Creating a finding before reproducing, or citing a flow you did not fetch.
- Citing flow IDs from another project or from a deleted flow.
- Putting real tokens, cookies, passwords, personal data, or customer data into notes,
  findings, or chat.
- Switching projects to "clean up" or filter traffic.
- Stopping a browser the human is using, closing their tabs, or deleting their profiles.
- Using the removed `vexor_browser_control`, a "control mode", a passive scanner, or
  obsolete `force` arguments. If a client shows them, its catalog is stale; restart the
  MCP server and verify `tools/list`.
