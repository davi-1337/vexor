# Vexor CLI and REST API Reference

Use this reference when MCP is unavailable, when a script needs a direct local call, or when an operation exists in the REST API but not in the 41-tool MCP catalog.

Both surfaces talk to the **same live engine** as the GUI and MCP. There is no separate CLI/API state. The active project, browsers, Intercept queue, Repeater tabs, history, and findings are shared.

Source of truth:

- CLI command tree and flags: `crates/vexor-cli/src/main.rs`.
- REST routes and handler bodies: `crates/vexor-server/src/lib.rs`.
- API client attachment: `crates/vexor-server/src/client.rs`.
- Paths and `api.json`: `crates/vexor-core/src/config.rs`.

See [../SKILL.md](../SKILL.md) for mandatory operating rules and [mcp-tools.md](mcp-tools.md) for the MCP catalog.

## Contents

- [API attachment and authentication](#api-attachment-and-authentication)
- [CLI](#cli)
  - [Global flags and locality](#global-flags-and-locality)
  - [Command tree](#command-tree)
  - [Command details and examples](#command-details-and-examples)
  - [CLI limitations](#cli-limitations)
- [REST API](#rest-api)
  - [Base URL, auth, and errors](#base-url-auth-and-errors)
  - [System, projects, proxy, settings, logs](#system-projects-proxy-settings-logs)
  - [Traffic and history](#traffic-and-history)
  - [Intercept](#intercept)
  - [Repeater and Logger](#repeater-and-logger)
  - [Findings](#findings)
  - [Intruder](#intruder)
  - [Browsers](#browsers)
  - [Utility and events](#utility-and-events)
  - [REST-only operations](#rest-only-operations)
- [Safe diagnostic examples](#safe-diagnostic-examples)
- [Related references](#related-references)

---

## API attachment and authentication

The live engine writes a small JSON record at:

```text
$VEXOR_HOME/api.json        # default: ~/.vexor/api.json
```

`VEXOR_HOME` overrides the home directory. The file contains:

| Field | Meaning |
|---|---|
| `addr` | Bound API address, normally `127.0.0.1:<port>` |
| `token` | Random bearer token generated for this server process |
| `pid` | Engine process ID |
| `project` | Project active when the record was written |
| `ca_cert` | mitmproxy CA certificate path |

The GUI and `vexor serve` start the API server and overwrite this file. The token changes on every server start, so a client holding an old token gets `401 unauthorized`; re-read the file or restart the client. `~/.vexor/state.json` stores the last active project.

The CLI and `vexor mcp` read `api.json` automatically. Never print the token into chat, findings, reports, commit messages, logs, or screenshots. Do not commit `api.json`.

### CLI/mcp attachment behavior

- `vexor <remote command>` requires a readable `api.json`; otherwise it fails with `could not read ... (is Vexor running?)`.
- `vexor mcp` attaches to the running API when `api.json` is valid **and its health check succeeds**. If it is absent, unreadable, or points at a dead API, it starts an **embedded** engine/API for the resolved project and rewrites `api.json`. Embedded mode is a fallback and creates a separate session; prefer starting the user's GUI/daemon and verifying it with `vexor status` before starting/restarting MCP.
- The global `--project` flag resolves paths for local commands (`serve`, `mcp`, `gui`, `ca`) and selects the project for an embedded MCP engine. It does **not** retarget remote commands to another project on an already-running engine: those still use whatever project the live engine has active. Use `vexor project switch` for that. Resolution of an explicit `--project` also updates `~/.vexor/state.json` `active_project`, so a remote command with `--project` can change the locally remembered project without changing the live engine.

### REST authentication

Every `/api/v1/*` route is protected. Supply the token as either:

```http
Authorization: Bearer <token>
```

or, for clients that cannot set headers (notably a browser/WebSocket client):

```text
?token=<token>
```

`GET /health` is unauthenticated. A bad/missing token returns HTTP `401` with `{"error":"unauthorized"}`.

The token-in-query form can leak through shell history, process listings, proxy logs, or browser history. Prefer the bearer header except where the client cannot use one. Both forms are local-only; do not expose the API port to a network.

## CLI

Binary: `vexor`. Subcommands that act on live state are thin clients over the REST API; process-control and local utility subcommands do not require a running engine.

### Global flags and locality

| Flag | Scope | Meaning |
|---|---|---|
| `--project <NAME>` | global | Project name or explicit directory for path resolution. For remote commands, prefer `vexor project switch`. |

Commands fall into three groups:

| Group | Commands | Needs live engine? |
|---|---|---|
| Process control | `gui`, `serve`, `mcp` | No (they start one) |
| Local utility | `ca`, `decode`, `skills` | No |
| Live client | `status`, `project`, `logs`, `http`, `flows`, `flow`, `sitemap`, `intercept`, `repeater`, `findings`, `browser`, `scope` | Yes (`api.json`) |

### Command tree

```text
vexor [--project NAME] <command>

  gui
  serve [--listen ADDR] [--api ADDR] [--no-proxy]
  mcp
  status
  project list
  project switch <NAME>
  logs
  http <TARGET> <FILE|-> [--exact] [--http2]
  flows [QUERY] [--limit N] [--scope] [--json]
  flow <ID> [--curl] [--json]
  sitemap [--scope]
  intercept list
  intercept on [--responses]
  intercept off
  intercept forward <RID>
  intercept drop <RID>
  intercept forward-all
  intercept drop-all
  repeater [TARGET] [FILE|-] [--from-flow ID] [--save] [--name NAME] [--exact] [--http2]
  findings [--clear]
  browser list
  browser detect
  browser launch [--name NAME] [--executable PATH] [--data-dir DIR] [--url URL]
  browser stop <ID>
  browser data-dir <ID> <PATH>
  browser nav <ID> <URL>
  browser snapshot <ID>
  browser screenshot <ID> <OUT>
  browser click <ID> <SELECTOR>
  browser type <ID> <SELECTOR> <TEXT> [--submit]
  browser eval <ID> <JS>
  browser cookies <ID>
  scope show
  scope add <PATTERN>
  scope exclude <PATTERN>
  scope clear
  decode <TRANSFORM> <INPUT>
  ca
  skills install [--global | --target <SKILLS_DIR>] [--force]
```

There is no CLI `project delete`, no CLI findings create/update/delete, no CLI Intruder, and no CLI Match & Replace. Use MCP or REST for those.

### Command details and examples

#### `vexor status`

Prints the same JSON as `vexor_status`:

```bash
vexor status
vexor --project current-project status
```

Use it first. It reports `project`, `proxy.running/listen`, `browsers`, `intercept_pending`, and `total_flows`.

#### `vexor project list|switch`

```bash
vexor project list
vexor project switch other-project
```

`list` prints `{active, home, projects_root, projects}`. `switch` changes the shared engine and has the same destructive side effects as `vexor_project_switch`: all browsers stop, pending intercepts forward, Intruder jobs cancel, and project state reloads. There is no `project delete` in the CLI; use MCP `vexor_project_delete` or `DELETE /api/v1/projects/{name}` after explicit confirmation.

#### `vexor skills install`

Installs the version-matched Vexor Agent Skill embedded in the CLI. This is a local utility and does not read `api.json` or start the engine.

```bash
vexor skills install
vexor skills install --global
vexor skills install --target /path/to/skills
vexor skills install --force
```

- Default target: `./.agents/skills/vexor`.
- `--global`: `~/.agents/skills/vexor`.
- `--target DIR`: creates `DIR/vexor`; mutually exclusive with `--global`.
- Existing installations are refused unless `--force`.
- The snapshot contains `SKILL.md` plus all references. Re-run with `--force` after upgrading the CLI.

See [skills-installation.md](skills-installation.md) for agent discovery and troubleshooting.

#### `vexor logs`

Prints `{logs:[{ts,level,source,msg}]}` from the in-memory ring buffer (most recent 500). Use it for proxy/browser startup and TLS diagnostics. It is not persisted across restarts.

#### `vexor http <TARGET> <FILE|-> [--exact] [--http2]`

Sends a raw HTTP/1.1 request through the Logger path. `TARGET` is parsed by the CLI (`https://host:port`, `http://host:port`, `host:port`, or `host`); no scheme means TLS, and an omitted port defaults to 443 for TLS or 80 for `http://`. This differs from MCP, where `Target` is explicit. `FILE` is a raw request file, or `-` to read stdin.

```bash
vexor http https://api.example.test probe.http
printf 'GET /health HTTP/1.1\r\nHost: api.example.test\r\n\r\n' | vexor http https://api.example.test -
vexor http https://api.example.test malformed.http --exact
vexor http https://api.example.test request.http --http2
```

`--exact` sets `normalize_line_endings:false` and `update_content_length:false`: the file bytes are sent verbatim in HTTP/1.1 mode. `--http2` is experimental and off by default; it uses ALPN h2 or h2c prior knowledge and converts the request to HTTP/2 headers/DATA. The two flags can be combined: in HTTP/2 mode, `--exact` preserves Content-Length rather than raw frame bytes.

Behavior:

- Records `source=logger`; creates no Repeater tab.
- Prints only `resp_raw` (or `(no response)`).
- The generated flow ID is not printed by this subcommand; search with `vexor flows 'source:logger path:/health' --json`.

#### `vexor flows [QUERY] [--limit N] [--scope] [--json]`

Queries captured flows. `QUERY` defaults empty. `--limit` defaults `50`; `--scope` is `scope_only`; there is no CLI offset.

Default output is a table:

```text
#42  [b2] GET     200  https://example.test/account
```

`--json` prints `{total, flows:[FlowSummary]}`.

```bash
vexor flows 'browser:b2 status:2xx -ext:png' --limit 20
vexor flows 'host:api.example.test method:POST mime:json' --json
```

#### `vexor flow <ID> [--curl] [--json]`

Without flags, prints request raw text and response raw text. `--curl` prints the generated cURL command. `--json` prints the full flow object with decoded fields.

```bash
vexor flow 42
vexor flow 42 --curl
vexor flow 42 --json
```

`--json` includes `flow`, `req_raw`, `resp_raw`, `req_body_decoded`, `resp_body_decoded`, and `curl`. Bodies inside `flow` are base64.

#### `vexor sitemap [--scope]`

Prints `{roots:[SiteMapNode]}`. `--scope` restricts to in-scope flows. Use it for inventory, not evidence.

#### `vexor intercept ...`

```bash
vexor intercept list
vexor intercept on
vexor intercept on --responses
vexor intercept off
vexor intercept forward <RID>
vexor intercept drop <RID>
vexor intercept forward-all
vexor intercept drop-all
```

- `on` enables request interception; add `--responses` to also pause responses.
- `off` disables both switches but does **not** flush already queued items.
- `forward` / `drop` resolve one `rid` from `intercept list`.
- `forward-all` / `drop-all` map to `POST /api/v1/intercept/resolve_all`.
- Intercept commands print API JSON (`items`, toggles, `resolved`, or `resolved_count`).

Interception affects live traffic. Resolve quickly and avoid enabling it while a human is mid-flow.

#### `vexor repeater ...`

```bash
vexor repeater https://api.example.test request.http
vexor repeater https://api.example.test request.http --save --name "Important request"
vexor repeater https://api.example.test malformed.http --exact
vexor repeater https://api.example.test request.http --http2
vexor repeater --from-flow 42 --save --name "Cross-user account read"
vexor repeater --from-flow 42
```

Behavior:

- `TARGET` runs through the CLI's URL parser; a raw request file (or `-`) is required unless `--from-flow` supplies both target and request.
- Without `--save`, sends the request and records a `source=repeater` flow but creates no persistent tab.
- With `--save`, creates a persistent tab (from flow or custom target/request), then sends with that `tab_id` so the send is attached to tab history.
- `--name` is used only when `--save` creates a tab.
- `--exact` sends HTTP/1.1 bytes verbatim: no CRLF normalization and no Content-Length rewrite.
- `--http2` enables the experimental HTTP/2 transport for that send; it is off by default. It does not expose raw HPACK/frame control.
- Prints only `resp_raw` (or `(no response)`).

Use Logger (`vexor http`) for routine probes; use Repeater for important reusable requests.

#### `vexor findings [--clear]`

```bash
vexor findings
vexor findings --clear
```

Without flags, prints `{findings:[...]}`. `--clear` deletes **all** findings in the active project and prints `Findings cleared.`

The CLI cannot create/update/delete individual findings. Use MCP `vexor_findings_*` or REST. Clearing is destructive; require explicit intent.

#### `vexor browser ...`

```bash
vexor browser list
vexor browser detect
vexor browser launch --name "User A" --data-dir user-a --url https://example.test/login
vexor browser launch --name "User B" --data-dir user-b --url https://example.test/login
vexor browser stop b1
vexor browser data-dir b1 user-b
vexor browser nav b1 https://example.test/account
vexor browser snapshot b1
vexor browser screenshot b1 /tmp/page.png
vexor browser click b1 '#login'
vexor browser type b1 '#user' 'alice@example.test' --submit
vexor browser eval b1 'document.title'
vexor browser cookies b1
```

Details:

- `launch` auto-detects an executable unless `--executable` is given. Managed browsers are always headless and visible only in the Vexor Browsers viewport; there is no headed mode. It has no width/height flags (Settings defaults apply). Every launch creates a new browser ID; reuse an existing one from `list`.
- `--data-dir` is a profile name under the active project's `browsers/` directory or an explicit path. Prefer a simple profile name; treat absolute paths as intentional external profiles.
- `data-dir` (subcommand) relaunches the same browser ID with a different profile, preserving proxy routing. Current page/login state may be lost.
- `nav` acts on the active tab.
- `snapshot` prints the URL/title/text/elements JSON.
- `screenshot` writes PNG bytes to `OUT` and prints the path.
- `click` accepts a CSS selector only; no coordinate form in the CLI.
- `type` has `--submit` (press Enter) but no `--clear` flag in the CLI.
- `eval` prints `{result:...}`.
- `cookies` prints all browser cookies; never paste values into reports.
- There are no CLI subcommands for reload/back/forward/press/scroll/mouse/key/tabs. Use REST if a task genuinely needs them.

Read [mcp-tools.md](mcp-tools.md#managed-browsers) for browser semantics and safety.

#### `vexor scope show|add|exclude|clear`

```bash
vexor scope show
vexor scope add '*.example.test'
vexor scope exclude 'cdn.example.test'
vexor scope clear
```

The CLI fetches `GET /api/v1/settings`, mutates the `scope` object, and sends the whole scope with `PUT /api/v1/scope`. `add`/`exclude` avoid duplicates; `clear` resets to empty include/exclude (everything in scope). Patterns support host globs, `host:port/path` prefixes, and `re:<regex>` against the full URL. Scope does not delete stored flows.

#### `vexor decode <TRANSFORM> <INPUT>`

Local utility; no engine required.

```bash
vexor decode smart 'eyJ...'
vexor decode base64_decode 'SGVsbG8='
vexor decode sha256 'hello'
vexor decode jwt_decode "$SOME_TOKEN"
```

Transforms: `smart`, `url_encode`, `url_encode_all`, `url_decode`, `base64_encode`, `base64_decode`, `hex_encode`, `hex_decode`, `html_encode`, `html_decode`, `unicode_escape`, `unicode_unescape`, `jwt_decode`, `md5`, `sha1`, `sha256`, `sha512`. Prints raw output. Invalid input prints an error. JWT decoding is not signature verification.

#### `vexor ca`

Local utility; prints the mitmproxy CA certificate path (`<home>/mitmproxy/mitmproxy-ca-cert.pem`). It does not print the private key. Do not exfiltrate CA material.

#### `vexor serve [--listen ADDR] [--api ADDR] [--no-proxy]`

Starts a headless engine plus the API server.

```bash
vexor serve --project current-project --listen 127.0.0.1:8080
vexor serve --project lab --listen 127.0.0.1:8080 --api 127.0.0.1:9090
vexor serve --project lab --no-proxy
```

- `--listen HOST:PORT` updates and persists proxy bind settings (proxy host/port) before start.
- `--api ADDR` pins the API bind; default is `127.0.0.1:0` (ephemeral).
- `--no-proxy` starts the engine/API without starting mitmproxy.
- Writes `api.json`, prints API/proxy/CA diagnostics to stderr, and runs until Ctrl-C, then shuts the API/proxy down.
- Starting a second engine against the same home/proxy port can conflict. Prefer attaching to an already-running GUI/daemon.

#### `vexor gui`

Launches the sibling `vexor-gui` binary (or `vexor-gui` from `PATH`) and waits for it to exit. Passes `--project` when supplied. The GUI normally starts the proxy and API itself. A non-zero GUI exit becomes a CLI error.

#### `vexor mcp`

Runs the MCP stdio JSON-RPC server described in [mcp-tools.md](mcp-tools.md). It attaches to the live engine via `api.json` when its health check succeeds; otherwise it starts an embedded engine/API for the resolved project and rewrites `api.json`. Verify the intended engine with `vexor status` before starting MCP. Keep stdout for JSON-RPC; diagnostics go to stderr.

### CLI limitations

The CLI is a convenience subset, not a full REST client. Missing relative to REST/MCP:

- project delete;
- individual finding create/update/delete (only list and clear-all);
- flow delete and clear;
- Repeater tab delete;
- Intercept resolve-all is present (`forward-all`/`drop-all`), but no edit-on-resolve;
- Intruder entirely;
- Match & Replace;
- Settings get/put;
- browser tabs/reload/back/forward/press/scroll/mouse/key;
- events WebSocket.

Use MCP where a tool exists; otherwise call REST directly.

## Extensions and Extension Logging

Extensions are active scanners. They are not ordinary passive traffic and their requests are excluded from HTTP History.

```bash
# Catalog, manifests, AI operations and editable source
vexor extension list
vexor extension show request-smuggler
vexor extension operations request-smuggler
vexor extension operations authorization-matrix

# Run a declared operation; --config accepts inline JSON or @file.json
vexor extension run request-smuggler https://target.example request.http \
  --operation differential --wait
vexor extension run request-smuggler --from-flow 42 --operation full \
  --config '{"timeout_ms":4000,"confirmations":2}' --wait
vexor extension run authorization-matrix https://api.example request.http \
  --operation horizontal --config @roles.json --wait

# Separate extension-only evidence
vexor extension logs --limit 100
vexor extension logs --job-id <job-id>
vexor extension logs --clear

# Job control and local customization
vexor extension status
vexor extension status <job-id>
vexor extension cancel <job-id>
vexor extension validate manifest.json extension.js
vexor extension save manifest.json extension.js
vexor extension duplicate request-smuggler my-smuggler --name "My Smuggler"
vexor extension delete my-smuggler
```

The `authorization-matrix` `roles.json` shape is documented in [mcp-tools.md](mcp-tools.md#authorization-matrix). Credentials must be real authorized test identities and must never appear in chat, logs, findings, or commits.

REST equivalents:

| Method and path | Purpose |
|---|---|
| `GET /api/v1/extensions` | Catalog, manifests, operations and loader errors |
| `POST /api/v1/extensions/start` | Start `{extension_id, operation, target, raw_request, config}` |
| `GET /api/v1/extensions/jobs[/:id]` | Job state, logs, exchanges, custom tabs, finding IDs |
| `POST /api/v1/extensions/jobs/:id/cancel` | Cancel |
| `GET /api/v1/extensions/logging` | Extension-only flows; filters `limit`, `offset`, `job_id` |
| `POST /api/v1/extensions/logging/clear` | Clear extension-only evidence |
| `GET/PUT/DELETE /api/v1/extensions/:id` | Read, validate-override, update or delete local source |
| `POST /api/v1/extensions/validate` | Validate manifest/source without saving |

## REST API

### Base URL, auth, and errors

Take the base URL from `api.json`:

```text
http://<addr>
```

Every request below `/api/v1` needs `Authorization: Bearer <token>` or `?token=<token>`. `GET /health` is open. Path parameters are written as `{id}`, `{rid}`, `{name}`, and `{job-id}`; the axum definitions use the equivalent `:id`/`:rid`/`:name` syntax.

Errors use the HTTP status plus a JSON body:

```json
{ "error": "human-readable message" }
```

Common statuses: `400` for engine/bad-input errors, `401` unauthorized, and `404` for a missing flow or Intruder job (a missing finding on update is reported as a `400` handler error rather than `404`). Malformed JSON or missing required JSON fields may be rejected by the web framework before the handler with its own status/body. Do not retry a failed request blindly; inspect the message.

JSON conventions:

- `Target`: `{ "host": "...", "port": 443, "tls": true }`.
- Raw request: HTTP/1.1 string with CRLF; `Host` required; `options.normalize_line_endings` rebuilds headers with CRLF, and `options.update_content_length` recomputes the length. Set both false for exact-wire/smuggling tests.
- `SendOptions`: `timeout_ms`, `http2` (experimental, default false), `normalize_line_endings`, `update_content_length`, `sni`, `max_response_bytes`; omitted fields default safely for existing clients.
- HTTP/2 uses ALPN h2 or h2c prior knowledge and converts the HTTP/1.1-shaped source to pseudo-headers/DATA. It does not expose raw HPACK or frames.
- Request/response bodies in flow/entry/intercept JSON are base64.
- `raw_request`/`request_raw` are plain text.
- Screenshot route returns `{ "png_base64": "..." }`.
- Timestamps are Unix seconds as floats.

### System, projects, proxy, settings, logs

| Method | Path | Purpose | Body highlights / response |
|---|---|---|---|
| GET | `/health` | Open liveness check | `{ok:true, service:"vexor"}` |
| GET | `/api/v1/status` | Engine status | project, proxy, browsers, intercept counts, CA path, total flows |
| GET | `/api/v1/projects` | List projects | active, home, projects_root, projects[] |
| POST | `/api/v1/projects/switch` | Switch active project | `{name}`; stops browsers, flushes intercepts, reloads state |
| DELETE | `/api/v1/projects/{name}` | Delete project folder | `{ok:true}`; cannot delete active; irreversible |
| POST | `/api/v1/proxy/start` | Start mitmproxy | `{proxy: ProxyStatus}` |
| POST | `/api/v1/proxy/stop` | Stop mitmproxy | `{proxy: ProxyStatus}` |
| GET | `/api/v1/settings` | Read full settings | proxy bind/upstream, ignore_hosts, intercept config, scope, match_replace, filters, browser defaults |
| PUT | `/api/v1/settings` | Replace settings | Full `Settings` object; pushes proxy config |
| PUT | `/api/v1/scope` | Replace scope | `{include:[],exclude:[]}`; both arrays required |
| PUT | `/api/v1/match_replace` | Replace rewrite rules | Raw array of rule objects, not an object wrapper |
| GET | `/api/v1/logs` | In-memory logs | `{logs:[{ts,level,source,msg}]}`; latest 500 |

`ProxyStatus` fields: `running`, `listen`, `pid?`, `error?`, `mitmdump?`.

Settings shape (defaults shown where useful):

```json
{
  "proxy_host": "127.0.0.1",
  "proxy_port": 8080,
  "upstream_proxy": null,
  "ignore_hosts": [],
  "intercept_requests": false,
  "intercept_responses": false,
  "intercept_filter": "",
  "intercept_only_in_scope": false,
  "scope": { "include": [], "exclude": [] },
  "match_replace": [],
  "history_only_in_scope": false,
  "drop_filter": "",
  "browser_executable": null,
  "browser_width": 1280,
  "browser_height": 800
}
```

`PUT /settings` is a full replace; fetch first, modify, send back. `PUT /match_replace` expects a bare JSON array of `{enabled,target,pattern,replace,regex,comment}` rules.

### Traffic and history

| Method | Path | Purpose | Body highlights / response |
|---|---|---|---|
| GET | `/api/v1/flows` | Query history | Query: `q`, `limit` (default 100, max 2000), `offset`, `scope_only`; returns `{total,flows:[FlowSummary]}` newest first |
| POST | `/api/v1/flows/clear` | Delete all flows | `{ok:true}`; destructive |
| GET | `/api/v1/flows/{id}` | Full flow | `{flow,req_raw,resp_raw,req_body_decoded,resp_body_decoded,curl}` |
| DELETE | `/api/v1/flows/{id}` | Delete one flow | `{ok:true}` |
| POST | `/api/v1/flows/{id}/meta` | Annotate | `{tags?:[],notes?:"",highlight?:null}`; replacement semantics |
| GET | `/api/v1/flows/{id}/ws` | WebSocket frames | `{messages:[{id,flow_id,ts,from_client,is_text,content(base64)}]}`; at most 500 |
| GET | `/api/v1/sitemap` | Host/path tree | Query `scope_only`; `{roots:[SiteMapNode]}` |

`FlowSummary` fields are listed in [mcp-tools.md](mcp-tools.md#vexor_flows_search). `GET /flows/{id}` returns HTTP/1.1-normalized `req_raw` and decoded `resp_raw` even when the captured version is HTTP/2.

Annotate example:

```json
{ "tags": ["idor", "evidence"], "notes": "Cross-user read confirmed", "highlight": "red" }
```

This replaces all three fields; omitted fields reset.

### Intercept

| Method | Path | Purpose | Body highlights / response |
|---|---|---|---|
| GET | `/api/v1/intercept` | List queue | `{items:[{rid,uid,phase,browser?,ts,request,response?}]}` |
| POST | `/api/v1/intercept/toggle` | Set switches | `{requests?:bool,responses?:bool}`; omitted values unchanged; returns current switches |
| POST | `/api/v1/intercept/resolve_all` | Resolve entire queue | `{action}` where action is `forward` or `drop`; returns `{resolved_count}` |
| POST | `/api/v1/intercept/{rid}/resolve` | Resolve one item | `{action,request?,response?}` where action is `forward` or `drop`; returns `{resolved}` |

Edited `request` must include `scheme`, `host`, `port`, `method`, `path`, `http_version`, `headers` (array of pairs), and optional `body` (base64). Edited `response` must include `status`, `reason`, `http_version`, `headers`, and optional `body`. See [mcp-tools.md](mcp-tools.md#vexor_intercept_resolve) for the full shapes.

Toggling off does not drain the queue. `resolve_all` is REST/CLI-only (no MCP tool).

### Repeater and Logger

| Method | Path | Purpose | Body highlights / response |
|---|---|---|---|
| GET | `/api/v1/repeater` | List persistent tabs | `{tabs:[{id,name,collection,open,target,request_raw,options,history:[entry]}]}` |
| POST | `/api/v1/repeater/tabs` | Create tab | `{name?,from_flow?,target?,raw_request?,options?}`; returns `{tab}` |
| DELETE | `/api/v1/repeater/tabs/{id}` | Delete tab | `{ok:true}`; Repeater state keeps at least one tab |
| POST | `/api/v1/repeater/send` | Send via a tab | `{tab_id?,target,raw_request,options?}`; returns `{entry,resp_raw}`; source=repeater |
| POST | `/api/v1/http/send` | Send via Logger | `{target,raw_request,options?}`; returns `{entry,resp_raw}`; source=logger; no tab |

`RepeaterEntry` fields: `id`, `ts`, `flow_id?`, `target`, `request_raw`, `protocol` (`http1`/`http2`), `response?` (HttpResponse with base64 body), `elapsed_ms?`, `ttfb_ms?`, `error?`.

Notes:

- `POST /repeater/tabs` with `from_flow` ignores `target`/`raw_request`; an optional `name` renames the seeded tab.
- With neither `from_flow` nor a target/request pair, it creates a blank tab.
- `POST /repeater/send` with a valid `tab_id` updates the tab's target/request/options and appends history (max 50). Unknown `tab_id` still sends and records history but does not update a tab.
- These direct sends bypass mitmproxy, so scope filtering and Match & Replace do not apply.
- Transport failures are represented in `entry.error`/`resp_raw:null`, not necessarily an HTTP error.

### Findings

| Method | Path | Purpose | Body highlights / response |
|---|---|---|---|
| GET | `/api/v1/findings` | List findings | `{findings:[Finding]}` |
| POST | `/api/v1/findings` | Create finding | `{severity,title,host?,path?,summary,steps_to_reproduce,impact,flow_ids}`; returns `{finding,markdown}` |
| POST | `/api/v1/findings/clear` | Delete all findings | `{ok:true}`; destructive |
| PUT | `/api/v1/findings/{id}` | Replace finding | Same fields as create plus `id`; full replacement |
| DELETE | `/api/v1/findings/{id}` | Delete finding | `{ok:true}` |

`Finding` fields: `id`, `ts`, `severity`, `title`, `host`, `path`, `summary`, `steps_to_reproduce`, `impact`, `flow_ids[]`. The server does not validate that flow IDs exist; verify manually. Markdown contains exactly Summary, Steps to Reproduce, and Impact.

### Intruder

| Method | Path | Purpose | Body highlights / response |
|---|---|---|---|
| GET | `/api/v1/intruder/jobs` | List jobs | `{jobs:[JobStatus]}` newest first |
| POST | `/api/v1/intruder/start` | Start job | `IntruderConfig`; returns `{job: JobStatus}` |
| GET | `/api/v1/intruder/jobs/{id}` | Job detail | `{status,results:[IntruderResult]}` |
| POST | `/api/v1/intruder/jobs/{id}/cancel` | Cancel job | `{cancelled:bool}` |

`IntruderConfig`:

```json
{
  "name": "IDOR sweep",
  "target": { "host": "api.example.test", "port": 443, "tls": true },
  "template": "GET /v1/account/§1§ HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer ...\r\n\r\n",
  "attack_type": "sniper",
  "payload_sets": [["100", "101", "102"]],
  "concurrency": 8,
  "delay_ms": 0,
  "grep": "private",
  "options": { "timeout_ms": 30000, "normalize_line_endings": true, "update_content_length": true },
  "record_flows": true
}
```

`attack_type` values: `sniper`, `battering_ram`, `pitchfork`, `cluster_bomb`. `concurrency` is clamped `1..64`; Cluster Bomb expansion is capped at 25,000 requests. Cancelling is REST/UI-only (no MCP tool).

### Browsers

| Method | Path | Purpose | Body highlights / response |
|---|---|---|---|
| GET | `/api/v1/browsers` | List live browsers + profiles | `{browsers:[BrowserInfo],profiles:[...]}` |
| GET | `/api/v1/browsers/detected` | Detect executables + profiles | `{detected:[{name,path}],profiles:[...]}` |
| POST | `/api/v1/browsers/launch` | Launch always-headless browser | `{name?,executable?,data_dir?,url?,width?,height?}`; legacy `headless` is accepted but ignored; returns `{browser}` |
| POST | `/api/v1/browsers/{id}/stop` | Stop browser | `{ok:true}`; profile remains |
| POST | `/api/v1/browsers/{id}/data_dir` | Relaunch with profile | `{data_dir}`; same ID/port; returns `{browser}` |
| POST | `/api/v1/browsers/{id}/navigate` | Navigate active tab | `{url}`; returns CDP navigate result |
| POST | `/api/v1/browsers/{id}/reload` | Reload active tab | returns CDP reload result |
| POST | `/api/v1/browsers/{id}/back` | History back | `{ok:true}` |
| POST | `/api/v1/browsers/{id}/forward` | History forward | `{ok:true}` |
| POST | `/api/v1/browsers/{id}/tabs` | Manage tabs | `{action,url?,tab_id?}` where action is `new`, `activate`, or `close`; returns `{browser}` |
| GET | `/api/v1/browsers/{id}/snapshot` | DOM snapshot | `{url,title,text,elements[]}` |
| GET | `/api/v1/browsers/{id}/screenshot` | Screenshot | `{png_base64}` |
| POST | `/api/v1/browsers/{id}/click` | Click | `{selector?,x?,y?}`; coordinates win; returns `{clicked:{x,y}}` |
| POST | `/api/v1/browsers/{id}/type` | Type text | `{selector?,text,clear?,submit?}`; returns `{ok:true}` |
| POST | `/api/v1/browsers/{id}/press` | Press one key | `{key}`; returns `{ok:true}` |
| POST | `/api/v1/browsers/{id}/scroll` | Scroll | `{dx?,dy?}`; returns `{ok:true}` |
| POST | `/api/v1/browsers/{id}/eval` | Evaluate JS | `{expression}`; returns `{result}` |
| GET | `/api/v1/browsers/{id}/cookies` | Read cookies | `{cookies:[...]}`; sensitive |
| POST | `/api/v1/browsers/{id}/mouse` | Low-level mouse | `{kind,x,y,button?,click_count?,delta_x?,delta_y?}`; kind is `move`, `down`, `up`, or `wheel` |
| POST | `/api/v1/browsers/{id}/key` | Low-level key | `{kind,key,code,text?,modifiers?}` |

`BrowserInfo` fields: `id`, `name`, `executable`, `data_dir`, `runtime_dir`, `isolated`, `proxy_port`, `cdp_port`, `headless` (always `true`), `width`, `height`, `running`, `active_tab?`, `tabs:[{id,title,url,active}]`.

Launch behavior matches MCP: executable auto-detection; every browser is forced headless and rendered only in the Vexor viewport. Every launch allocates a new ID; a single relative `data_dir` is project-local, while absolute or slash-containing paths are used as filesystem paths. Two browsers may request the same `data_dir`: the first uses it directly, while the second receives a temporary profile snapshot in `runtime_dir` with `isolated:true`. This is required because Chromium allows only one writer per user-data-dir; changes made by the isolated browser are discarded when it stops. Snapshot `elements` use `ref`, `selector`, `tag`, `text`, `type?`, `name?`, `href?`, `x`, `y` (and optional `role`/`placeholder`), with coordinates in CSS viewport pixels.

The reload/back/forward/press/scroll/mouse/key routes are intentionally not exposed as MCP tools; use them directly only when necessary.

### Utility and events

| Method | Path | Purpose | Body highlights / response |
|---|---|---|---|
| POST | `/api/v1/decode` | Transform string | `{transform,input}`; returns `{output}` |
| POST | `/api/v1/compare` | Line diff | `{left,right}`; returns `{added,removed,unchanged,lines[]}` |
| GET | `/api/v1/events` | Live event stream (WebSocket) | Events: flow new/updated, WS message, intercept queued/resolved, findings/settings/project/browser changes, intruder/log |

`/api/v1/events` is a WebSocket upgrade on the protected router. Browser WebSocket clients may need `?token=<token>` because they cannot set an Authorization header. Never put that URL in shared logs.

### REST-only operations

These are available over REST but have no MCP tool. Use them deliberately, not as a workaround for missing normal tools:

- `POST /api/v1/flows/clear`
- `DELETE /api/v1/flows/{id}`
- `POST /api/v1/intercept/resolve_all`
- `DELETE /api/v1/repeater/tabs/{id}`
- `POST /api/v1/findings/clear`
- `POST /api/v1/intruder/jobs/{id}/cancel`
- `GET/PUT /api/v1/settings`
- `GET /api/v1/events`
- browser `reload`, `back`, `forward`, `press`, `scroll`, `mouse`, `key`

Deleting flows, clearing findings, deleting tabs, and cancelling jobs are destructive relative to the human's work. Confirm intent.

## Safe diagnostic examples

These examples read `api.json` with `jq` and pass the token directly to `curl` without echoing it. The expanded token still appears briefly in the local process argument list, so do not run them on a shared host or with shell tracing. Do not add `set -x`, `curl -v`, or anything that prints the token. Do not paste the resulting token/env into chat.

```bash
API_FILE="${VEXOR_HOME:-$HOME/.vexor}/api.json"
ADDR=$(jq -r '.addr' "$API_FILE")

# Public liveness check
curl -fsS "http://$ADDR/health"

# Authenticated status summary (no token output)
curl -fsS \
  -H "Authorization: Bearer $(jq -r '.token' "$API_FILE")" \
  "http://$ADDR/api/v1/status" \
  | jq '{project, proxy, browsers: (.browsers | length), intercept_pending, total_flows}'
```

Narrow flow search:

```bash
curl -fsS -G \
  -H "Authorization: Bearer $(jq -r '.token' "$API_FILE")" \
  --data-urlencode 'q=browser:b2 status:2xx -ext:png -ext:css' \
  --data 'limit=5' \
  --data 'scope_only=true' \
  "http://$ADDR/api/v1/flows" \
  | jq '{total, flows: [.flows[] | {id, method, status, url}]}'
```

Fetch one flow and print only the URL, status, and cURL (avoid dumping bodies):

```bash
FLOW_ID=42
curl -fsS \
  -H "Authorization: Bearer $(jq -r '.token' "$API_FILE")" \
  "http://$ADDR/api/v1/flows/$FLOW_ID" \
  | jq '{url: .flow.request.host, status: .flow.response.status, curl}'
```

Local decode without sending data anywhere:

```bash
curl -fsS \
  -H "Authorization: Bearer $(jq -r '.token' "$API_FILE")" \
  -H 'Content-Type: application/json' \
  --data '{"transform":"base64_decode","input":"SGVsbG8="}' \
  "http://$ADDR/api/v1/decode"
```

If the API returns `401`, the token is stale or the wrong `api.json` is being read. Re-read the file or restart the client; do not guess tokens. If `api.json` is missing, start `vexor gui` or `vexor serve` (or use `vexor mcp` embedded mode only when an isolated session is intended).

For browser work, still prefer MCP/CLI wrappers so the shared project/browser state is handled correctly.

## Related references

- [../SKILL.md](../SKILL.md) — mandatory rules, first calls, browser procedure.
- [mcp-tools.md](mcp-tools.md) — all 41 MCP tools, arguments, returns, gotchas.
- [vql.md](vql.md) — query syntax used by `flows`, `vexor_flows_search`, and filters.
- [http2.md](http2.md) — experimental HTTP/2 mode and its limitations.
- [smuggling.md](smuggling.md) — exact-wire smuggling and parser-differential workflow.
- [workflows.md](workflows.md) — end-to-end playbooks.
- [troubleshooting.md](troubleshooting.md) — API/browser/proxy diagnostics.
