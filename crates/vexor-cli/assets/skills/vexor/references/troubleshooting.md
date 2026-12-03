# Vexor Troubleshooting

Diagnose the **live** Vexor engine, MCP attachment, project state, browsers, proxy, VQL,
raw HTTP clients, findings, and Intercept without destroying evidence or disrupting the
human's session. Start read-only. Do not restart, kill, delete, clear, or reconfigure
anything until the checks identify the cause and you have consent.

## Ground rules

- The live engine is shared with the human. There is no separate AI workspace or control
  mode.
- Never print or copy the bearer token from `~/.vexor/api.json`, cookies, passwords, CA
  private material, or captured customer data.
- Do not "fix" a problem by starting a second engine, changing `VEXOR_HOME`, deleting a
  profile, clearing flows/findings, or deleting a project.
- Do not use destructive actions as diagnostics: no `kill`, `pkill`, `rm`, database
  writes, `vexor_project_delete`, `vexor_findings_delete`, flow clears, or CA/profile
  deletion.
- A failed check is information, not permission to escalate to a destructive step.

## Live read-only diagnostic bundle

Run these in order and keep the outputs side by side. Stop as soon as the cause is clear.

### 1. Engine status (MCP)

```json
{}
```

to `vexor_status`.

Read:

- `home`, `project`, `project_dir`;
- `proxy.running`, `proxy.listen`, `proxy.pid`, `proxy.error`, `proxy.mitmdump`;
- `intercept_requests`, `intercept_responses`, `intercept_pending`;
- `browsers` (IDs, ports, profiles);
- `total_flows`;
- `ca_cert`.

Healthy: proxy running, expected project, pending intercepts 0, at least the browsers you
expect.

### 2. Project inventory

```json
{}
```

to `vexor_projects_list`. Read `active`, `home`, `projects_root`, and each project's
`name`, `dir`, `db_path`, `size_bytes`, `active`, `updated_ts`.

This is a read. Do not switch projects yet.

### 3. Browser inventory

```json
{}
```

to `vexor_browser_list`; then

```json
{}
```

to `vexor_browser_detect`.

Read `browsers[].id`, `running`, `data_dir`, `proxy_port`, `cdp_port`, `headless`,
`tabs`, `active_tab`, and `profiles`. Detection is read-only and lists executables plus
saved profiles.

### 4. Logs

```json
{}
```

to `vexor_logs_list`.

The engine keeps the last 500 entries as `{ts, level, source, msg}`. Sources include
`proxy`, `mitm`, `browser`, and engine components. Old entries are gone; reproduce the
action before expecting a fresh entry. Do not paste secrets from logs.

### 5. Narrow traffic probe

```json
{ "query": "browser:<BROWSER_ID>", "limit": 5, "offset": 0, "scope_only": false }
```

to `vexor_flows_search`. If the browser is unknown, use a narrow host query instead:

```json
{ "query": "host:target.example.com", "limit": 5, "offset": 0, "scope_only": false }
```

Read `total`, then the summaries' `browser`, `source`, `status`, `error`, `in_scope`.

### 6. Safe shell checks

These are read-only. Substitute values from status; never substitute a token.

```bash
# API record without the secret
jq '{addr, pid, project, ca_cert}' "$HOME/.vexor/api.json"

# Effective home and active project
printenv VEXOR_HOME

# Versions and CA path
vexor --version
vexor ca

# Read-only live client calls (fail if the engine is down)
vexor status
vexor logs
vexor browser list
vexor flows 'browser:<BROWSER_ID>' --limit 5 --json
vexor scope show

# Is the proxy port actually listening?
lsof -nP -iTCP:<PROXY_PORT> -sTCP:LISTEN

# Is the API/proxy PID alive? (read-only)
ps -p <PID> -o pid,ppid,comm

# Is another Chrome process using the same profile? (read-only)
ps aux | rg -- '--user-data-dir=<DATA_DIR>'
```

TLS handshake check through the proxy (read-only GET; no request body, no token):

```bash
curl -sv --proxy http://127.0.0.1:<PROXY_PORT> \
  --cacert "<CA_CERT>" \
  https://target.example.com/ -o /dev/null
```

```bash
openssl s_client -proxy 127.0.0.1:<PROXY_PORT> \
  -connect target.example.com:443 \
  -servername target.example.com \
  -CAfile "<CA_CERT>" -brief
```

Notes:

- `jq` deliberately drops `token`; never run `cat ~/.vexor/api.json`.
- `vexor` without `--project` reads the per-home API record. Do **not** pass
  `--project <name>` to a live client as a diagnostic: resolving an explicit project
  writes it as the active project in `state.json`, which can desync the human's state.
- `lsof`, `ps`, `curl`, and `openssl` are observational. Do not pipe their output into
  `xargs kill` or similar.
- The `curl` check creates a proxy flow; `openssl s_client` may only produce a
  CONNECT/tunnel and handshake log. Either is acceptable for diagnosis; do not delete the
  resulting record.

### 7. Classify before fixing

Use the tables below. For each symptom, the check is read-only. The fix is listed
separately and requires consent when it changes shared state.

## Engine and MCP attach

| Symptom | Likely cause | Read-only check | Safe fix |
|---|---|---|---|
| MCP call fails with connection refused / no API record | Engine not running, or API file removed | `jq` the API file; `ps -p <api_pid>`; `lsof` proxy port; `vexor status` | Ask the human to start the GUI or `vexor serve`; then restart the MCP client |
| `vexor_status` shows an unexpected `home`/`project` | `VEXOR_HOME` differs, an explicit project was used, or the client attached to another engine | Compare status `home`/`project` with the API file and `printenv VEXOR_HOME` | Stop the wrong MCP server; restart it against the live home; do not change `VEXOR_HOME` for the human |
| Status looks healthy but the GUI is not updating | Two engines / stale API file; MCP started an embedded engine | Compare API `pid` with the GUI/proxy PIDs; `status.home`/`project_dir`; check `api.json` mtime | Stop the duplicate MCP process after consent; restart the real engine; restart one MCP client |
| MCP starts an embedded engine unexpectedly | API file exists but `is_alive()` failed, so the MCP server opened its own engine and rewrote `api.json` | API `pid` dead; status `project_dir`; logs show a new proxy start; port conflict | Stop the embedded MCP server; confirm the real engine's port; restart the real engine/MCP. Never run two engines on one home |
| API returns 401 unauthorized | Stale token in a client, API file rewritten by another engine, or a copied token | Compare the client's configured token with the API file **without printing it**; restart the client | Restart the MCP/CLI client so it re-reads `api.json`; do not paste the token anywhere |
| MCP tool missing, old arguments required, or removed tool still shown | Client cached an old `tools/list`; running binary older than docs; server was not restarted | Client's `tools/list`; count tools; compare names with the current 41-tool catalog; `vexor --version` | Restart the MCP server process/client. If the binary is older, ask the human to rebuild/restart Vexor. Report the mismatch rather than using removed tools |
| `unknown tool: ...` | Tool not in the running binary's catalog | `tools/list`; tool name spelling | Use a current tool; restart the server if the catalog is stale. Do not call removed `vexor_browser_control` or pass `force` |
| Tool call hangs for ~20 s then fails | Proxy bridge did not connect; embedded engine/proxy startup failed; port conflict | Status `proxy.running`, `proxy.error`; logs; `lsof` port; API PID | Resolve the port/bridge error; restart the engine once. Do not spawn repeated embedded engines |
| MCP client reports invalid JSON / parse errors on stdout | Something wrote non-protocol text to stdout (banner, shell job control, wrapper logging, `tee`) | Inspect how the client launches `vexor mcp`; confirm diagnostics go to stderr | Launch `vexor mcp` directly with no shell banner and no stdout redirection; restart the client. All logs must stay on stderr |
| API responds but the client sees stale project data | Client attached to a different project than the GUI; `state.json` changed | Status `project`; project list `active`; API file `project` | Restart the client; use `vexor_project_switch` only with explicit intent. Do not edit `state.json` |
| `api.json` keeps changing | Multiple MCP servers or embedded engines racing to write it | File mtime; PIDs; logs | Keep exactly one engine and one attach path; stop duplicate MCP servers after consent |

## Project and state mismatch

| Symptom | Likely cause | Read-only check | Safe fix |
|---|---|---|---|
| Findings/flows missing after a restart | Wrong active project; explicit project resolution; project switched | `vexor_status.project`; projects list; project dirs | Switch back explicitly with user consent; findings do not migrate |
| Browser profiles missing | Profiles are per project; switch created a new project | `vexor_browser_list` `profiles`; project `browsers/` listing via status path | Re-login with the correct project, or switch back. Do not copy profiles between projects casually |
| Flow ID returns different data | Flow IDs are project-local | Status project; fetch the flow and compare host/path | Re-establish evidence in the active project; never cite the old ID |
| Scope seems reset | Scope is per project; new project inherits only proxy bind defaults | `vexor scope show`; status project | Re-apply the intended scope explicitly, preserving existing patterns |
| `state.json` active project disagrees with status | CLI `--project` wrote `state.json`, or an engine is serving another project | Compare `state.json`, API `project`, and status | Restart/switch explicitly. Do not edit files by hand |
| Started with `--project X` but status shows `Y` | With a live `api.json`, MCP/CLI attach to the running engine regardless of the requested project; the explicit project mainly selects paths for an embedded engine | Status `project`; how the client was launched; `state.json` | Omit `--project` for live attach; use `vexor_project_switch` when a project change is intended. Restarting the client does not change the live project |
| Project switch closed browsers/tabs | By design: switch stops all browsers and forwards intercepts | Status browsers empty; logs | Re-launch and re-login only with consent; explain the side effect |
| Finding created in the wrong project | Active project changed mid-task | `findings_list` in both projects; status project | Do not delete/copy blindly; verify with the human and recreate in the correct project if authorized |

## Browser detection, launch, profiles, and human sessions

| Symptom | Likely cause | Read-only check | Safe fix |
|---|---|---|---|
| `vexor_browser_detect` returns no executables | No Chromium-family browser installed; PATH/standard paths empty; invalid `VEXOR_BROWSER` | Detect output; `echo "$VEXOR_BROWSER"`; check the known install path | Install a supported browser or configure `browser_executable` in Vexor settings; do not silently install |
| Launch: "No compatible Chromium/Chrome/Brave/Edge browser found" | Detection failed or explicit `executable` is wrong/nonexistent | Detect output; test the executable path exists | Pin a valid detected path, or report the missing browser |
| Launch: "timed out waiting for Chrome DevTools endpoint on port N" | Profile lock/singleton, Chrome crashed, wrong executable, quarantine/permissions | `vexor_browser_list`; `ps aux \| rg -- '--user-data-dir=<DATA_DIR>'`; logs; try detection | Use a distinct `data_dir`; close the other Chrome **with consent**; verify the executable. Do not delete the profile |
| Browser registers then `running:false` | Chrome exited immediately (lock/crash) | Logs; `ps`; status browser entry | Relaunch with a new profile; report if it persists |
| Chrome opens as a desktop window | An old build/request used headed mode, or an external Chrome was launched outside Vexor | `vexor_browser_list` headless flag; process args should contain `--headless=new` | Use the current build; all managed launches force `--headless=new` and ignore legacy `headless:false`. Close the stray external window and relaunch from Vexor |
| Human needs to interact with the browser | Managed browsers are intentionally headless | Browser list; Vexor Browsers tab | Use the live viewport in the Browsers tab; do not request a headed browser |
| Same profile is used by two identities | Incorrect `data_dir` choice | Browser list `data_dir`, `runtime_dir`, `isolated` | Use distinct profiles (`user-a`, `user-b`); change only the browser you own. A second browser on the same `data_dir` starts from an isolated snapshot, not a shared live session |
| `vexor_browser_change_data_dir` loses login | It relaunches the browser with a new user-data-dir; cookies are per profile | Browser list before/after; snapshot URL/title | Re-login manually; preserve the original profile if you need the old session |
| Human's own Chrome is open and launch fails | Chrome profile singleton lock; Vexor cannot share that user-data-dir | `ps` for the profile; detect output; `isolated` in BrowserInfo | Vexor retries once with an isolated profile snapshot. Never attach to the human's personal profile; close the other process only with consent |
| `vexor_browser_stop` says browser not found | Already stopped; wrong ID; project switched | Browser list | Re-list; do not fabricate IDs |
| Browser uses the main proxy port instead of its own | Not launched by Vexor, or the per-browser port mapping was lost | Status `proxy.listen` vs browser `proxy_port`; flows' `browser` field | Relaunch with `vexor_browser_launch`; never configure a personal browser manually |
| Browser shows a certificate error | It is not a Vexor-managed browser (managed Chrome is launched with certificate-ignore) | Browser list; executable; `data_dir` | Use a Vexor-managed browser. Do not weaken the human's global certificate settings |

## No attributed traffic

| Symptom | Likely cause | Read-only check | Safe fix |
|---|---|---|---|
| No flows at all after browser actions | Proxy stopped; browser not managed; requests failed before the proxy; ignored hosts | Status `proxy.running`, `proxy.error`; browser `proxy_port`; logs; navigate a simple in-scope URL | Start proxy with `vexor_proxy_control { "action": "start" }` after checking the error; use a managed browser |
| Flows exist but `browser` is null | Request arrived on the main/proxy port or from another client; second engine; proxy port mapping lost | Compare flow host/time with the browser action; browser list ports; logs | Use the managed browser; relaunch if its port mapping is missing; keep one engine |
| Only `source:logger`/`repeater` flows | Those tools are direct clients; they never use the browser | `source` field on summaries | Expected. Use the browser when you need attributed web traffic |
| Browser flows exist but not under `browser:b2` | Wrong ID; multiple browsers; request came from another profile | Browser list; flow `browser`; narrow host query | Use the correct ID; do not guess |
| A host never appears | `ignore_hosts` passes it through without TLS interception; non-HTTP protocol; connection failed | Settings/ignore list (UI/CLI), logs, flow errors | Remove the ignore only with consent; otherwise accept that passthrough traffic is not captured |
| Expected flow was never recorded | Proxy `drop_filter` matched it; pending request; error; browser action never sent | Logs; `-has:resp`; flow error; repeat the action | Narrow/remove the drop filter only with consent; reproduce the action and inspect errors |
| Traffic stops after a project switch | Switch stops all browsers by design | Status browsers; logs | Relaunch and re-login with consent |
| Traffic stops after proxy restart | Browsers remain but their ports must be re-registered; check status and browser list | Status `proxy.listen`; browser `proxy_port`; lsof | If ports are missing, restart the browser (with consent) so its dedicated port is re-added |

## No flows, VQL, pagination, and scope

| Symptom | Likely cause | Read-only check | Safe fix |
|---|---|---|---|
| `flows_search` total is 0 | Wrong query, browser/source, project, scope, or no traffic | Empty query `limit:5`; `scope_only:false`; status project/total; browser list | Remove one constraint at a time; verify attribution and project |
| `VQL syntax error` | Unterminated quote, bad regex, missing `)`, stray `)` | Reproduce with a minimal query; check quote pairs | Fix syntax. This is an error, not an empty result |
| A field silently matches nothing | Unknown key or missing operator becomes a bare URL term | Try a known summary field; quote only the value | Use a documented key/operator; see [vql.md](vql.md) |
| `resp:` finds nothing although the response is visible | No response/body; body is binary; full-flow load failed; scope filter | `flow_get` `resp_raw`; `has:resp`; status; `flow.error` | Search `status`/`mime` first, fetch the flow, use `body:` only when a body exists |
| `browser:b1` excludes Logger/Repeater/Intruder | `browser` is empty for direct-tool flows by design | Check `source`; compare `source:logger` | Use source-specific queries; list browser IDs explicitly |
| `status!=2xx` matches everything | Numeric `!=` with a class is always true | Check the query; use `-status:2xx` | Rewrite as `-status:2xx` |
| Scope hides results | `scope_only:true`, `scope:false`, include/exclude changed | `vexor scope show`; query with `scope_only:false`; `scope:true/false` | Use the intended scope query. Do not rewrite the human's scope as a shortcut |
| `history_only_in_scope` hides traffic in the GUI but API still returns it | It is a UI display default, not an engine filter | Compare UI and `vexor flows` output | Use `scope_only:true` when you want the API filter |
| Pagination misses flows or repeats them | Live capture shifts offsets; newest-first order | Compare `total`; check `id` ranges; small pages | Page by `id` ranges or fetch exact IDs instead of large offsets |
| `limit` seems ignored | API caps at 2000; MCP defaults 50; `limit:0` returns only total | Response `flows` length and `total` | Use legal limits and explicit pagination |
| `total` > returned flows | Normal: `limit` applies after matching | `total`, `flows.length`, `offset` | Page or narrow the query |
| Regex query is slow | Large/unanchored regex over many full bodies; each candidate is scanned | Query shape; candidate count via a cheap prefix | Anchor and simplify; narrow with summary fields first |
| Notes text not found | There is no `notes:` field | Query; `has:notes` | Use `has:notes` then fetch flows; notes are not full-text searchable |
| Quoted phrase returns nothing | Quoting the whole term makes it a URL phrase | Compare `path:"foo bar"` vs `"path:foo bar"` | Quote only the value |
| `param:x` misses JSON/multipart values | `param` matches names, not values; nested/array JSON is not parsed | `flow_get` request body | Inspect the body directly; narrow with `reqbody:` |
| `mime:json` misses a JSON body | Content-Type is `text/plain` (kind `text`) | Response header | Search `body:` or `resp:` with a cheap prefix |
| `ext:png` misses assets | Extension is derived from the last path segment; no extension or query-only path yields empty | Flow path/ext | Use `mime:image` or explicit path patterns |

## TLS handshake and CA

| Symptom | Likely cause | Read-only check | Safe fix |
|---|---|---|---|
| Log: `client TLS handshake failed for <sni> (client does not trust the Vexor CA?)` | External client (curl, script, mobile app) does not trust the mitmproxy CA | Logs; `vexor ca` / `api.json.ca_cert`; test with `curl --cacert` | Point the client at the CA, or use a managed browser. Do not disable verification globally on the human's machine |
| Browser works but curl fails | Managed Chrome is launched with `--ignore-certificate-errors`; curl verifies | Compare browser vs curl; CA path | Use `--cacert "<CA_CERT>"` or `--proxy` with the CA; keep verification on |
| CA trust stopped working | mitmproxy confdir/CA was regenerated or removed | `vexor ca`; file exists; logs | Re-trust the current CA. Do not delete `~/.vexor/mitmproxy/` |
| Pinned client fails even with the CA | Certificate/public-key pinning | Client error/log; compare with browser | Known limitation; do not bypass pinning without authorization. Report it |
| `ignore_hosts` host has no decrypted flows | Host is configured to pass through without interception | Settings/ignore list; logs | Expected. Remove the entry only with consent if interception is required |
| Logger `TLS handshake` | Wrong port/scheme, IP target with wrong SNI, h2-only endpoint | Compare target to captured flow; try `options.sni`; test browser | Fix host/port/tls; set `sni`; enable experimental `http2` only if the endpoint requires h2 |
| HTTP/2 ALPN error | TLS server did not select h2, or endpoint does not support h2 | Error text; target capability; try HTTP/1.1 intentionally | Use an h2-capable endpoint/SNI or disable `http2`; Vexor will not silently downgrade |
| HTTP/2 malformed headers | HTTP/1 connection-specific header or Transfer-Encoding reached h2 | Raw headers; enabled flags | Remove `connection`, `keep-alive`, `upgrade`, `proxy-connection`, and TE; the current h2 client cannot send H2.TE |
| HTTP/2 stream reset after CL mutation | Front-end/server rejected mismatched Content-Length or protocol state | Compare HTTP/1.1 baseline; status/error; flow | This may be the protection behavior. Reproduce only with authorization and inspect impact, or accept a negative result |
| HTTP/2 handshake fails on cleartext | Endpoint does not support h2c prior knowledge | Port/target; whether TLS is required | Use TLS with ALPN h2; Vexor does not perform h2c Upgrade |
| HTTP/2 source view shows HTTP/1 request | Expected: Vexor converts the logical request; HPACK/frame bytes are not exposed | UI note; docs | Use HTTP/1.1 exact-wire for CRLF-based smuggling; H2 high-level mode is not a frame editor |
| Upstream TLS error in proxy logs | Target handshake failure, DNS, SNI, or network; upstream certs are not verified (`ssl_insecure=true`) | Logs; browser navigation; `openssl s_client` to the target | Diagnose network/SNI. Do not conclude it is a CA trust problem on the client |
| Managed browser reports `ERR_PROXY_CONNECTION_FAILED` | Proxy stopped/crashed; browser port not listening | Status proxy; `lsof` browser `proxy_port`; logs | Restart proxy/engine with consent; browser may need relaunch |
| CA private key exposure risk | Key material lives under the mitmproxy confdir | Do not read/copy it | Never share it. Treat the confdir as secret |

## Blank page and proxy failures

| Symptom | Likely cause | Read-only check | Safe fix |
|---|---|---|---|
| Blank page, spinner, or Chrome error page | Intercept queued; proxy down; TLS failure; upstream down; DNS | Snapshot `title`/`url`; screenshot; status `intercept_pending`, `proxy.error`; logs; flows `error` | Resolve intercepts; restart proxy with consent; fix target; re-navigate |
| Status `proxy.running:false` with an error | mitmdump missing; port conflict; bridge failed within 20 s | `proxy.error`, `proxy.mitmdump`, logs; `lsof` proxy port | Install mitmproxy or set `VEXOR_MITMDUMP`; free the port (with consent); restart once |
| Status flips running→false shortly after start | mitmdump spawned but never connected to the bridge (bad port/mode/confdir) | Logs around start; `proxy.pid` alive?; API/PID checks | Restart the engine after fixing config; do not loop restarts |
| Port already in use | Another process/engine holds `proxy.listen` | `lsof -nP -iTCP:<PORT> -sTCP:LISTEN`; API PIDs | Identify the process; stop a duplicate Vexor only with consent; do not kill unrelated services |
| Browser proxy port not listening | Browser was stopped/failed; per-browser port not re-registered | Browser list `running`/`proxy_port`; `lsof` | Relaunch the browser (consent) so the engine adds its port |
| Every request 502/407 | Upstream proxy setting wrong or requires auth | Settings (UI/CLI); logs; flows | Fix upstream proxy with consent; do not guess credentials |
| Traffic works but all HTTPS sites fail | CA/interception or `ignore_hosts` issue; system proxy misconfiguration | Browser error text; logs; `curl --cacert` | Use managed browser; trust the CA for external clients |
| Stopping the proxy froze pending requests | Proxy stop resolves pending intercepts (forward), browsers remain; traffic stops | Status; intercept pending | Restart proxy with `vexor_proxy_control { "action": "start" }`; verify browser ports |
| `vexor_proxy_control` start fails | Port/bind conflict, mitmdump missing, bad settings | `proxy.error`; logs; lsof | Fix the underlying error; do not start a second engine |

## `flow_get` has no response

| Observation | Meaning | Check | Next step |
|---|---|---|---|
| `flow.response` is null, `flow.error` is null | Request is still pending or was recorded before a response | Wait briefly; re-fetch; check browser still loading | Treat as pending; do not cite as evidence |
| `flow.response` null, `flow.error` set | TLS/connection/stream error, or dropped by Intercept | Read the error text; logs; intercept list | Diagnose the error; a dropped flow is not server behavior evidence |
| `ws:true` | WebSocket handshake; frames are separate | `flow_ws_messages`; handshake status 101 | Use the handshake flow + frames, not a body |
| `resp_raw` shows headers but no body | Response exists with an empty body (HEAD/204/304 or a genuinely empty body) | `flow.response.status`, headers, `len`, `resp_body_decoded` | Expected; inspect headers/status |
| `resp_body_decoded` looks like binary garbage | Unsupported `Content-Encoding` (decoding falls back to raw bytes) or genuinely binary content | `Content-Encoding`; `flow.response.body` is base64 | Inspect the encoding and use base64/hex deliberately; do not treat it as readable text |
| 404 flow not found | Deleted flow or wrong project | Status project; search by ID | Re-collect evidence; never invent an ID |
| Response body base64 in `flow` JSON | Serde encodes bodies as base64 | Use `resp_raw`/`resp_body_decoded` | Do not paste base64 as a response |

## Logger and Repeater failures, raw HTTP, SNI, Content-Length

| Symptom | Likely cause | Read-only check | Safe fix |
|---|---|---|---|
| `connect <host>:<port>` | DNS/port/target down; `tls` mismatch | Compare with captured flow; browser navigation; status | Fix host/port/tls; do not assume server failure from one error |
| `TLS handshake` | Wrong SNI, IP target, port/scheme mismatch, h2-only endpoint | Target vs URL; try `options.sni`; `openssl` against the target | Set correct host/sni/tls; use HTTP/1.1-capable endpoint |
| `timed out after N ms` | Slow endpoint, streaming/SSE, wrong Content-Length, connection blackhole | Response type in browser; `Content-Length`; timeout | Raise timeout modestly; fix length; do not create unbounded jobs |
| Target returns 400 | Malformed request line, missing `Host`, bad length, absolute-form URI, invalid body | Compare `raw_request` with `req_raw` | Use origin-form path, `Host`, exact body, correct headers |
| Target returns 401/403 | Missing/expired token/cookie; secure authorization check | Inspect request identity; replay browser baseline | Fix identity; do not call a secure 403 a vulnerability |
| Body appears truncated | `max_response_bytes` reached; server closed; HEAD/204 | Status/headers; `entry.response.body` length | Raise limit only within reason; inspect status |
| Response bytes differ between `entry.response.body` and `resp_raw` | `entry...body` is base64 raw (possibly compressed); `resp_raw` is decoded and may drop `Content-Encoding` | Compare headers/encoding | Use `resp_raw` for reading; use base64 only when byte fidelity matters |
| Request with edited body hangs | Stale `Content-Length` | Raw request headers | Let `update_content_length:true` recalculate; if testing malformed lengths, expect hangs |
| Chunked request not updated | `prepare` skips Content-Length when `Transfer-Encoding: chunked` is present | Raw headers | Manage chunk framing yourself; raw client sends bytes as given |
| CRLF problems | Input used LF-only or mixed endings | Raw request or Repeater Escaped/Hex view | For conventional requests use `normalize_line_endings:true`; for byte-exact work set it false and verify in Escaped/Hex |
| Duplicate `Content-Length` | In normalized mode only the first matching line is rewritten; exact mode can preserve or update all lines | Raw headers; History Req/Resp CL (amber) | Use `normalize_line_endings:false, update_content_length:false` to send duplicates verbatim; if updating, `update_content_length:true` with normalization off rewrites every CL line |
| Exact bytes differ from editor | Raw editor pasted text normalized by clipboard/UI; hidden special chars | Repeater Escaped/Hex; prepare preview | Inspect Escaped/Hex; use `\r\n` explicitly where required; use `--exact`/both options false |
| Request has CL and TE simultaneously | Deliberate smuggling/parser-differential mutation or copied header | History Req CL amber, TE badge; `flow_get` headers | Verify both headers are intentional; use isolated authorized target and low rate |
| Synthetic Host missing | Raw client sends bytes as-is; it does not synthesize headers | Compare request | Always include `Host`; `flow_get`'s `req_raw` may synthesize it for display only |
| Repeater send succeeds but tab has no history | Unknown/stale `tab_id`; the send still returned an entry | `repeater_tabs`; entry `flow_id` | Re-list tabs, use a valid ID, or create a new tab |
| `repeater_create from_flow` 404 | Wrong project/deleted flow | Status; `flow_get` | Create from a live flow or custom target/raw request |
| Repeater response differs from browser | No cookies/redirects/JS/Origin/Referer; HTTP/1.1 only; proxy rules bypassed | Compare request headers | Add explicit headers/cookies; follow redirects manually; do not claim browser equivalence |
| Logger flow not recorded | Raw request failed to parse into a flow; malformed request line | `entry.flow_id` null; `entry.error`; raw string | Fix the request; resend |
| Logger/Repeater changes not seen by Intercept/Match & Replace | They connect directly, not through the proxy | Flow `source`; settings | Use the browser when proxy rules must apply |
| Self-signed target cert "should" fail but works | Raw client disables certificate verification by design | None needed | Expected; do not rely on it for pinning tests |

## Findings create/update errors

| Symptom | Likely cause | Read-only check | Safe fix |
|---|---|---|---|
| Create returns 422 / missing field | Required field absent: severity, title, summary, steps_to_reproduce, impact, flow_ids | Tool arguments; schema | Send all required fields; `flow_ids` must be a non-empty array in the MCP schema |
| Invalid severity | Not one of `info`, `low`, `medium`, `high`, `critical` | Arguments | Use the exact lowercase value |
| Update fails or wipes fields | Update is a full replacement; omitted `host`/`path` become empty; omitted fields fail validation | `findings_list`; current finding | Fetch the finding, resend every field you want to keep |
| Finding exists but is invisible | Wrong project | Status project; `findings_list` in both projects | Switch intentionally or recreate in the correct project; do not assume migration |
| Flow ID rejected or evidence wrong | IDs are integers, project-local, and not validated for existence | `flow_get` each ID; status project | Cite only inspected, existing flows from the active project |
| Empty `flow_ids` accepted by server | The server does not enforce minimums; the MCP schema does | Arguments | Do not rely on server leniency; always include confirmed evidence |
| Markdown looks broken | Extra `##` headings or malformed sections inside a field | Returned `markdown` | Keep fields to prose for Summary/Steps/Impact; no extra headings |
| Duplicate findings | No deduplication check | `findings_list` before create | Update the existing finding (full replacement) or skip |
| Delete appears to succeed for a nonexistent ID | Delete is idempotent; an absent ID is not an error | `findings_list` confirms the finding is already gone | Expected; verify the ID and intent before any further destructive action |
| Sensitive data in report | Token/cookie/customer data pasted into fields | Review text and evidence | Remove before creating/updating; use redacted descriptions |

## Intercept stuck

| Symptom | Likely cause | Read-only check | Safe fix |
|---|---|---|---|
| Browser hangs; requests never complete | Intercept enabled and items are queued | `vexor_status.intercept_pending`; `vexor_intercept_list` | Resolve each item (`forward`/`drop`) promptly |
| Toggle seems ineffective | No booleans sent; settings already matched | Status `intercept_requests`/`intercept_responses` | Send explicit `{requests:true|false, responses:...}` |
| Cannot disable / requests still queued | Turning interception off stops new holds but does not drain existing queue | `intercept_list` still non-empty | Resolve items, or use `vexor intercept forward-all` with human agreement |
| `resolved:false` | Wrong/stale `rid`, already resolved | Re-list queue | Use a fresh `rid` |
| Edit rejected | Wrong object shape, non-base64 body, invalid headers | Error text; item shape | Send full `HttpRequest`/`HttpResponse` with `headers:[[name,value]]` and base64 body |
| Response edit had no effect | Item phase was request, or edit shape invalid | Item `phase`; response field | Resolve at the matching phase |
| Only some requests queue | `intercept_filter` or `intercept_only_in_scope` is set | Settings/UI; status | Expected; adjust filter only with consent |
| Human's browser is frozen | Pending queue from your test | `intercept_list`; logs | Forward/drop immediately, apologize, disable interception |
| Enabling Intercept froze startup traffic | Requests are paused before the page loads | Queue list | Forward them; do not leave Intercept on during navigation-heavy work |

Safe escape hatch (CLI, with consent): `vexor intercept forward-all`. This forwards all
queued items. Do not use `drop-all` unless dropping the human's traffic is explicitly
intended.

## Screenshot and eval issues

| Symptom | Likely cause | Read-only check | Safe fix |
|---|---|---|---|
| Screenshot is blank/black | Headless paint timing; Chrome error page; tab not visible | Snapshot `url`/`title`; screenshot again after a short wait; navigate | Re-snapshot, re-navigate, retry; check proxy/TLS if the page is an error page |
| Screenshot does not show content below the fold | MCP captures the viewport only | Compare snapshot `text` (up to 4000 chars) | Use snapshot text; scrolling via MCP is not exposed. Do not script the page just to produce a screenshot |
| Screenshot tool returns an image but the client shows nothing | MCP returns an image content block, not text | Client rendering; CLI fallback `vexor browser screenshot <id> <out.png>` | Use a client that renders images, or save via CLI |
| `eval` throws `JS exception` | Syntax/runtime error in the expression | Expression; browser console unavailable via MCP | Fix the expression; use small read-only probes |
| `eval` returns null | Expression evaluated to `undefined`; promise resolved to undefined; DOM node not returnable by value | Expression | Return primitives/JSON-serializable values |
| `eval` result is `{}` or unexpected | `returnByValue` cannot serialize the value (DOM node, function, circular object) | Expression | Extract a string/number/plain object explicitly |
| `eval` fails in an iframe/cross-origin context | Evaluation runs in the active top-level tab | Snapshot URL; page structure | Use snapshot/coordinates; cross-origin iframe automation is not supported |
| Click "selector not found" | Stale selector, hidden element, iframe, shadow DOM, or dynamic re-render | Fresh snapshot; element visibility | Use a fresh selector; try coordinates; accept iframe/shadow limitation |
| Click hits the wrong element | Coordinates shifted after scroll/re-render; device scale | Snapshot bounding coordinates; screenshot | Re-snapshot immediately before clicking; prefer selectors |
| Typed text does not update the app | Direct value set (`clear`) skipped framework events; `insertText` not enough for some widgets | Snapshot field value; network flow | Click the field, type without `clear`, trigger the app's normal submit; do not fake state with scripts |
| `tab ... not attached` | New/activated tab not attached yet; stale tab | Browser list tabs; active tab | Activate/navigate, snapshot, retry; close only task tabs |
| Cookies look empty | No cookies for the current context; page not loaded; different profile | Snapshot URL; cookies response | Navigate first; verify the profile. Do not copy cookies between identities |
| Snapshot omits an element | Hidden/zero-size/iframe/shadow DOM, or over 150 elements | Screenshot; page text | Use coordinates or a narrower page state; accept the visibility limit |

## Known limitations

- The catalog has exactly 41 tools. Removed/never-present: `vexor_browser_control`,
  human/AI "control mode", passive scanner, `force` arguments.
- Browser launch always auto-detects unless `executable` is supplied, and **always creates
  a new browser ID/port** in **headless mode**. The page is visible only in Vexor.
- Snapshot returns the top document only, up to 150 visible interactive elements and 4000
  characters of text. No shadow-DOM or cross-origin iframe traversal.
- Screenshot is viewport-only and returned as an image block over MCP.
- `vexor_browser_eval` returns JSON-serializable values; DOM nodes/functions/circular
  objects do not survive `returnByValue`.
- No MCP tool for scrolling, pressing arbitrary keys (only typing/Enter via `submit`),
  Repeater-tab deletion, flow deletion, clearing flows/findings, reading settings/scope
  (use `vexor scope show`), reading Match & Replace rules, or cancelling Intruder jobs.
- Logger/Repeater/Intruder default to direct HTTP/1.1 clients. Experimental HTTP/2 is
  opt-in via `http2:true`/`--http2`; it uses the h2 stack and does not expose arbitrary
  HPACK frames or malformed frame control. The h2 stack rejects Transfer-Encoding and
  other connection-specific headers. No automatic cookies/redirects/JavaScript, no
  Intercept/Match & Replace for direct sends. Self-signed upstream certs are accepted; SNI
  can be overridden.
- WebSocket has no raw replay tool; frames are capped at 500 by the API; frame content is
  base64.
- Intruder expansion is capped at 25,000 requests for `cluster_bomb`; no MCP cancel.
- Finding `flow_ids` are not validated for existence or relevance; updates replace all
  fields; `host`/`path` omitted on update become empty.
- `vexor_flow_annotate` replaces all metadata; omitted tags/notes/highlight are cleared.
- Project switch stops all browsers, forwards pending intercepts, cancels Intruder jobs,
  and isolates findings/flows/profiles. There is one engine per `VEXOR_HOME`; the last
  process to write `api.json` wins.
- `history_only_in_scope` is a UI display default, not an API/storage filter.
- The CA is shared per Vexor home. External clients must trust it; pinned clients cannot
  be made to work by trusting it. Never expose CA private material.
- Logs are a 500-entry in-memory ring; older entries are lost.
- MCP stdio requires one JSON-RPC object per line on stdout; any non-protocol stdout
  output breaks the client.
- The local API is bearer-token protected and intended for local clients. Do not expose
  it or the token remotely.

## Final validation checklist

After any fix, verify all of these:

- [ ] `vexor_status` returns the expected `home`, `project`, `project_dir`.
- [ ] `proxy.running` is true and `proxy.error` is null.
- [ ] `proxy.pid` is alive and `proxy.listen` is listening (`lsof`).
- [ ] `intercept_requests`/`intercept_responses` are in the intended state and
      `intercept_pending` is 0.
- [ ] `vexor_browser_list` shows the expected browsers, `running:true`, distinct
      `data_dir`/`proxy_port`, and `headless:true` for every managed browser.
- [ ] A navigation in each managed browser produces a flow with the matching
      `browser:<id>` and `source:proxy`.
- [ ] A narrow VQL query returns the expected flows and `total`; no syntax errors.
- [ ] Scope is the intended project scope (`vexor scope show`), and `scope_only` queries
      behave accordingly.
- [ ] Logger returns a `flow_id` and `source:logger`; a Repeater send returns a `flow_id`
      and `source:repeater`, and tab history is updated only when a valid `tab_id` was
      used.
- [ ] Findings list is free of duplicates; every finding's flow IDs resolve in the
      active project and were inspected.
- [ ] The MCP client's `tools/list` shows exactly the current 41 tool names, with no
      `vexor_browser_control`, no control-mode tool, and no `force` argument.
- [ ] MCP stdout carries only JSON-RPC; diagnostics are on stderr.
- [ ] No token, cookie, password, CA private material, or customer data appears in chat,
      logs quoted into chat, notes, findings, or handover text.
- [ ] No flows, findings, projects, profiles, or CA material were deleted as part of
      diagnosis.
- [ ] The human's browsers/tabs and login sessions remain usable, and the final state is
      reported to them.
