---
name: vexor
description: Operate Vexor's intercepting web proxy, shared human+AI browsers, project-isolated traffic, VQL search, Logger, Repeater, Intruder, Intercept, and AI-authored findings through MCP or the `vexor` CLI. Use for inspecting web traffic, browser automation, raw HTTP replay, and authorized web security testing.
---

# Vexor — Shared AI + Human Web Security Workspace

Vexor combines an intercepting HTTP/WebSocket proxy, managed browsers, raw HTTP tooling, and project-local evidence. An AI agent and a human operator use the same live engine and can work **simultaneously**, including across multiple browsers; no handoff is needed.

- Each managed browser (`b1`, `b2`, …) has an isolated browser session and a dedicated proxy port. Its traffic is searchable with `browser:b1`, `browser:b2`, and so on.
- Vexor automatically detects installed Chrome, Chromium, Brave, and Edge executables. An explicit executable path is optional.
- Projects isolate flows, findings, Repeater tabs, settings, and browser profiles. A profile name is relative to the active project; an absolute `data_dir` selects an explicit directory.
- The desktop UI and `vexor serve` share the live API recorded in `~/.vexor/api.json`. MCP and CLI calls attach to that engine, or MCP starts an embedded engine when none is running.

Only test systems and data you are authorized to assess.

## 1. Connect and select a project

Check the engine with `vexor status` or `vexor_status` (`{}`). Start the desktop UI with `vexor gui`, a daemon with `vexor serve`, or configure `vexor mcp` as an MCP stdio server.

Before collecting evidence, identify and select the intended project:

1. `vexor_projects_list` with `{}` returns the active project, available projects, and projects root.
2. `vexor_project_switch` with `{ "name": "acme" }` switches the shared engine to that project.
3. Use `vexor_project_delete` with `{ "name": "old-project" }` only when project deletion is explicitly intended.

Do not mix evidence from different projects. Re-check the active project after a switch before creating findings.

## 2. Use shared browsers

### Detect and launch

Call `vexor_browser_detect` with `{}` to list detected executables and profiles available in the active project. Then launch with automatic detection:

```json
{
  "name": "User A",
  "data_dir": "user-a",
  "url": "https://target.example.com/login",
  "width": 1440,
  "height": 1000,
  "headless": true
}
```

Pass this object to `vexor_browser_launch`. `data_dir: "user-a"` is a project-relative profile name. Use an absolute path such as `/work/profiles/user-a` only for an external profile. To override detection, add `"executable": "/absolute/path/to/browser"`. Omit `headless` or set it to `false` when a visible browser is desired. The response contains the browser ID, tabs, proxy port, and effective data directory.

Launch additional browsers for other roles, for example `User B` with `data_dir: "user-b"`. The human can interact in the desktop UI while the AI calls tools on the same browsers. Keep role and profile attribution clear in notes and reports.

### Inspect and act

For a returned ID such as `b1`:

1. `vexor_browser_snapshot` — `{ "id": "b1" }` returns the active page URL, title, text, and interactive elements with selectors and coordinates.
2. `vexor_browser_click` — `{ "id": "b1", "selector": "button[type=submit]" }`, or supply numeric `x` and `y` instead of `selector`.
3. `vexor_browser_type` — `{ "id": "b1", "selector": "input[name=email]", "text": "alice@example.com", "clear": true, "submit": false }`.
4. `vexor_browser_navigate` — `{ "id": "b1", "url": "https://target.example.com/account" }`.
5. `vexor_browser_eval` — `{ "id": "b1", "expression": "document.title" }` for page JavaScript.
6. `vexor_browser_screenshot` and `vexor_browser_cookies` — `{ "id": "b1" }` for visual state and cookies.

Manage tabs with `vexor_browser_tabs`:

```json
{ "id": "b1", "action": "new", "url": "https://target.example.com/settings" }
{ "id": "b1", "action": "activate", "tab_id": "TAB_ID" }
{ "id": "b1", "action": "close", "tab_id": "TAB_ID" }
```

Use `vexor_browser_list` to recover browser and tab IDs, `vexor_browser_change_data_dir` with `{ "id": "b1", "data_dir": "other-profile" }` to change profiles while retaining proxy routing, and `vexor_browser_stop` with `{ "id": "b1" }` when finished.

## 3. Search traffic and read diagnostics

Set authorized scope early with `vexor_scope_set`:

```json
{ "include": ["*.target.example.com"], "exclude": ["telemetry.target.example.com"] }
```

Use VQL to slice history instead of dumping every flow. See [references/vql.md](references/vql.md) for all fields and operators.

```text
browser:b1 -ext:png -ext:js -ext:css -ext:woff2
host:api.target.example.com (method:POST or method:PUT) mime:json
source:logger path:/v1/account
resp:"access_token" or respheader:"set-cookie"
```

Core sequence:

1. `vexor_flows_search` — `{ "query": "browser:b1 method:POST", "limit": 50, "offset": 0, "scope_only": true }`.
2. `vexor_flow_get` — `{ "id": 42 }` returns the complete request, decoded response, metadata, and cURL representation.
3. `vexor_flow_ws_messages` — `{ "id": 42 }` for WebSocket frames.
4. `vexor_flow_annotate` — `{ "id": 42, "tags": ["idor", "verified"], "notes": "User B read User A object", "highlight": "red" }`.
5. `vexor_sitemap` — `{ "scope_only": true }` to inventory captured hosts and endpoints.

`vexor_logs_list` with `{}` gives the AI access to Vexor application logs. Use these for browser-launch, proxy, connection, and request-processing diagnostics; logs are separate from captured HTTP history.

CLI traffic equivalents include `vexor flows 'browser:b1 method:POST' --limit 50`, `vexor flow 42`, and `vexor flow 42 --curl`.

## 4. Choose Logger or Repeater deliberately

Both tools send byte-exact raw HTTP/1.x requests outside browser restrictions. A target is `{ "host": "api.target.example.com", "port": 443, "tls": true }`. Optional send settings are `timeout_ms`, `update_content_length`, `sni`, and `max_response_bytes`.

### Logger: ad-hoc requests

Use `vexor_http_send` for one-off probes, verification requests, and requests that do not need a persistent workspace tab:

```json
{
  "target": { "host": "api.target.example.com", "port": 443, "tls": true },
  "raw_request": "GET /v1/account/123 HTTP/1.1\r\nHost: api.target.example.com\r\nAuthorization: Bearer USER_B_TOKEN\r\n\r\n",
  "options": { "timeout_ms": 30000, "update_content_length": true }
}
```

Every ad-hoc send is recorded in HTTP history with `source=logger`; it **never creates a Repeater tab**. Find the resulting evidence with `vexor_flows_search` using `source:logger`, then inspect its flow ID.

### Repeater: selective persistent requests

Use Repeater only for important requests that merit continued, reusable work. Good candidates include:

- an authentication, account-change, payment, or other security-sensitive state transition;
- a clean baseline and mutated pair for an authorization or tenant-isolation hypothesis;
- a request central to a verified exploit chain or a subtle race/replay investigation;
- an unusual endpoint that requires repeated byte-level iteration.

Do not create tabs for static assets, ordinary navigation, broad fuzzing, or routine one-off probes. Logger already preserves those in history.

Create a tab from a captured request with `vexor_repeater_create`:

```json
{ "name": "Cross-user account read", "from_flow": 42 }
```

Alternatively provide `name`, `target`, `raw_request`, and optional `options` instead of `from_flow`. The response returns the persistent tab and its ID. Send subsequent mutations with `vexor_repeater_send`, including that `tab_id`, `target`, and complete `raw_request`; optional `options` match Logger. Use `vexor_repeater_tabs` with `{}` to list saved tabs and their histories.

## 5. Verify, then author findings

Findings are AI-authored security reports, not automated alerts. Create one **only after verification** of a concrete security issue. A suspicious response, missing header, or untested hypothesis is not enough.

Verification sequence for an authorization issue:

1. Capture the same object request as User A and User B in separate browser profiles.
2. Inspect the relevant flows with `vexor_flow_get` and confirm identity, object ownership, and baseline behavior.
3. Replay User B's credentials against User A's object with `vexor_http_send`, or use a deliberately created Repeater tab for repeated mutations.
4. Confirm the response actually exposes or changes User A's data. Use `vexor_compare` when a response diff helps, and collect the resulting `source:logger` or Repeater flow IDs.
5. Link one or more confirmed evidence flows in `flow_ids`; never attach an arbitrary or merely related flow.
6. Create the report with `vexor_findings_create`:

```json
{
  "severity": "high",
  "title": "User B can read User A account records",
  "host": "api.target.example.com",
  "path": "/v1/account/123",
  "summary": "The account endpoint authorizes requests by session validity but does not verify that the requested account belongs to the caller.",
  "steps_to_reproduce": "1. Authenticate as User B.\n2. Send GET /v1/account/123 with User B's session token, where account 123 belongs to User A.\n3. Observe User A's private account data in the 200 response. Evidence: flows 42 and 57.",
  "impact": "Any authenticated user can read other users' private account records by changing the account ID.",
  "flow_ids": [42, 57]
}
```

The generated report contains **exactly** these sections: `Summary`, `Steps to Reproduce`, and `Impact`. Put the vulnerability and affected endpoint in Summary, reproducible actions and observed results in Steps to Reproduce, and concrete security consequences in Impact. Keep each concise but complete; do not add other sections.

Use `vexor_findings_list` to review project findings. `vexor_findings_update` requires `id` plus the complete finding fields and confirmed `flow_ids`; use it to correct a report without losing evidence. Use `vexor_findings_delete` with `{ "id": 1 }` only when removal is intended.

## 6. Other focused tools

- `vexor_intercept_toggle`, `vexor_intercept_list`, and `vexor_intercept_resolve` pause, inspect, edit, forward, or drop live requests and responses.
- `vexor_intruder_start` runs parameterized `sniper`, `battering_ram`, `pitchfork`, or `cluster_bomb` jobs; poll with `vexor_intruder_status`.
- `vexor_decode` handles smart decoding, URL/Base64/JWT transforms, and hashes.
- `vexor_match_replace_set` configures on-wire match-and-replace rules.
- `vexor_proxy_control` starts or stops the proxy engine when explicitly required.

A complete assessment therefore follows: select project → set scope → detect and launch role-specific browsers → map and filter flows → verify with Logger or selective Repeater → retain confirmed flow IDs → create concise findings.
