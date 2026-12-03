# Vexor JavaScript extensions

Vexor loads extensions from embedded defaults, `./extensions/`, and `<project>/extensions/`. A local extension with the same manifest `id` overrides the embedded version. Use **Extensions → Reload** or `vexor extension reload` after changing files.

## Layout

```text
extensions/my-extension/
  manifest.json
  extension.js
```

```json
{
  "id": "my-extension",
  "name": "My extension",
  "version": "1.0.0",
  "description": "What the extension tests",
  "entry": "extension.js",
  "default_config": { "timeout_ms": 5000 },
  "config_schema": {
    "type": "object",
    "properties": {
      "timeout_ms": { "type": "integer", "minimum": 500, "maximum": 30000 }
    }
  }
}
```

IDs contain lowercase ASCII letters, digits, and hyphens. `entry` is one JavaScript filename in the manifest directory. `config_schema` drives the GUI form; supported fields are boolean, integer, string, string enum, string arrays, enum arrays, and integer arrays.

## Fully customizable extensions

Use **Extensions → New**, **Edit**, or **Duplicate** to edit the complete manifest and JavaScript source in the desktop app. **Validate** parses both files and checks the JavaScript contract without sending traffic. **Save override** validates and writes `./extensions/<id>/`; editing a default never changes its embedded source. **Delete local** removes only the local manifest and entry file, restoring the embedded default when one exists.

The **Advanced JSON** editor accepts arbitrary configuration values even when an extension has no GUI schema. The schema form and JSON stay synchronized whenever the JSON is valid. Extension authors control the entire state machine, request bytes, race variants, response analysis, logs, and finding reports within the sandbox contract below.

## Execution model

JavaScript runs in an isolated QuickJS runtime. There is no Node.js, filesystem, socket, process, or module access. Each callback has a 16 MiB memory limit and a 500 ms execution limit. Rust owns every network operation.

Define `globalThis.VexorExtension` with two synchronous callbacks:

```javascript
globalThis.VexorExtension = {
  start({ context }) {
    return {
      state: { step: 'baseline' },
      actions: [{
        id: 'baseline',
        label: 'Baseline',
        mode: 'single',
        request: context.raw_request,
        options: {
          timeout_ms: context.config.timeout_ms,
          normalize_line_endings: true,
          update_content_length: true,
          http2: false,
          max_response_bytes: 1048576
        }
      }],
      logs: [{ level: 'info', message: 'Started' }]
    };
  },

  onResult({ context, state, result }) {
    const response = result.exchanges[0].response;
    return {
      state,
      actions: [],
      logs: [{ level: 'info', message: `Status ${response.status}` }],
      findings: []
    };
  }
};
```

`context` contains `job_id`, `extension_id`, `target`, `raw_request`, and the merged `config`. Return the complete JSON-serializable `state`; it is supplied to the next callback. Returning no actions finishes the job after already queued actions complete.

### Actions

A **single** action sends one request on a new connection:

```javascript
{
  id: 'probe-1',
  label: 'CL.TE probe',
  mode: 'single',
  request: rawRequest,
  options: {
    timeout_ms: 4000,
    normalize_line_endings: false,
    update_content_length: false,
    http2: false,
    max_response_bytes: 1048576
  }
}
```

A **race** action sends 2–64 requests on independent pre-connected sockets. Vexor writes and flushes every request except its final byte, then releases all final bytes through one barrier:

```javascript
{
  id: 'race-1',
  label: 'Single-use race',
  mode: 'race',
  requests: [requestA, requestB, requestC],
  options: { timeout_ms: 10000 }
}
```

`target` is optional on either action and defaults to the job target. HTTP/2 is available for single actions with `options.http2`; race actions use HTTP/1.1. Timeouts are capped at 30 seconds. Requests are capped at 1 MiB and responses at 4 MiB; JavaScript receives at most 256 KiB of each body.

### Results and findings

`result.exchanges[]` preserves request order and contains:

- `request`, `target`, `response`, `error`, `timed_out`
- `elapsed_ms`, `ttfb_ms`, and the captured `flow_id`
- `response.status`, `reason`, `http_version`, `headers`, `body`, `body_bytes`, and `body_truncated`

Return findings only after active confirmation:

```javascript
findings: [{
  severity: 'medium',
  title: 'Verified invariant bypass',
  summary: 'Observed evidence and confirmation rounds.',
  steps_to_reproduce: 'Concrete replay steps using the linked flows.',
  impact: 'Concrete business or security consequence.',
  flow_ids: result.flow_ids
}]
```

Vexor persists findings in the active project and links extension evidence flow IDs. Extension traffic is intentionally excluded from ordinary HTTP History; inspect it in **Extension Logging** or through `vexor extension logs`.

## Operations, custom tabs and Extension Logging

Extensions can publish AI-facing operations in `manifest.json`:

```json
"operations": [
  {
    "id": "full",
    "description": "Deep active scan",
    "default_config": { "confirmations": 2 },
    "config_schema": { "type": "object", "properties": {} }
  }
]
```

CLI/MCP pass `operation` and merge configuration in this order: manifest defaults → operation defaults → run config. Inspect operations with `vexor extension operations <id>`.

Callbacks may publish custom tabs:

```javascript
tabs: [{
  id: 'my-matrix',
  title: 'My matrix',
  blocks: [
    { type: 'table', columns: ['Role', 'Verdict'], rows: [['user-b', { text: 'BYPASSED', level: 'error' }]] },
    { type: 'key_values', items: [{ key: 'Confirmed', value: '1' }] }
  ]
}]
```

Supported blocks: `text`, `code`, `key_values`, `table`, `status`. Full job snapshots expose `custom_tabs` through the API/MCP.

Extension traffic is persisted with source `extension`, but intentionally hidden from ordinary HTTP History. Use the **Extension Logging** tab or `vexor extension logs`; flow IDs remain valid for findings and `vexor flow <id>`.

## CLI and MCP

```bash
vexor extension list
vexor extension show request-smuggler
vexor extension operations request-smuggler
vexor extension operations authorization-matrix
vexor extension validate ./my-manifest.json ./my-extension.js
vexor extension save ./my-manifest.json ./my-extension.js
vexor extension duplicate request-smuggler my-smuggler --name "My Smuggler"
vexor extension delete my-smuggler
vexor extension run request-smuggler https://target.example request.http \
  --operation full --wait
vexor extension run authorization-matrix https://api.target.example request.http \
  --operation horizontal --config @roles.json --wait
vexor extension logs --limit 100
vexor extension logs --job-id <job-id>
vexor extension logs --clear
vexor extension run race-condition https://target.example request.http \
  --config '{"mode":"single_use","concurrency":16,"success_marker":"redeemed"}' --wait
vexor extension run race-condition --from-flow 42 --config @race.json --wait
vexor extension status
vexor extension status <job-id>
vexor extension cancel <job-id>
```

MCP exposes `vexor_extensions_list`, `vexor_extensions_reload`, `vexor_extension_get`, `vexor_extension_validate`, `vexor_extension_save`, `vexor_extension_duplicate`, `vexor_extension_delete`, `vexor_extension_run`, `vexor_extension_status`, and `vexor_extension_cancel`.

## Bundled extensions

- **Request Smuggler**: active CL.TE, TE.CL and TE.TE permutations with synchronized/malformed controls, repeated timeout confirmation, same-connection `G` pipeline proof, connection-state contamination checks, H2.CL downgrade differentials, live technique matrix and findings.
- **Authorization Matrix (IDOR/BOLA)**: privileged baseline, configured role headers/cookies, `{{value}}`/`{{index}}`/`{{role}}` object variants, response similarity, enforcement markers/statuses, repeated bypass confirmation, role matrix and findings.
- **Race Condition + TOCTOU**: sequential baseline, last-byte synchronized races, single-use success thresholds, `{{value}}`/`{{index}}`/`{{round}}` variants, response differentials, and replay confirmation.

These tools send real traffic and can alter application state or affect shared connections. Run them only against systems and test data you are authorized to test.
