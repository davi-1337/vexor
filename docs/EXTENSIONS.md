# Plug-and-Play Extensions Guide (QuickJS SDK)

Vexor extensions are **zero-rebuild, plug-and-play** JavaScript plugins inspired by Burp Suite Extender and Caido Plugins/Workflows. Drop a folder containing `manifest.json` and `extension.js` into any extension directory and Vexor automatically discovers, hot-reloads, and exposes it across the **GUI (including right-click menus)**, **CLI**, **REST API**, and **MCP**.

---

## 1. Where Extensions Are Loaded From

Vexor loads extensions in layered order (later layers override earlier ones by `id`):

1. **Built-in embedded extensions** (bundled inside `vexor` / `vexor-gui` binaries)
2. `./extensions/<id>/` (current workspace directory)
3. `~/.vexor/extensions/<id>/` (global user plugins — works everywhere, including `cargo install vexor-proxy`)
4. `~/.vexor/projects/<project>/extensions/<id>/` (project-specific plugins)

> **Automatic Hot-Reload:** The desktop GUI checks extension file metadata every 2 seconds. Creating or editing `manifest.json` or `extension.js` reloads the extension live — no Rust rebuild, no app restart.

---

## 2. Sandbox & Runtime Limits

Every extension runs inside an embedded **QuickJS** sandbox (`crates/vexor-core/src/extension_runtime.rs`) with no Node.js or Bun dependency:

- **Memory limit:** 16 MiB per runtime
- **Stack limit:** 512 KiB
- **Callback timeout:** 500 ms per `start` / `onResult` invocation
- **Isolation:** no filesystem, socket, child process, or import access — all network I/O is executed by the Rust runner
- **Job limits (`crates/vexor-core/src/extension.rs`):**
  - Up to 64 actions queued per callback, 512 total actions per job
  - Up to 64 requests per `race` action, 8 requests per `pipeline` action
  - Up to 1 MiB per request, 4 MiB per response, 256 KiB response body passed into JS
  - Up to 32 recent jobs retained in memory

---

## 3. Extension Contract

### 3.1 `manifest.json`

```json
{
  "id": "my-scanner",
  "name": "My Custom Scanner",
  "version": "1.0.0",
  "author": "Your Name",
  "description": "What this extension checks and why.",
  "entry": "extension.js",
  "default_config": {
    "timeout_ms": 5000,
    "header_name": "X-Custom-Probe"
  },
  "config_schema": {
    "type": "object",
    "properties": {
      "timeout_ms": { "type": "integer", "title": "Timeout (ms)", "minimum": 500, "maximum": 30000 },
      "header_name": { "type": "string", "title": "Probe Header" }
    }
  },
  "operations": [
    {
      "id": "quick",
      "description": "Fast single-probe check",
      "default_config": { "timeout_ms": 3000 },
      "config_schema": {
        "type": "object",
        "properties": {
          "timeout_ms": { "type": "integer", "minimum": 500, "maximum": 15000 }
        }
      }
    }
  ]
}
```

#### AI-First `operations` & Config Merge Order
Any operation declared in `manifest.json` is automatically exposed in:
- The **Proxy HTTP History right-click `Extensions ▸ <Name> ▸ Run: <op>`** menu
- The **Extensions** tab operation selector
- `vexor extension operations <id>` and `vexor extension run <id> --operation <op>`
- `vexor_extension_run` MCP tool

Configuration merges cleanly in order:
`manifest.default_config` → `operation.default_config` → `runtime config override`

---

### 3.2 `extension.js`

Export `globalThis.VexorExtension` with `start` and `onResult`:

```javascript
globalThis.VexorExtension = {
  start({ context }) {
    // context = { target: { host, port, tls, url_base }, raw_request, config, operation }
    return {
      state: { baselineStatus: null },
      actions: [
        {
          id: "baseline",
          label: "Baseline",
          mode: "single",
          request: context.raw_request,
          options: { timeout_ms: context.config.timeout_ms || 5000 }
        }
      ],
      logs: [{ level: "info", message: "Starting probe..." }],
      findings: [],
      tabs: []
    };
  },

  onResult({ context, state, result }) {
    // result = { action_id, label, mode, exchanges: [{ flow_id, request, response, elapsed_ms, ttfb_ms, error }] }
    const ex = result.exchanges[0];
    return {
      state,
      actions: [],
      logs: [{ level: "info", message: `Got HTTP ${ex.response?.status}` }],
      findings: [],
      tabs: []
    };
  }
};
```

---

## 4. Supported Action Modes

### `single` — One request on a fresh connection
```javascript
{
  id: "probe-1",
  label: "Probe 1",
  mode: "single",
  request: rawRequest,
  options: {
    timeout_ms: 5000,
    http2: false,
    normalize_line_endings: true,
    update_content_length: true
  }
}
```

### `race` — Synchronized last-byte parallel burst
Pre-opens all connections and releases the last byte together for race condition / TOCTOU analysis:
```javascript
{
  id: "race-1",
  label: "Parallel Burst",
  mode: "race",
  requests: [rawA, rawB, rawC],
  options: { timeout_ms: 10000 }
}
```

### `pipeline` — Chained requests on one persistent connection
Sends requests back-to-back on the same TCP/TLS socket without waiting for the first response (used for CL.TE pipeline confirmation):
```javascript
{
  id: "pipeline-proof",
  label: "Pipeline PoC",
  mode: "pipeline",
  requests: [attackRequest, followupRequest],
  options: { timeout_ms: 5000 }
}
```

---

## 5. Findings & Custom Tabs

### Creating Findings
Return objects in `findings: [...]` to persist directly into Vexor's **Findings** tab (with linked `flow_ids` pointing into Extension Logging):
```javascript
findings: [{
  title: "Header differential detected",
  severity: "medium", // critical | high | medium | low | info
  description: "Detailed explanation of the differential.",
  evidence: "Baseline vs probe comparison...",
  flow_ids: [ex.flow_id]
}]
```

### Publishing Custom UI Tabs
Extensions can render structured result views inside **Extension Logging** using `tabs`:
```javascript
tabs: [{
  id: "matrix",
  title: "Probe Matrix",
  blocks: [
    { type: "status", label: "Completed", level: "success", detail: "12 probes finished" },
    { type: "key_values", title: "Summary", items: [{ key: "Target", value: context.target.url_base }] },
    {
      type: "table",
      title: "Results",
      columns: ["Probe", "Status", "Verdict"],
      rows: [
        ["Baseline", "200", { text: "OK", level: "success" }],
        ["Mutated", "200", { text: "DIFFERENTIAL", level: "warn" }]
      ]
    },
    { type: "code", title: "Sample", language: "http", content: "GET / HTTP/1.1" }
  ]
}]
```
Supported block types: `text`, `code`, `key_values`, `table`, `status`.

---

## 6. Built-in Extensions

| Extension | ID | Operations | Purpose |
|---|---|---|---|
| **Request Smuggler** | `request-smuggler` | `differential`, `classic`, `full` | CL.TE, TE.CL, TE.TE permutations, H2.CL differentials, connection-state checks & CL.TE pipeline proof |
| **Authorization Matrix** | `authorization-matrix` | `matrix`, `horizontal`, `vertical`, `unauthenticated` | Multi-role IDOR/BOLA matrix with Jaccard token/bigram similarity & custom matrix tabs |
| **Race Condition** | `race-condition` | `single-use`, `toctou`, `differential` | Synchronized last-byte parallel burst testing with repeated differential confirmation |
| **AutoRepeater** | `auto-repeater` | `replace`, `strip-auth` | Differential X → Y request replayer (pairs with the live **Proxy → AutoRepeater** tab) |
