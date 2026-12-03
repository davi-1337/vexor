# Plug-and-Play Extensions Guide (Burp-Style QuickJS SDK)

Vexor extensions are **zero-rebuild, first-class JavaScript plugins** modeled on Burp Suite's Extender / Montoya API + BApp Store.

- The **Extensions** tab is the **Store, Installed Manager, and Developer Studio** — browse & install extensions (from the catalog, a GitHub/HTTP URL, or a local folder), toggle **Loaded**, inspect per-extension **Output & Errors**, or author new plugins live.
- Installed & enabled extensions are **free, native-feeling citizens**: they mount their own **top-level Suite Tabs** directly in Vexor's main tab bar (drag-and-drop reorderable alongside Proxy, Repeater, Intruder), hook live HTTP traffic via `onFlow`, register custom **Context Menus**, maintain per-project persistent storage, tag/highlight flows, send requests to Repeater, and create Findings.

---

## 1. Where Extensions Are Loaded From

Vexor loads extensions in layered order (later layers override earlier ones by `id`):

1. **Built-in Store catalog** (bundled inside `vexor` / `vexor-gui` binaries — install/uninstall anytime from the Store)
2. `./extensions/<id>/` (current workspace directory)
3. `~/.vexor/extensions/<id>/` (global user plugins — destination for Store URL/folder installs, works with `cargo install vexor-proxy`)
4. `~/.vexor/projects/<project>/extensions/<id>/` (project-specific plugins)

Enabled/uninstalled state is persisted in `~/.vexor/extensions_state.json`.

> **Automatic Hot-Reload:** The desktop GUI checks extension file metadata every 2 seconds. Creating or editing `manifest.json` or `extension.js` reloads the extension and updates its top-level Suite Tab live — no Rust rebuild, no app restart.

---

## 2. Sandbox, Capabilities & `globalThis.vexor` Stdlib

Every extension runs inside an embedded **QuickJS** sandbox (`crates/vexor-core/src/extension_runtime.rs`) with no Node.js or Bun dependency:

- **Memory limit:** 24 MiB per runtime · **Stack:** 512 KiB · **Callback timeout:** 750 ms
- **Isolation:** no direct filesystem, socket, or child-process access — all network & Vexor state mutations are executed safely by the Rust host via declarative Host Effects.
- **Built-in `globalThis.vexor` utilities:** `base64Encode`, `base64Decode`, `base64UrlEncode`, `base64UrlDecode`, `urlEncode`, `urlDecode`, `parseHttp`, `buildHttp`, `getHeader`, `setHeader`, `removeHeader`, `safeJson`.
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
  "id": "my-tool",
  "name": "My Native Tool",
  "version": "1.0.0",
  "author": "Your Name",
  "category": "Passive Scanner",
  "description": "Adds its own top-level Suite Tab, hooks live HTTP flows, and registers a right-click menu.",
  "entry": "extension.js",
  "ui": {
    "tab": {
      "id": "main",
      "title": "My Tool",
      "icon": "shield",
      "tooltip": "Native top-level extension tab"
    }
  },
  "hooks": {
    "on_flow": true,
    "scope_only": false
  },
  "context_menus": [
    {
      "id": "inspect-flow",
      "label": "Inspect in My Tool",
      "surfaces": ["proxy_history"]
    }
  ],
  "default_config": { "timeout_ms": 5000 },
  "config_schema": { "type": "object", "properties": {} },
  "operations": []
}
```

Supported `ui.tab.icon` names: `sparkles`, `shield`, `decoder`, `intruder`, `repeater`, `proxy`, `lock`, `play`, `globe`, `findings`, `comparer`, `search`, `history`, `settings`, `sitemap`, `replace`.

### 3.2 `extension.js` Callbacks (Implement Any Combination!)

Export `globalThis.VexorExtension` with any subset of these callbacks:

1. **Native Top-Level Suite Tab UI**:
   - `renderUi({ tab_id, storage, config, jobs, context }) -> { title, subtitle, blocks }`
   - `onUiAction({ tab_id, action, payload, storage, config, context }) -> HostEffects`
   - Declarative blocks: `toolbar`, `row`, `columns`, `card`, `section`, `metrics`, `heading`, `text`, `status`, `input`, `multiline`, `code_input`, `checkbox`, `button`, `table` (with clickable rows via `action`), `request_response`, `key_values`, `code`, `divider`.
2. **Passive Live HTTP Traffic Hook**:
   - `onFlow({ flow, storage, config, context }) -> HostEffects` (fires asynchronously off-thread whenever a Proxy/Browser flow completes; zero proxy latency).
3. **Custom Right-Click Context Menu**:
   - `onContextMenu({ menu_id, flow, storage, config, context }) -> HostEffects`
4. **Active Multi-Step Scanner Jobs**:
   - `start({ context })` & `onResult({ context, state, result })` (supports `single`, `race`, `pipeline`, HTTP/1.1 & HTTP/2).

### 3.3 Host Effects (What Callbacks Can Do Natively!)

Any callback (`onUiAction`, `onFlow`, `onContextMenu`) can return an object with any combination of:

- `storage`: JSON object persisted per-project in SQLite (`ext_storage:<id>`)
- `findings`: array of `{ severity, title, host?, path?, summary, steps_to_reproduce, impact, flow_ids }`
- `flow_updates`: array of `{ flow_id, add_tags: [...], note?, highlight? }` (tags & color-highlights flows live in HTTP History!)
- `send_to_repeater`: array of `{ name?, target, raw_request }` (opens a new Repeater tab directly!)
- `badge`: `{ text, level }` or `null` (renders a live badge on the extension's top-level Suite Tab!)
- `open_tab`: `"repeater"`, `"findings"`, or `"ext:<extension_id>:<tab_id>"`
- `notify`: string shown in Vexor's floating toast notification
- `start_job`: `{ operation?, target, raw_request, config }`
- `logs`: array of `{ level, message }` written to the extension's Output / Errors console

---

## 4. Built-in Store Catalog

| Extension | ID | Suite Tab | Capabilities | Purpose |
|---|---|---|---|---|
| **Request Smuggler** | `request-smuggler` | `Smuggler` | Suite Tab, Active Scanner | CL.TE, TE.CL, TE.TE permutations, H2.CL differentials, connection-state checks & CL.TE pipeline proof |
| **Authorization Matrix** | `authorization-matrix` | `Auth Matrix` | Suite Tab, Active Scanner | Multi-role IDOR/BOLA matrix with Jaccard token/bigram similarity & custom matrix tabs |
| **Race Condition + TOCTOU** | `race-condition` | `Race` | Suite Tab, Active Scanner | Synchronized last-byte parallel burst testing with repeated differential confirmation |
| **AutoRepeater** | `auto-repeater` | `AutoRepeater` | Suite Tab, Active Scanner | Differential X → Y request replayer (pairs with live **Proxy → AutoRepeater**) |
| **Secret & Token Hunter** | `secret-hunter` | `Secrets` | Suite Tab, Native UI, Live Hook, Context Menu | Passively scans live Proxy/Browser traffic for AWS/GitHub/Stripe/Slack keys, JWTs, PEM keys, CORS misconfigs & stack traces; tags/highlights flows & updates tab badge |
| **JWT Workbench** | `jwt-workbench` | `JWT` | Suite Tab, Native UI, Context Menu | Extracts JWTs from any HTTP History flow, decodes & audits claims, forges `alg:none` / unsigned / admin-elevated tokens, and sends tampered requests straight to Repeater |
