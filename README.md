# Vexor

**Vexor** is a high-performance, AI-native intercepting web proxy and browser controller built in **Rust** on top of **mitmproxy**, featuring a cross-platform **Burp Suite / Caido-style Desktop UI (`egui`)** for macOS, Linux, and Windows, a full **CLI**, and a built-in **MCP Server**.

---

## Highlights

- **MITM HTTP/1.1, HTTP/2 & WebSocket Proxy**: Powered by an embedded `mitmproxy` bridge addon (`vexor_addon.py`) streaming flows over NDJSON with live request/response interception, editing, dropping, wire-level Match & Replace rules, and runtime dynamic ports.
- **Multiple Isolated Projects**: Switch the live engine between projects from the desktop dropdown or MCP/CLI. Each project has its own SQLite history, scope, findings, Repeater tabs, and `browsers/<profile>/` user-data-dirs.
- **AI-First Findings**: Findings are concise, operator/AI-authored security reports with Summary, Steps to Reproduce, Impact, and one or more captured reproduction flows. Reports are created only after verification, never generated automatically from traffic.
- **Shared Human + AI Browser Control**:
  - Launch multiple isolated **always-headless** Chrome/Chromium instances (`b1`, `b2`, …), rendered only inside Vexor; humans and AI can drive the same browsers simultaneously, without mode handovers.
  - **Automatic Browser Detection**: Detects Chrome, Chromium, Brave, Edge, Vivaldi, Arc, Opera, and other Chromium-family executables on macOS, Linux, and Windows.
  - **Per-Project Profiles**: Every browser opens with a project-scoped `user-data-dir`; switch to another saved profile or any custom directory at runtime while keeping dedicated proxy routing.
  - **Per-Browser Attribution**: Each browser gets its own ephemeral proxy port so every captured request is tagged (`browser:b1`).
  - **Interactive Live Viewport in Desktop UI**: Watch live CDP screencasts and use mouse, keyboard, scroll, tabs, DOM snapshots, and JS evaluation alongside MCP automation.
- **VQL (Vexor Query Language)**: Slice HTTP history with host/method/status/source/browser-aware filters (`host:api method:POST source:logger browser:b1 -ext:png`).
- **Burp-Class Tooling**:
  - **Proxy**: Filterable, paginated virtualized HTTP history, Intercept Queue, hierarchical Site Map, and Match & Replace rules.
  - **Repeater & Logger**: Multi-tab byte-exact raw HTTP/1.x replay with Raw, Escaped and Hex byte views, independent CRLF/Content-Length controls, and Safe/Exact Wire modes for request-smuggling and malformed-request testing. `Ctrl/Cmd+F` opens a per-tab find bar across request and response, with case/regex toggles, highlighted active match, `Enter`/`F3` next and `Shift+Enter`/`Shift+F3` previous navigation. Tabs are organized in a searchable, vertically scrollable collection sidebar; closing a tab keeps it saved in its collection. Optional experimental HTTP/2 (ALPN h2 / h2c prior knowledge) is off by default. AI probes can be sent through the Logger without creating tabs; persistent Repeater tabs are reserved for important workflows.
  - **Intruder**: `Sniper`, `BatteringRam`, `Pitchfork`, and `ClusterBomb` attacks using `§payload§` markers, concurrency controls, and response grep matching.
  - **Customizable Active Extensions**: Sandboxed JavaScript scanners with editable manifests/source, named AI operations, custom result tabs, and a dedicated **Extension Logging** view isolated from HTTP History. Bundled scanners include **Request Smuggler** (CL.TE/TE.CL/TE.TE, H2.CL differentials, pipeline proof, connection-state checks), **Authorization Matrix** for IDOR/BOLA across roles and object variants, and last-byte synchronized **Race Condition + TOCTOU** testing.
  - **Decoder & Comparer**: Smart multi-layer decoder (JWT, URL, Base64, Hex, HTML, Unicode, MD5/SHA hashes) and line-level response diffing.
  - **Themes**: Light theme by default, dark theme, and a persisted custom palette editor.
- **AI-First Integration**:
  - **MCP Server** (`vexor mcp`): Attaches automatically to your running Desktop UI or daemon via `~/.vexor/api.json`; exposes projects, browser control, Logger sends, Repeater tabs, findings CRUD, extension operations/jobs, and extension-only logging.
  - **Agent Skill**: Version-matched operator skill with deep references for browsers, extensions, VQL, MCP, CLI/REST, releases and troubleshooting. Install it from the binary with `vexor skills install`; source copies live in [`skill/SKILL.md`](skill/SKILL.md) and [`.agents/skills/vexor/SKILL.md`](.agents/skills/vexor/SKILL.md).

---

## Screenshots

### Repeater, collections, and workspace tabs

Create empty collections with **+ Collection**. Use the collection header to collapse it, **+** to add a request, or right-click to rename or delete it. Deleting a collection moves its requests, including closed tabs and their histories, to **Default**.

**Send** sends only the current request. The menu beside it can select the next open request in the same collection after a successful send; it does not send that request. The response shows the total elapsed time and time to first byte (TTFB) for the selected history entry.

In Repeater and HTTP History, scroll **Raw**, **Pretty**, or **Hex** to inspect the entire captured message. **Pretty** formats HTML; **Render** shows the static page in an isolated Chromium preview. Preview does not run page scripts, fetch external assets, or reuse login sessions. The viewer cannot recover bytes beyond the configured capture limit.

![Vexor Repeater workspace with collections and workspace tabs](docs/images/repeater.png)

### Managed browsers with live proxy traffic

A shared human + AI headless browser session with its own proxy port, project profile, live viewport, and browser-attributed flows.

![Vexor managed browser viewport and live proxy traffic](docs/images/browsers.png)

---

## Requirements

- **Rust** 1.80+
- **mitmproxy** (`mitmdump` on `PATH` or `~/.local/bin/mitmdump`, e.g. `uv tool install mitmproxy` or `brew install mitmproxy`)
- **Chrome / Chromium / Brave / Edge** (for managed browsers and offline HTML Render; not needed for Raw or Pretty)

---

## Build & Run

```bash
# Build release binaries
cargo build --release

# Launch the cross-platform Desktop UI (starts proxy + local API automatically)
./target/release/vexor-gui
# or via the CLI:
./target/release/vexor gui

# Or run headless as a daemon:
./target/release/vexor serve --project bugbounty --listen 127.0.0.1:8080
```

---

## CLI Usage

```bash
vexor status
vexor project list
vexor project switch bugbounty-beta
vexor flows 'host:example.com status:2xx source:logger -ext:png' --limit 50
vexor flow 1
vexor flow 1 --curl
vexor browser detect
vexor browser launch --name "UserA" --data-dir user-a --url https://example.com
vexor browser launch --name "UserB" --data-dir /tmp/user-b --url https://example.com
vexor browser snapshot b1
vexor browser data-dir b1 user-b
vexor http https://api.example.com probe.http
vexor http https://api.example.com malformed.http --exact
vexor repeater https://api.example.com req.http --save --name "IDOR check"
vexor repeater https://api.example.com malformed.http --exact
vexor repeater https://api.example.com request.http --http2
vexor logs
vexor decode smart "JTNDc2NyaXB0JTNFYWxlcnQoMSklM0Mvc2NyaXB0JTNF"
vexor findings
```

---

## MCP Configuration

Add Vexor to your MCP client configuration (`claude_desktop_config.json`, Cursor, Antigravity, etc.):

```json
{
  "mcpServers": {
    "vexor": {
      "command": "/path/to/vexor",
      "args": ["mcp", "--project", "default"]
    }
  }
}
```

---

## Workspace Layout

```text
crates/
  vexor-core/     Core engine, mitmproxy bridge, SQLite store, VQL, raw HTTP, shared CDP browsers, AI reports
  vexor-server/   Local REST + WebSocket API server, HTTP client, and MCP stdio server
  vexor-cli/      `vexor-proxy` crate (`vexor` CLI, headless daemon, and MCP launcher)
  vexor-gui/      Cross-platform `egui`/`eframe` desktop application (`vexor-gui`)
docs/             Release & contributor documentation (`docs/RELEASING.md`)
extensions/       Default JavaScript extensions, manifests and API documentation
skill/            Portable AI skill & VQL reference
.agents/skills/   Workspace-discovered AI skill
```

## Installing via Cargo

Install this pre-release once it is published:

```bash
cargo install vexor-proxy --version 1.0.7-beta.1
```

After a stable release is published, the version flag is optional:

```bash
cargo install vexor-proxy
```

Install the version-matched AI skill into the current project:

```bash
vexor skills install
```

Use `vexor skills install --global` for `~/.agents/skills`, or `vexor skills install --target /path/to/skills` for an agent-specific skills root. Re-run with `--force` after upgrading the CLI. The installer is self-contained and never reads API tokens.

## Releasing a New Version

Push a new branch matching `v*` (e.g. `v1.0.0-beta.1` or `v1.0.0`) — every commit on a `v*` branch automatically builds cross-platform binaries, creates/updates the GitHub Release, and publishes `vexor-proxy` to crates.io. See [docs/RELEASING.md](docs/RELEASING.md) and [AGENTS.md](AGENTS.md).
