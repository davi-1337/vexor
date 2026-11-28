# Vexor

**Vexor** is a high-performance, AI-native intercepting web proxy and browser controller built in **Rust** on top of **mitmproxy**, featuring a cross-platform **Burp Suite / Caido-style Desktop UI (`egui`)** for macOS, Linux, and Windows, a full **CLI**, and a built-in **MCP Server**.

---

## Highlights

- **MITM HTTP/1.1, HTTP/2 & WebSocket Proxy**: Powered by an embedded `mitmproxy` bridge addon (`vexor_addon.py`) streaming flows over NDJSON with live request/response interception, editing, dropping, wire-level Match & Replace rules, and runtime dynamic ports.
- **Managed Headless Browsers with Shared Human + AI Control**:
  - Launch multiple isolated headless Chrome/Chromium instances (`b1`, `b2`, …).
  - **Change `data_dir` Anytime**: Point any browser at a custom `--user-data-dir` (or hot-swap it live) while Vexor guarantees 100% of its HTTP/HTTPS/WebSocket traffic (even `localhost`) routes through Vexor's proxy.
  - **Per-Browser Attribution**: Each browser gets its own ephemeral proxy port so every captured request is tagged (`browser:b1`).
  - **Interactive Live Viewport in Desktop UI**: Watch live CDP screencasts inside the `Browsers` tab and toggle **`Human Control` <-> `AI Control`** with one click — click, drag, scroll, and type directly into the headless browser from the desktop app, or let your AI agent drive via DOM snapshots, CSS selectors, and JS evaluation.
- **VQL (Vexor Query Language)**: Slice HTTP history effortlessly (`host:api method:POST status:2xx -ext:png browser:b1 resp:"token"`).
- **Burp-Class Tooling**:
  - **Proxy**: Intercept Queue, virtualized HTTP History table, hierarchical Site Map, and Match & Replace rules.
  - **Repeater**: Multi-tab byte-exact raw HTTP/1.x client over TCP/TLS with custom SNI, optional manual `Content-Length`, and per-tab history.
  - **Intruder**: `Sniper`, `BatteringRam`, `Pitchfork`, and `ClusterBomb` attacks using `§payload§` markers, concurrency controls, and response grep matching.
  - **Passive Scanner**: Non-intrusive detection of permissive CORS, insecure cookies, leaked secrets/AWS keys/private keys, JWTs in URLs, open redirect candidates, mixed content, and SQL/stack trace disclosures.
  - **Decoder & Comparer**: Smart multi-layer decoder (JWT, URL, Base64, Hex, HTML, Unicode, MD5/SHA hashes) and line-level response diffing.
- **AI-First Integration**:
  - **MCP Server** (`vexor mcp`): Attaches automatically to your running Desktop UI or daemon via `~/.vexor/api.json`.
  - **Agent Skill**: Ready-to-use skill in [`skill/SKILL.md`](skill/SKILL.md) and [`.agent/skills/vexor/SKILL.md`](.agent/skills/vexor/SKILL.md).

---

## Requirements

- **Rust** 1.80+
- **mitmproxy** (`mitmdump` on `PATH` or `~/.local/bin/mitmdump`, e.g. `uv tool install mitmproxy` or `brew install mitmproxy`)
- **Chrome / Chromium / Brave / Edge** (for managed headless browsers)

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
vexor flows 'host:example.com status:2xx -ext:png' --limit 50
vexor flow 1
vexor flow 1 --curl
vexor browser launch --name "UserA" --data-dir ~/.vexor/profiles/user-a --url https://example.com --control ai
vexor browser snapshot b1
vexor browser data-dir b1 ~/.vexor/profiles/user-b
vexor browser control b1 human
vexor repeater --from-flow 1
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
  vexor-core/     Core engine, mitmproxy bridge, SQLite store, VQL, raw HTTP, scanner, CDP browser manager
  vexor-server/   Local REST + WebSocket API server, HTTP client, and MCP stdio server
  vexor-cli/      `vexor` CLI, headless daemon, and MCP launcher
  vexor-gui/      Cross-platform `egui`/`eframe` desktop application (`vexor-gui`)
skill/            Portable AI skill & VQL reference
.agent/skills/    Workspace-discovered AI skill
```
