# CLI, REST/WebSocket API & MCP Reference

Every core feature in Vexor is scriptable and AI-accessible via three synchronized surfaces: the **`vexor` CLI** (`vexor-proxy` crate), the **local REST/WebSocket API** (`127.0.0.1:9090`), and the **MCP stdio server** (53 tools).

---

## 1. Installing the CLI (`vexor-proxy`)

Current published pre-release:

```bash
cargo install vexor-proxy --version 1.0.3-beta
```

After a stable release, the version flag is optional:

```bash
cargo install vexor-proxy
```

Or build both CLI and Desktop GUI from source:
```bash
cargo build --release -p vexor-proxy -p vexor-gui
```

---

## 2. Common CLI Commands

```bash
# Start headless daemon (proxy + REST/WS API)
vexor serve --project my-app

# Start MCP stdio server for Claude / Cursor / Antigravity / Codex
vexor mcp --project my-app

# Query captured traffic with VQL
vexor flows --query "host:api status:>=400" --limit 50
vexor flow 42

# Repeater & raw HTTP
vexor repeater list
vexor repeater send <tab-id>

# Plug-and-play Extensions
vexor extension list
vexor extension operations request-smuggler
vexor extension run request-smuggler --from-flow 42 --operation full --wait
vexor extension run authorization-matrix --from-flow 42 --operation horizontal --config @roles.json --wait
vexor extension logs --job-id <job-id>
vexor extension logs --clear

# Shared headless browsers
vexor browser list
vexor browser launch --url https://example.com
vexor browser navigate b1 https://example.com/login
vexor browser cookies b1

# Findings
vexor findings list
```

---

## 3. Local REST & WebSocket API

When `vexor-gui` or `vexor serve` is running, the local API listens on `http://127.0.0.1:9090` (overridable via `VEXOR_API_PORT`):

| Endpoint | Purpose |
|---|---|
| `GET /api/status` | Active project, proxy status, counts |
| `GET /api/flows?q=<vql>&limit=100` | Query HTTP History flows |
| `GET /api/flows/:id` | Full flow (request, response, WebSockets, notes, tags) |
| `GET /api/extensions` | List loaded plug-and-play extensions & manifests |
| `POST /api/extensions/run` | Start an extension job (`extension_id`, `operation`, `target`, `raw_request`, `config`) |
| `GET /api/extensions/jobs` | List extension jobs, logs, exchanges & custom tabs |
| `GET /api/extensions/logs` | Query isolated Extension Logging flows (`source=extension`) |
| `GET /api/browsers` / `POST /api/browsers/launch` | Manage shared headless Chrome instances |
| `GET /api/findings` / `POST /api/findings` | Read & create security findings |
| `WS /api/ws` | Real-time stream of `Event` updates |

---

## 4. MCP Integration (53 Tools)

Configure your AI client (Claude Desktop, Cursor, Antigravity, etc.) to launch:
```json
{
  "mcpServers": {
    "vexor": {
      "command": "vexor",
      "args": ["mcp"]
    }
  }
}
```

Key tool groups exposed by `crates/vexor-server/src/mcp.rs`:
- **Traffic & VQL**: `vexor_flows_query`, `vexor_flow_get`, `vexor_sitemap`, `vexor_patterns_search`
- **Repeater & Intruder**: `vexor_repeater_*`, `vexor_intruder_*`, `vexor_send_raw`
- **Extensions**: `vexor_extensions_list`, `vexor_extensions_reload`, `vexor_extension_run`, `vexor_extension_status`, `vexor_extension_cancel`, `vexor_extension_logging`, `vexor_extension_get/save/validate/duplicate/delete`
- **Shared Browsers**: `vexor_browser_launch`, `vexor_browser_navigate`, `vexor_browser_click`, `vexor_browser_type`, `vexor_browser_eval`, `vexor_browser_screenshot`, `vexor_browser_cookies`, `vexor_browser_close`
- **Findings & Projects**: `vexor_findings_list`, `vexor_finding_create`, `vexor_project_list`, `vexor_project_switch`

For the complete tool-by-tool schema reference, see [../.agents/skills/vexor/references/mcp-tools.md](../.agents/skills/vexor/references/mcp-tools.md) and [../.agents/skills/vexor/references/cli-and-api.md](../.agents/skills/vexor/references/cli-and-api.md).
