# Vexor Documentation

Welcome to the official technical documentation for **Vexor** — an AI-native, cross-platform intercepting web proxy with shared Human+AI managed browsers, raw HTTP/1.1 & HTTP/2 tooling, and plug-and-play sandboxed JavaScript extensions.

## Guides & References

| Document | Description |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | System architecture, data flows, SQLite storage, mitmproxy bridge, CDP browser manager, and QuickJS extension runner |
| [EXTENSIONS.md](EXTENSIONS.md) | Plug-and-play extension SDK (`manifest.json`, `extension.js`, `operations`, `single`/`race`/`pipeline`, custom `tabs`, hot-reload) |
| [FEATURES.md](FEATURES.md) | Complete user guide: Proxy, VQL + Presets + Autocomplete, AutoRepeater, Repeater, Intruder, Browsers, Findings, Command Palette & shortcuts |
| [CLI_API_MCP.md](CLI_API_MCP.md) | Command-line interface (`vexor`), local REST/WebSocket API, and MCP integration (53 tools) |
| [TERN.md](TERN.md) | Native Tern terminal integration (`vexor tern`) over the Tern Surface Protocol (`tern-sdk`) |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Local development setup, coding standards, `egui` guidelines, and testing |
| [RELEASING.md](RELEASING.md) | Branch-driven cross-platform releases (`v*` branches) and `cargo install vexor-proxy` publishing |

For AI agents working inside this repository, also read [../AGENTS.md](../AGENTS.md) at the repository root.
