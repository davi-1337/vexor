# Vexor — AI Agent & Engineering Guide

Welcome to the **Vexor** codebase — an AI-native, cross-platform intercepting web proxy built in Rust. This guide is the authoritative reference for AI coding agents and contributors working on this repository.

---

## 1. Repository & Workspace Layout

Vexor is a 4-crate Cargo workspace plus plug-and-play JavaScript extensions and AI skills:

```text
vexor/
├── Cargo.toml                          # Workspace manifest & shared version/dependencies
├── AGENTS.md                           # This guide (read first before editing)
├── README.md                           # High-level project overview & quickstart
├── docs/                               # Complete technical documentation
│   ├── README.md                       # Documentation index
│   ├── ARCHITECTURE.md                 # System architecture, data flows & invariants
│   ├── EXTENSIONS.md                   # Plug-and-play QuickJS extension SDK & runtime
│   ├── FEATURES.md                     # Complete user & product feature reference
│   ├── CLI_API_MCP.md                  # CLI commands, REST/WS API & 53 MCP tools
│   ├── CONTRIBUTING.md                 # Development workflow, conventions & testing
│   └── RELEASING.md                    # Branch-driven releases & crates.io publishing
├── extensions/                         # Built-in & drop-in plug-and-play JS extensions
│   ├── request-smuggler/               # CL.TE, TE.CL, TE.TE, H2.CL & pipeline proof
│   ├── authorization-matrix/           # Role-based IDOR/BOLA matrix & custom tabs
│   ├── race-condition/                 # Single-use, TOCTOU & parallel burst probes
│   └── auto-repeater/                  # Differential X -> Y request replayer
├── crates/
│   ├── vexor-core/                     # Engine, mitmproxy bridge, SQLite, VQL, HTTP raw, CDP, QuickJS
│   ├── vexor-server/                   # Local Axum REST/WS API, HTTP client & MCP stdio server
│   ├── vexor-cli/                      # `vexor-proxy` crate (`vexor` CLI, daemon & MCP launcher)
│   └── vexor-gui/                      # Cross-platform `egui`/`eframe` desktop app (`vexor-gui`)
├── .agents/skills/vexor/               # Workspace-discovered AI agent skill
└── .github/workflows/                  # CI/CD: release.yml & publish-crate.yml
```

---

## 2. Core Architectural Invariants (Do Not Break These)

1. **Single Source of Truth (`VexorEngine`)**:
   - `crates/vexor-core/src/engine.rs` owns all state: active project `Paths`, SQLite `FlowStore`, `mitmproxy` bridge, `InterceptQueue`, `RepeaterState`, `IntruderManager`, `ExtensionManager`, `BrowserManager`, `Settings`, and broadcast channels (`Event`, `Frame`).
   - GUI, CLI, REST API, and MCP all go through `VexorEngine` (or `vexor-server`'s `Client` talking to the running daemon/GUI on `127.0.0.1:9090`).

2. **Extension Logging Isolation**:
   - Flows created by extensions use `source = FlowSource::Extension` (`client = "extension:<job-id>"`).
   - They are persisted in SQLite as valid evidence (`vexor flow <id>`, Findings `flow_ids`, and "Jump to Flow" all work), **but they NEVER pollute HTTP History** (`list_summaries` excludes `FlowSource::Extension`, and extension flows do not emit `Event::FlowNew`).
   - Clearing HTTP History preserves Extension Logging; Extension Logging has its own clear action.

3. **Zero-Rebuild Plug-and-Play Extensions**:
   - Extensions are discovered from 4 layers (later overrides earlier):
     1. Embedded built-ins (`embedded_extensions()` in `crates/vexor-core/src/extension.rs`)
     2. `./extensions/<id>/`
     3. `~/.vexor/extensions/<id>/` (global user plugins — works with `cargo install vexor-proxy`)
     4. `<project>/extensions/<id>/` (project-specific plugins)
   - Every extension is a folder with `manifest.json` + `extension.js`. The GUI automatically hot-reloads extensions every 2 seconds via `ExtensionManager::fingerprint`, and the Proxy HTTP History right-click `Extensions ▸` menu dynamically renders every loaded extension and its `operations` from the manifest.
   - **Never hardcode individual extension names in Rust UI menus** when the manifest can drive them!

4. **Shared Human + AI Browsers & Persistent Profiles**:
   - Managed browsers always run headless via CDP inside Vexor and route 100% of traffic through dedicated per-browser proxy ports.
   - The GUI defaults to persistent per-project profiles (`<project>/browsers/default`, plus user-created named profiles like `admin` or `user-b`) so cookies and logins persist across launches.

5. **Lightweight / Non-Blocking UI**:
   - Never run blocking I/O, network requests, or JPEG decoding on the `egui` UI thread.
   - Use `app.rt.spawn(...)` + channels / `Arc<Mutex<...>>` + `ctx.request_repaint()` (see JPEG screencast decoder in `app.rs` and `autorepeater.rs`'s `Semaphore`-bounded worker).

---

## 3. Codebase Map — Where Things Live

| Area | Primary Files |
|---|---|
| Engine & lifecycle | `crates/vexor-core/src/engine.rs`, `config.rs`, `events.rs` |
| SQLite flow & findings store | `crates/vexor-core/src/store.rs`, `model.rs` |
| VQL query parser & matcher | `crates/vexor-core/src/filter.rs` |
| Raw HTTP/1.1, HTTP/2, Race, Pipeline | `crates/vexor-core/src/http_raw.rs` |
| Pattern matching & Match/Replace | `crates/vexor-core/src/patterns.rs`, `config.rs` |
| QuickJS extension runtime & runner | `crates/vexor-core/src/extension_runtime.rs`, `extension.rs`, `extension_tests.rs` |
| Managed headless Chrome (CDP) | `crates/vexor-core/src/browser/manager.rs`, `cdp.rs`, `detect.rs` |
| REST/WS API & MCP server (53 tools) | `crates/vexor-server/src/lib.rs`, `client.rs`, `mcp.rs` |
| CLI (`vexor-proxy` crate -> `vexor` bin) | `crates/vexor-cli/src/main.rs` |
| GUI root, shortcuts, drag/drop tabs, toasts | `crates/vexor-gui/src/main.rs`, `app.rs`, `palette.rs` |
| Typography, themes, vector icons | `crates/vexor-gui/src/fonts.rs`, `theme.rs`, `icons.rs` |
| Proxy, History, VQL Presets/Autocomplete | `crates/vexor-gui/src/tabs/proxy.rs` |
| Live AutoRepeater (X -> Y) | `crates/vexor-gui/src/autorepeater.rs` |
| Repeater & request transforms | `crates/vexor-gui/src/tabs/repeater.rs`, `request_actions.rs` |
| Extensions & Extension Logging UI | `crates/vexor-gui/src/tabs/extensions.rs`, `extension_logging.rs` |
| Intruder, Browsers, Tools/Settings | `crates/vexor-gui/src/tabs/intruder.rs`, `browsers.rs`, `tools.rs` |

---

## 4. Coding Rules & Common Pitfalls

### Rust & Async
- **Zero compiler warnings**: always run `cargo test --workspace && cargo build --workspace` and fix every warning before committing.
- **Axum `Send` futures**: never hold a `parking_lot::MutexGuard` across an `.await` point. Extract/clone the data inside a `{ ... }` block before awaiting.
- **No `println!` in MCP stdio mode**: MCP communicates over `stdout`, so all logging must go to `stderr` via `tracing`.

### `egui 0.29` Specifics
- Always annotate float literals in `egui::Stroke::new(1.0_f32, color)` (avoids Rust future-incompat `float_literal_f32_fallback` warnings).
- `egui 0.29` uses `egui::Rounding` (not `CornerRadius`).
- `TextEdit` does not have `.background_color(...)`; customize via `ui.visuals_mut().extreme_bg_color`.
- `TableBuilder::new(ui)` mutably borrows `ui`: compute `ui.available_height()`, `ui.available_width()`, `is_dark(ui)`, and `accent(ui)` **before** constructing the `TableBuilder`.
- **No emojis in UI**: always use vector icons from `crates/vexor-gui/src/icons.rs` (`Icon`, `icon_button`, `icon_only_button`, `inline_icon`, `live_status_pill`, `status_dot`).

### Feature Parity Checklist
When adding a new core capability, keep all surfaces in sync:
1. Core logic + unit tests in `crates/vexor-core`
2. REST endpoint + `Client` method in `crates/vexor-server/src/lib.rs` & `client.rs`
3. MCP tool in `crates/vexor-server/src/mcp.rs` + docs in `.agents/skills/vexor/references/mcp-tools.md`
4. CLI subcommand in `crates/vexor-cli/src/main.rs` + docs in `.agents/skills/vexor/references/cli-and-api.md`
5. GUI integration in `crates/vexor-gui` + keyboard shortcut / Command Palette entry if applicable

---

## 5. Testing & Verification

Run the full suite before every commit:

```bash
cargo test --workspace && cargo build --workspace
```

Targeted test commands:
```bash
cargo test -p vexor-core extension       # QuickJS runtime, Smuggler, AuthZ Matrix, Race tests
cargo test -p vexor-gui                  # GUI font loader, AutoRepeater, Extensions & Matrix UI tests
cargo test -p vexor-server --test e2e    # Full-stack proxy + API + repeater end-to-end test
```

---

## 6. Cutting a New Release

To create a new release (stable or beta):

1. Ensure `cargo test --workspace && cargo build --workspace` passes with **0 warnings**.
2. Bump `[workspace.package].version` in `Cargo.toml` and the matching internal `vexor-core` / `vexor-server` dependency versions in `crates/*/Cargo.toml`.
3. Commit and push to `main`.
4. Create and push a branch named `v<version>` (for example, `v1.0.0-beta.1` or `v1.0.0`):
   ```bash
   git checkout -b v1.0.0-beta.1
   git push -u origin v1.0.0-beta.1
   ```
5. Every commit pushed to any `v*` branch automatically triggers:
   - `.github/workflows/release.yml` — cross-platform builds (macOS ARM64/x64, Linux x64, Windows x64) + GitHub Release (`prerelease: true` for `alpha`/`beta`/`rc`).
   - `.github/workflows/publish-crate.yml` — publishes `vexor-core`, `vexor-server`, and `vexor-proxy` (`cargo install vexor-proxy`) to crates.io when `CARGO_REGISTRY_TOKEN` is set.

See [docs/RELEASING.md](docs/RELEASING.md) for full details.
