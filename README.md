<p align="center"><img src="docs/images/vexor-mark.svg" width="72" height="72" alt="Vexor logo"></p>
<h1 align="center">Vexor</h1>
<p align="center">AI-native intercepting web proxy &amp; shared browser workspace in Rust — Burp/Caido ergonomics meets MCP automation.</p>

<p align="center">
  <a href="https://github.com/davi-1337/vexor/releases"><img alt="GitHub release, including pre-releases" src="https://img.shields.io/github/v/release/davi-1337/vexor?include_prereleases&amp;label=release"></a>
  <a href="https://crates.io/crates/vexor-proxy"><img alt="vexor-proxy on crates.io" src="https://img.shields.io/crates/v/vexor-proxy?include_prereleases&amp;label=crates.io"></a>
  <a href="Cargo.toml"><img alt="Rust 2021 edition" src="https://img.shields.io/badge/Rust-2021-b85b27"></a>
  <a href="#quickstart"><img alt="macOS, Linux and Windows" src="https://img.shields.io/badge/platforms-macOS%20%7C%20Linux%20%7C%20Windows-486581"></a>
  <a href="https://spdx.org/licenses/MIT.html"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-487b58"></a>
</p>

[![Watch the Vexor product tour in Atlas Notes, a fictional project](docs/media/vexor-tour-preview.webp)](docs/media/vexor-tour.mp4?raw=true)

<p align="center"><strong><a href="https://github.com/davi-1337/vexor/releases">Download Vexor</a></strong> · <a href="docs/media/vexor-tour.mp4?raw=true">Watch or download the tour (MP4)</a></p>
<p align="center"><a href="#quickstart">Quickstart</a> · <a href="#features">Features</a> · <a href="#mcp-setup">MCP Setup</a> · <a href="#extensions">Extensions</a> · <a href="#docs">Docs</a></p>

## Quickstart

**Download the desktop app and CLI.** Choose your platform below. Each [v1.2.0-beta.1 archive](https://github.com/davi-1337/vexor/releases/tag/v1.2.0-beta.1) contains both executables; no Rust toolchain is required.

| macOS · Apple Silicon | macOS · Intel | Linux · x86-64 (GNU) | Windows · x64 |
|:---:|:---:|:---:|:---:|
| [Download `.tar.gz`][mac-arm] | [Download `.tar.gz`][mac-intel] | [Download `.tar.gz`][linux] | [Download `.zip`][windows] |

[mac-arm]: https://github.com/davi-1337/vexor/releases/download/v1.2.0-beta.1/vexor-v1.2.0-beta.1-aarch64-apple-darwin.tar.gz
[mac-intel]: https://github.com/davi-1337/vexor/releases/download/v1.2.0-beta.1/vexor-v1.2.0-beta.1-x86_64-apple-darwin.tar.gz
[linux]: https://github.com/davi-1337/vexor/releases/download/v1.2.0-beta.1/vexor-v1.2.0-beta.1-x86_64-unknown-linux-gnu.tar.gz
[windows]: https://github.com/davi-1337/vexor/releases/download/v1.2.0-beta.1/vexor-v1.2.0-beta.1-x86_64-pc-windows-msvc.zip

Before extracting, compare your archive's SHA-256 with [SHA256SUMS.txt](https://github.com/davi-1337/vexor/releases/download/v1.2.0-beta.1/SHA256SUMS.txt). For live capture, install [mitmproxy](https://mitmproxy.org/) so Vexor can find `mitmdump`. Install a Chromium-family browser if you want the managed viewport or offline HTML preview.

**macOS / Linux:** Run the first command in the extracted folder. Run the next two in your project directory to give your agent the matching skill and open the desktop app.

```sh
sudo install -m 755 vexor vexor-gui /usr/local/bin/
vexor skills install
vexor gui
```

**Windows:** Extract the ZIP and keep `vexor.exe` and `vexor-gui.exe` together. Open `vexor-gui.exe` to start. To use the CLI and agent skill, add the extracted folder to your user `PATH`, then run `vexor skills install` in your project from a new terminal.

<details>
<summary>Runtime setup, CLI-only install and building from source</summary>

**Native desktop packages:** For releases that include a native installer, pick the asset from [GitHub Releases](https://github.com/davi-1337/vexor/releases). The **Vexor** icon opens the GUI.

- **Windows x64:** double-click the `.msi`, then open **Vexor** from Start.
- **macOS:** extract the `.app.zip` for Apple Silicon (`aarch64`) or Intel (`x86_64`), drag **Vexor.app** to Applications, then double-click it.
- **Debian / Ubuntu x64:** run `sudo apt install ./<downloaded-file>.deb` with the actual filename, then open **Vexor** from the applications menu.

**Desktop install from this checkout:** run `cargo install --locked --path crates/vexor-gui`, then `vexor-gui --install-app` to register the GUI for your user. Cargo has no post-install hook. Rerun the second command if you move the binary. For releases that publish the desktop crate, replace `--path crates/vexor-gui` with `vexor-gui --version <release-version>`. Install `vexor-proxy` separately for the CLI.

- **Debian / Ubuntu:** `sudo apt update && sudo apt install pipx`, then `pipx install mitmproxy`. Vexor finds `mitmdump` in `~/.local/bin` or on `PATH`.
- **macOS:** `brew install mitmproxy`. **Windows:** use the [mitmproxy installer](https://mitmproxy.org/). On any platform, set `VEXOR_MITMDUMP` to the full executable path if it isn't detected.
- **CLI only:** `cargo install vexor-proxy --version 1.2.0-beta.1` installs `vexor` for the CLI, daemon and MCP server, **not** `vexor-gui`. Use `vexor serve` instead of `vexor gui` for a headless session.
- **From a checkout:** `cargo build --locked --release -p vexor-proxy -p vexor-gui` builds both binaries in `target/release/`. See [build prerequisites](docs/CONTRIBUTING.md) for the stable Rust toolchain and Linux GUI libraries.
- **Skill location:** `vexor install-skill` (also spelled `vexor skills install`) writes to `.agents/skills/vexor/` in the current directory. Use `--global` to install under `~/.agents/skills/`, or `--target <SKILLS_DIR>` to install under a custom skills root. Add `--force` to replace an existing `vexor/` skill directory.

</details>

## Why Vexor?

You can sign in through the desktop viewport and ask your agent to find the request that followed. It sees the same browser and the same history, without exporting traffic, copying cookies or handing over control.

```text
You · Desktop ───┐                     ┌─ Managed Chromium: shared tabs and session
                 ├── One live project ─┤
Agent · MCP ─────┘                     └─ SQLite: HTTP history, saved requests and findings
```

Each browser gets its own proxy port, so `browser:b1 status:2xx` shows just that browser's successful requests. Separate projects keep their history, scope and browser profiles apart.

## Features

| Module | What you can do |
| --- | --- |
| Proxy & HTTP History | Capture HTTP/1.1, HTTP/2 and WebSockets via mitmproxy; filter by host, browser or status with [VQL](skill/references/vql.md). |
| Intercept | Pause a request or response to edit, forward or drop it. Use Match & Replace for recurring edits. |
| Repeater & Logger | Keep a request in a named collection to compare successive responses, or send it once through Logger without opening a tab. |
| Intruder | Vary marked request parameters across a bounded set of inputs and compare the results. |
| Managed Browsers | Open isolated Chromium profiles in a live viewport. See each browser's traffic alongside the page. |
| Extensions | Add JavaScript tools, context-menu actions and custom tabs without rebuilding the app. |
| Decoder & Comparer | Unwrap layered encodings and diff two messages side by side. |
| Findings | Attach captured flows to a report; jump from a finding back to its request and response. |
| MCP | Give an agent access to the browser, history and saved requests in the project you already have open. |

### Gallery

These captures follow **Atlas Notes**, a fictional notebook app running in an isolated Vexor project. The token and export data are test fixtures. In the last image, two views show the extension match and the report linked back to flow **#10**.

| HTTP History & Flow Inspector | Managed Browser & live traffic |
|:---:|:---:|
| [![VQL-filtered Atlas Notes traffic, decoded JWT and cookie attributes](docs/images/history-inspector.png)](docs/images/history-inspector.png) | [![Atlas Notes in the shared browser with its notebook requests in live traffic](docs/images/atlas-browser.png)](docs/images/atlas-browser.png) |
| **Repeater: collections & Find** | **Extensions & findings** |
| [![Repeater collection with Find open in the request editor](docs/images/repeater-find.png)](docs/images/repeater-find.png) | [![Extension workspace and finding with captured evidence](docs/images/extensions-findings.png)](docs/images/extensions-findings.png) |

<details>
<summary>Inside the request editors</summary>

- Repeater collections keep closed tabs and their histories. **Send** sends only the current request. The menu beside it can select the next open request after a successful send without sending that request.
- Use **Raw**, **Escaped** or **Hex** to examine request bytes. `Ctrl/Cmd+F` searches the request and response; `F3` and `Shift+F3` move between matches. The response shows elapsed time and time to first byte.
- Raw replay uses HTTP/1.x by default. Safe and Exact Wire modes control line endings and Content-Length; [experimental HTTP/2](skill/references/http2.md) is opt-in.
- **Pretty** formats captured content. **Render** previews static HTML in isolated Chromium without running page scripts, fetching external assets or reusing your login. Neither view can recover content beyond the capture limit.

</details>

## MCP setup

Start Vexor first and run `vexor status` to confirm the project you want to share. Add this stdio server to your MCP client. If the client doesn't inherit your shell's `PATH`, use the absolute path to `vexor` (or `vexor.exe`) for `command`.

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

The server uses `~/.vexor/api.json` to attach to the running desktop app or daemon. If it can't reach one, it starts a separate embedded engine. To check you're sharing the right session, open a page in a managed browser and ask: *“Which project is open, and what were the last five requests from this browser?”*

## Extensions

Install a tool from the **Extensions** tab or edit a local JavaScript extension. A tool can add a tab, annotate a flow or publish a result. Requests made by extensions appear in **Extension Logging**, separate from ordinary HTTP History, and can be linked as evidence. See the [extension SDK](docs/EXTENSIONS.md) and [bundled extensions](extensions/).

<details>
<summary>CLI examples</summary>

With the desktop app or `vexor serve` running:

```sh
vexor status
vexor project list
vexor browser list
vexor flows 'host:example.com status:2xx -ext:png' --limit 10
vexor flow 1 --curl
vexor findings
```

Substitute a flow ID from your own results for `1`. See the [CLI & API reference](skill/references/cli-and-api.md) for the command tree.

</details>

<details>
<summary>Workspace layout</summary>

| Path | What's there |
| --- | --- |
| `crates/vexor-core/` | Proxy bridge, managed browsers, VQL, SQLite storage and extension runtime |
| `crates/vexor-server/` | Local REST/WebSocket API and MCP stdio server |
| `crates/vexor-cli/` | The `vexor-proxy` crate; builds the `vexor` executable |
| `crates/vexor-gui/` | The native `egui` desktop app |
| `extensions/` | Extension manifests and scripts |
| `skill/` | Agent skill and operator references |

</details>

## Docs

| Guide | Start here to… |
| --- | --- |
| [Desktop guide](docs/FEATURES.md) · [VQL reference](skill/references/vql.md) | Learn the workspaces, filters and keyboard shortcuts. |
| [Browser profiles](skill/references/browser-profiles.md) | Isolate sessions and trace a request to its browser. |
| [CLI, API & MCP](docs/CLI_API_MCP.md) · [Agent skill](skill/SKILL.md) | Connect a client or work with an agent. |
| [Extension SDK](docs/EXTENSIONS.md) | Write a plugin or add a custom tab. |
| [Architecture](docs/ARCHITECTURE.md) · [Tern integration](docs/TERN.md) | Understand the engine or use it from a Tern terminal. |
| [Contributing](docs/CONTRIBUTING.md) · [Releases](docs/RELEASING.md) · [Troubleshooting](skill/references/troubleshooting.md) | Build from source, package a release or diagnose a connection. |
