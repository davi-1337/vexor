# Contributing to Vexor

Thank you for contributing to Vexor! This guide covers local setup, code standards, architecture conventions, and how to test changes cleanly.

---

## 1. Prerequisites

- **Rust** (stable toolchain via `rustup`)
- **Python 3 + `mitmproxy`** (`mitmdump` in `PATH` for live HTTPS/HTTP interception)
- **Chromium / Chrome / Brave / Edge** (optional, for the Shared Browsers tab)
- **Linux GUI build dependencies** (Ubuntu/Debian):
  ```bash
  sudo apt-get install -y libxkbcommon-dev libwayland-dev libgl1-mesa-dev \
    libxcb-render0-dev libxcb-shape0-dev libxcb-xfixes0-dev libgtk-3-dev pkg-config
  ```

---

## 2. Building & Running Locally

```bash
# Run the full test suite (core unit tests, GUI tests, and full-stack E2E)
cargo test --workspace

# Build all workspace crates
cargo build --workspace

# Launch the desktop GUI
cargo run -p vexor-gui

# Launch the CLI / headless daemon
cargo run -p vexor-proxy -- serve
```

---

## 3. Development Guidelines

1. **Zero compiler warnings**: every PR/commit must compile cleanly with `cargo test --workspace && cargo build --workspace`.
2. **Keep the UI thread responsive**: offload network calls, SQLite bulk queries, and image decoding to Tokio tasks (`app.rt.spawn(...)`).
3. **Use vector icons, not emojis**: add geometric icons in `crates/vexor-gui/src/icons.rs` instead of raw Unicode symbols or emojis.
4. **Respect `egui 0.29` conventions**:
   - Explicitly type float literals in `egui::Stroke::new(1.0_f32, color)`.
   - Compute `ui.available_height()` / `is_dark(ui)` / `accent(ui)` before calling `TableBuilder::new(ui)`.
5. **Keep Extension Logging isolated**: active scanner / extension traffic must use `FlowSource::Extension` so it never clutters HTTP History.
6. **Prefer plug-and-play extensions for new scanners**: if a new security check can be written in JavaScript under `extensions/<id>/` using `manifest.json` + `extension.js`, build it as a plug-and-play extension rather than hardcoding it in Rust.
7. **Write real tests**:
   - Core features & extension tests belong in `crates/vexor-core/src/*` (see `extension_tests.rs` for real local-server test harnesses).
   - Full-stack proxy + API tests belong in `crates/vexor-server/tests/e2e.rs`.
   - GUI rendering & logic tests belong in `crates/vexor-gui/src/*`.

---

## 4. Cutting a Release

See [RELEASING.md](RELEASING.md) for the branch-driven release workflow (`v*` branches trigger cross-platform builds, GitHub Releases, and `cargo install vexor-proxy` publishing).
