# Tern Integration (Tern Surface Protocol)

Vexor integrates natively with **[Tern](https://stencil.so/tern)** using Stencil's official Rust SDK (`tern-sdk`) over the **Tern Surface Protocol (TSP)**.

When executed inside a Tern terminal pane, `vexor tern` renders a native, animated, keyboard-driven dashboard with zero Chromium overhead. Outside Tern (standard terminals like Terminal.app, iTerm2, Alacritty, etc.), it automatically falls back to a clean plain-text snapshot.

---

## Quick Start

1. Start Vexor (either desktop GUI or headless daemon):
   ```bash
   vexor serve
   # or
   vexor-gui
   ```
2. Open the native Tern dashboard:
   ```bash
   vexor tern
   ```
3. Or print a single native Tern scrollback snapshot card and exit:
   ```bash
   vexor tern --once
   ```
4. Filter initial HTTP History with VQL:
   ```bash
   vexor tern --query "host:api status:>=400" --limit 100
   ```

---

## Views & Keyboard Shortcuts

Built following Stencil's *Designing Views* specification (`Font::Sans` UI face, `mono` for machine strings, 4-tile `stats` strip, underline `tabs`, full-width selectable `table` beside a `48ch` detail `card`, and a `danger` confirm strip in the dock):

- **History**: live HTTP traffic table + detail card with **Send to Repeater** (`a`) and **Delete flow** (with confirm strip)
- **Findings**: security findings table with severity tones + detail card & **Delete finding**
- **Extensions**: plug-and-play JS extensions catalog + **Reload** (`a`)
- **Browsers**: shared Human+AI headless browsers + **Stop browser** (with confirm strip)

| Key | Action |
|---|---|
| `↑` / `↓` or `j` / `k` | Select previous / next row |
| `Tab` / `Shift+Tab` or `]` / `[` | Switch between History, Findings, Extensions, Browsers |
| `a` | Run primary action on selected item (Send to Repeater / Reload Extensions) |
| `i` | Toggle live proxy Intercept ON / OFF |
| `r` | Refresh immediately |
| `Enter` / `Esc` | Confirm / cancel destructive action in confirm strip |
| `q` or `Esc` | Quit dashboard |
