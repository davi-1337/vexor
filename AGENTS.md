# Vexor — AI Agent Guide

This repository contains **Vexor**, an AI-native intercepting web proxy (Rust workspace: `vexor-core`, `vexor-server`, `vexor-proxy` in `crates/vexor-cli`, and `vexor-gui`).

## Cutting a New Release

To create a new release (stable or beta):

1. Ensure `cargo test --workspace && cargo build --workspace` passes with 0 warnings.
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
