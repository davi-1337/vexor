# Releasing Vexor (Humans & AI Agents)

Vexor uses **branch-driven releases**: pushing any commit to a branch matching `v*` (or pushing a `v*` tag) automatically triggers:

1. **Cross-platform GitHub Release** (`.github/workflows/release.yml`)
   - Builds `vexor` (CLI / daemon / MCP) and `vexor-gui` (Desktop app) for:
     - macOS Apple Silicon (`aarch64-apple-darwin`)
     - macOS Intel (`x86_64-apple-darwin`)
     - Linux (`x86_64-unknown-linux-gnu`)
     - Windows (`x86_64-pc-windows-msvc`)
   - Packages native desktop assets (`.app.zip` for each Mac architecture, `.deb` for Debian/Ubuntu x64 and a per-user `.msi` for Windows x64) alongside portable archives. `SHA256SUMS.txt` covers all assets.
   - Creates or updates the GitHub Release named `Vexor <branch-name>` pointing to the latest commit on that branch.
   - Any branch containing `alpha`, `beta`, or `rc` (e.g. `v1.0.0-beta.1`) is automatically marked as a **Pre-release**.

2. **crates.io Package Publish (`cargo install vexor-proxy`)** (`.github/workflows/publish-crate.yml`)
   - Runs workspace tests (`cargo test --workspace --exclude vexor-gui`).
   - If the `CARGO_REGISTRY_TOKEN` GitHub Actions secret is configured, publishes `vexor-core`, `vexor-server`, `vexor-gui` and `vexor-proxy` in dependency order. For releases with desktop support:
     ```bash
     cargo install --locked vexor-proxy vexor-gui --version <release-version>
     vexor gui --install-app
     ```
   - If `CARGO_REGISTRY_TOKEN` is not configured yet, runs a safe `--dry-run` check without breaking the release.

---

## Step-by-Step: How to Cut a New Release

> **For AI Agents:** Follow these exact steps whenever asked to cut a new version or beta release of Vexor.

1. **Verify `main` is green:**
   ```bash
   cargo test --workspace && cargo build --workspace
   ```
2. **Bump the version** (when starting a new version number):
   - Update `[workspace.package].version` in `Cargo.toml`.
   - Update the matching internal dependency `version = "<new-version>"` in:
     - `crates/vexor-server/Cargo.toml` (`vexor-core`)
     - `crates/vexor-cli/Cargo.toml` (`vexor-core`, `vexor-server`)
     - `crates/vexor-gui/Cargo.toml` (`vexor-core`, `vexor-server`)
   - Commit the version bump on `main` and push.
3. **Create and push the `v*` release branch — BOOM, release triggers automatically:**
   ```bash
   git checkout -b v1.0.0-beta.1
   git push -u origin v1.0.0-beta.1
   ```
4. **Shipping fixes to an active release branch:**
   - Every subsequent `git push` to that `v*` branch automatically rebuilds all 4 targets and updates the GitHub Release assets!
