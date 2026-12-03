# Installation, releases, and crates.io publishing

This reference is for operators and maintainers. It covers installing Vexor, understanding release artifacts, and publishing the Rust crates without leaking credentials.

## Install the CLI

For this pre-release, after publication:

```bash
cargo install vexor-proxy --version 1.0.7-beta.1
```

After a stable release is published, the version flag is optional:

```bash
cargo install vexor-proxy
```

Cargo does not select pre-release versions for an unversioned install requirement. Specify the pre-release explicitly.

The `vexor-proxy` package installs the `vexor` binary. The crate name and binary name differ intentionally.

Verify:

```bash
vexor --version
which vexor
cargo install --list | grep vexor-proxy
```

Runtime requirements:

- `mitmdump` available on `PATH` or in Vexor's known locations;
- a Chromium-family browser for managed browser features;
- platform GUI libraries only when building or running `vexor-gui`.

Install the AI skill after installing the CLI:

```bash
vexor skills install
```

See [skills-installation.md](skills-installation.md). Install/update the skill again after upgrading the CLI so the bundled skill and references match the binary version.

## Other install paths

From a repository checkout:

```bash
cargo install --path crates/vexor-cli --locked
```

From a Git branch:

```bash
cargo install --git https://github.com/davi-1337/vexor --branch main vexor-proxy
```

GitHub Releases also contain platform archives with `vexor` and `vexor-gui`. Use the archive matching the OS/architecture; verify `SHA256SUMS.txt` before installing.

## Versioning

The workspace version in the root `Cargo.toml` is the release version. Internal crates use the same version, for example:

```toml
vexor-core = { version = "1.0.7-beta.1", path = "../vexor-core" }
```

A release version must be valid semver. Pre-release identifiers such as `1.0.2-beta.2` and `1.0.3-beta` are supported. Never reuse a version already accepted by crates.io; publish a new version instead.

## Release branches

Pushing a branch whose name starts with `v` triggers release automation. Typical branches are:

- `v1.0.2-beta.2`
- `v1.0.3-beta`

The release workflow derives the Git tag from the workspace version, builds all supported targets, creates/updates the GitHub Release, moves the tag to the triggering commit, and publishes release assets.

The crates workflow publishes, in dependency order:

1. `vexor-core`
2. `vexor-server`
3. `vexor-proxy`

It waits for each version to appear in the crates.io sparse index before publishing dependents. This ordering matters because the server and proxy crates resolve the core version from the registry.

## Packaging rule for embedded assets

Files loaded with `include_str!` must live **inside** the crate directory. Cargo does not include sibling workspace files in a published tarball.

Vexor embeds built-in extension manifests/scripts under:

```text
crates/vexor-core/assets/extensions/
```

Do not move those include paths back to a workspace-level `extensions/` directory. If you do, `cargo package` verification fails for consumers and the crates workflow intentionally blocks publication.

The editable extension folders under the repository's top-level `extensions/` remain useful for local development and overrides. The embedded copies are the packaged source of truth for built-ins.

## Secret handling

`CARGO_REGISTRY_TOKEN` is a repository Actions secret. It is write-only in GitHub and is passed only to the publish step environment. Never:

- print or echo the token;
- commit it to a workflow, `.env`, Cargo config, docs, or skill;
- pass it to release notes or logs;
- expose it to `pull_request` workflows from forks.

GitHub masks configured secrets in logs, but that is not permission to print them. If a token is exposed, revoke it at crates.io and replace the secret.

## Maintainer release checklist

1. Confirm the intended base commit is stable and compiles.
2. Bump the workspace version and all internal dependency versions.
3. Keep embedded assets inside `vexor-core`.
4. Run tests and `cargo package -p vexor-core --allow-dirty`.
5. Verify the package file list includes every embedded asset.
6. Write a final commit whose body begins with a `## Changelog` section. The release workflow uses that section for the GitHub Release notes.
7. Push the `v<version>` branch.
8. Confirm both workflows:
   - Release: metadata, tests, four builds, GitHub Release assets;
   - Publish Crates: core, server, proxy, index waits, dry-run if manually triggered.
9. Verify the crates and install:
   ```bash
   cargo install vexor-proxy --version <version>
   vexor --version
   ```
10. Install/update the skill (`vexor skills install --force`) and run a smoke test.

## Troubleshooting crates publishing

| Symptom | Cause | Action |
|---|---|---|
| `no matching package named vexor-core found` while packaging server | Core version is not published yet | Publish core first and wait for the sparse index; do not bypass with `--no-verify`. |
| `include_str!` fails in package verification | Embedded file lives outside the crate | Move it under `crates/vexor-core/assets/...` and update the include path. |
| `CARGO_REGISTRY_TOKEN is not configured` | Secret missing/wrong workflow context | Add the repository secret; never hardcode it. |
| Tag/version mismatch | Branch/workflow version differs from `Cargo.toml` | Update the workspace version or dispatch using the matching tag. |
| HTTP 429/rate limit | crates.io new-crate/upload limit | Wait and retry; the workflow only retries explicit transient patterns. |
| Version already exists | crates.io versions are immutable | Bump the version; never try to overwrite. |

## Uninstall and cleanup

```bash
cargo uninstall vexor-proxy
```

Uninstalling the binary does not remove project data, browser profiles, extensions, or the installed skill. Remove those deliberately and with user consent; profiles may contain sensitive cookies and local storage.
