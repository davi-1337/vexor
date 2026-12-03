# Installing and updating the Vexor Agent Skill

Vexor ships its operator skill inside the `vexor-proxy` crate. The CLI can install the exact skill version that matches the installed binary without cloning the repository.

## Command

```bash
vexor skills install
```

By default this installs the skill into the current project:

```text
<project>/.agents/skills/vexor/
├── SKILL.md
└── references/
```

Project-local installation keeps the agent instructions alongside the code/project they describe. Use it when an AI coding agent opens the project from its root.

## Global installation

```bash
vexor skills install --global
```

Installs under the current user's home directory:

```text
~/.agents/skills/vexor/
```

Use a global installation when the agent should discover Vexor regardless of the project directory. The exact discovery locations depend on the agent; `.agents/skills` is the portable convention used by this repository.

## Custom target

```bash
vexor skills install --target /path/to/skills
```

`--target` is the **skills root**, not the final `vexor` folder. Vexor creates:

```text
/path/to/skills/vexor/
```

This is useful for an agent-specific directory, a shared workspace, or a managed configuration path. `--target` and `--global` are mutually exclusive.

## Updating and overwriting

The installer refuses to overwrite an existing `vexor` skill directory unless forced:

```bash
vexor skills install --force
```

Run `--force` after upgrading the CLI, or when the installed skill must be synchronized with the binary version. The installer writes a complete snapshot and replaces the existing `vexor` directory atomically where the filesystem permits it.

Do not use `--force` if the operator has intentional local edits they need to preserve. Back them up first or install to a different target.

## What is installed

The bundled snapshot contains:

- `SKILL.md` with mandatory operating rules and the tool map;
- `references/browser-profiles.md`;
- `references/cli-and-api.md`;
- `references/extensions.md`;
- `references/http2.md`;
- `references/mcp-tools.md`;
- `references/release-and-installation.md`;
- `references/skills-installation.md`;
- `references/smuggling.md`;
- `references/troubleshooting.md`;
- `references/vql.md`;
- `references/workflows.md`.

The skill is self-contained; it does not fetch documentation from the network during installation.

## Why install through the CLI

- The skill version matches the installed Vexor binary.
- The assets are embedded in the crate, so `cargo install vexor-proxy` carries them.
- No repository checkout, GitHub access, or script download is required.
- Installation does not start the Vexor engine or read the local API bearer token.

## Agent discovery

After installation, start or reload the agent session so it rescans skill directories. Verify that the agent sees `vexor` and that `SKILL.md` opens from the installed path.

If the agent only scans an agent-specific directory, use `--target` with that agent's conventional skills root. Do not copy secrets, API tokens, project databases, or browser profiles into the skill directory.

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `already exists` | A previous installation is present | Re-run with `--force` if an update is intended. |
| Permission denied | Target parent is not writable | Choose a writable target or correct directory permissions. |
| Agent cannot find the skill | Agent scans a different location | Install to its discovery directory with `--target`. |
| References stale after upgrade | CLI updated but skill not reinstalled | Run `vexor skills install --force`. |
| Installer accidentally pointed at a project file | Wrong `--target` root | The installer only creates `<target>/vexor`; inspect the path before forcing. |

## Security rules

- Never place the crates.io token, Vexor API token, cookies, or credentials in a skill.
- Do not install a skill from an untrusted archive; use the CLI's embedded snapshot.
- Review `SKILL.md` before an autonomous agent uses it.
- Keep the skill and CLI versions aligned.
