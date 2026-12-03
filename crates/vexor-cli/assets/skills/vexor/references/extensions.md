# JavaScript extensions: manifests, hooks, operations, and Store

Vexor extensions are folder-based JavaScript capabilities. They can add passive flow hooks, active scanner operations, AI-callable actions, Suite Tabs, and HTTP History context menus. This reference covers the execution model and the practical authoring workflow.

## Discovery layers

Extensions are discovered from these layers, later overriding earlier ones:

1. embedded built-ins shipped inside `vexor-core`;
2. `./extensions/<id>/` in the current working tree;
3. `~/.vexor/extensions/<id>/` for global user plugins;
4. `<active-project>/extensions/<id>/` for project-specific plugins.

Embedded built-ins are compiled into the binary and are therefore available after `cargo install` or a packaged binary release. Installed user/project extensions are read from disk.

An extension folder must contain:

- `manifest.json`;
- the entry file named by the manifest (`extension.js` by default).

## Manifest schema

The current Rust manifest model is:

```json
{
  "id": "example-extension",
  "name": "Example Extension",
  "version": "1.0.0",
  "description": "What it does and what evidence it produces.",
  "entry": "extension.js",
  "author": "Author",
  "category": "Active Scanner",
  "ui": {
    "tab": { "id": "main", "title": "Example", "icon": "sparkles", "tooltip": "..." },
    "tabs": []
  },
  "hooks": {
    "on_flow": false,
    "scope_only": false
  },
  "context_menus": [],
  "default_config": {},
  "config_schema": {},
  "operations": []
}
```

Required identity fields are `id`, `name`, `version`, and `description`. Optional fields default to safe values.

### `ui`

`ui.tab` and `ui.tabs` declare top-level Suite Tabs. An active extension with operations but no explicit UI metadata receives a default Suite Tab. Tabs are rendered from extension-defined blocks; do not hardcode an extension's tab in Rust UI.

### `hooks`

- `on_flow`: receive newly captured flows as a passive hook.
- `scope_only`: restrict hook execution to in-scope traffic.

A hook is not a finding generator. It can annotate or collect evidence, but the AI/operator must verify and author the finding.

### `context_menus`

Each entry has `id`, `label`, optional `description`, and optional `surfaces`. Context menus let a user launch extension actions from HTTP History or other supported surfaces. Prefer manifest-driven menus over hardcoded UI entries.

### `operations`

Each operation is an AI-callable action:

```json
{
  "id": "check",
  "description": "Short description shown to the agent.",
  "default_config": {},
  "config_schema": {}
}
```

Use a stable operation ID. The AI can list operations through `vexor_extension_operations`, then run one with `vexor_extension_run`, a target/request or `--from-flow`, and optional JSON config. Long-running operations become jobs with logs, completion state, and cancellation.

### Config

`default_config` supplies defaults. `config_schema` documents types and UI controls. Validate configuration in JavaScript and return actionable errors. Do not silently invent defaults for security-critical settings.

## Execution model

Extensions run in QuickJS, not in the Vexor UI thread. Keep callbacks short and move expensive work into an operation/job. HTTP work must go through Vexor APIs so attribution, scope policy, and evidence capture remain visible. Do not attempt to bypass the proxy by spawning host processes or direct sockets.

Use the `vexor` JavaScript standard library exposed by the runtime for:

- reading request/response metadata;
- sending targeted HTTP requests;
- creating custom output blocks;
- logging;
- storing operation/job results;
- emitting notifications/navigation events where supported.

Read the repository's `extensions/README.md` and the built-in extension sources for exact API names. The extension runtime and manifest schema are the source of truth.

## Lifecycle

1. Install or create the extension folder.
2. Validate the manifest and source.
3. Enable it; disabled extensions retain their files but do not mount hooks/menus/tabs.
4. Reload after editing.
5. Run operations and inspect Extension Logging/job output.
6. Disable or uninstall without touching unrelated extensions.

Built-in extensions can be disabled or uninstalled into an override state. The original embedded source remains recoverable; user/project copies override embedded definitions by ID.

## CLI commands

Current extension surfaces include:

```bash
vexor extension list
vexor extension store
vexor extension install <catalog-id|url|path>
vexor extension enable <id>
vexor extension disable <id>
vexor extension uninstall <id>
vexor extension reload
vexor extension show <id>
vexor extension output <id>
vexor extension operations <id>
vexor extension run <id> --operation <name> --from-flow <id>
vexor extension status <id>
vexor extension cancel <id>
vexor extension validate <manifest.json> <extension.js>
vexor extension save <manifest.json> <extension.js>
vexor extension duplicate <id> <new-id>
vexor extension delete <id>
```

MCP exposes equivalent catalog/install/run/log/job tools. Always check the live tool catalog; generated schemas are authoritative for argument names.

## Store versus local development

The Store exposes catalog entries and install/uninstall state. A local folder install is useful during development. Both paths should produce the same manifest/source layout under the project or global extension directory.

Do not overwrite an installed extension while a job is running. Stop/cancel the job, then update and reload.

## Debugging

- `vexor extension output <id>` shows extension console output and errors.
- `vexor extension logs` shows job/action logs; Extension Logging is intentionally separate from HTTP History.
- `vexor extension status` shows running/completed jobs.
- `vexor extension validate` catches manifest/source issues before enabling.
- The GUI's Extension Logging tab provides live output.

If an extension fails to mount:

1. check the folder name and manifest `id`;
2. check the entry path and JavaScript syntax;
3. check that the version is valid semver;
4. run validate;
5. reload;
6. inspect logs and the engine event stream.

## Security and review

Extensions are executable code. Treat third-party extensions as untrusted:

- review manifest, entry source, and outbound targets before enabling;
- avoid extensions that request secrets, broad local filesystem access, or implicit credential export;
- do not place real credentials in extension configs, logs, or findings;
- use scope and authorized targets;
- remove or disable unused extensions.

Extension actions are still subject to authorization. A scanner proving a vulnerability must preserve the exact target, request, response, and flow IDs; a heuristic result is a lead, not a confirmed finding.
