//! `vexor` CLI: headless daemon, MCP server, and live remote client for flows,
//! intercept, repeater, browsers, scope, findings and decoder.

use std::io::Read;
use std::path::PathBuf;

use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use clap::{Parser, Subcommand};
use serde_json::json;

use vexor_core::codec::Transform;
use vexor_core::config::{Paths, Scope};
use vexor_core::http_raw::{SendOptions, Target};
use vexor_core::VexorEngine;
use vexor_server::client::{urlencoded, VexorClient};
use vexor_server::{mcp::run_mcp_stdio, start_api_server};

mod skills;
mod tern;

fn run_gui(install_app: bool, project: Option<&str>) -> Result<()> {
    let gui_name = format!("vexor-gui{}", std::env::consts::EXE_SUFFIX);
    let sibling = std::env::current_exe()?.with_file_name(&gui_name);
    let mut gui = std::process::Command::new(if sibling.is_file() { sibling } else { gui_name.into() });
    if install_app {
        gui.arg("--install-app");
    } else if let Some(project) = project {
        gui.arg("--").arg(project);
    }
    let status = gui.status().map_err(|err| match err.kind() {
        std::io::ErrorKind::NotFound => anyhow::anyhow!(
            "vexor-gui not found; install the vexor-gui crate or use a Vexor desktop release"
        ),
        _ => err.into(),
    })?;
    anyhow::ensure!(status.success(), "vexor-gui exited with {status}");
    Ok(())
}

#[derive(Parser)]
#[command(name = "vexor", version, about = "Vexor intercepting web proxy, browser controller, and AI toolkit")]
struct Cli {
    /// Project name or directory (defaults to the active project)
    #[arg(long, global = true)]
    project: Option<String>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Launch the Vexor desktop GUI application
    Gui {
        /// Register the installed GUI in the current user's applications menu, then exit
        #[arg(long, conflicts_with = "project")]
        install_app: bool,
    },
    /// Open native Vexor dashboard inside Tern (Tern Surface Protocol) with plain-text fallback
    Tern {
        /// Optional initial VQL query for the History tab
        #[arg(long, default_value = "")]
        query: String,
        /// Maximum number of flows shown in History
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Print a single native Tern scrollback card / snapshot and exit
        #[arg(long)]
        once: bool,
        /// Auto-refresh interval in milliseconds
        #[arg(long, default_value_t = 1500)]
        interval_ms: u64,
    },
    /// Run Vexor headless engine + local API server
    Serve {
        #[arg(long)]
        listen: Option<String>,
        #[arg(long)]
        api: Option<String>,
        #[arg(long)]
        no_proxy: bool,
    },
    /// Run the MCP stdio server (attaches to running Vexor or starts embedded engine)
    Mcp,
    /// Show running Vexor status
    Status,
    /// List or switch projects
    Project {
        #[command(subcommand)]
        action: ProjectCmd,
    },
    /// Show engine logs
    Logs,
    /// Send an ad-hoc raw HTTP request
    Http {
        /// Target URL/host (e.g. https://example.com:8443)
        target: String,
        /// Raw request file path, or '-' for stdin
        file: String,
        /// Send exactly the bytes in the file: no CRLF normalization and no Content-Length rewrite
        #[arg(long)]
        exact: bool,
        /// Experimental HTTP/2 transport (ALPN h2 or h2c prior knowledge)
        #[arg(long)]
        http2: bool,
    },
    /// Query captured flows using VQL
    Flows {
        #[arg(default_value = "")]
        query: String,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        scope: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show a single flow in detail
    Flow {
        id: i64,
        #[arg(long)]
        curl: bool,
        #[arg(long)]
        json: bool,
    },
    /// Show the hierarchical site map
    Sitemap {
        #[arg(long)]
        scope: bool,
    },
    /// Manage the intercept queue
    Intercept {
        #[command(subcommand)]
        action: InterceptCmd,
    },
    /// Send a raw HTTP request via Repeater
    Repeater {
        /// Target URL/host (e.g. https://example.com:8443)
        target: Option<String>,
        /// Raw request file path, or '-' for stdin
        file: Option<String>,
        /// Replay an existing flow id
        #[arg(long)]
        from_flow: Option<i64>,
        /// Save the request as a persistent Repeater tab
        #[arg(long)]
        save: bool,
        /// Name for the persistent Repeater tab
        #[arg(long)]
        name: Option<String>,
        /// Send exactly the bytes in the file: no CRLF normalization and no Content-Length rewrite
        #[arg(long)]
        exact: bool,
        /// Experimental HTTP/2 transport (ALPN h2 or h2c prior knowledge)
        #[arg(long)]
        http2: bool,
    },
    /// Run and inspect JavaScript extensions
    Extension {
        #[command(subcommand)]
        action: ExtensionCmd,
    },
    /// List AI/operator security reports
    Findings {
        #[arg(long)]
        clear: bool,
    },
    /// Launch and manage browsers
    Browser {
        #[command(subcommand)]
        action: BrowserCmd,
    },
    /// View or update scope patterns
    Scope {
        #[command(subcommand)]
        action: ScopeCmd,
    },
    /// Decode/encode/hash strings
    Decode {
        transform: String,
        input: String,
    },
    /// Print the mitmproxy CA certificate path
    Ca,
    /// Install AI agent skills bundled with Vexor
    Skills {
        #[command(subcommand)]
        action: SkillsCmd,
    },
}

#[derive(Subcommand)]
enum ProjectCmd {
    List,
    Switch { name: String },
}

#[derive(Subcommand)]
enum InterceptCmd {
    List,
    On {
        #[arg(long)]
        responses: bool,
    },
    Off,
    Forward { rid: String },
    Drop { rid: String },
    ForwardAll,
    DropAll,
}

#[derive(Subcommand)]
enum BrowserCmd {
    List,
    Detect,
    Launch {
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        executable: Option<String>,
        #[arg(long)]
        data_dir: Option<PathBuf>,
        #[arg(long)]
        url: Option<String>,
    },
    Stop { id: String },
    KillAll,
    DataDir { id: String, path: PathBuf },
    Nav { id: String, url: String },
    Snapshot { id: String },
    Screenshot { id: String, out: PathBuf },
    Click { id: String, selector: String },
    Type {
        id: String,
        selector: String,
        text: String,
        #[arg(long)]
        submit: bool,
    },
    Eval { id: String, js: String },
    Cookies { id: String },
}

#[derive(Subcommand)]
enum ExtensionCmd {
    List,
    /// Browse the Extension Store catalog
    Store,
    /// Install an extension by catalog id, URL/GitHub link, or local folder path
    Install { target: String },
    /// Enable an installed extension (mounts its Suite Tab, hooks & menus)
    Enable { id: String },
    /// Disable an installed extension (unmounts its Suite Tab, hooks & menus)
    Disable { id: String },
    /// Uninstall an extension
    Uninstall { id: String },
    /// Inspect an extension's console output & errors
    Output {
        id: String,
        #[arg(long)]
        clear: bool,
    },
    Reload,
    Show { id: String },
    Operations { id: String },
    Logs {
        #[arg(long, default_value_t = 200)]
        limit: usize,
        #[arg(long)]
        job_id: Option<String>,
        #[arg(long)]
        clear: bool,
    },
    Validate { manifest: PathBuf, source: PathBuf },
    Save { manifest: PathBuf, source: PathBuf },
    Duplicate {
        id: String,
        new_id: String,
        #[arg(long)]
        name: Option<String>,
    },
    Delete { id: String },
    Run {
        extension_id: String,
        /// Published extension operation, e.g. differential, full or matrix
        #[arg(long)]
        operation: Option<String>,
        /// Target URL/host; inferred from --from-flow when omitted
        target: Option<String>,
        /// Raw request file, or '-' for stdin
        file: Option<String>,
        /// Build the request and target from a captured flow
        #[arg(long)]
        from_flow: Option<i64>,
        /// Inline JSON object, or @path/to/config.json
        #[arg(long)]
        config: Option<String>,
        /// Poll and stream logs until the job finishes
        #[arg(long)]
        wait: bool,
    },
    Status { id: Option<String> },
    Cancel { id: String },
}

#[derive(Subcommand)]
enum ScopeCmd {
    Show,
    Add { pattern: String },
    Exclude { pattern: String },
    Clear,
}

#[derive(Subcommand)]
enum SkillsCmd {
    /// Install or update the bundled Vexor Agent Skill
    Install {
        /// Install under ~/.agents/skills instead of the current project
        #[arg(long, conflicts_with = "target")]
        global: bool,
        /// Skills root; creates <SKILLS_DIR>/vexor
        #[arg(long, value_name = "SKILLS_DIR")]
        target: Option<PathBuf>,
        /// Replace an existing vexor skill directory
        #[arg(long)]
        force: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();

    // Local installers must not create or modify the active project.
    if let Cmd::Skills { action } = &cli.cmd {
        return run_skills(action);
    }
    if let Cmd::Gui { install_app } = cli.cmd {
        return run_gui(install_app, cli.project.as_deref());
    }

    let paths = Paths::resolve(None, cli.project.as_deref());

    match cli.cmd {
        Cmd::Gui { .. } => unreachable!("gui is handled before engine path resolution"),
        Cmd::Serve { listen, api, no_proxy } => {
            let engine = VexorEngine::open(paths)?;
            if let Some(addr) = listen {
                let mut s = engine.settings();
                if let Some((h, p)) = addr.rsplit_once(':') {
                    s.proxy_host = h.to_string();
                    s.proxy_port = p.parse()?;
                }
                engine.update_settings(s)?;
            }
            if !no_proxy {
                engine.start_proxy().await?;
            }
            let mut api_handle = start_api_server(engine.clone(), api.as_deref()).await?;
            eprintln!("Vexor API listening on http://{}", api_handle.info.addr);
            eprintln!("Vexor proxy listening on {}", engine.proxy_status().listen);
            eprintln!("CA cert: {}", engine.paths().ca_cert().display());
            tokio::signal::ctrl_c().await?;
            api_handle.shutdown();
            engine.shutdown().await;
        }
        Cmd::Mcp => {
            run_mcp_stdio(cli.project.as_deref()).await?;
        }
        Cmd::Ca => {
            println!("{}", paths.ca_cert().display());
        }
        Cmd::Skills { .. } => unreachable!("skills are handled before engine path resolution"),
        Cmd::Decode { transform, input } => {
            let t = Transform::parse(&transform)
                .ok_or_else(|| anyhow::anyhow!("unknown transform; try: smart, url_decode, base64_decode, jwt_decode, sha256"))?;
            let out = t.apply(&input).map_err(|e| anyhow::anyhow!(e))?;
            println!("{out}");
        }
        Cmd::Tern {
            query,
            limit,
            once,
            interval_ms,
        } => {
            let client = VexorClient::from_api_file(&paths.api_file())
                .unwrap_or_else(|_| VexorClient::new("http://127.0.0.1:9090".into(), String::new()));
            tern::run_tern_ui(client, query, limit, once, interval_ms).await?;
        }
        other => {
            let client = VexorClient::from_api_file(&paths.api_file())?;
            run_remote(&client, other).await?;
        }
    }
    Ok(())
}

fn run_skills(action: &SkillsCmd) -> Result<()> {
    match action {
        SkillsCmd::Install {
            global,
            target,
            force,
        } => {
            let report = skills::install(skills::InstallOptions {
                target: target.clone(),
                global: *global,
                force: *force,
            })?;
            println!("Installed Vexor skill at {}", report.target.display());
            println!(
                "Installed {} files (SKILL.md + {} references).",
                report.files,
                report.files.saturating_sub(1)
            );
            println!("Restart or reload your agent session if it does not rescan skill directories automatically.");
        }
    }
    Ok(())
}

fn extension_document_input(manifest: PathBuf, source: PathBuf) -> Result<serde_json::Value> {
    let manifest: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(manifest)?)?;
    if !manifest.is_object() {
        anyhow::bail!("extension manifest must be a JSON object");
    }
    Ok(json!({ "manifest": manifest, "source": std::fs::read_to_string(source)? }))
}

async fn extension_request_input(
    client: &VexorClient,
    target: Option<String>,
    file: Option<String>,
    from_flow: Option<i64>,
) -> Result<(Target, String)> {
    if from_flow.is_some() && file.is_some() {
        anyhow::bail!("use either a request file or --from-flow, not both");
    }
    if let Some(flow_id) = from_flow {
        let value = client.get(&format!("/api/v1/flows/{flow_id}")).await?;
        let request = value
            .get("flow")
            .and_then(|flow| flow.get("request"))
            .ok_or_else(|| anyhow::anyhow!("flow {flow_id} has no request"))?;
        let target = match target {
            Some(target) => Target::parse(&target)?,
            None => Target::new(
                request.get("host").and_then(|value| value.as_str()).unwrap_or(""),
                request.get("port").and_then(|value| value.as_u64()).unwrap_or(443) as u16,
                request.get("scheme").and_then(|value| value.as_str()) == Some("https"),
            ),
        };
        let raw = value
            .get("req_raw")
            .and_then(|value| value.as_str())
            .ok_or_else(|| anyhow::anyhow!("flow {flow_id} has no raw request"))?
            .to_string();
        return Ok((target, raw));
    }
    let target = Target::parse(&target.ok_or_else(|| anyhow::anyhow!("missing target"))?)?;
    let file = file.ok_or_else(|| anyhow::anyhow!("missing raw request file, '-' or --from-flow"))?;
    let raw = if file == "-" {
        let mut buffer = String::new();
        std::io::stdin().read_to_string(&mut buffer)?;
        buffer
    } else {
        std::fs::read_to_string(file)?
    };
    Ok((target, raw))
}

async fn run_remote(c: &VexorClient, cmd: Cmd) -> Result<()> {
    match cmd {
        Cmd::Skills { .. } => unreachable!("skills are handled before engine path resolution"),
        Cmd::Status => {
            println!("{}", serde_json::to_string_pretty(&c.get("/api/v1/status").await?)?);
        }
        Cmd::Project { action } => match action {
            ProjectCmd::List => {
                println!("{}", serde_json::to_string_pretty(&c.get("/api/v1/projects").await?)?);
            }
            ProjectCmd::Switch { name } => {
                println!("{}", serde_json::to_string_pretty(&c.post("/api/v1/projects/switch", &json!({ "name": name })).await?)?);
            }
        },
        Cmd::Logs => {
            println!("{}", serde_json::to_string_pretty(&c.get("/api/v1/logs").await?)?);
        }
        Cmd::Http { target, file, exact, http2 } => {
            let tgt = Target::parse(&target)?;
            let raw = if file == "-" {
                let mut buf = String::new();
                std::io::stdin().read_to_string(&mut buf)?;
                buf
            } else {
                std::fs::read_to_string(file)?
            };
            let options = SendOptions {
                http2,
                normalize_line_endings: !exact,
                update_content_length: !exact,
                ..SendOptions::default()
            };
            let res = c
                .post("/api/v1/http/send", &json!({ "target": tgt, "raw_request": raw, "options": options }))
                .await?;
            println!("{}", res.get("resp_raw").and_then(|x| x.as_str()).unwrap_or("(no response)"));
        }
        Cmd::Flows { query, limit, scope, json: as_json } => {
            let v = c
                .get(&format!(
                    "/api/v1/flows?q={}&limit={limit}&scope_only={scope}",
                    urlencoded(&query)
                ))
                .await?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else if let Some(arr) = v.get("flows").and_then(|x| x.as_array()) {
                for f in arr {
                    let id = f.get("id").and_then(|x| x.as_i64()).unwrap_or(0);
                    let method = f.get("method").and_then(|x| x.as_str()).unwrap_or("");
                    let status = f.get("status").and_then(|x| x.as_u64()).map(|n| n.to_string()).unwrap_or_else(|| "-".into());
                    let browser = f.get("browser").and_then(|x| x.as_str()).unwrap_or("-");
                    let url = f.get("url").and_then(|x| x.as_str()).unwrap_or("");
                    println!("#{id:<5} [{browser}] {method:<7} {status:<4} {url}");
                }
            }
        }
        Cmd::Flow { id, curl, json: as_json } => {
            let v = c.get(&format!("/api/v1/flows/{id}")).await?;
            if curl {
                println!("{}", v.get("curl").and_then(|x| x.as_str()).unwrap_or(""));
            } else if as_json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                println!("=== REQUEST ===\n{}", v.get("req_raw").and_then(|x| x.as_str()).unwrap_or(""));
                if let Some(resp) = v.get("resp_raw").and_then(|x| x.as_str()) {
                    println!("\n=== RESPONSE ===\n{resp}");
                }
            }
        }
        Cmd::Sitemap { scope } => {
            println!("{}", serde_json::to_string_pretty(&c.get(&format!("/api/v1/sitemap?scope_only={scope}")).await?)?);
        }
        Cmd::Intercept { action } => match action {
            InterceptCmd::List => println!("{}", serde_json::to_string_pretty(&c.get("/api/v1/intercept").await?)?),
            InterceptCmd::On { responses } => {
                println!("{}", serde_json::to_string_pretty(&c.post("/api/v1/intercept/toggle", &json!({ "requests": true, "responses": responses })).await?)?);
            }
            InterceptCmd::Off => {
                println!("{}", serde_json::to_string_pretty(&c.post("/api/v1/intercept/toggle", &json!({ "requests": false, "responses": false })).await?)?);
            }
            InterceptCmd::Forward { rid } => {
                println!("{}", serde_json::to_string_pretty(&c.post(&format!("/api/v1/intercept/{rid}/resolve"), &json!({ "action": "forward" })).await?)?);
            }
            InterceptCmd::Drop { rid } => {
                println!("{}", serde_json::to_string_pretty(&c.post(&format!("/api/v1/intercept/{rid}/resolve"), &json!({ "action": "drop" })).await?)?);
            }
            InterceptCmd::ForwardAll => {
                println!("{}", serde_json::to_string_pretty(&c.post("/api/v1/intercept/resolve_all", &json!({ "action": "forward" })).await?)?);
            }
            InterceptCmd::DropAll => {
                println!("{}", serde_json::to_string_pretty(&c.post("/api/v1/intercept/resolve_all", &json!({ "action": "drop" })).await?)?);
            }
        },
        Cmd::Repeater { target, file, from_flow, save, name, exact, http2 } => {
            let (tgt, raw) = if let Some(fid) = from_flow {
                let v = c.get(&format!("/api/v1/flows/{fid}")).await?;
                let req = v.get("flow").and_then(|f| f.get("request")).ok_or_else(|| anyhow::anyhow!("missing request"))?;
                let host = req.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let port = req.get("port").and_then(|x| x.as_u64()).unwrap_or(443) as u16;
                let scheme = req.get("scheme").and_then(|x| x.as_str()).unwrap_or("https");
                let raw = v.get("req_raw").and_then(|x| x.as_str()).unwrap_or("").to_string();
                (Target::new(host, port, scheme == "https"), raw)
            } else {
                let tgt = Target::parse(&target.ok_or_else(|| anyhow::anyhow!("missing target"))?)?;
                let f = file.ok_or_else(|| anyhow::anyhow!("missing raw request file or '-'"))?;
                let raw = if f == "-" {
                    let mut buf = String::new();
                    std::io::stdin().read_to_string(&mut buf)?;
                    buf
                } else {
                    std::fs::read_to_string(f)?
                };
                (tgt, raw)
            };
            let options = SendOptions {
                http2,
                normalize_line_endings: !exact,
                update_content_length: !exact,
                ..SendOptions::default()
            };
            let tab_id = if save {
                let body = if let Some(fid) = from_flow {
                    json!({ "from_flow": fid, "name": name, "options": &options })
                } else {
                    json!({ "target": &tgt, "raw_request": &raw, "name": name, "options": &options })
                };
                let tab = c.post("/api/v1/repeater/tabs", &body).await?;
                Some(
                    tab.get("tab")
                        .and_then(|t| t.get("id"))
                        .and_then(|id| id.as_str())
                        .ok_or_else(|| anyhow::anyhow!("missing Repeater tab id"))?
                        .to_string(),
                )
            } else {
                None
            };
            let res = c
                .post("/api/v1/repeater/send", &json!({ "tab_id": tab_id, "target": tgt, "raw_request": raw, "options": options }))
                .await?;
            println!("{}", res.get("resp_raw").and_then(|x| x.as_str()).unwrap_or("(no response)"));
        }
        Cmd::Extension { action } => match action {
            ExtensionCmd::List => println!("{}", serde_json::to_string_pretty(&c.get("/api/v1/extensions").await?)?),
            ExtensionCmd::Store => println!("{}", serde_json::to_string_pretty(&c.get("/api/v1/extensions/store").await?)?),
            ExtensionCmd::Install { target } => {
                let body = if target.starts_with("http://") || target.starts_with("https://") {
                    json!({ "url": target })
                } else if std::path::Path::new(&target).is_dir() {
                    json!({ "dir": target })
                } else {
                    json!({ "catalog_id": target })
                };
                println!("{}", serde_json::to_string_pretty(&c.post("/api/v1/extensions/install", &body).await?)?);
            }
            ExtensionCmd::Enable { id } => {
                println!("{}", serde_json::to_string_pretty(&c.post(&format!("/api/v1/extensions/{id}/enable"), &json!({ "enabled": true })).await?)?);
            }
            ExtensionCmd::Disable { id } => {
                println!("{}", serde_json::to_string_pretty(&c.post(&format!("/api/v1/extensions/{id}/enable"), &json!({ "enabled": false })).await?)?);
            }
            ExtensionCmd::Uninstall { id } => {
                println!("{}", serde_json::to_string_pretty(&c.post(&format!("/api/v1/extensions/{id}/uninstall"), &json!({})).await?)?);
            }
            ExtensionCmd::Output { id, clear } => {
                if clear {
                    println!("{}", serde_json::to_string_pretty(&c.post(&format!("/api/v1/extensions/{id}/output/clear"), &json!({})).await?)?);
                } else {
                    println!("{}", serde_json::to_string_pretty(&c.get(&format!("/api/v1/extensions/{id}/output")).await?)?);
                }
            }
            ExtensionCmd::Reload => println!("{}", serde_json::to_string_pretty(&c.post("/api/v1/extensions/reload", &json!({})).await?)?),
            ExtensionCmd::Show { id } => {
                println!("{}", serde_json::to_string_pretty(&c.get(&format!("/api/v1/extensions/{id}")).await?)?);
            }
            ExtensionCmd::Operations { id } => {
                let document = c.get(&format!("/api/v1/extensions/{id}")).await?;
                let operations = document
                    .get("document")
                    .and_then(|document| document.get("manifest"))
                    .and_then(|manifest| manifest.get("operations"))
                    .cloned()
                    .unwrap_or_else(|| json!([]));
                println!("{}", serde_json::to_string_pretty(&operations)?);
            }
            ExtensionCmd::Logs { limit, job_id, clear } => {
                if clear {
                    println!("{}", serde_json::to_string_pretty(&c.post("/api/v1/extensions/logging/clear", &json!({})).await?)?);
                } else {
                    let job = job_id.map(|job| format!("&job_id={}", urlencoded(&job))).unwrap_or_default();
                    println!("{}", serde_json::to_string_pretty(&c.get(&format!("/api/v1/extensions/logging?limit={limit}{job}")).await?)?);
                }
            }
            ExtensionCmd::Validate { manifest, source } => {
                let document = extension_document_input(manifest, source)?;
                println!("{}", serde_json::to_string_pretty(&c.post("/api/v1/extensions/validate", &document).await?)?);
            }
            ExtensionCmd::Save { manifest, source } => {
                let document = extension_document_input(manifest, source)?;
                let id = document
                    .get("manifest")
                    .and_then(|manifest| manifest.get("id"))
                    .and_then(|id| id.as_str())
                    .ok_or_else(|| anyhow::anyhow!("missing manifest.id"))?;
                println!("{}", serde_json::to_string_pretty(&c.put(&format!("/api/v1/extensions/{id}"), &document).await?)?);
            }
            ExtensionCmd::Duplicate { id, new_id, name } => {
                let response = c.get(&format!("/api/v1/extensions/{id}")).await?;
                let document = response.get("document").cloned().ok_or_else(|| anyhow::anyhow!("missing extension document"))?;
                let mut manifest = document.get("manifest").cloned().ok_or_else(|| anyhow::anyhow!("missing extension manifest"))?;
                manifest["id"] = json!(new_id);
                if let Some(name) = name {
                    manifest["name"] = json!(name);
                }
                let document = json!({ "manifest": manifest, "source": document.get("source") });
                println!("{}", serde_json::to_string_pretty(&c.put(&format!("/api/v1/extensions/{new_id}"), &document).await?)?);
            }
            ExtensionCmd::Delete { id } => {
                println!("{}", serde_json::to_string_pretty(&c.delete(&format!("/api/v1/extensions/{id}")).await?)?);
            }
            ExtensionCmd::Status { id } => {
                let path = id.map(|id| format!("/api/v1/extensions/jobs/{id}")).unwrap_or_else(|| "/api/v1/extensions/jobs".into());
                println!("{}", serde_json::to_string_pretty(&c.get(&path).await?)?);
            }
            ExtensionCmd::Cancel { id } => {
                println!("{}", serde_json::to_string_pretty(&c.post(&format!("/api/v1/extensions/jobs/{id}/cancel"), &json!({})).await?)?);
            }
            ExtensionCmd::Run { extension_id, operation, target, file, from_flow, config, wait } => {
                let (target, raw_request) = extension_request_input(c, target, file, from_flow).await?;
                let config = match config {
                    Some(value) if value.starts_with('@') => std::fs::read_to_string(&value[1..])?,
                    Some(value) => value,
                    None => "{}".into(),
                };
                let config: serde_json::Value = serde_json::from_str(&config)?;
                if !config.is_object() {
                    anyhow::bail!("extension config must be a JSON object");
                }
                let mut response = c
                    .post(
                        "/api/v1/extensions/start",
                        &json!({ "extension_id": extension_id, "operation": operation, "target": target, "raw_request": raw_request, "config": config }),
                    )
                    .await?;
                if wait {
                    let id = response
                        .get("job")
                        .and_then(|job| job.get("id"))
                        .and_then(|id| id.as_str())
                        .ok_or_else(|| anyhow::anyhow!("missing extension job id"))?
                        .to_string();
                    let mut logs_seen = 0usize;
                    loop {
                        response = c.get(&format!("/api/v1/extensions/jobs/{id}")).await?;
                        let job = response.get("job").cloned().unwrap_or_else(|| json!({}));
                        let logs = job.get("logs").and_then(|logs| logs.as_array()).cloned().unwrap_or_default();
                        for log in logs.iter().skip(logs_seen) {
                            eprintln!("[{}] {}", log.get("level").and_then(|v| v.as_str()).unwrap_or("info"), log.get("message").and_then(|v| v.as_str()).unwrap_or(""));
                        }
                        logs_seen = logs.len();
                        if job.get("state").and_then(|state| state.as_str()) != Some("running") {
                            break;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                    }
                }
                println!("{}", serde_json::to_string_pretty(&response)?);
            }
        },
        Cmd::Findings { clear } => {
            if clear {
                c.post("/api/v1/findings/clear", &json!({})).await?;
                println!("Findings cleared.");
            } else {
                println!("{}", serde_json::to_string_pretty(&c.get("/api/v1/findings").await?)?);
            }
        }
        Cmd::Browser { action } => match action {
            BrowserCmd::List => println!("{}", serde_json::to_string_pretty(&c.get("/api/v1/browsers").await?)?),
            BrowserCmd::Detect => println!("{}", serde_json::to_string_pretty(&c.get("/api/v1/browsers/detected").await?)?),
            BrowserCmd::Launch { name, executable, data_dir, url } => {
                let v = c.post("/api/v1/browsers/launch", &json!({ "name": name, "executable": executable, "data_dir": data_dir, "url": url })).await?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
            BrowserCmd::Stop { id } => {
                println!("{}", serde_json::to_string_pretty(&c.post(&format!("/api/v1/browsers/{id}/stop"), &json!({})).await?)?);
            }
            BrowserCmd::KillAll => {
                println!("{}", serde_json::to_string_pretty(&c.post("/api/v1/browsers/kill-all", &json!({})).await?)?);
            }
            BrowserCmd::DataDir { id, path } => {
                println!("{}", serde_json::to_string_pretty(&c.post(&format!("/api/v1/browsers/{id}/data_dir"), &json!({ "data_dir": path })).await?)?);
            }
            BrowserCmd::Nav { id, url } => {
                println!("{}", serde_json::to_string_pretty(&c.post(&format!("/api/v1/browsers/{id}/navigate"), &json!({ "url": url })).await?)?);
            }
            BrowserCmd::Snapshot { id } => {
                println!("{}", serde_json::to_string_pretty(&c.get(&format!("/api/v1/browsers/{id}/snapshot")).await?)?);
            }
            BrowserCmd::Screenshot { id, out } => {
                let v = c.get(&format!("/api/v1/browsers/{id}/screenshot")).await?;
                let b64 = v.get("png_base64").and_then(|x| x.as_str()).unwrap_or("");
                std::fs::write(&out, STANDARD.decode(b64)?)?;
                println!("Saved screenshot to {}", out.display());
            }
            BrowserCmd::Click { id, selector } => {
                println!("{}", serde_json::to_string_pretty(&c.post(&format!("/api/v1/browsers/{id}/click"), &json!({ "selector": selector })).await?)?);
            }
            BrowserCmd::Type { id, selector, text, submit } => {
                println!("{}", serde_json::to_string_pretty(&c.post(&format!("/api/v1/browsers/{id}/type"), &json!({ "selector": selector, "text": text, "submit": submit })).await?)?);
            }
            BrowserCmd::Eval { id, js } => {
                println!("{}", serde_json::to_string_pretty(&c.post(&format!("/api/v1/browsers/{id}/eval"), &json!({ "expression": js })).await?)?);
            }
            BrowserCmd::Cookies { id } => {
                println!("{}", serde_json::to_string_pretty(&c.get(&format!("/api/v1/browsers/{id}/cookies")).await?)?);
            }
        },
        Cmd::Scope { action } => {
            let settings = c.get("/api/v1/settings").await?;
            let mut scope: Scope = serde_json::from_value(settings.get("scope").cloned().unwrap_or(json!({})))?;
            match action {
                ScopeCmd::Show => println!("{}", serde_json::to_string_pretty(&scope)?),
                ScopeCmd::Add { pattern } => {
                    if !scope.include.contains(&pattern) {
                        scope.include.push(pattern);
                    }
                    println!("{}", serde_json::to_string_pretty(&c.put("/api/v1/scope", &scope).await?)?);
                }
                ScopeCmd::Exclude { pattern } => {
                    if !scope.exclude.contains(&pattern) {
                        scope.exclude.push(pattern);
                    }
                    println!("{}", serde_json::to_string_pretty(&c.put("/api/v1/scope", &scope).await?)?);
                }
                ScopeCmd::Clear => {
                    scope = Scope::default();
                    println!("{}", serde_json::to_string_pretty(&c.put("/api/v1/scope", &scope).await?)?);
                }
            }
        }
        Cmd::Gui { .. } | Cmd::Tern { .. } | Cmd::Serve { .. } | Cmd::Mcp | Cmd::Ca | Cmd::Decode { .. } => unreachable!(),
    }
    Ok(())
}
