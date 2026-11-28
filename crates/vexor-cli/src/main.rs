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
    Gui,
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
enum ScopeCmd {
    Show,
    Add { pattern: String },
    Exclude { pattern: String },
    Clear,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    let cli = Cli::parse();
    let paths = Paths::resolve(None, cli.project.as_deref());

    match cli.cmd {
        Cmd::Gui => {
            let sibling = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.join(if cfg!(windows) { "vexor-gui.exe" } else { "vexor-gui" })));
            let bin = sibling.filter(|p| p.exists()).unwrap_or_else(|| PathBuf::from("vexor-gui"));
            let mut command = std::process::Command::new(bin);
            if let Some(project) = &cli.project {
                command.arg(project);
            }
            let status = command.status()?;
            if !status.success() {
                anyhow::bail!("vexor-gui exited with {status}");
            }
        }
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
        Cmd::Decode { transform, input } => {
            let t = Transform::parse(&transform)
                .ok_or_else(|| anyhow::anyhow!("unknown transform; try: smart, url_decode, base64_decode, jwt_decode, sha256"))?;
            let out = t.apply(&input).map_err(|e| anyhow::anyhow!(e))?;
            println!("{out}");
        }
        other => {
            let client = VexorClient::from_api_file(&paths.api_file())?;
            run_remote(&client, other).await?;
        }
    }
    Ok(())
}

async fn run_remote(c: &VexorClient, cmd: Cmd) -> Result<()> {
    match cmd {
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
        Cmd::Gui | Cmd::Serve { .. } | Cmd::Mcp | Cmd::Ca | Cmd::Decode { .. } => unreachable!(),
    }
    Ok(())
}
