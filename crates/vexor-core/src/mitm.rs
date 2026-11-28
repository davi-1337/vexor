//! Supervises the `mitmdump` subprocess and handles the bidirectional NDJSON
//! bridge protocol with `assets/vexor_addon.py`.

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio::sync::mpsc;

use crate::config::{MatchReplaceRule, Paths, Settings};
use crate::events::ProxyStatus;
use crate::intercept::InterceptPhase;
use crate::model::{Headers, HttpRequest, HttpResponse};

const EMBEDDED_ADDON: &str = include_str!("../assets/vexor_addon.py");

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BridgeIn {
    Hello {
        pid: u32,
        protocol: u32,
    },
    Request {
        flow: BridgeRequest,
        #[serde(default)]
        edited: bool,
    },
    Response {
        id: String,
        response: BridgeResponse,
    },
    Error {
        id: String,
        msg: String,
    },
    Intercept {
        rid: String,
        phase: InterceptPhase,
        flow: BridgeRequest,
        response: Option<BridgeResponse>,
    },
    WsStart {
        id: String,
    },
    WsMessage {
        id: String,
        from_client: bool,
        is_text: bool,
        content: Option<String>,
        ts: f64,
    },
    WsEnd {
        id: String,
        code: Option<u16>,
        reason: Option<String>,
    },
    Log {
        level: String,
        msg: String,
    },
}

#[derive(Debug, Deserialize, Serialize)]
pub struct BridgeRequest {
    pub id: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub http_version: String,
    pub headers: Headers,
    pub body: Option<String>,
    pub ts: f64,
    pub client: Option<String>,
    pub listen_port: Option<u16>,
    #[serde(default)]
    pub is_websocket: bool,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct BridgeResponse {
    pub status: u16,
    pub reason: String,
    pub http_version: String,
    pub headers: Headers,
    pub body: Option<String>,
    pub ts_start: Option<f64>,
    pub ts_end: Option<f64>,
}

impl BridgeRequest {
    pub fn into_http_request(&self) -> HttpRequest {
        HttpRequest {
            scheme: self.scheme.clone(),
            host: self.host.clone(),
            port: self.port,
            method: self.method.clone(),
            path: self.path.clone(),
            http_version: self.http_version.clone(),
            headers: self.headers.clone(),
            body: self
                .body
                .as_deref()
                .and_then(|s| STANDARD.decode(s).ok())
                .unwrap_or_default(),
        }
    }
}

impl BridgeResponse {
    pub fn into_http_response(&self) -> HttpResponse {
        HttpResponse {
            status: self.status,
            reason: self.reason.clone(),
            http_version: self.http_version.clone(),
            headers: self.headers.clone(),
            body: self
                .body
                .as_deref()
                .and_then(|s| STANDARD.decode(s).ok())
                .unwrap_or_default(),
        }
    }
}

pub fn serialize_request_edit(r: &HttpRequest) -> Value {
    json!({
        "scheme": r.scheme,
        "host": r.host,
        "port": r.port,
        "method": r.method,
        "path": r.path,
        "http_version": r.http_version,
        "headers": r.headers,
        "body": STANDARD.encode(&r.body),
    })
}

pub fn serialize_response_edit(r: &HttpResponse) -> Value {
    json!({
        "status": r.status,
        "reason": r.reason,
        "http_version": r.http_version,
        "headers": r.headers,
        "body": STANDARD.encode(&r.body),
    })
}

pub fn find_mitmdump() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("VEXOR_MITMDUMP") {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
    }
    if let Ok(p) = which::which("mitmdump") {
        return Some(p);
    }
    let home = dirs::home_dir()?;
    for candidate in [
        home.join(".local/bin/mitmdump"),
        home.join(".cargo/bin/mitmdump"),
        PathBuf::from("/opt/homebrew/bin/mitmdump"),
        PathBuf::from("/usr/local/bin/mitmdump"),
        PathBuf::from("/usr/bin/mitmdump"),
    ] {
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

pub struct MitmHandle {
    out_tx: Mutex<Option<mpsc::UnboundedSender<String>>>,
    child: Mutex<Option<Child>>,
    status: Mutex<ProxyStatus>,
}

impl MitmHandle {
    pub fn empty() -> Self {
        Self {
            out_tx: Mutex::new(None),
            child: Mutex::new(None),
            status: Mutex::new(ProxyStatus {
                running: false,
                listen: String::new(),
                pid: None,
                error: None,
                mitmdump: find_mitmdump().map(|p| p.display().to_string()),
            }),
        }
    }

    pub fn status(&self) -> ProxyStatus {
        self.status.lock().clone()
    }

    pub fn set_status(&self, st: ProxyStatus) {
        *self.status.lock() = st;
    }

    pub fn send_json(&self, v: Value) {
        if let Some(tx) = self.out_tx.lock().as_ref() {
            let _ = tx.send(v.to_string());
        }
    }

    pub fn push_config(&self, settings: &Settings, extra_ports: &[u16]) {
        let primary = match settings.upstream_proxy.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(up) => format!("upstream:{up}@{}:{}", settings.proxy_host, settings.proxy_port),
            None => format!("regular@{}:{}", settings.proxy_host, settings.proxy_port),
        };
        let mut modes = vec![primary];
        for port in extra_ports {
            modes.push(format!("regular@127.0.0.1:{port}"));
        }
        let mr: Vec<Value> = settings
            .match_replace
            .iter()
            .filter(|r| r.enabled)
            .map(|r: &MatchReplaceRule| {
                json!({
                    "enabled": r.enabled,
                    "target": r.target,
                    "pattern": r.pattern,
                    "replace": r.replace,
                    "regex": r.regex,
                })
            })
            .collect();
        self.send_json(json!({
            "type": "config",
            "intercept_requests": settings.intercept_requests,
            "intercept_responses": settings.intercept_responses,
            "match_replace": mr,
            "modes": modes,
            "ignore_hosts": settings.ignore_hosts,
        }));
    }

    pub async fn stop(&self) {
        *self.out_tx.lock() = None;
        let child = self.child.lock().take();
        if let Some(mut c) = child {
            let _ = c.kill().await;
            let _ = c.wait().await;
        }
        let mut st = self.status.lock();
        st.running = false;
        st.pid = None;
    }

    pub async fn start<F, L>(
        self: &Arc<Self>,
        paths: &Paths,
        settings: &Settings,
        extra_ports: Vec<u16>,
        on_msg: F,
        on_status: L,
    ) -> Result<()>
    where
        F: Fn(BridgeIn) + Send + Sync + 'static,
        L: Fn(ProxyStatus) + Send + Sync + 'static,
    {
        self.stop().await;
        paths.ensure()?;
        std::fs::write(paths.addon(), EMBEDDED_ADDON).context("write vexor_addon.py")?;

        let mitmdump = find_mitmdump().ok_or_else(|| {
            anyhow!("mitmdump binary not found (install mitmproxy or set VEXOR_MITMDUMP)")
        })?;

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let bridge_addr = listener.local_addr()?;

        let listen = format!("{}:{}", settings.proxy_host, settings.proxy_port);
        let primary_mode = match settings.upstream_proxy.as_deref().filter(|s| !s.trim().is_empty()) {
            Some(up) => format!("upstream:{up}@{listen}"),
            None => format!("regular@{listen}"),
        };
        let mut cmd = Command::new(&mitmdump);
        cmd.arg("-q")
            .arg("--set")
            .arg(format!("confdir={}", paths.mitm_confdir().display()))
            .arg("--set")
            .arg(format!("vexor_bridge={bridge_addr}"))
            .arg("--set")
            .arg("ssl_insecure=true")
            .arg("--mode")
            .arg(&primary_mode);

        for p in &extra_ports {
            cmd.arg("--mode").arg(format!("regular@127.0.0.1:{p}"));
        }
        cmd.arg("-s")
            .arg(paths.addon())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .with_context(|| format!("failed to spawn {}", mitmdump.display()))?;
        let pid = child.id();

        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    tracing::debug!(target: "mitmdump", "{line}");
                }
            });
        }
        if let Some(stdout) = child.stdout.take() {
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    tracing::debug!(target: "mitmdump", "{line}");
                }
            });
        }

        *self.child.lock() = Some(child);

        let (tx, mut rx) = mpsc::unbounded_channel::<String>();
        *self.out_tx.lock() = Some(tx);

        let st = ProxyStatus {
            running: true,
            listen: listen.clone(),
            pid,
            error: None,
            mitmdump: Some(mitmdump.display().to_string()),
        };
        self.set_status(st.clone());
        on_status(st);

        let settings_clone = settings.clone();
        let extra_clone = extra_ports;
        let handle = self.clone();
        let on_msg = Arc::new(on_msg);
        let on_status = Arc::new(on_status);

        tokio::spawn(async move {
            let accept = tokio::time::timeout(std::time::Duration::from_secs(20), listener.accept()).await;
            let Ok(Ok((stream, _))) = accept else {
                let err = ProxyStatus {
                    running: false,
                    listen,
                    pid: None,
                    error: Some("mitmdump failed to connect to Vexor bridge within 20s".into()),
                    mitmdump: Some(mitmdump.display().to_string()),
                };
                handle.set_status(err.clone());
                on_status(err);
                return;
            };

            let (rd, mut wr) = stream.into_split();
            let writer_task = tokio::spawn(async move {
                while let Some(line) = rx.recv().await {
                    if wr.write_all(line.as_bytes()).await.is_err() {
                        break;
                    }
                    if wr.write_all(b"\n").await.is_err() {
                        break;
                    }
                }
            });

            handle.push_config(&settings_clone, &extra_clone);

            let mut lines = BufReader::new(rd).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.trim().is_empty() {
                    continue;
                }
                match serde_json::from_str::<BridgeIn>(&line) {
                    Ok(msg) => on_msg(msg),
                    Err(e) => tracing::warn!("bad bridge message: {e}"),
                }
            }

            writer_task.abort();
            *handle.out_tx.lock() = None;
            let mut st = handle.status();
            st.running = false;
            st.pid = None;
            handle.set_status(st.clone());
            on_status(st);
        });

        Ok(())
    }
}
