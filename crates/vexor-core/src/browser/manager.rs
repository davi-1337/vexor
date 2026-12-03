//! Headless Chromium-family browser manager with shared Human + AI control.
//!
//! - Auto-detects all compatible Chromium-based browsers on macOS, Linux, and Windows
//!   (Chrome, Chromium, Brave, Edge, Vivaldi, Arc, Chrome Canary, Opera).
//! - Both Human (via the live screencast viewport in `vexor-gui`) and AI (via MCP/CLI)
//!   can launch and control multiple browsers simultaneously — no exclusive lock.
//! - Every browser opens with a `user-data-dir` inside the active project
//!   (`$HOME/.vexor/projects/<project>/browsers/<profile>/`) by default, can switch
//!   `user-data-dir` profiles at runtime, and ALWAYS routes 100% of its HTTP/HTTPS/WS
//!   traffic (including localhost) through its own dedicated mitmproxy listen port.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::process::{Child, Command};
use tokio::sync::broadcast;

use crate::browser::cdp::Cdp;
use crate::events::{Event, Frame};
use crate::http_raw::{send as raw_http_send, SendOptions, Target};
use crate::model::now;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedBrowser {
    pub name: String,
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TabInfo {
    pub id: String,
    pub title: String,
    pub url: String,
    pub active: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BrowserInfo {
    pub id: String,
    pub name: String,
    pub executable: String,
    /// Logical profile requested by the caller. Two browsers may share this path.
    pub data_dir: String,
    /// Actual `--user-data-dir` used by this process. It differs from `data_dir`
    /// when the requested profile is already active and needs an isolated copy.
    #[serde(default)]
    pub runtime_dir: String,
    /// True when this browser runs from a temporary copy of `data_dir`.
    #[serde(default)]
    pub isolated: bool,
    pub proxy_port: u16,
    pub cdp_port: u16,
    pub headless: bool,
    pub width: u32,
    pub height: u32,
    pub running: bool,
    pub active_tab: Option<String>,
    pub tabs: Vec<TabInfo>,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct LaunchBrowserOptions {
    pub name: Option<String>,
    /// Optional explicit browser executable path (auto-detected if omitted).
    pub executable: Option<String>,
    /// Optional profile name under `<project>/browsers/<profile>` or explicit directory path.
    pub data_dir: Option<PathBuf>,
    pub url: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseKind {
    Move,
    Down,
    Up,
    Wheel,
}

struct TabState {
    target_id: String,
    session_id: Option<String>,
    title: String,
    url: String,
    screencasting: bool,
}

struct BrowserEntry {
    id: String,
    name: String,
    executable: String,
    proxy_port: u16,
    cdp_port: u16,
    headless: bool,
    width: u32,
    height: u32,
    cdp: Arc<Cdp>,
    child: Arc<tokio::sync::Mutex<Child>>,
    profile: BrowserProfileLease,
    active_tab: Option<String>,
    tabs: HashMap<String, TabState>,
    latest_frames: HashMap<String, Frame>,
}

/// Tracks every browser using a logical profile. Chrome permits only one process
/// per `user-data-dir`, so concurrent users of the same profile get a private,
/// temporary snapshot instead of sharing the singleton lock.
struct BrowserProfileLease {
    requested_dir: PathBuf,
    runtime_dir: PathBuf,
    isolated_dir: PathBuf,
    isolated: bool,
    active_profiles: Arc<Mutex<HashMap<PathBuf, usize>>>,
}

impl BrowserProfileLease {
    fn acquire(
        active_profiles: Arc<Mutex<HashMap<PathBuf, usize>>>,
        requested_dir: PathBuf,
        isolated_dir: PathBuf,
    ) -> Self {
        let count = {
            let mut counts = active_profiles.lock();
            let count = counts.entry(requested_dir.clone()).or_insert(0);
            *count += 1;
            *count
        };
        let isolated = count > 1;
        Self {
            runtime_dir: if isolated {
                isolated_dir.clone()
            } else {
                requested_dir.clone()
            },
            requested_dir,
            isolated_dir,
            isolated,
            active_profiles,
        }
    }

    fn enable_isolation(&mut self) {
        self.runtime_dir = self.isolated_dir.clone();
        self.isolated = true;
    }
}

impl Drop for BrowserProfileLease {
    fn drop(&mut self) {
        {
            let mut counts = self.active_profiles.lock();
            if let Some(count) = counts.get_mut(&self.requested_dir) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    counts.remove(&self.requested_dir);
                }
            }
        }
        if self.isolated {
            for _ in 0..20 {
                match std::fs::remove_dir_all(&self.runtime_dir) {
                    Ok(()) => break,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
                    Err(_) => {}
                }
                if !self.runtime_dir.exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

impl BrowserEntry {
    fn info(&self) -> BrowserInfo {
        let mut tabs: Vec<TabInfo> = self
            .tabs
            .values()
            .map(|t| TabInfo {
                id: t.target_id.clone(),
                title: t.title.clone(),
                url: t.url.clone(),
                active: self.active_tab.as_deref() == Some(t.target_id.as_str()),
            })
            .collect();
        tabs.sort_by(|a, b| a.id.cmp(&b.id));
        BrowserInfo {
            id: self.id.clone(),
            name: self.name.clone(),
            executable: self.executable.clone(),
            data_dir: self.profile.requested_dir.display().to_string(),
            runtime_dir: self.profile.runtime_dir.display().to_string(),
            isolated: self.profile.isolated,
            proxy_port: self.proxy_port,
            cdp_port: self.cdp_port,
            headless: self.headless,
            width: self.width,
            height: self.height,
            running: !self.cdp.is_closed(),
            active_tab: self.active_tab.clone(),
            tabs,
        }
    }
}

static NEXT_MANAGER_ID: AtomicU64 = AtomicU64::new(1);

pub struct BrowserManager {
    browsers: Arc<Mutex<HashMap<String, BrowserEntry>>>,
    port_map: Arc<Mutex<HashMap<u16, String>>>,
    active_profiles: Arc<Mutex<HashMap<PathBuf, usize>>>,
    next_id: AtomicU64,
    instance_tag: String,
    frame_tx: broadcast::Sender<Frame>,
    event_tx: broadcast::Sender<Event>,
}

impl BrowserManager {
    pub fn new(event_tx: broadcast::Sender<Event>, frame_tx: broadcast::Sender<Frame>) -> Self {
        let manager_id = NEXT_MANAGER_ID.fetch_add(1, Ordering::SeqCst);
        Self {
            browsers: Arc::new(Mutex::new(HashMap::new())),
            port_map: Arc::new(Mutex::new(HashMap::new())),
            active_profiles: Arc::new(Mutex::new(HashMap::new())),
            next_id: AtomicU64::new(1),
            instance_tag: format!("{}-{manager_id}", std::process::id()),
            frame_tx,
            event_tx,
        }
    }

    pub fn list(&self) -> Vec<BrowserInfo> {
        let map = self.browsers.lock();
        let mut out: Vec<BrowserInfo> = map.values().map(BrowserEntry::info).collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    pub fn get(&self, id: &str) -> Option<BrowserInfo> {
        self.browsers.lock().get(id).map(BrowserEntry::info)
    }

    pub fn proxy_ports(&self) -> Vec<u16> {
        self.port_map.lock().keys().copied().collect()
    }

    pub fn browser_for_port(&self, port: u16) -> Option<String> {
        self.port_map.lock().get(&port).cloned()
    }

    pub fn latest_frame(&self, browser_id: &str) -> Option<Frame> {
        let map = self.browsers.lock();
        let b = map.get(browser_id)?;
        if let Some(tab) = &b.active_tab {
            if let Some(f) = b.latest_frames.get(tab) {
                return Some(f.clone());
            }
        }
        b.latest_frames.values().next().cloned()
    }

    fn emit_browsers(&self) {
        let _ = self.event_tx.send(Event::Browsers { browsers: self.list() });
    }

    pub async fn launch(
        &self,
        default_browsers_dir: &Path,
        fallback_executable: Option<&str>,
        default_width: u32,
        default_height: u32,
        opts: LaunchBrowserOptions,
        on_ports_changed: impl Fn(Vec<u16>),
    ) -> Result<BrowserInfo> {
        let idx = self.next_id.fetch_add(1, Ordering::SeqCst);
        let id = format!("b{idx}");
        let proxy_port = reserve_ephemeral_port()?;
        self.launch_with_id(
            id,
            proxy_port,
            default_browsers_dir,
            fallback_executable,
            default_width,
            default_height,
            opts,
            on_ports_changed,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn launch_with_id(
        &self,
        id: String,
        proxy_port: u16,
        default_browsers_dir: &Path,
        fallback_executable: Option<&str>,
        default_width: u32,
        default_height: u32,
        opts: LaunchBrowserOptions,
        on_ports_changed: impl Fn(Vec<u16>),
    ) -> Result<BrowserInfo> {
        let chosen_exe = opts.executable.as_deref().or(fallback_executable);
        let exe = find_browser(chosen_exe).ok_or_else(|| {
            anyhow!("No compatible Chromium/Chrome/Brave/Edge browser found; install Chrome/Chromium or set browser_executable in Settings")
        })?;

        let requested_dir = resolve_profile_dir(default_browsers_dir, &id, opts.data_dir, &self.instance_tag);
        std::fs::create_dir_all(&requested_dir)
            .with_context(|| format!("create browser data_dir {}", requested_dir.display()))?;

        let isolated_dir = isolated_profile_dir(&id, &self.instance_tag);
        let mut profile = BrowserProfileLease::acquire(
            self.active_profiles.clone(),
            requested_dir.clone(),
            isolated_dir,
        );
        if profile.isolated {
            seed_profile_copy(&profile.requested_dir, &profile.runtime_dir)
                .await
                .with_context(|| format!("prepare isolated copy of browser profile {}", requested_dir.display()))?;
        }

        let width = opts.width.unwrap_or(default_width).max(320);
        let height = opts.height.unwrap_or(default_height).max(240);
        // Managed browsers are always headless. The live CDP screencast in vexor-gui is the
        // only user-visible surface, so an external desktop window can never be opened.
        let headless = true;
        let name = opts.name.unwrap_or_else(|| format!("Browser {id}"));
        let mut excluded_ports = self.proxy_ports();
        excluded_ports.push(proxy_port);
        let cdp_port = reserve_ephemeral_port_excluding(&excluded_ports)?;

        // Register port -> browser ID immediately and wait for mitmdump to bind it.
        self.port_map.lock().insert(proxy_port, id.clone());
        on_ports_changed(self.proxy_ports());
        wait_for_port_ready(proxy_port, Duration::from_millis(1200)).await;

        let initial_url = opts
            .url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "about:blank")
            .map(String::from);

        let (mut child, ws_url) = loop {
            let mut child = match spawn_chrome(&exe, &profile.runtime_dir, proxy_port, cdp_port, width, height) {
                Ok(child) => child,
                Err(error) => {
                    self.port_map.lock().remove(&proxy_port);
                    on_ports_changed(self.proxy_ports());
                    return Err(error).with_context(|| format!("failed to launch browser {}", exe.display()));
                }
            };

            match wait_for_cdp_ws(cdp_port, &mut child).await {
                Ok(url) => break (child, url),
                Err(error) => {
                    let exit_code = child.try_wait().ok().flatten().and_then(|status| status.code());
                    let profile_conflict = !profile.isolated && exit_code == Some(21);
                    terminate_browser(&mut child).await;

                    if profile_conflict {
                        if let Err(copy_error) = isolate_active_profile(&mut profile).await {
                            self.port_map.lock().remove(&proxy_port);
                            on_ports_changed(self.proxy_ports());
                            return Err(error).with_context(|| {
                                format!(
                                    "Chrome profile {} is in use and an isolated copy could not be prepared: {copy_error:#}",
                                    profile.requested_dir.display()
                                )
                            });
                        }
                        continue;
                    }

                    self.port_map.lock().remove(&proxy_port);
                    on_ports_changed(self.proxy_ports());
                    return Err(error);
                }
            }
        };

        let cdp = match Cdp::connect(&ws_url).await {
            Ok(cdp) => cdp,
            Err(error) => {
                self.port_map.lock().remove(&proxy_port);
                on_ports_changed(self.proxy_ports());
                terminate_browser(&mut child).await;
                return Err(error);
            }
        };
        let mut rx = cdp.subscribe();

        let setup = async {
            cdp.call("Target.setDiscoverTargets", json!({ "discover": true }), None).await?;
            cdp.call(
                "Target.setAutoAttach",
                json!({ "autoAttach": true, "waitForDebuggerOnStart": false, "flatten": true }),
                None,
            )
            .await?;
            cdp.call("Target.getTargets", json!({}), None).await
        }
        .await;
        let targets_val = match setup {
            Ok(targets) => targets,
            Err(error) => {
                self.port_map.lock().remove(&proxy_port);
                on_ports_changed(self.proxy_ports());
                terminate_browser(&mut child).await;
                return Err(error);
            }
        };
        let mut tabs = HashMap::new();
        let mut active_tab = None;
        if let Some(list) = targets_val.get("targetInfos").and_then(|v| v.as_array()) {
            for t in list {
                if t.get("type").and_then(|v| v.as_str()) != Some("page") {
                    continue;
                }
                let tid = t.get("targetId").and_then(|v| v.as_str()).unwrap_or("").to_string();
                if tid.is_empty() {
                    continue;
                }
                let title = t.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let url = t.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let attached = cdp
                    .call("Target.attachToTarget", json!({ "targetId": tid, "flatten": true }), None)
                    .await
                    .ok();
                let session_id = attached
                    .as_ref()
                    .and_then(|v| v.get("sessionId"))
                    .and_then(|v| v.as_str())
                    .map(String::from);
                if active_tab.is_none() {
                    active_tab = Some(tid.clone());
                }
                tabs.insert(
                    tid.clone(),
                    TabState {
                        target_id: tid,
                        session_id,
                        title,
                        url,
                        screencasting: false,
                    },
                );
            }
        }

        let entry = BrowserEntry {
            id: id.clone(),
            name,
            executable: exe.display().to_string(),
            proxy_port,
            cdp_port,
            headless,
            width,
            height,
            cdp: cdp.clone(),
            child: Arc::new(tokio::sync::Mutex::new(child)),
            profile,
            active_tab: active_tab.clone(),
            tabs,
            latest_frames: HashMap::new(),
        };

        let info = entry.info();
        self.browsers.lock().insert(id.clone(), entry);
        self.emit_browsers();

        if let Some(tab_id) = active_tab {
            let _ = self.enable_tab_streaming(&id, &tab_id).await;
        }
        if let Some(u) = initial_url {
            let _ = self.navigate(&id, &u).await;
        }

        // Background CDP event listener for screencast frames, tab updates, dialogs and close.
        let browsers = self.browsers.clone();
        let port_map = self.port_map.clone();
        let frame_tx = self.frame_tx.clone();
        let event_tx = self.event_tx.clone();
        let bid = id.clone();
        tokio::spawn(async move {
            while let Ok(ev) = rx.recv().await {
                match ev.method.as_str() {
                    "Page.screencastFrame" => {
                        let data = ev.params.get("data").and_then(|v| v.as_str()).unwrap_or("");
                        let sid = ev.params.get("sessionId").and_then(|v| v.as_i64()).unwrap_or(0);
                        if let Some(sess) = ev.session.as_deref() {
                            cdp.send("Page.screencastFrameAck", json!({ "sessionId": sid }), Some(sess));
                        }
                        if let Ok(jpeg) = STANDARD.decode(data) {
                            let meta = ev.params.get("metadata");
                            let dw = meta.and_then(|m| m.get("deviceWidth")).and_then(|v| v.as_f64()).unwrap_or(width as f64) as f32;
                            let dh = meta.and_then(|m| m.get("deviceHeight")).and_then(|v| v.as_f64()).unwrap_or(height as f64) as f32;
                            let offset_top = meta.and_then(|m| m.get("offsetTop")).and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
                            let ts = meta.and_then(|m| m.get("timestamp")).and_then(|v| v.as_f64()).unwrap_or_else(now);

                            let mut map = browsers.lock();
                            if let Some(b) = map.get_mut(&bid) {
                                let tab_id = ev
                                    .session
                                    .as_deref()
                                    .and_then(|s| b.tabs.values().find(|t| t.session_id.as_deref() == Some(s)).map(|t| t.target_id.clone()))
                                    .or_else(|| b.active_tab.clone())
                                    .unwrap_or_default();
                                let frame = Frame {
                                    browser: bid.clone(),
                                    tab: tab_id.clone(),
                                    jpeg,
                                    device_width: dw,
                                    device_height: dh,
                                    offset_top,
                                    ts,
                                };
                                b.latest_frames.insert(tab_id, frame.clone());
                                let _ = frame_tx.send(frame);
                            }
                        }
                    }
                    "Target.attachedToTarget" => {
                        let session_id = ev.params.get("sessionId").and_then(|v| v.as_str()).map(String::from);
                        if let Some(info) = ev.params.get("targetInfo") {
                            if info.get("type").and_then(|v| v.as_str()) == Some("page") {
                                let tid = info.get("targetId").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                let title = info.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                let url = info.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                let mut emit = false;
                                {
                                    let mut map = browsers.lock();
                                    if let Some(b) = map.get_mut(&bid) {
                                        let entry = b.tabs.entry(tid.clone()).or_insert_with(|| TabState {
                                            target_id: tid.clone(),
                                            session_id: session_id.clone(),
                                            title: title.clone(),
                                            url: url.clone(),
                                            screencasting: false,
                                        });
                                        if session_id.is_some() {
                                            entry.session_id = session_id.clone();
                                        }
                                        entry.title = title;
                                        entry.url = url;
                                        if b.active_tab.is_none() {
                                            b.active_tab = Some(tid.clone());
                                        }
                                        emit = true;
                                    }
                                }
                                if let Some(sid) = session_id {
                                    cdp.send("Page.enable", json!({}), Some(&sid));
                                    cdp.send("Runtime.enable", json!({}), Some(&sid));
                                }
                                if emit {
                                    let list = {
                                        let m = browsers.lock();
                                        let mut v: Vec<BrowserInfo> = m.values().map(BrowserEntry::info).collect();
                                        v.sort_by(|a, b| a.id.cmp(&b.id));
                                        v
                                    };
                                    let _ = event_tx.send(Event::Browsers { browsers: list });
                                }
                            }
                        }
                    }
                    "Target.targetInfoChanged" => {
                        if let Some(info) = ev.params.get("targetInfo") {
                            if info.get("type").and_then(|v| v.as_str()) == Some("page") {
                                let tid = info.get("targetId").and_then(|v| v.as_str()).unwrap_or("");
                                let title = info.get("title").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                let url = info.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
                                let mut changed = false;
                                {
                                    let mut map = browsers.lock();
                                    if let Some(b) = map.get_mut(&bid) {
                                        if let Some(tab) = b.tabs.get_mut(tid) {
                                            if tab.title != title || tab.url != url {
                                                tab.title = title;
                                                tab.url = url;
                                                changed = true;
                                            }
                                        }
                                    }
                                }
                                if changed {
                                    let list = {
                                        let m = browsers.lock();
                                        let mut v: Vec<BrowserInfo> = m.values().map(BrowserEntry::info).collect();
                                        v.sort_by(|a, b| a.id.cmp(&b.id));
                                        v
                                    };
                                    let _ = event_tx.send(Event::Browsers { browsers: list });
                                }
                            }
                        }
                    }
                    "Target.targetDestroyed" => {
                        if let Some(tid) = ev.params.get("targetId").and_then(|v| v.as_str()) {
                            let list = {
                                let mut map = browsers.lock();
                                if let Some(b) = map.get_mut(&bid) {
                                    b.tabs.remove(tid);
                                    b.latest_frames.remove(tid);
                                    if b.active_tab.as_deref() == Some(tid) {
                                        b.active_tab = b.tabs.keys().next().cloned();
                                    }
                                }
                                let mut v: Vec<BrowserInfo> = map.values().map(BrowserEntry::info).collect();
                                v.sort_by(|a, b| a.id.cmp(&b.id));
                                v
                            };
                            let _ = event_tx.send(Event::Browsers { browsers: list });
                        }
                    }
                    "Page.javascriptDialogOpening" => {
                        let kind = ev.params.get("type").and_then(|v| v.as_str()).unwrap_or("alert").to_string();
                        let message = ev.params.get("message").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let url = ev.params.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        let tab = {
                            let m = browsers.lock();
                            m.get(&bid)
                                .and_then(|b| {
                                    ev.session.as_deref().and_then(|s| {
                                        b.tabs.values().find(|t| t.session_id.as_deref() == Some(s)).map(|t| t.target_id.clone())
                                    })
                                })
                                .unwrap_or_default()
                        };
                        if let Some(sess) = ev.session.as_deref() {
                            cdp.send("Page.handleJavaScriptDialog", json!({ "accept": false }), Some(sess));
                        }
                        let _ = event_tx.send(Event::BrowserDialog {
                            browser: bid.clone(),
                            tab,
                            kind,
                            message,
                            url,
                        });
                    }
                    "Vexor.closed" => {
                        let list = {
                            let mut map = browsers.lock();
                            if let Some(removed) = map.remove(&bid) {
                                port_map.lock().remove(&removed.proxy_port);
                            }
                            let mut v: Vec<BrowserInfo> = map.values().map(BrowserEntry::info).collect();
                            v.sort_by(|a, b| a.id.cmp(&b.id));
                            v
                        };
                        let _ = event_tx.send(Event::Browsers { browsers: list });
                        break;
                    }
                    _ => {}
                }
            }
        });

        Ok(info)
    }

    async fn enable_tab_streaming(&self, browser_id: &str, tab_id: &str) -> Result<()> {
        let (cdp, sid, width, height) = {
            let mut map = self.browsers.lock();
            let b = map.get_mut(browser_id).ok_or_else(|| anyhow!("browser {browser_id} not found"))?;
            let tab = b.tabs.get_mut(tab_id).ok_or_else(|| anyhow!("tab {tab_id} not found"))?;
            let sid = tab.session_id.clone().ok_or_else(|| anyhow!("tab {tab_id} has no CDP session"))?;
            tab.screencasting = true;
            (b.cdp.clone(), sid, b.width, b.height)
        };
        let _ = cdp.call("Page.enable", json!({}), Some(&sid)).await;
        let _ = cdp.call("Runtime.enable", json!({}), Some(&sid)).await;
        let _ = cdp.call("Page.bringToFront", json!({}), Some(&sid)).await;
        let _ = cdp
            .call(
                "Emulation.setDeviceMetricsOverride",
                json!({
                    "width": width,
                    "height": height,
                    "deviceScaleFactor": 1,
                    "mobile": false,
                }),
                Some(&sid),
            )
            .await;
        cdp.call(
            "Page.startScreencast",
            json!({
                "format": "jpeg",
                "quality": 65,
                "maxWidth": width,
                "maxHeight": height,
                "everyNthFrame": 1,
            }),
            Some(&sid),
        )
        .await?;
        Ok(())
    }

    pub async fn stop(&self, id: &str, on_ports_changed: impl Fn(Vec<u16>)) -> Result<()> {
        let entry = self.browsers.lock().remove(id);
        let Some(entry) = entry else {
            bail!("browser {id} not found");
        };
        self.port_map.lock().remove(&entry.proxy_port);
        let mut child = entry.child.lock().await;
        terminate_browser(&mut child).await;
        on_ports_changed(self.proxy_ports());
        self.emit_browsers();
        Ok(())
    }

    pub async fn stop_all(&self) {
        self.port_map.lock().clear();
        let entries: Vec<BrowserEntry> = self.browsers.lock().drain().map(|(_, v)| v).collect();
        for entry in entries {
            let mut child = entry.child.lock().await;
            terminate_browser(&mut child).await;
        }
        self.emit_browsers();
    }

    /// Stops a browser and relaunches it with a new `--user-data-dir`, keeping
    /// the same browser ID, executable, and proxy port attribution.
    pub async fn change_data_dir(
        &self,
        id: &str,
        new_data_dir: PathBuf,
        default_browsers_dir: &Path,
        fallback_executable: Option<&str>,
        on_ports_changed: impl Fn(Vec<u16>),
    ) -> Result<BrowserInfo> {
        let prev = {
            let map = self.browsers.lock();
            map.get(id)
                .map(|b| {
                    (
                        b.name.clone(),
                        b.executable.clone(),
                        b.proxy_port,
                        b.width,
                        b.height,
                        b.active_tab
                            .as_ref()
                            .and_then(|t| b.tabs.get(t))
                            .map(|t| t.url.clone()),
                    )
                })
                .ok_or_else(|| anyhow!("browser {id} not found"))?
        };
        let removed = self.browsers.lock().remove(id);
        if let Some(entry) = removed {
            let mut child = entry.child.lock().await;
            terminate_browser(&mut child).await;
        }
        self.launch_with_id(
            id.to_string(),
            prev.2,
            default_browsers_dir,
            fallback_executable,
            prev.3,
            prev.4,
            LaunchBrowserOptions {
                name: Some(prev.0),
                executable: Some(prev.1),
                data_dir: Some(new_data_dir),
                url: prev.5,
                width: Some(prev.3),
                height: Some(prev.4),
            },
            on_ports_changed,
        )
        .await
    }

    fn session_for(&self, id: &str) -> Result<(Arc<Cdp>, String)> {
        let map = self.browsers.lock();
        let b = map.get(id).ok_or_else(|| anyhow!("browser {id} not found"))?;
        let tab_id = b
            .active_tab
            .as_ref()
            .or_else(|| b.tabs.keys().next())
            .ok_or_else(|| anyhow!("browser {id} has no open tab"))?;
        let sid = b
            .tabs
            .get(tab_id)
            .and_then(|t| t.session_id.clone())
            .ok_or_else(|| anyhow!("tab {tab_id} not attached"))?;
        Ok((b.cdp.clone(), sid))
    }

    pub async fn navigate(&self, id: &str, url: &str) -> Result<Value> {
        let (cdp, sid) = self.session_for(id)?;
        cdp.call("Page.navigate", json!({ "url": url }), Some(&sid)).await
    }

    pub async fn reload(&self, id: &str) -> Result<Value> {
        let (cdp, sid) = self.session_for(id)?;
        cdp.call("Page.reload", json!({}), Some(&sid)).await
    }

    pub async fn history_go(&self, id: &str, delta: i64) -> Result<()> {
        let (cdp, sid) = self.session_for(id)?;
        let hist = cdp.call("Page.getNavigationHistory", json!({}), Some(&sid)).await?;
        let cur = hist.get("currentIndex").and_then(|v| v.as_i64()).unwrap_or(0);
        let target_idx = cur + delta;
        if let Some(entries) = hist.get("entries").and_then(|v| v.as_array()) {
            if target_idx >= 0 && (target_idx as usize) < entries.len() {
                if let Some(eid) = entries[target_idx as usize].get("id").and_then(|v| v.as_i64()) {
                    cdp.call("Page.navigateToHistoryEntry", json!({ "entryId": eid }), Some(&sid))
                        .await?;
                }
            }
        }
        Ok(())
    }

    pub async fn new_tab(&self, id: &str, url: Option<&str>) -> Result<BrowserInfo> {
        let cdp = {
            let map = self.browsers.lock();
            map.get(id).ok_or_else(|| anyhow!("browser {id} not found"))?.cdp.clone()
        };
        let res = cdp
            .call("Target.createTarget", json!({ "url": url.unwrap_or("about:blank") }), None)
            .await?;
        let tid = res
            .get("targetId")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("missing targetId"))?
            .to_string();
        let attached = cdp
            .call("Target.attachToTarget", json!({ "targetId": tid, "flatten": true }), None)
            .await?;
        let sid = attached.get("sessionId").and_then(|v| v.as_str()).map(String::from);
        {
            let mut map = self.browsers.lock();
            if let Some(b) = map.get_mut(id) {
                b.tabs.insert(
                    tid.clone(),
                    TabState {
                        target_id: tid.clone(),
                        session_id: sid,
                        title: String::new(),
                        url: url.unwrap_or("about:blank").to_string(),
                        screencasting: false,
                    },
                );
                b.active_tab = Some(tid.clone());
            }
        }
        self.activate_tab(id, &tid).await
    }

    pub async fn activate_tab(&self, id: &str, tab_id: &str) -> Result<BrowserInfo> {
        let (prev_cdp_sid, new_cdp, info) = {
            let mut map = self.browsers.lock();
            let b = map.get_mut(id).ok_or_else(|| anyhow!("browser {id} not found"))?;
            if !b.tabs.contains_key(tab_id) {
                bail!("tab {tab_id} not found");
            }
            let prev = b
                .active_tab
                .as_ref()
                .and_then(|t| b.tabs.get(t))
                .and_then(|t| t.session_id.clone());
            b.active_tab = Some(tab_id.to_string());
            (prev, b.cdp.clone(), b.info())
        };
        if let Some(psid) = prev_cdp_sid {
            new_cdp.send("Page.stopScreencast", json!({}), Some(&psid));
        }
        let _ = new_cdp.call("Target.activateTarget", json!({ "targetId": tab_id }), None).await;
        let _ = self.enable_tab_streaming(id, tab_id).await;
        self.emit_browsers();
        Ok(info)
    }

    pub async fn close_tab(&self, id: &str, tab_id: &str) -> Result<BrowserInfo> {
        let cdp = {
            let map = self.browsers.lock();
            map.get(id).ok_or_else(|| anyhow!("browser {id} not found"))?.cdp.clone()
        };
        cdp.call("Target.closeTarget", json!({ "targetId": tab_id }), None).await?;
        let next_active = {
            let mut map = self.browsers.lock();
            let b = map.get_mut(id).ok_or_else(|| anyhow!("browser {id} not found"))?;
            b.tabs.remove(tab_id);
            b.latest_frames.remove(tab_id);
            if b.active_tab.as_deref() == Some(tab_id) {
                b.active_tab = b.tabs.keys().next().cloned();
            }
            b.active_tab.clone()
        };
        if let Some(next) = next_active {
            let _ = self.enable_tab_streaming(id, &next).await;
        }
        self.emit_browsers();
        self.get(id).ok_or_else(|| anyhow!("browser {id} gone"))
    }

    // --------------------------------------------------------- Shared Input & Automation
    #[allow(clippy::too_many_arguments)]
    pub fn dispatch_mouse(
        &self,
        id: &str,
        kind: MouseKind,
        x: f32,
        y: f32,
        button: &str,
        buttons: i32,
        click_count: i32,
        delta_x: f32,
        delta_y: f32,
        modifiers: i32,
    ) -> Result<()> {
        let (cdp, sid) = self.session_for(id)?;
        let cdp_type = match kind {
            MouseKind::Move => "mouseMoved",
            MouseKind::Down => "mousePressed",
            MouseKind::Up => "mouseReleased",
            MouseKind::Wheel => "mouseWheel",
        };
        let mut params = json!({
            "type": cdp_type,
            "x": x,
            "y": y,
            "button": button,
            "buttons": buttons,
            "clickCount": click_count,
            "modifiers": modifiers,
            "pointerType": "mouse",
        });
        if matches!(kind, MouseKind::Wheel) {
            params["deltaX"] = json!(delta_x);
            params["deltaY"] = json!(delta_y);
        }
        cdp.send("Input.dispatchMouseEvent", params, Some(&sid));
        Ok(())
    }

    pub fn bring_to_front(&self, id: &str) -> Result<()> {
        let (cdp, sid) = self.session_for(id)?;
        cdp.send("Page.bringToFront", json!({}), Some(&sid));
        Ok(())
    }

    pub fn dispatch_key(&self, id: &str, kind: &str, key: &str, code: &str, text: Option<&str>, modifiers: i32) -> Result<()> {
        let (cdp, sid) = self.session_for(id)?;
        if kind == "char" {
            if let Some(t) = text {
                cdp.send("Input.insertText", json!({ "text": t }), Some(&sid));
            }
            return Ok(());
        }
        let mut params = json!({
            "type": kind,
            "key": key,
            "code": code,
            "modifiers": modifiers,
        });
        if let Some(vk) = virtual_key_code(key) {
            params["windowsVirtualKeyCode"] = json!(vk);
            params["nativeVirtualKeyCode"] = json!(vk);
        }
        if let Some(t) = text {
            params["text"] = json!(t);
        }
        cdp.send("Input.dispatchKeyEvent", params, Some(&sid));
        Ok(())
    }

    pub fn dispatch_edit_command(&self, id: &str, command: &str) -> Result<()> {
        let (cdp, sid) = self.session_for(id)?;
        cdp.send(
            "Input.dispatchKeyEvent",
            json!({
                "type": "keyDown",
                "commands": [command],
            }),
            Some(&sid),
        );
        cdp.send("Input.dispatchKeyEvent", json!({ "type": "keyUp" }), Some(&sid));
        Ok(())
    }

    pub async fn screenshot(&self, id: &str) -> Result<Vec<u8>> {
        let (cdp, sid) = self.session_for(id)?;
        let res = cdp
            .call("Page.captureScreenshot", json!({ "format": "png" }), Some(&sid))
            .await?;
        let b64 = res.get("data").and_then(|v| v.as_str()).ok_or_else(|| anyhow!("empty screenshot"))?;
        Ok(STANDARD.decode(b64)?)
    }

    pub async fn eval(&self, id: &str, expression: &str) -> Result<Value> {
        let (cdp, sid) = self.session_for(id)?;
        let res = cdp
            .call(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "returnByValue": true,
                    "awaitPromise": true,
                }),
                Some(&sid),
            )
            .await?;
        if let Some(exc) = res.get("exceptionDetails") {
            bail!("JS exception: {exc}");
        }
        Ok(res.get("result").and_then(|r| r.get("value")).cloned().unwrap_or(Value::Null))
    }

    pub async fn snapshot(&self, id: &str) -> Result<Value> {
        let script = r#"(() => {
          const vis = el => {
            const r = el.getBoundingClientRect();
            const s = getComputedStyle(el);
            return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
          };
          const cssPath = el => {
            if (el.id) return '#' + CSS.escape(el.id);
            const parts = [];
            let cur = el;
            while (cur && cur.nodeType === 1 && parts.length < 5) {
              let seg = cur.tagName.toLowerCase();
              if (cur.name) seg += `[name="${cur.name.replace(/"/g, '\\"')}"]`;
              else if (cur.parentElement) {
                const sibs = [...cur.parentElement.children].filter(c => c.tagName === cur.tagName);
                if (sibs.length > 1) seg += `:nth-of-type(${sibs.indexOf(cur)+1})`;
              }
              parts.unshift(seg);
              cur = cur.parentElement;
            }
            return parts.join(' > ');
          };
          const nodes = [...document.querySelectorAll('a,button,input,textarea,select,[role="button"],[onclick]')].filter(vis).slice(0, 150);
          const elements = nodes.map((el, i) => {
            const r = el.getBoundingClientRect();
            return {
              ref: 'e' + (i + 1),
              tag: el.tagName.toLowerCase(),
              type: el.getAttribute('type') || undefined,
              role: el.getAttribute('role') || undefined,
              name: el.getAttribute('name') || undefined,
              placeholder: el.getAttribute('placeholder') || undefined,
              href: el.getAttribute('href') || undefined,
              text: (el.innerText || el.value || el.getAttribute('aria-label') || '').trim().slice(0, 120),
              selector: cssPath(el),
              x: Math.round(r.left + r.width / 2),
              y: Math.round(r.top + r.height / 2)
            };
          });
          return {
            url: location.href,
            title: document.title,
            text: (document.body?.innerText || '').trim().slice(0, 4000),
            elements
          };
        })()"#;
        self.eval(id, script).await
    }

    pub async fn click(&self, id: &str, selector: Option<&str>, x: Option<f32>, y: Option<f32>) -> Result<Value> {
        let (cdp, sid) = self.session_for(id)?;
        let (cx, cy) = if let (Some(px), Some(py)) = (x, y) {
            (px, py)
        } else if let Some(sel) = selector {
            let sel_json = serde_json::to_string(sel)?;
            let js = format!(
                "(() => {{ const el = document.querySelector({sel_json}); if (!el) return null; el.scrollIntoView({{block:'center'}}); const r = el.getBoundingClientRect(); return {{x: r.left + r.width/2, y: r.top + r.height/2}}; }})()"
            );
            let val = cdp
                .call("Runtime.evaluate", json!({ "expression": js, "returnByValue": true }), Some(&sid))
                .await?;
            let pt = val.get("result").and_then(|r| r.get("value")).cloned().unwrap_or(Value::Null);
            let px = pt.get("x").and_then(|v| v.as_f64()).ok_or_else(|| anyhow!("selector not found: {sel}"))? as f32;
            let py = pt.get("y").and_then(|v| v.as_f64()).ok_or_else(|| anyhow!("selector not found: {sel}"))? as f32;
            (px, py)
        } else {
            bail!("provide either selector or x/y coordinates");
        };

        for (kind, count) in [("mouseMoved", 0), ("mousePressed", 1), ("mouseReleased", 1)] {
            cdp.call(
                "Input.dispatchMouseEvent",
                json!({ "type": kind, "x": cx, "y": cy, "button": "left", "clickCount": count }),
                Some(&sid),
            )
            .await?;
        }
        Ok(json!({ "clicked": { "x": cx, "y": cy } }))
    }

    pub async fn type_text(&self, id: &str, selector: Option<&str>, text: &str, clear: bool, submit: bool) -> Result<()> {
        let (cdp, sid) = self.session_for(id)?;
        if let Some(sel) = selector {
            let sel_json = serde_json::to_string(sel)?;
            let js = format!(
                "(() => {{ const el = document.querySelector({sel_json}); if (!el) return false; el.focus(); if ({clear}) el.value = ''; return true; }})()"
            );
            let res = cdp
                .call("Runtime.evaluate", json!({ "expression": js, "returnByValue": true }), Some(&sid))
                .await?;
            if res.get("result").and_then(|r| r.get("value")).and_then(|v| v.as_bool()) != Some(true) {
                bail!("selector not found: {sel}");
            }
        }
        cdp.call("Input.insertText", json!({ "text": text }), Some(&sid)).await?;
        if submit {
            for kind in ["keyDown", "keyUp"] {
                cdp.call(
                    "Input.dispatchKeyEvent",
                    json!({ "type": kind, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13 }),
                    Some(&sid),
                )
                .await?;
            }
        }
        Ok(())
    }

    pub async fn press_key(&self, id: &str, key: &str) -> Result<()> {
        let (cdp, sid) = self.session_for(id)?;
        let vk = virtual_key_code(key).unwrap_or(0);
        for kind in ["keyDown", "keyUp"] {
            cdp.call(
                "Input.dispatchKeyEvent",
                json!({ "type": kind, "key": key, "code": key, "windowsVirtualKeyCode": vk, "nativeVirtualKeyCode": vk }),
                Some(&sid),
            )
            .await?;
        }
        Ok(())
    }

    pub async fn scroll(&self, id: &str, dx: f32, dy: f32) -> Result<()> {
        let (cdp, sid) = self.session_for(id)?;
        cdp.call(
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseWheel", "x": 100, "y": 100, "deltaX": dx, "deltaY": dy }),
            Some(&sid),
        )
        .await?;
        Ok(())
    }

    pub async fn cookies(&self, id: &str) -> Result<Value> {
        let (cdp, sid) = self.session_for(id)?;
        let res = cdp.call("Network.getAllCookies", json!({}), Some(&sid)).await?;
        Ok(res.get("cookies").cloned().unwrap_or(Value::Array(vec![])))
    }
}

fn isolated_profile_dir(id: &str, instance_tag: &str) -> PathBuf {
    std::env::temp_dir()
        .join("vexor-browser-profiles")
        .join(format!("{id}-{instance_tag}"))
}

fn spawn_chrome(
    exe: &Path,
    data_dir: &Path,
    proxy_port: u16,
    cdp_port: u16,
    width: u32,
    height: u32,
) -> Result<Child> {
    let mut cmd = Command::new(exe);
    cmd.arg("--headless=new")
        .arg("--remote-debugging-address=127.0.0.1")
        .arg(format!("--remote-debugging-port={cdp_port}"))
        .arg(format!("--user-data-dir={}", data_dir.display()))
        .arg(format!("--proxy-server=http://127.0.0.1:{proxy_port}"))
        .arg("--proxy-bypass-list=<-loopback>")
        .arg("--ignore-certificate-errors")
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-background-networking")
        .arg("--disable-sync")
        .arg("--disable-dev-shm-usage")
        .arg("--disable-features=Translate,OptimizationHints")
        .arg(format!("--window-size={width},{height}"))
        .arg("about:blank");

    #[cfg(target_os = "linux")]
    if std::env::var_os("VEXOR_NO_SANDBOX").is_some() {
        cmd.arg("--no-sandbox");
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.as_std_mut().process_group(0);
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    Ok(cmd.spawn()?)
}

/// Terminates Chrome and every helper process in its process group. Killing only
/// the parent lets Linux Chrome descendants outlive `wait()` and recreate files
/// in a temporary profile after Vexor has cleaned it up.
async fn terminate_browser(child: &mut Child) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        // SAFETY: a negative PID targets the process group created in
        // spawn_chrome; the child PID is valid while the handle exists.
        unsafe {
            libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

/// Copies a profile snapshot for a second browser that requested the same
/// `user-data-dir`. Chrome's singleton files and disposable caches are excluded.
fn copy_profile_dir(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)
        .with_context(|| format!("create isolated profile directory {}", dst.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dst, std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("secure isolated profile directory {}", dst.display()))?;
    }

    for entry in std::fs::read_dir(src)
        .with_context(|| format!("read browser profile {}", src.display()))?
    {
        let entry = entry.with_context(|| format!("read entry in browser profile {}", src.display()))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if should_skip_profile_entry(&name) {
            continue;
        }

        let file_type = entry
            .file_type()
            .with_context(|| format!("inspect profile entry {}", entry.path().display()))?;
        // Symlinks can escape the profile or introduce cycles; Chrome does not
        // need them to restore cookies, logins and preferences.
        if file_type.is_symlink() {
            continue;
        }

        let target = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_profile_dir(&entry.path(), &target)?;
        } else if file_type.is_file() {
            std::fs::copy(entry.path(), &target).with_context(|| {
                format!(
                    "copy browser profile file {} -> {}",
                    entry.path().display(),
                    target.display()
                )
            })?;
        }
    }
    Ok(())
}

fn should_skip_profile_entry(name: &str) -> bool {
    matches!(
        name,
        "SingletonLock"
            | "SingletonSocket"
            | "SingletonCookie"
            | "DevToolsActivePort"
            | "lockfile"
            | "Cache"
            | "Code Cache"
            | "GPUCache"
            | "DawnCache"
            | "DawnGraphiteCache"
            | "GrShaderCache"
            | "ShaderCache"
            | "GraphiteDawnCache"
            | "Crashpad"
            | "CacheStorage"
    )
}

async fn seed_profile_copy(src: &Path, dst: &Path) -> Result<()> {
    let src = src.to_path_buf();
    let dst = dst.to_path_buf();
    tokio::task::spawn_blocking(move || {
        if dst.exists() {
            std::fs::remove_dir_all(&dst)
                .with_context(|| format!("clear stale isolated profile {}", dst.display()))?;
        }
        copy_profile_dir(&src, &dst)
    })
    .await
    .context("join isolated profile copy task")??;
    Ok(())
}

async fn isolate_active_profile(profile: &mut BrowserProfileLease) -> Result<()> {
    let result = seed_profile_copy(&profile.requested_dir, &profile.isolated_dir).await;
    if let Err(error) = result {
        let _ = std::fs::remove_dir_all(&profile.isolated_dir);
        return Err(error);
    }
    profile.enable_isolation();
    Ok(())
}

/// Resolves a profile directory:
/// - `None` -> `<project>/browsers/<id>-<engine instance>` (never reused by a new engine)
/// - Relative single name (e.g. `"admin"`) -> `<project>/browsers/admin`
/// - Absolute or multi-segment path -> used directly
fn resolve_profile_dir(default_browsers_dir: &Path, id: &str, requested: Option<PathBuf>, instance_tag: &str) -> PathBuf {
    let automatic = || default_browsers_dir.join(format!("{id}-{instance_tag}"));
    match requested {
        None => automatic(),
        Some(p) => {
            let s = p.to_string_lossy();
            let trimmed = s.trim();
            if trimmed.is_empty() {
                automatic()
            } else if p.is_absolute() || trimmed.contains('/') || trimmed.contains('\\') {
                p
            } else {
                default_browsers_dir.join(trimmed)
            }
        }
    }
}

/// Lists saved browser profile folders inside a project's `browsers/` directory.
pub fn list_profile_dirs(browsers_dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(browsers_dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| e.path().is_dir())
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out
}

/// Auto-detects all compatible Chromium-family browsers installed on macOS, Linux, or Windows.
pub fn detect_browsers() -> Vec<DetectedBrowser> {
    let mut found = Vec::new();
    let mut seen = std::collections::HashSet::new();

    let mut push = |name: &str, path: PathBuf| {
        if path.exists() {
            let s = path.display().to_string();
            if seen.insert(s.clone()) {
                found.push(DetectedBrowser {
                    name: name.to_string(),
                    path: s,
                });
            }
        }
    };

    if let Some(p) = std::env::var_os("VEXOR_BROWSER").filter(|s| !s.is_empty()) {
        push("VEXOR_BROWSER (env)", PathBuf::from(p));
    }

    #[cfg(target_os = "macos")]
    {
        for (name, p) in [
            ("Google Chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            ("Chromium", "/Applications/Chromium.app/Contents/MacOS/Chromium"),
            ("Brave Browser", "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
            ("Microsoft Edge", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            ("Google Chrome Canary", "/Applications/Google Chrome Canary.app/Contents/MacOS/Google Chrome Canary"),
            ("Vivaldi", "/Applications/Vivaldi.app/Contents/MacOS/Vivaldi"),
            ("Arc", "/Applications/Arc.app/Contents/MacOS/Arc"),
            ("Opera", "/Applications/Opera.app/Contents/MacOS/Opera"),
        ] {
            push(name, PathBuf::from(p));
        }
        if let Some(home) = dirs::home_dir() {
            for (name, rel) in [
                ("Google Chrome (User)", "Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                ("Chromium (User)", "Applications/Chromium.app/Contents/MacOS/Chromium"),
                ("Brave Browser (User)", "Applications/Brave Browser.app/Contents/MacOS/Brave Browser"),
            ] {
                push(name, home.join(rel));
            }
        }
    }

    #[cfg(target_os = "windows")]
    {
        let mut cands: Vec<(&str, PathBuf)> = vec![
            ("Google Chrome", PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe")),
            ("Google Chrome (x86)", PathBuf::from(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe")),
            ("Microsoft Edge", PathBuf::from(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")),
            ("Microsoft Edge (x64)", PathBuf::from(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe")),
            ("Brave Browser", PathBuf::from(r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe")),
            ("Vivaldi", PathBuf::from(r"C:\Program Files\Vivaldi\Application\vivaldi.exe")),
        ];
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            let l = PathBuf::from(local);
            cands.push(("Google Chrome (User)", l.join(r"Google\Chrome\Application\chrome.exe")));
            cands.push(("Chromium (User)", l.join(r"Chromium\Application\chrome.exe")));
            cands.push(("Brave Browser (User)", l.join(r"BraveSoftware\Brave-Browser\Application\brave.exe")));
            cands.push(("Vivaldi (User)", l.join(r"Vivaldi\Application\vivaldi.exe")));
        }
        for (name, pb) in cands {
            push(name, pb);
        }
    }

    for (name, bin) in [
        ("Google Chrome", "google-chrome"),
        ("Google Chrome Stable", "google-chrome-stable"),
        ("Chromium", "chromium"),
        ("Chromium Browser", "chromium-browser"),
        ("Brave Browser", "brave-browser"),
        ("Microsoft Edge", "microsoft-edge"),
        ("Vivaldi", "vivaldi"),
        ("Ungoogled Chromium", "ungoogled-chromium"),
    ] {
        if let Ok(p) = which::which(bin) {
            push(name, p);
        }
    }

    found
}

pub fn find_browser(configured: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = configured.filter(|s| !s.trim().is_empty()) {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Some(pb);
        }
        if let Ok(w) = which::which(p) {
            return Some(w);
        }
    }
    detect_browsers().into_iter().next().map(|b| PathBuf::from(b.path))
}

fn reserve_ephemeral_port() -> Result<u16> {
    reserve_ephemeral_port_excluding(&[])
}

fn reserve_ephemeral_port_excluding(excluded: &[u16]) -> Result<u16> {
    for _ in 0..32 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        if !excluded.contains(&port) {
            return Ok(port);
        }
    }
    bail!("could not allocate a distinct random TCP port")
}

async fn wait_for_port_ready(port: u16, max_wait: Duration) {
    let deadline = tokio::time::Instant::now() + max_wait;
    while tokio::time::Instant::now() < deadline {
        if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

async fn wait_for_cdp_ws(port: u16, child: &mut Child) -> Result<String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let target = Target::new("127.0.0.1", port, false);
    let req = format!("GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    let opts = SendOptions {
        timeout_ms: 1_500,
        http2: false,
        normalize_line_endings: true,
        update_content_length: false,
        sni: None,
        max_response_bytes: 1024 * 1024,
    };
    loop {
        if let Some(status) = child.try_wait()? {
            bail!("Chrome exited before opening its DevTools endpoint ({status}); the profile may be in use by another browser or Chrome failed to start");
        }
        if let Ok(ex) = raw_http_send(&target, req.as_bytes(), &opts).await {
            if let Ok(v) = serde_json::from_slice::<Value>(&ex.response.body) {
                if let Some(ws) = v.get("webSocketDebuggerUrl").and_then(|s| s.as_str()) {
                    return Ok(ws.to_string());
                }
            }
        }
        if tokio::time::Instant::now() >= deadline {
            bail!("timed out waiting for Chrome DevTools endpoint on port {port}");
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
}

fn virtual_key_code(key: &str) -> Option<i32> {
    Some(match key {
        "Backspace" => 8,
        "Tab" => 9,
        "Enter" => 13,
        "Shift" => 16,
        "Control" => 17,
        "Alt" => 18,
        "Escape" => 27,
        "Space" | " " => 32,
        "PageUp" => 33,
        "PageDown" => 34,
        "End" => 35,
        "Home" => 36,
        "ArrowLeft" => 37,
        "ArrowUp" => 38,
        "ArrowRight" => 39,
        "ArrowDown" => 40,
        "Delete" => 46,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_manager() -> BrowserManager {
        let (event_tx, _) = broadcast::channel(16);
        let (frame_tx, _) = broadcast::channel(16);
        BrowserManager::new(event_tx, frame_tx)
    }

    #[test]
    fn automatic_profile_uses_instance_namespace() {
        let root = Path::new("/tmp/vexor-profiles");
        assert_eq!(
            resolve_profile_dir(root, "b1", None, "123-4"),
            root.join("b1-123-4")
        );
        assert_eq!(
            resolve_profile_dir(root, "b1", Some(PathBuf::from("admin")), "123-4"),
            root.join("admin")
        );
    }

    #[test]
    fn concurrent_profile_leases_use_isolated_runtime() {
        let active = Arc::new(Mutex::new(HashMap::new()));
        let root = Path::new("/tmp/vexor-profiles");
        let requested = root.join("shared");
        let first =
            BrowserProfileLease::acquire(active.clone(), requested.clone(), root.join("isolated-1"));
        let second =
            BrowserProfileLease::acquire(active.clone(), requested.clone(), root.join("isolated-2"));

        assert!(!first.isolated);
        assert_eq!(first.runtime_dir, requested);
        assert!(second.isolated);
        assert_eq!(second.runtime_dir, root.join("isolated-2"));

        drop(first);
        drop(second);
        assert!(active.lock().is_empty());
    }

    #[test]
    fn profile_copy_excludes_singleton_and_disposable_caches() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("source");
        let target = root.path().join("target");
        std::fs::create_dir_all(source.join("Default")).unwrap();
        std::fs::create_dir_all(source.join("Default/Cache")).unwrap();
        std::fs::write(source.join("Cookies"), b"cookies").unwrap();
        std::fs::write(source.join("SingletonLock"), b"lock").unwrap();
        std::fs::write(source.join("Default/Preferences"), b"prefs").unwrap();
        std::fs::write(source.join("Default/Cache/data"), b"cache").unwrap();

        copy_profile_dir(&source, &target).unwrap();

        assert!(target.join("Cookies").is_file());
        assert!(target.join("Default/Preferences").is_file());
        assert!(!target.join("SingletonLock").exists());
        assert!(!target.join("Default/Cache").exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn launches_two_browsers_from_the_same_profile() {
        if find_browser(None).is_none() {
            return;
        }
        let manager = test_manager();
        let root = tempfile::tempdir().unwrap();
        let options = || LaunchBrowserOptions {
            data_dir: Some(PathBuf::from("shared")),
            ..LaunchBrowserOptions::default()
        };

        let first = manager
            .launch(root.path(), None, 800, 600, options(), |_| {})
            .await
            .unwrap();
        let second = manager
            .launch(root.path(), None, 800, 600, options(), |_| {})
            .await
            .unwrap();

        assert_eq!(first.data_dir, second.data_dir);
        assert!(!first.isolated);
        assert!(second.isolated);
        assert_eq!(first.runtime_dir, first.data_dir);
        assert_ne!(second.runtime_dir, second.data_dir);
        assert!(Path::new(&second.runtime_dir).is_dir());

        manager.stop_all().await;
        assert!(!Path::new(&second.runtime_dir).exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn retries_with_isolated_copy_when_another_manager_holds_the_profile() {
        if find_browser(None).is_none() {
            return;
        }
        let first_manager = test_manager();
        let second_manager = test_manager();
        let root = tempfile::tempdir().unwrap();
        let options = || LaunchBrowserOptions {
            data_dir: Some(PathBuf::from("shared")),
            ..LaunchBrowserOptions::default()
        };

        let first = first_manager
            .launch(root.path(), None, 800, 600, options(), |_| {})
            .await
            .unwrap();
        let second = second_manager
            .launch(root.path(), None, 800, 600, options(), |_| {})
            .await
            .unwrap();

        assert_eq!(first.data_dir, second.data_dir);
        assert!(!first.isolated);
        assert!(second.isolated);
        assert_ne!(first.runtime_dir, second.runtime_dir);

        first_manager.stop_all().await;
        second_manager.stop_all().await;
        assert!(!Path::new(&second.runtime_dir).exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_launch_reports_exit_and_releases_proxy_port() {
        let manager = test_manager();
        let root = tempfile::tempdir().unwrap();
        let fake_chrome = root.path().join("not-chrome.sh");
        std::fs::write(&fake_chrome, "#!/bin/sh\nexit 0\n").unwrap();
        let mut permissions = std::fs::metadata(&fake_chrome).unwrap().permissions();
        use std::os::unix::fs::PermissionsExt;
        permissions.set_mode(0o755);
        std::fs::set_permissions(&fake_chrome, permissions).unwrap();
        let calls = Arc::new(Mutex::new(Vec::<Vec<u16>>::new()));
        let calls_for_callback = calls.clone();
        let error = manager
            .launch(
                root.path(),
                Some(fake_chrome.to_str().unwrap()),
                800,
                600,
                LaunchBrowserOptions::default(),
                move |ports| calls_for_callback.lock().push(ports),
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("exited before opening"));
        assert_eq!(calls.lock().last().cloned(), Some(Vec::new()));
        assert!(manager.proxy_ports().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn launches_two_isolated_profiles_and_kills_all() {
        if find_browser(None).is_none() {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let first = test_manager();
        let second = test_manager();
        let first_info = first
            .launch(
                root.path(),
                None,
                800,
                600,
                LaunchBrowserOptions::default(),
                |_| {},
            )
            .await
            .unwrap();
        let second_result = second
            .launch(
                root.path(),
                None,
                800,
                600,
                LaunchBrowserOptions::default(),
                |_| {},
            )
            .await;
        first.stop_all().await;
        second.stop_all().await;
        let second_info = second_result.unwrap();

        assert_ne!(first_info.data_dir, second_info.data_dir);
        assert_ne!(first_info.cdp_port, second_info.cdp_port);
        assert_ne!(first_info.proxy_port, first_info.cdp_port);
        assert_ne!(second_info.proxy_port, second_info.cdp_port);
        assert!(first.list().is_empty());
        assert!(second.list().is_empty());
        assert!(first.proxy_ports().is_empty());
        assert!(second.proxy_ports().is_empty());
    }
}
