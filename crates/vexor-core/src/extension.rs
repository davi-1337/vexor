//! JavaScript extension discovery, active-request jobs, evidence and findings.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;

use crate::config::Paths;
use crate::engine::VexorEngine;
use crate::events::Event;
use crate::extension_runtime::{
    inspect_capabilities, invoke, validate as validate_javascript, ExtensionCapabilities,
};
use crate::http_raw::{
    parse_request, send, send_pipeline, send_race, RawExchange, SendOptions, Target,
};
use crate::model::{now, Flow, FlowId, Headers, Severity};

const MAX_ACTIONS_PER_CALLBACK: usize = 64;
const MAX_TOTAL_ACTIONS: usize = 512;
const MAX_RACE_REQUESTS: usize = 64;
const MAX_REQUEST_BYTES: usize = 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_JS_BODY_BYTES: usize = 256 * 1024;
const MAX_LOGS_PER_JOB: usize = 2000;
const MAX_LOGS_PER_EXTENSION: usize = 500;
const MAX_JOBS: usize = 32;
const MAX_SOURCE_BYTES: usize = 512 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtensionAgentOperation {
    pub id: String,
    pub description: String,
    #[serde(default)]
    pub default_config: Value,
    #[serde(default)]
    pub config_schema: Value,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExtensionSuiteTabSpec {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub icon: String,
    #[serde(default)]
    pub tooltip: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExtensionUiManifest {
    #[serde(default)]
    pub tab: Option<ExtensionSuiteTabSpec>,
    #[serde(default)]
    pub tabs: Vec<ExtensionSuiteTabSpec>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExtensionHooksManifest {
    #[serde(default)]
    pub on_flow: bool,
    #[serde(default)]
    pub scope_only: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExtensionContextMenuSpec {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub surfaces: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExtensionManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    #[serde(default = "default_entry")]
    pub entry: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub ui: ExtensionUiManifest,
    #[serde(default)]
    pub hooks: ExtensionHooksManifest,
    #[serde(default)]
    pub context_menus: Vec<ExtensionContextMenuSpec>,
    #[serde(default)]
    pub default_config: Value,
    #[serde(default)]
    pub config_schema: Value,
    #[serde(default)]
    pub operations: Vec<ExtensionAgentOperation>,
}

impl ExtensionManifest {
    /// Returns all top-level Suite Tabs registered by this extension.
    /// Extensions declaring `ui.tab` or `ui.tabs` get exact control; active-scanner
    /// extensions without explicit `ui` metadata still get a default Suite Tab so
    /// every installed extension can live freely in the top tab bar.
    pub fn suite_tabs(&self) -> Vec<ExtensionSuiteTabSpec> {
        let mut out = Vec::new();
        if let Some(tab) = &self.ui.tab {
            if !tab.id.trim().is_empty() && !tab.title.trim().is_empty() {
                out.push(tab.clone());
            }
        }
        for tab in &self.ui.tabs {
            if !tab.id.trim().is_empty()
                && !tab.title.trim().is_empty()
                && !out.iter().any(|existing| existing.id == tab.id)
            {
                out.push(tab.clone());
            }
        }
        if out.is_empty() && !self.operations.is_empty() {
            out.push(ExtensionSuiteTabSpec {
                id: "main".into(),
                title: self.name.clone(),
                icon: "sparkles".into(),
                tooltip: self.description.clone(),
            });
        }
        out
    }

    pub fn effective_category(&self) -> String {
        if !self.category.trim().is_empty() {
            self.category.clone()
        } else if self.hooks.on_flow {
            "Passive Scanner".into()
        } else if !self.operations.is_empty() {
            "Active Scanner".into()
        } else {
            "Utilities".into()
        }
    }
}

fn default_entry() -> String {
    "extension.js".into()
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExtensionBadge {
    pub text: String,
    #[serde(default = "default_badge_level")]
    pub level: String,
}

fn default_badge_level() -> String {
    "info".into()
}

#[derive(Clone, Debug)]
struct ExtensionDefinition {
    info: ExtensionInfo,
    source: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExtensionInfo {
    #[serde(flatten)]
    pub manifest: ExtensionManifest,
    pub builtin: bool,
    pub source_path: Option<String>,
    pub enabled: bool,
    pub capabilities: ExtensionCapabilities,
    pub badge: Option<ExtensionBadge>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ExtensionStoreEntry {
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub category: String,
    pub description: String,
    pub capabilities: Vec<String>,
    pub suite_tabs: Vec<ExtensionSuiteTabSpec>,
    pub installed: bool,
    pub enabled: bool,
    pub builtin_catalog: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtensionUiSnapshot {
    pub extension_id: String,
    pub tab_id: String,
    pub title: String,
    #[serde(default)]
    pub subtitle: String,
    #[serde(default)]
    pub blocks: Vec<Value>,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct ExtensionRegistryState {
    #[serde(default)]
    disabled: HashSet<String>,
    #[serde(default)]
    uninstalled_builtins: HashSet<String>,
}

impl ExtensionRegistryState {
    fn path(paths: &Paths) -> PathBuf {
        paths.home.join("extensions_state.json")
    }

    fn load(paths: &Paths) -> Self {
        let p = Self::path(paths);
        std::fs::read_to_string(p)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    fn save(&self, paths: &Paths) {
        let _ = std::fs::create_dir_all(&paths.home);
        if let Ok(raw) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(Self::path(paths), raw);
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtensionRunRequest {
    pub extension_id: String,
    pub target: Target,
    pub raw_request: String,
    #[serde(default)]
    pub operation: Option<String>,
    #[serde(default)]
    pub config: Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtensionDocument {
    pub manifest: ExtensionManifest,
    pub source: String,
    pub builtin: bool,
    pub source_path: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtensionSaveRequest {
    pub manifest: ExtensionManifest,
    pub source: String,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionJobState {
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtensionLog {
    pub ts: f64,
    pub level: String,
    pub message: String,
    pub action_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtensionResponse {
    pub status: u16,
    pub reason: String,
    pub http_version: String,
    pub headers: Headers,
    pub body: String,
    pub body_bytes: usize,
    pub body_truncated: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtensionExchange {
    pub index: usize,
    pub target: Target,
    pub request: String,
    pub response: Option<ExtensionResponse>,
    pub error: Option<String>,
    pub timed_out: bool,
    pub elapsed_ms: f64,
    pub ttfb_ms: Option<f64>,
    pub flow_id: Option<FlowId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtensionActionResult {
    pub action_id: String,
    pub label: String,
    pub mode: ExtensionActionMode,
    pub elapsed_ms: f64,
    pub error: Option<String>,
    pub exchanges: Vec<ExtensionExchange>,
    pub flow_ids: Vec<FlowId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtensionCustomTab {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub blocks: Vec<Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtensionJobSnapshot {
    pub id: String,
    pub extension_id: String,
    pub extension_name: String,
    pub operation: Option<String>,
    pub project: String,
    pub target: Target,
    pub state: ExtensionJobState,
    pub cancel_requested: bool,
    pub started_at: f64,
    pub finished_at: Option<f64>,
    pub done_actions: usize,
    pub total_actions: usize,
    pub error: Option<String>,
    pub finding_ids: Vec<i64>,
    pub logs: Vec<ExtensionLog>,
    pub results: Vec<ExtensionActionResult>,
    pub custom_tabs: Vec<ExtensionCustomTab>,
}

struct ExtensionJob {
    snapshot: Mutex<ExtensionJobSnapshot>,
    cancelled: AtomicBool,
    notify: Notify,
}

impl ExtensionJob {
    fn snapshot(&self) -> ExtensionJobSnapshot {
        self.snapshot.lock().clone()
    }
}

pub struct ExtensionManager {
    definitions: RwLock<BTreeMap<String, ExtensionDefinition>>,
    load_errors: RwLock<Vec<String>>,
    registry_state: RwLock<ExtensionRegistryState>,
    badges: RwLock<HashMap<String, ExtensionBadge>>,
    outputs: Mutex<HashMap<String, VecDeque<ExtensionLog>>>,
    ui_cache: RwLock<HashMap<(String, String), ExtensionUiSnapshot>>,
    jobs: Mutex<HashMap<String, Arc<ExtensionJob>>>,
    tasks: Mutex<HashMap<String, JoinHandle<()>>>,
    hook_semaphore: Arc<Semaphore>,
}

impl Default for ExtensionManager {
    fn default() -> Self {
        Self {
            definitions: RwLock::default(),
            load_errors: RwLock::default(),
            registry_state: RwLock::default(),
            badges: RwLock::default(),
            outputs: Mutex::default(),
            ui_cache: RwLock::default(),
            jobs: Mutex::default(),
            tasks: Mutex::default(),
            hook_semaphore: Arc::new(Semaphore::new(4)),
        }
    }
}

impl ExtensionManager {
    pub fn new(paths: &Paths) -> Arc<Self> {
        let manager = Arc::new(Self::default());
        manager.reload(paths);
        manager
    }

    pub fn reload(&self, paths: &Paths) {
        let reg = ExtensionRegistryState::load(paths);
        let badges = self.badges.read().clone();
        let mut definitions = BTreeMap::new();
        let mut errors = Vec::new();
        for (manifest, source) in embedded_extensions() {
            match parse_manifest(manifest) {
                Ok(manifest) => {
                    if reg.uninstalled_builtins.contains(&manifest.id) {
                        continue;
                    }
                    let capabilities = inspect_capabilities(source).unwrap_or_default();
                    let enabled = !reg.disabled.contains(&manifest.id);
                    let badge = badges.get(&manifest.id).cloned();
                    definitions.insert(
                        manifest.id.clone(),
                        ExtensionDefinition {
                            info: ExtensionInfo {
                                manifest,
                                builtin: true,
                                source_path: None,
                                enabled,
                                capabilities,
                                badge,
                            },
                            source: source.into(),
                        },
                    );
                }
                Err(error) => errors.push(format!("embedded extension: {error:#}")),
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            load_extension_dir(
                &cwd.join("extensions"),
                &reg,
                &badges,
                &mut definitions,
                &mut errors,
            );
        }
        load_extension_dir(
            &paths.home.join("extensions"),
            &reg,
            &badges,
            &mut definitions,
            &mut errors,
        );
        load_extension_dir(
            &paths.project_dir.join("extensions"),
            &reg,
            &badges,
            &mut definitions,
            &mut errors,
        );
        *self.registry_state.write() = reg;
        *self.definitions.write() = definitions;
        *self.load_errors.write() = errors;
        self.ui_cache.write().clear();
    }

    /// Lightweight metadata fingerprint of all extension directories on disk
    /// (`./extensions`, `~/.vexor/extensions`, `<project>/extensions`) used for
    /// zero-rebuild automatic hot-reload.
    pub fn fingerprint(paths: &Paths) -> u64 {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        use std::time::UNIX_EPOCH;

        let mut h = DefaultHasher::new();
        let mut roots = Vec::with_capacity(3);
        if let Ok(cwd) = std::env::current_dir() {
            roots.push(cwd.join("extensions"));
        }
        roots.push(paths.home.join("extensions"));
        roots.push(paths.project_dir.join("extensions"));

        for root in roots {
            let Ok(entries) = std::fs::read_dir(&root) else { continue };
            let mut dirs: Vec<_> = entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
            dirs.sort();
            for dir in dirs {
                dir.to_string_lossy().hash(&mut h);
                let Ok(files) = std::fs::read_dir(&dir) else { continue };
                let mut fpaths: Vec<_> = files.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
                fpaths.sort();
                for fp in fpaths {
                    fp.file_name().and_then(|n| n.to_str()).unwrap_or("").hash(&mut h);
                    if let Ok(meta) = std::fs::metadata(&fp) {
                        meta.len().hash(&mut h);
                        if let Ok(mt) = meta.modified() {
                            if let Ok(dur) = mt.duration_since(UNIX_EPOCH) {
                                dur.as_secs().hash(&mut h);
                                dur.subsec_nanos().hash(&mut h);
                            }
                        }
                    }
                }
            }
        }
        h.finish()
    }

    pub fn list(&self) -> Vec<ExtensionInfo> {
        let badges = self.badges.read();
        self.definitions
            .read()
            .values()
            .map(|definition| {
                let mut info = definition.info.clone();
                info.badge = badges.get(&info.manifest.id).cloned();
                info
            })
            .collect()
    }

    /// Curated Store catalog (BApp Store style) merged with any custom installed extensions.
    pub fn store_catalog(&self) -> Vec<ExtensionStoreEntry> {
        let installed = self.definitions.read();
        let mut entries = Vec::new();
        let mut seen = HashSet::new();

        for (manifest_raw, source) in embedded_extensions() {
            let Ok(manifest) = parse_manifest(manifest_raw) else {
                continue;
            };
            let caps = inspect_capabilities(source).unwrap_or_default();
            let active_def = installed.get(&manifest.id);
            let is_installed = active_def.is_some();
            let is_enabled = active_def.map(|d| d.info.enabled).unwrap_or(false);
            let suite_tabs = manifest.suite_tabs();
            let category = manifest.effective_category();
            let cap_labels = capability_labels(&manifest, &caps);
            seen.insert(manifest.id.clone());
            entries.push(ExtensionStoreEntry {
                id: manifest.id,
                name: manifest.name,
                version: manifest.version,
                author: if manifest.author.is_empty() {
                    "Vexor".into()
                } else {
                    manifest.author
                },
                category,
                description: manifest.description,
                capabilities: cap_labels,
                suite_tabs,
                installed: is_installed,
                enabled: is_enabled,
                builtin_catalog: true,
            });
        }

        // Also include user-installed / third-party extensions not in built-in catalog
        for def in installed.values() {
            if seen.contains(&def.info.manifest.id) {
                continue;
            }
            let manifest = &def.info.manifest;
            entries.push(ExtensionStoreEntry {
                id: manifest.id.clone(),
                name: manifest.name.clone(),
                version: manifest.version.clone(),
                author: if manifest.author.is_empty() {
                    "Local".into()
                } else {
                    manifest.author.clone()
                },
                category: manifest.effective_category(),
                description: manifest.description.clone(),
                capabilities: capability_labels(manifest, &def.info.capabilities),
                suite_tabs: manifest.suite_tabs(),
                installed: true,
                enabled: def.info.enabled,
                builtin_catalog: false,
            });
        }

        entries
    }

    pub fn set_enabled(&self, paths: &Paths, id: &str, enabled: bool) -> Result<ExtensionInfo> {
        validate_extension_id(id)?;
        if !self.definitions.read().contains_key(id) {
            bail!("extension '{id}' is not installed");
        }
        {
            let mut reg = self.registry_state.write();
            if enabled {
                reg.disabled.remove(id);
            } else {
                reg.disabled.insert(id.into());
            }
            reg.save(paths);
        }
        self.reload(paths);
        self.definitions
            .read()
            .get(id)
            .map(|d| d.info.clone())
            .ok_or_else(|| anyhow!("extension '{id}' could not be reloaded"))
    }

    pub fn install_from_catalog(&self, paths: &Paths, id: &str) -> Result<ExtensionInfo> {
        validate_extension_id(id)?;
        let is_catalog = embedded_extensions().into_iter().any(|(m, _)| {
            parse_manifest(m)
                .map(|manifest| manifest.id == id)
                .unwrap_or(false)
        });
        if !is_catalog {
            bail!("extension '{id}' not found in Store catalog");
        }
        {
            let mut reg = self.registry_state.write();
            reg.uninstalled_builtins.remove(id);
            reg.disabled.remove(id);
            reg.save(paths);
        }
        self.reload(paths);
        self.definitions
            .read()
            .get(id)
            .map(|d| d.info.clone())
            .ok_or_else(|| anyhow!("extension '{id}' failed to install from catalog"))
    }

    pub fn install_from_dir(&self, paths: &Paths, dir: &Path) -> Result<ExtensionInfo> {
        let manifest_path = dir.join("manifest.json");
        let manifest_raw = std::fs::read_to_string(&manifest_path)
            .with_context(|| format!("read {}", manifest_path.display()))?;
        let manifest = parse_manifest(&manifest_raw)?;
        let source_path = dir.join(&manifest.entry);
        let source = std::fs::read_to_string(&source_path)
            .with_context(|| format!("read {}", source_path.display()))?;
        self.install_document_to_home(paths, ExtensionSaveRequest { manifest, source })
    }

    pub async fn install_from_url(&self, paths: &Paths, input_url: &str) -> Result<ExtensionInfo> {
        let trimmed = input_url.trim();
        if trimmed.is_empty() {
            bail!("extension URL is required");
        }
        let normalized = normalize_github_raw_url(trimmed);
        let (manifest_url, base_url) = if normalized.ends_with(".json") {
            let parsed = url::Url::parse(&normalized).context("invalid manifest URL")?;
            let base = parsed.join("./").context("resolve extension base URL")?;
            (normalized, base)
        } else {
            let with_slash = if normalized.ends_with('/') {
                normalized
            } else {
                format!("{normalized}/")
            };
            let base = url::Url::parse(&with_slash).context("invalid extension URL")?;
            let m_url = base
                .join("manifest.json")
                .context("resolve manifest.json URL")?
                .to_string();
            (m_url, base)
        };

        let manifest_raw = fetch_text_url(&manifest_url).await?;
        let manifest = parse_manifest(&manifest_raw)?;
        let entry_url = base_url
            .join(&manifest.entry)
            .context("resolve entry JS URL")?
            .to_string();
        let source = fetch_text_url(&entry_url).await?;
        self.install_document_to_home(paths, ExtensionSaveRequest { manifest, source })
    }

    fn install_document_to_home(
        &self,
        paths: &Paths,
        request: ExtensionSaveRequest,
    ) -> Result<ExtensionInfo> {
        Self::validate_document(&request)?;
        let id = request.manifest.id.clone();
        let directory = paths.home.join("extensions").join(&id);
        std::fs::create_dir_all(&directory)?;
        let manifest = serde_json::to_string_pretty(&request.manifest)? + "\n";
        std::fs::write(directory.join(&request.manifest.entry), request.source)?;
        std::fs::write(directory.join("manifest.json"), manifest)?;
        {
            let mut reg = self.registry_state.write();
            reg.uninstalled_builtins.remove(&id);
            reg.disabled.remove(&id);
            reg.save(paths);
        }
        self.reload(paths);
        self.definitions
            .read()
            .get(&id)
            .map(|d| d.info.clone())
            .ok_or_else(|| anyhow!("extension '{id}' was installed but could not be loaded"))
    }

    pub fn uninstall(&self, paths: &Paths, id: &str) -> Result<bool> {
        validate_extension_id(id)?;
        let mut removed_disk = false;
        let mut roots = vec![
            paths.project_dir.join("extensions"),
            paths.home.join("extensions"),
        ];
        if let Ok(cwd) = std::env::current_dir() {
            roots.push(cwd.join("extensions"));
        }
        for root in roots {
            let directory = root.join(id);
            let manifest_path = directory.join("manifest.json");
            if !manifest_path.is_file() {
                continue;
            }
            if let Ok(raw) = std::fs::read_to_string(&manifest_path) {
                if let Ok(manifest) = serde_json::from_str::<ExtensionManifest>(&raw) {
                    if manifest.id == id && validate_manifest(&manifest).is_ok() {
                        // Do not delete built-in source files inside the repo's `./extensions` directory
                        let is_repo_builtin = std::env::current_dir()
                            .ok()
                            .map(|cwd| root == cwd.join("extensions"))
                            .unwrap_or(false)
                            && is_embedded_extension(id);
                        if !is_repo_builtin {
                            let _ = std::fs::remove_file(directory.join(&manifest.entry));
                            let _ = std::fs::remove_file(&manifest_path);
                            let _ = std::fs::remove_dir(&directory);
                            removed_disk = true;
                        }
                    }
                }
            }
        }
        let is_builtin = is_embedded_extension(id);
        if is_builtin {
            let mut reg = self.registry_state.write();
            reg.uninstalled_builtins.insert(id.into());
            reg.disabled.remove(id);
            reg.save(paths);
        }
        self.badges.write().remove(id);
        self.reload(paths);
        Ok(removed_disk || is_builtin)
    }

    pub fn output(&self, id: &str) -> Vec<ExtensionLog> {
        self.outputs
            .lock()
            .get(id)
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear_output(&self, id: &str) {
        self.outputs.lock().remove(id);
    }

    pub fn append_output(
        &self,
        extension_id: &str,
        level: &str,
        message: impl Into<String>,
        action_id: Option<String>,
    ) {
        let mut map = self.outputs.lock();
        let queue = map.entry(extension_id.to_string()).or_default();
        if queue.len() >= MAX_LOGS_PER_EXTENSION {
            let excess = queue.len() - MAX_LOGS_PER_EXTENSION + 1;
            queue.drain(..excess);
        }
        queue.push_back(ExtensionLog {
            ts: now(),
            level: level.into(),
            message: message.into(),
            action_id,
        });
    }

    pub fn invalidate_ui(&self, extension_id: &str) {
        self.ui_cache
            .write()
            .retain(|(ext, _), _| ext != extension_id);
    }

    pub fn invalidate_all_ui(&self) {
        self.ui_cache.write().clear();
    }

    pub fn render_ui(
        &self,
        engine: &VexorEngine,
        extension_id: &str,
        tab_id: &str,
    ) -> Option<ExtensionUiSnapshot> {
        let key = (extension_id.to_string(), tab_id.to_string());
        if let Some(cached) = self.ui_cache.read().get(&key).cloned() {
            return Some(cached);
        }
        let def = self.definitions.read().get(extension_id).cloned()?;
        if !def.info.enabled || !def.info.capabilities.custom_ui {
            return None;
        }
        let storage = engine.extension_storage_get(extension_id);
        let jobs: Vec<_> = self
            .jobs()
            .into_iter()
            .filter(|j| j.extension_id == extension_id)
            .take(12)
            .collect();
        let input = json!({
            "tab_id": tab_id,
            "storage": storage,
            "config": def.info.manifest.default_config,
            "jobs": jobs,
            "context": {
                "extension_id": extension_id,
                "project": engine.project_name(),
            }
        });
        let snap = match invoke(&def.source, "renderUi", input) {
            Ok(val) => {
                let title = val
                    .get("title")
                    .and_then(Value::as_str)
                    .unwrap_or(&def.info.manifest.name)
                    .to_string();
                let subtitle = val
                    .get("subtitle")
                    .and_then(Value::as_str)
                    .unwrap_or(&def.info.manifest.description)
                    .to_string();
                let blocks = val
                    .get("blocks")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                ExtensionUiSnapshot {
                    extension_id: extension_id.into(),
                    tab_id: tab_id.into(),
                    title,
                    subtitle,
                    blocks,
                    error: None,
                }
            }
            Err(err) => {
                let msg = format!("{err:#}");
                self.append_output(extension_id, "error", format!("renderUi: {msg}"), None);
                ExtensionUiSnapshot {
                    extension_id: extension_id.into(),
                    tab_id: tab_id.into(),
                    title: def.info.manifest.name.clone(),
                    subtitle: String::new(),
                    blocks: Vec::new(),
                    error: Some(msg),
                }
            }
        };
        self.ui_cache.write().insert(key, snap.clone());
        Some(snap)
    }

    pub fn handle_ui_action(
        self: &Arc<Self>,
        engine: &Arc<VexorEngine>,
        extension_id: &str,
        tab_id: &str,
        action: &str,
        payload: Value,
    ) -> Result<()> {
        let def = self
            .definitions
            .read()
            .get(extension_id)
            .cloned()
            .ok_or_else(|| anyhow!("extension '{extension_id}' not found"))?;
        if !def.info.enabled {
            bail!("extension '{extension_id}' is disabled");
        }
        if !def.info.capabilities.ui_actions {
            return Ok(());
        }
        let storage = engine.extension_storage_get(extension_id);
        let input = json!({
            "tab_id": tab_id,
            "action": action,
            "payload": payload,
            "storage": storage,
            "config": def.info.manifest.default_config,
            "context": {
                "extension_id": extension_id,
                "project": engine.project_name(),
            }
        });
        let output = match invoke(&def.source, "onUiAction", input) {
            Ok(v) => v,
            Err(err) => {
                self.append_output(extension_id, "error", format!("onUiAction({action}): {err:#}"), None);
                return Err(err);
            }
        };
        self.apply_effects(engine, extension_id, output)?;
        self.invalidate_ui(extension_id);
        engine.emit(Event::ExtensionsChanged);
        Ok(())
    }

    pub fn handle_context_menu(
        self: &Arc<Self>,
        engine: &Arc<VexorEngine>,
        extension_id: &str,
        menu_id: &str,
        flow: &Flow,
        in_scope: bool,
    ) -> Result<()> {
        let def = self
            .definitions
            .read()
            .get(extension_id)
            .cloned()
            .ok_or_else(|| anyhow!("extension '{extension_id}' not found"))?;
        if !def.info.enabled {
            bail!("extension '{extension_id}' is disabled");
        }
        if !def.info.capabilities.context_menu {
            bail!("extension '{extension_id}' does not implement onContextMenu");
        }
        let storage = engine.extension_storage_get(extension_id);
        let input = json!({
            "menu_id": menu_id,
            "flow": serialize_flow_for_js(flow, in_scope),
            "storage": storage,
            "config": def.info.manifest.default_config,
            "context": {
                "extension_id": extension_id,
                "project": engine.project_name(),
            }
        });
        let output = match invoke(&def.source, "onContextMenu", input) {
            Ok(v) => v,
            Err(err) => {
                self.append_output(extension_id, "error", format!("onContextMenu({menu_id}): {err:#}"), None);
                return Err(err);
            }
        };
        self.apply_effects(engine, extension_id, output)?;
        self.invalidate_ui(extension_id);
        engine.emit(Event::ExtensionsChanged);
        Ok(())
    }

    /// Dispatches completed proxy/browser flows asynchronously to all enabled extensions
    /// that opted into `hooks.on_flow` (bounded concurrency, zero proxy latency).
    pub fn dispatch_flow_hooks(
        self: &Arc<Self>,
        engine: Arc<VexorEngine>,
        flow: Flow,
        in_scope: bool,
    ) {
        let targets: Vec<ExtensionDefinition> = self
            .definitions
            .read()
            .values()
            .filter(|def| {
                def.info.enabled
                    && def.info.capabilities.on_flow
                    && def.info.manifest.hooks.on_flow
                    && (!def.info.manifest.hooks.scope_only || in_scope)
            })
            .cloned()
            .collect();
        if targets.is_empty() {
            return;
        }
        let manager = Arc::clone(self);
        let flow_json = serialize_flow_for_js(&flow, in_scope);
        let sem = Arc::clone(&self.hook_semaphore);
        tokio::spawn(async move {
            let Ok(_permit) = sem.acquire_owned().await else {
                return;
            };
            for def in targets {
                let ext_id = def.info.manifest.id.clone();
                let storage = engine.extension_storage_get(&ext_id);
                let input = json!({
                    "flow": flow_json,
                    "storage": storage,
                    "config": def.info.manifest.default_config,
                    "context": {
                        "extension_id": ext_id,
                        "project": engine.project_name(),
                    }
                });
                let source = def.source.clone();
                let invoked = tokio::task::spawn_blocking(move || invoke(&source, "onFlow", input)).await;
                match invoked {
                    Ok(Ok(val)) => {
                        if let Err(err) = manager.apply_effects(&engine, &ext_id, val) {
                            manager.append_output(&ext_id, "error", format!("onFlow effect: {err:#}"), None);
                        } else {
                            manager.invalidate_ui(&ext_id);
                            engine.emit(Event::ExtensionsChanged);
                        }
                    }
                    Ok(Err(err)) => {
                        manager.append_output(&ext_id, "error", format!("onFlow: {err:#}"), None);
                        engine.emit(Event::ExtensionsChanged);
                    }
                    Err(err) => {
                        manager.append_output(&ext_id, "error", format!("onFlow task: {err}"), None);
                    }
                }
            }
        });
    }

    fn apply_effects(
        self: &Arc<Self>,
        engine: &Arc<VexorEngine>,
        extension_id: &str,
        value: Value,
    ) -> Result<()> {
        let Some(obj) = value.as_object() else {
            return Ok(());
        };
        if let Some(storage) = obj.get("storage") {
            if !storage.is_null() {
                engine.extension_storage_set(extension_id, storage.clone());
            }
        }
        if let Some(badge_val) = obj.get("badge") {
            if badge_val.is_null() {
                self.badges.write().remove(extension_id);
            } else if let Ok(badge) = serde_json::from_value::<ExtensionBadge>(badge_val.clone()) {
                if badge.text.trim().is_empty() {
                    self.badges.write().remove(extension_id);
                } else {
                    self.badges.write().insert(extension_id.to_string(), badge);
                }
            }
        }
        if let Some(logs) = obj.get("logs").and_then(Value::as_array) {
            for item in logs {
                if let Ok(log) = serde_json::from_value::<JsLog>(item.clone()) {
                    let level = match log.level.as_str() {
                        "debug" | "info" | "warn" | "error" => log.level.as_str(),
                        _ => "info",
                    };
                    self.append_output(extension_id, level, log.message, None);
                }
            }
        }
        if let Some(updates) = obj.get("flow_updates").and_then(Value::as_array) {
            for item in updates {
                if let Ok(upd) = serde_json::from_value::<JsFlowUpdate>(item.clone()) {
                    let _ = engine.apply_extension_flow_update(
                        upd.flow_id,
                        &upd.add_tags,
                        upd.note.as_deref(),
                        upd.highlight.as_deref(),
                    );
                }
            }
        }
        if let Some(findings) = obj.get("findings").and_then(Value::as_array) {
            for item in findings {
                if let Ok(finding) = serde_json::from_value::<JsFinding>(item.clone()) {
                    if !finding.title.trim().is_empty() {
                        let host = finding.host.unwrap_or_else(|| "extension".into());
                        let path = finding.path.unwrap_or_else(|| "/".into());
                        let _ = engine.add_finding(
                            Severity::parse(&finding.severity),
                            finding.title,
                            host,
                            path,
                            finding.summary,
                            finding.steps_to_reproduce,
                            finding.impact,
                            finding.flow_ids,
                        );
                    }
                }
            }
        }
        if let Some(rep_items) = obj.get("send_to_repeater").and_then(Value::as_array) {
            for item in rep_items {
                if let Ok(req) = serde_json::from_value::<JsSendToRepeater>(item.clone()) {
                    let mut tab = engine.repeater_new_tab(req.name);
                    tab.target = req.target;
                    tab.request_raw = req.raw_request;
                    let _ = engine.repeater_update_tab(tab);
                }
            }
        }
        if let Some(start_val) = obj.get("start_job") {
            if let Ok(start_req) = serde_json::from_value::<JsStartJob>(start_val.clone()) {
                let run_req = ExtensionRunRequest {
                    extension_id: extension_id.to_string(),
                    target: start_req.target,
                    raw_request: start_req.raw_request,
                    operation: start_req.operation,
                    config: start_req.config,
                };
                let _ = self.start(Arc::clone(engine), run_req);
            }
        }
        if let Some(msg) = obj.get("notify").and_then(Value::as_str) {
            if !msg.trim().is_empty() {
                engine.emit(Event::ExtensionNotify {
                    extension_id: extension_id.to_string(),
                    message: msg.to_string(),
                });
            }
        }
        if let Some(target) = obj.get("open_tab").and_then(Value::as_str) {
            if !target.trim().is_empty() {
                engine.emit(Event::ExtensionNavigate {
                    target: target.to_string(),
                });
            }
        }
        Ok(())
    }

    pub fn load_errors(&self) -> Vec<String> {
        self.load_errors.read().clone()
    }

    pub fn document(&self, id: &str) -> Option<ExtensionDocument> {
        self.definitions
            .read()
            .get(id)
            .map(|definition| ExtensionDocument {
                manifest: definition.info.manifest.clone(),
                source: definition.source.clone(),
                builtin: definition.info.builtin,
                source_path: definition.info.source_path.clone(),
            })
    }

    pub fn validate_document(request: &ExtensionSaveRequest) -> Result<()> {
        validate_manifest(&request.manifest)?;
        if request.source.len() > MAX_SOURCE_BYTES {
            bail!("extension source exceeds the {MAX_SOURCE_BYTES} byte limit");
        }
        validate_javascript(&request.source)
    }

    pub fn save(&self, paths: &Paths, request: ExtensionSaveRequest) -> Result<ExtensionDocument> {
        Self::validate_document(&request)?;
        let id = request.manifest.id.clone();
        let root = std::env::current_dir()?.join("extensions");
        let directory = root.join(&id);
        std::fs::create_dir_all(&directory)?;
        let manifest = serde_json::to_string_pretty(&request.manifest)? + "\n";
        std::fs::write(directory.join(&request.manifest.entry), request.source)?;
        std::fs::write(directory.join("manifest.json"), manifest)?;
        {
            let mut reg = self.registry_state.write();
            reg.uninstalled_builtins.remove(&id);
            reg.disabled.remove(&id);
            reg.save(paths);
        }
        self.reload(paths);
        self.document(&id)
            .ok_or_else(|| anyhow!("extension '{id}' was saved but could not be reloaded"))
    }

    pub fn delete(&self, paths: &Paths, id: &str) -> Result<bool> {
        validate_extension_id(id)?;
        let mut roots = vec![
            paths.project_dir.join("extensions"),
            paths.home.join("extensions"),
        ];
        roots.push(std::env::current_dir()?.join("extensions"));
        for root in roots {
            let directory = root.join(id);
            let manifest_path = directory.join("manifest.json");
            if !manifest_path.is_file() {
                continue;
            }
            let manifest: ExtensionManifest =
                serde_json::from_str(&std::fs::read_to_string(&manifest_path)?)?;
            validate_manifest(&manifest)?;
            if manifest.id != id {
                bail!("extension directory id does not match its manifest");
            }
            std::fs::remove_file(directory.join(&manifest.entry))?;
            std::fs::remove_file(&manifest_path)?;
            let _ = std::fs::remove_dir(&directory);
            self.reload(paths);
            return Ok(true);
        }
        Ok(false)
    }

    pub fn jobs(&self) -> Vec<ExtensionJobSnapshot> {
        let mut jobs: Vec<_> = self
            .jobs
            .lock()
            .values()
            .map(|job| job.snapshot())
            .collect();
        jobs.sort_by(|a, b| {
            b.started_at
                .partial_cmp(&a.started_at)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        jobs
    }

    pub fn job(&self, id: &str) -> Option<ExtensionJobSnapshot> {
        self.jobs.lock().get(id).map(|job| job.snapshot())
    }

    pub fn start(
        self: &Arc<Self>,
        engine: Arc<VexorEngine>,
        request: ExtensionRunRequest,
    ) -> Result<ExtensionJobSnapshot> {
        let definition = self
            .definitions
            .read()
            .get(&request.extension_id)
            .cloned()
            .ok_or_else(|| anyhow!("extension '{}' not found", request.extension_id))?;
        validate_run_request(&request)?;
        let operation = resolve_operation(&definition.info.manifest, request.operation.as_deref())?;
        let id = uuid::Uuid::new_v4().to_string();
        let job = Arc::new(ExtensionJob {
            snapshot: Mutex::new(ExtensionJobSnapshot {
                id: id.clone(),
                extension_id: definition.info.manifest.id.clone(),
                extension_name: definition.info.manifest.name.clone(),
                operation: operation.as_ref().map(|operation| operation.id.clone()),
                project: engine.project_name(),
                target: request.target.clone(),
                state: ExtensionJobState::Running,
                cancel_requested: false,
                started_at: now(),
                finished_at: None,
                done_actions: 0,
                total_actions: 0,
                error: None,
                finding_ids: Vec::new(),
                logs: Vec::new(),
                results: Vec::new(),
                custom_tabs: Vec::new(),
            }),
            cancelled: AtomicBool::new(false),
            notify: Notify::new(),
        });
        {
            let mut jobs = self.jobs.lock();
            let excess = jobs.len().saturating_sub(MAX_JOBS - 1);
            if excess > 0 {
                let mut finished: Vec<(f64, String)> = jobs
                    .values()
                    .filter(|job| job.snapshot.lock().state != ExtensionJobState::Running)
                    .map(|job| {
                        let snapshot = job.snapshot.lock();
                        (snapshot.started_at, snapshot.id.clone())
                    })
                    .collect();
                finished.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
                if finished.len() < excess {
                    bail!("too many active extension jobs; cancel one before starting another");
                }
                for (_, old_id) in finished.into_iter().take(excess) {
                    jobs.remove(&old_id);
                }
            }
            jobs.insert(id.clone(), job.clone());
        }
        let snapshot = job.snapshot();
        engine.emit(Event::ExtensionsChanged);

        let manager = self.clone();
        let task_id = id.clone();
        let task = tokio::spawn(async move {
            let outcome = tokio::select! {
                result = manager.run_job(engine.clone(), definition, operation, request, job.clone()) => result,
                _ = job.notify.notified() => Ok(()),
            };
            let cancelled = job.cancelled.load(Ordering::Relaxed);
            let mut snapshot = job.snapshot.lock();
            snapshot.cancel_requested |= cancelled;
            snapshot.finished_at = Some(now());
            match outcome {
                Ok(()) if cancelled => snapshot.state = ExtensionJobState::Cancelled,
                Ok(()) => snapshot.state = ExtensionJobState::Completed,
                Err(error) if cancelled => {
                    snapshot.state = ExtensionJobState::Cancelled;
                    snapshot.error = Some(error.to_string());
                }
                Err(error) => {
                    snapshot.state = ExtensionJobState::Failed;
                    snapshot.error = Some(format!("{error:#}"));
                }
            }
            drop(snapshot);
            engine.emit(Event::ExtensionsChanged);
            manager.tasks.lock().remove(&task_id);
        });
        self.tasks.lock().insert(id, task);
        Ok(snapshot)
    }

    pub fn cancel(&self, id: &str) -> bool {
        let Some(job) = self.jobs.lock().get(id).cloned() else {
            return false;
        };
        {
            let mut snapshot = job.snapshot.lock();
            if snapshot.state != ExtensionJobState::Running {
                return false;
            }
            snapshot.cancel_requested = true;
        }
        job.cancelled.store(true, Ordering::Relaxed);
        job.notify.notify_waiters();
        true
    }

    pub fn cancel_all(&self) {
        let jobs: Vec<_> = self.jobs.lock().values().cloned().collect();
        for job in jobs {
            if job.snapshot.lock().state == ExtensionJobState::Running {
                job.snapshot.lock().cancel_requested = true;
                job.cancelled.store(true, Ordering::Relaxed);
                job.notify.notify_waiters();
            }
        }
    }

    pub async fn shutdown(&self) {
        self.cancel_all();
        let tasks: Vec<_> = self.tasks.lock().drain().map(|(_, task)| task).collect();
        for task in tasks {
            let _ = task.await;
        }
    }

    pub async fn reset(&self, paths: &Paths) {
        self.shutdown().await;
        self.jobs.lock().clear();
        self.reload(paths);
    }

    async fn run_job(
        &self,
        engine: Arc<VexorEngine>,
        definition: ExtensionDefinition,
        operation: Option<ExtensionAgentOperation>,
        request: ExtensionRunRequest,
        job: Arc<ExtensionJob>,
    ) -> Result<()> {
        let mut config = definition.info.manifest.default_config.clone();
        if let Some(operation) = &operation {
            merge_json(&mut config, operation.default_config.clone());
        }
        merge_json(&mut config, request.config);
        let context = json!({
            "job_id": job.snapshot.lock().id.clone(),
            "extension_id": definition.info.manifest.id,
            "operation": operation.map(|operation| operation.id),
            "target": request.target,
            "raw_request": request.raw_request,
            "config": config,
        });
        self.append_log(&engine, &job, "info", "Extension started", None);
        let first =
            invoke_callback(&definition, "start", json!({ "context": context.clone() })).await?;
        let mut step = parse_step(first)?;
        let mut state = step.state.take().unwrap_or_else(|| json!({}));
        let mut pending = VecDeque::new();
        self.apply_step(
            &engine,
            &job,
            &mut step,
            &request.target,
            &request.raw_request,
            &[],
        )?;
        pending.extend(step.actions.drain(..));

        while let Some(mut action) = pending.pop_front() {
            ensure_active(&engine, &job)?;
            if action.id.trim().is_empty() {
                action.id = format!("action-{}", job.snapshot.lock().done_actions + 1);
            }
            validate_action(&action, &request.target)?;
            self.append_log(
                &engine,
                &job,
                "info",
                format!("Running: {}", action.label),
                Some(action.id.clone()),
            );
            let result = execute_action(&engine, &job, action, &request.target).await?;
            let action_id = result.action_id.clone();
            let flow_ids = result.flow_ids.clone();
            self.append_log(
                &engine,
                &job,
                if result.error.is_some() {
                    "warn"
                } else {
                    "info"
                },
                format!(
                    "Completed {}: {} exchange(s)",
                    result.label,
                    result.exchanges.len()
                ),
                Some(action_id),
            );
            {
                let mut snapshot = job.snapshot.lock();
                snapshot.done_actions += 1;
                snapshot.results.push(result.clone());
            }

            let output = invoke_callback(
                &definition,
                "onResult",
                json!({ "context": context, "state": state, "result": result }),
            )
            .await?;
            step = parse_step(output)?;
            state = step.state.take().unwrap_or_else(|| json!({}));
            self.apply_step(
                &engine,
                &job,
                &mut step,
                &request.target,
                &request.raw_request,
                &flow_ids,
            )?;
            pending.extend(step.actions.drain(..));
        }
        ensure_active(&engine, &job)?;
        self.append_log(&engine, &job, "info", "Extension completed", None);
        Ok(())
    }

    fn apply_step(
        &self,
        engine: &Arc<VexorEngine>,
        job: &Arc<ExtensionJob>,
        step: &mut JsStep,
        target: &Target,
        raw_request: &str,
        current_flow_ids: &[FlowId],
    ) -> Result<()> {
        if step.actions.len() > MAX_ACTIONS_PER_CALLBACK {
            bail!(
                "extension returned more than {MAX_ACTIONS_PER_CALLBACK} actions in one callback"
            );
        }
        let mut snapshot = job.snapshot.lock();
        snapshot.total_actions += step.actions.len();
        if snapshot.total_actions > MAX_TOTAL_ACTIONS {
            bail!("extension exceeded the {MAX_TOTAL_ACTIONS} action limit");
        }
        drop(snapshot);
        if step.tabs.len() > 16 {
            bail!("extension returned more than 16 custom tabs");
        }
        if !step.tabs.is_empty() {
            if step
                .tabs
                .iter()
                .any(|tab| tab.id.trim().is_empty() || tab.title.trim().is_empty())
            {
                bail!("custom tabs require non-empty id and title");
            }
            job.snapshot.lock().custom_tabs = step.tabs.drain(..).collect();
        }
        for log in step.logs.drain(..) {
            let level = match log.level.as_str() {
                "debug" | "info" | "warn" | "error" => log.level,
                _ => "info".into(),
            };
            self.append_log(engine, job, &level, log.message, None);
        }
        for finding in step.findings.drain(..) {
            if finding.title.trim().is_empty() {
                bail!("extension returned a finding without a title");
            }
            let known_flow_ids: Vec<FlowId> = job
                .snapshot
                .lock()
                .results
                .iter()
                .flat_map(|result| result.flow_ids.iter().copied())
                .collect();
            let flow_ids = if finding.flow_ids.is_empty() {
                current_flow_ids.to_vec()
            } else {
                finding
                    .flow_ids
                    .into_iter()
                    .filter(|id| known_flow_ids.contains(id))
                    .collect()
            };
            let path = parse_request(raw_request.as_bytes(), target)
                .map(|request| request.path)
                .unwrap_or_else(|_| "/".into());
            let saved = engine.add_finding(
                Severity::parse(&finding.severity),
                finding.title,
                target.host.clone(),
                path,
                finding.summary,
                finding.steps_to_reproduce,
                finding.impact,
                flow_ids,
            )?;
            job.snapshot.lock().finding_ids.push(saved.id);
            self.append_log(
                engine,
                job,
                "warn",
                format!("Finding #{}: {}", saved.id, saved.title),
                None,
            );
        }
        Ok(())
    }

    fn append_log(
        &self,
        engine: &VexorEngine,
        job: &ExtensionJob,
        level: &str,
        message: impl Into<String>,
        action_id: Option<String>,
    ) {
        let msg = message.into();
        let ext_id = {
            let mut snapshot = job.snapshot.lock();
            if snapshot.logs.len() >= MAX_LOGS_PER_JOB {
                let excess = snapshot.logs.len() - MAX_LOGS_PER_JOB + 1;
                snapshot.logs.drain(..excess);
            }
            snapshot.logs.push(ExtensionLog {
                ts: now(),
                level: level.into(),
                message: msg.clone(),
                action_id: action_id.clone(),
            });
            snapshot.extension_id.clone()
        };
        self.append_output(&ext_id, level, msg, action_id);
        engine.emit(Event::ExtensionsChanged);
    }
}

fn embedded_extensions() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            include_str!("../assets/extensions/request-smuggler/manifest.json"),
            include_str!("../assets/extensions/request-smuggler/extension.js"),
        ),
        (
            include_str!("../assets/extensions/race-condition/manifest.json"),
            include_str!("../assets/extensions/race-condition/extension.js"),
        ),
        (
            include_str!("../assets/extensions/authorization-matrix/manifest.json"),
            include_str!("../assets/extensions/authorization-matrix/extension.js"),
        ),
        (
            include_str!("../assets/extensions/auto-repeater/manifest.json"),
            include_str!("../assets/extensions/auto-repeater/extension.js"),
        ),
        (
            include_str!("../assets/extensions/secret-hunter/manifest.json"),
            include_str!("../assets/extensions/secret-hunter/extension.js"),
        ),
        (
            include_str!("../assets/extensions/jwt-workbench/manifest.json"),
            include_str!("../assets/extensions/jwt-workbench/extension.js"),
        ),
    ]
}

fn is_embedded_extension(id: &str) -> bool {
    embedded_extensions().into_iter().any(|(m, _)| {
        parse_manifest(m)
            .map(|manifest| manifest.id == id)
            .unwrap_or(false)
    })
}

fn capability_labels(manifest: &ExtensionManifest, caps: &ExtensionCapabilities) -> Vec<String> {
    let mut labels = Vec::new();
    if !manifest.suite_tabs().is_empty() {
        labels.push("Suite Tab".into());
    }
    if caps.custom_ui {
        labels.push("Native UI".into());
    }
    if caps.on_flow && manifest.hooks.on_flow {
        labels.push("Live Hook".into());
    }
    if caps.context_menu && !manifest.context_menus.is_empty() {
        labels.push("Context Menu".into());
    }
    if caps.active_scanner || !manifest.operations.is_empty() {
        labels.push("Active Scanner".into());
    }
    labels
}

fn serialize_flow_for_js(flow: &Flow, in_scope: bool) -> Value {
    let raw_request = String::from_utf8_lossy(&flow.request.to_raw())
        .chars()
        .take(MAX_JS_BODY_BYTES)
        .collect::<String>();
    let req_body_bytes = flow.request.body.len();
    let req_body = String::from_utf8_lossy(
        &flow.request.body[..req_body_bytes.min(MAX_JS_BODY_BYTES)],
    )
    .into_owned();
    let (raw_response, response_json) = match &flow.response {
        Some(resp) => {
            let decoded = resp.to_raw_decoded();
            let raw_resp = String::from_utf8_lossy(&decoded[..decoded.len().min(MAX_JS_BODY_BYTES)])
                .into_owned();
            let body_dec = resp.decoded_body();
            let body_str =
                String::from_utf8_lossy(&body_dec[..body_dec.len().min(MAX_JS_BODY_BYTES)])
                    .into_owned();
            let val = json!({
                "status": resp.status,
                "reason": resp.reason,
                "http_version": resp.http_version,
                "headers": resp.headers,
                "body": body_str,
                "body_bytes": body_dec.len(),
            });
            (raw_resp, val)
        }
        None => (String::new(), Value::Null),
    };
    let tls = flow.request.scheme.eq_ignore_ascii_case("https");
    json!({
        "id": flow.id,
        "method": flow.request.method,
        "url": flow.request.url(),
        "host": flow.request.host,
        "port": flow.request.port,
        "tls": tls,
        "path": flow.request.path,
        "in_scope": in_scope,
        "tags": flow.tags,
        "notes": flow.notes,
        "target": {
            "host": flow.request.host,
            "port": flow.request.port,
            "tls": tls,
        },
        "raw_request": raw_request,
        "raw_response": raw_response,
        "request": {
            "method": flow.request.method,
            "path": flow.request.path,
            "headers": flow.request.headers,
            "body": req_body,
            "body_bytes": req_body_bytes,
        },
        "response": response_json,
    })
}

/// Converts GitHub web tree/blob URLs into `raw.githubusercontent.com` URLs so
/// users can paste any GitHub extension link straight into the Store installer.
fn normalize_github_raw_url(input: &str) -> String {
    if let Ok(parsed) = url::Url::parse(input) {
        if parsed.host_str() == Some("github.com") {
            let segs: Vec<&str> = parsed
                .path_segments()
                .map(|s| s.filter(|p| !p.is_empty()).collect())
                .unwrap_or_default();
            if segs.len() >= 4 && (segs[2] == "blob" || segs[2] == "tree") {
                let rest = segs[3..].join("/");
                return format!(
                    "https://raw.githubusercontent.com/{}/{}/{}",
                    segs[0], segs[1], rest
                );
            }
        }
    }
    input.to_string()
}

async fn fetch_text_url(initial_url: &str) -> Result<String> {
    let mut current = initial_url.to_string();
    for _ in 0..5 {
        let parsed = url::Url::parse(&current).with_context(|| format!("invalid URL '{current}'"))?;
        let scheme = parsed.scheme();
        if scheme != "http" && scheme != "https" {
            bail!("only http:// and https:// extension URLs are supported");
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| anyhow!("URL missing host: {current}"))?
            .to_string();
        let tls = scheme == "https";
        let port = parsed.port_or_known_default().unwrap_or(if tls { 443 } else { 80 });
        let mut path = parsed.path().to_string();
        if path.is_empty() {
            path = "/".into();
        }
        if let Some(q) = parsed.query() {
            path.push('?');
            path.push_str(q);
        }
        let host_hdr = match parsed.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };
        let raw_req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Vexor-Extension-Store/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );
        let opts = SendOptions {
            timeout_ms: 15_000,
            max_response_bytes: MAX_SOURCE_BYTES + 65_536,
            ..SendOptions::default()
        };
        let ex = send(&Target::new(host, port, tls), raw_req.as_bytes(), &opts)
            .await
            .with_context(|| format!("fetch {current}"))?;
        let status = ex.response.status;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = ex
                .response
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.clone())
            {
                current = parsed
                    .join(&loc)
                    .with_context(|| format!("resolve redirect '{loc}'"))?
                    .to_string();
                continue;
            }
        }
        if !(200..300).contains(&status) {
            bail!("HTTP {status} fetching {current}");
        }
        let body = ex.response.decoded_body();
        if body.len() > MAX_SOURCE_BYTES {
            bail!("downloaded file from {current} exceeds {MAX_SOURCE_BYTES} byte limit");
        }
        return Ok(String::from_utf8_lossy(&body).into_owned());
    }
    bail!("too many redirects fetching {initial_url}")
}

fn parse_manifest(raw: &str) -> Result<ExtensionManifest> {
    let manifest: ExtensionManifest = serde_json::from_str(raw)?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

fn validate_extension_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
        })
    {
        bail!("invalid extension id '{id}'");
    }
    Ok(())
}

fn validate_manifest(manifest: &ExtensionManifest) -> Result<()> {
    validate_extension_id(&manifest.id)?;
    if manifest.name.trim().is_empty() {
        bail!("extension '{}' has no name", manifest.id);
    }
    let entry = Path::new(&manifest.entry);
    if entry.is_absolute()
        || entry.components().count() != 1
        || entry.extension().and_then(|value| value.to_str()) != Some("js")
    {
        bail!(
            "extension '{}' entry must be a JavaScript file in its manifest directory",
            manifest.id
        );
    }
    let mut operation_ids = std::collections::HashSet::new();
    for operation in &manifest.operations {
        validate_extension_id(&operation.id)?;
        if operation.description.trim().is_empty() {
            bail!("operation '{}' has no description", operation.id);
        }
        if !operation_ids.insert(&operation.id) {
            bail!("duplicate operation id '{}'", operation.id);
        }
    }
    Ok(())
}

fn load_extension_dir(
    root: &Path,
    reg: &ExtensionRegistryState,
    badges: &HashMap<String, ExtensionBadge>,
    definitions: &mut BTreeMap<String, ExtensionDefinition>,
    errors: &mut Vec<String>,
) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    let is_repo_dir = std::env::current_dir()
        .ok()
        .map(|cwd| root == cwd.join("extensions"))
        .unwrap_or(false);
    let mut directories: Vec<PathBuf> = entries
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    directories.sort();
    for directory in directories {
        let manifest_path = directory.join("manifest.json");
        let loaded = (|| -> Result<Option<ExtensionDefinition>> {
            let manifest_raw = std::fs::read_to_string(&manifest_path)
                .with_context(|| format!("read {}", manifest_path.display()))?;
            let manifest = parse_manifest(&manifest_raw)?;
            // If user uninstalled a built-in extension from the Store, skip reloading its repo folder copy
            if is_repo_dir && reg.uninstalled_builtins.contains(&manifest.id) {
                return Ok(None);
            }
            let source_path = directory.join(&manifest.entry);
            let source = std::fs::read_to_string(&source_path)
                .with_context(|| format!("read {}", source_path.display()))?;
            let capabilities = inspect_capabilities(&source).unwrap_or_default();
            let enabled = !reg.disabled.contains(&manifest.id);
            let badge = badges.get(&manifest.id).cloned();
            let builtin = is_repo_dir && is_embedded_extension(&manifest.id);
            Ok(Some(ExtensionDefinition {
                info: ExtensionInfo {
                    manifest,
                    builtin,
                    source_path: Some(source_path.display().to_string()),
                    enabled,
                    capabilities,
                    badge,
                },
                source,
            }))
        })();
        match loaded {
            Ok(Some(definition)) => {
                definitions.insert(definition.info.manifest.id.clone(), definition);
            }
            Ok(None) => {}
            Err(error) => errors.push(format!("{}: {error:#}", directory.display())),
        }
    }
}

fn validate_run_request(request: &ExtensionRunRequest) -> Result<()> {
    if request.target.host.trim().is_empty() {
        bail!("target host is required");
    }
    if request.raw_request.trim().is_empty() {
        bail!("raw_request is required");
    }
    if request.raw_request.len() > MAX_REQUEST_BYTES {
        bail!("raw_request exceeds the {MAX_REQUEST_BYTES} byte limit");
    }
    parse_request(request.raw_request.as_bytes(), &request.target)?;
    Ok(())
}

fn validate_action(action: &ExtensionAction, default_target: &Target) -> Result<()> {
    let target = action.target.as_ref().unwrap_or(default_target);
    if target.host.trim().is_empty() {
        bail!("action '{}' has no target host", action.id);
    }
    match action.mode {
        ExtensionActionMode::Single => {
            let raw = action
                .request
                .as_deref()
                .ok_or_else(|| anyhow!("single action '{}' requires request", action.id))?;
            if raw.len() > MAX_REQUEST_BYTES {
                bail!("action '{}' request exceeds the byte limit", action.id);
            }
        }
        ExtensionActionMode::Race => {
            if action.options.http2 {
                bail!(
                    "race action '{}' requires HTTP/1.1; HTTP/2 is only valid for single actions",
                    action.id
                );
            }
            if action.requests.len() < 2 || action.requests.len() > MAX_RACE_REQUESTS {
                bail!(
                    "race action '{}' requires 2..={MAX_RACE_REQUESTS} requests",
                    action.id
                );
            }
            if action
                .requests
                .iter()
                .any(|raw| raw.len() > MAX_REQUEST_BYTES)
            {
                bail!("race action '{}' contains an oversized request", action.id);
            }
        }
        ExtensionActionMode::Pipeline => {
            if action.options.http2 {
                bail!("pipeline action '{}' requires HTTP/1.1", action.id);
            }
            if action.requests.len() < 2 || action.requests.len() > 8 {
                bail!("pipeline action '{}' requires 2..=8 requests", action.id);
            }
            if action
                .requests
                .iter()
                .any(|raw| raw.len() > MAX_REQUEST_BYTES)
            {
                bail!(
                    "pipeline action '{}' contains an oversized request",
                    action.id
                );
            }
        }
    }
    Ok(())
}

async fn execute_action(
    engine: &Arc<VexorEngine>,
    job: &Arc<ExtensionJob>,
    action: ExtensionAction,
    default_target: &Target,
) -> Result<ExtensionActionResult> {
    let started = Instant::now();
    let job_id = job.snapshot.lock().id.clone();
    let target = action
        .target
        .clone()
        .unwrap_or_else(|| default_target.clone());
    let mut options = action.options.clone();
    options.timeout_ms = options.timeout_ms.clamp(100, 30_000);
    options.max_response_bytes = options.max_response_bytes.clamp(1024, MAX_RESPONSE_BYTES);
    let mut exchanges = Vec::new();
    match action.mode {
        ExtensionActionMode::Single => {
            let raw = action.request.clone().expect("validated single request");
            let response = send(&target, raw.as_bytes(), &options).await;
            ensure_active(engine, job)?;
            exchanges.push(record_exchange(engine, &job_id, &target, 0, raw, response));
        }
        ExtensionActionMode::Race => {
            let raws = action.requests.clone();
            let responses = send_race(&target, &raws, &options).await;
            ensure_active(engine, job)?;
            for ((index, response), raw) in responses.into_iter().zip(raws) {
                exchanges.push(record_exchange(
                    engine, &job_id, &target, index, raw, response,
                ));
            }
        }
        ExtensionActionMode::Pipeline => {
            let raws = action.requests.clone();
            let responses = send_pipeline(&target, &raws, &options).await;
            ensure_active(engine, job)?;
            match responses {
                Ok(responses) => {
                    for (index, (raw, exchange)) in raws.into_iter().zip(responses).enumerate() {
                        exchanges.push(record_exchange(
                            engine,
                            &job_id,
                            &target,
                            index,
                            raw,
                            Ok(exchange),
                        ));
                    }
                }
                Err(error) => {
                    for (index, raw) in raws.into_iter().enumerate() {
                        let response = Err(anyhow!("{error:#}"));
                        exchanges.push(record_exchange(
                            engine, &job_id, &target, index, raw, response,
                        ));
                    }
                }
            }
        }
    }
    let flow_ids = exchanges
        .iter()
        .filter_map(|exchange| exchange.flow_id)
        .collect();
    Ok(ExtensionActionResult {
        action_id: action.id,
        label: if action.label.trim().is_empty() {
            "Request".into()
        } else {
            action.label
        },
        mode: action.mode,
        elapsed_ms: started.elapsed().as_secs_f64() * 1000.0,
        error: None,
        exchanges,
        flow_ids,
    })
}

fn record_exchange(
    engine: &VexorEngine,
    job_id: &str,
    target: &Target,
    index: usize,
    raw: String,
    response: Result<RawExchange>,
) -> ExtensionExchange {
    let flow_id = engine.record_extension_flow(job_id, target, raw.as_bytes(), &response);
    let elapsed_ms = response
        .as_ref()
        .map(|exchange| exchange.elapsed_ms)
        .unwrap_or(0.0);
    let ttfb_ms = response.as_ref().ok().map(|exchange| exchange.ttfb_ms);
    let timed_out = response
        .as_ref()
        .err()
        .map(|error| error.to_string().contains("timed out"))
        .unwrap_or(false);
    let error = response.as_ref().err().map(|error| format!("{error:#}"));
    let response = response.ok().map(|exchange| {
        let response = exchange.response;
        let body_bytes = response.body.len();
        let take = body_bytes.min(MAX_JS_BODY_BYTES);
        ExtensionResponse {
            status: response.status,
            reason: response.reason,
            http_version: response.http_version,
            headers: response.headers,
            body: String::from_utf8_lossy(&response.body[..take]).into_owned(),
            body_bytes,
            body_truncated: take < body_bytes,
        }
    });
    ExtensionExchange {
        index,
        target: target.clone(),
        request: raw.chars().take(MAX_JS_BODY_BYTES).collect(),
        response,
        error,
        timed_out,
        elapsed_ms,
        ttfb_ms,
        flow_id,
    }
}

fn ensure_active(engine: &VexorEngine, job: &ExtensionJob) -> Result<()> {
    if job.cancelled.load(Ordering::Relaxed) {
        bail!("cancelled by operator");
    }
    if engine.project_name() != job.snapshot.lock().project {
        bail!("project changed during extension job");
    }
    Ok(())
}

async fn invoke_callback(
    definition: &ExtensionDefinition,
    method: &str,
    input: Value,
) -> Result<Value> {
    let source = definition.source.clone();
    let method = method.to_string();
    tokio::task::spawn_blocking(move || invoke(&source, &method, input))
        .await
        .context("join JavaScript callback")?
}

#[derive(Debug, Deserialize)]
struct JsStep {
    #[serde(default)]
    state: Option<Value>,
    #[serde(default)]
    actions: Vec<ExtensionAction>,
    #[serde(default)]
    logs: Vec<JsLog>,
    #[serde(default)]
    findings: Vec<JsFinding>,
    #[serde(default)]
    tabs: Vec<ExtensionCustomTab>,
}

fn parse_step(value: Value) -> Result<JsStep> {
    serde_json::from_value(value).context("invalid extension callback result")
}

#[derive(Debug, Deserialize)]
struct JsLog {
    #[serde(default = "default_log_level")]
    level: String,
    message: String,
}

fn default_log_level() -> String {
    "info".into()
}

#[derive(Debug, Deserialize)]
struct JsFinding {
    #[serde(default = "default_finding_severity")]
    severity: String,
    title: String,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    summary: String,
    #[serde(default)]
    steps_to_reproduce: String,
    #[serde(default)]
    impact: String,
    #[serde(default)]
    flow_ids: Vec<FlowId>,
}

#[derive(Debug, Deserialize)]
struct JsFlowUpdate {
    flow_id: FlowId,
    #[serde(default)]
    add_tags: Vec<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    highlight: Option<String>,
}

#[derive(Debug, Deserialize)]
struct JsSendToRepeater {
    #[serde(default)]
    name: Option<String>,
    target: Target,
    raw_request: String,
}

#[derive(Debug, Deserialize)]
struct JsStartJob {
    #[serde(default)]
    operation: Option<String>,
    target: Target,
    raw_request: String,
    #[serde(default)]
    config: Value,
}

fn default_finding_severity() -> String {
    "medium".into()
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionActionMode {
    #[default]
    Single,
    Race,
    Pipeline,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtensionAction {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub mode: ExtensionActionMode,
    pub target: Option<Target>,
    pub request: Option<String>,
    #[serde(default)]
    pub requests: Vec<String>,
    #[serde(default)]
    pub options: SendOptions,
}

fn resolve_operation(
    manifest: &ExtensionManifest,
    requested: Option<&str>,
) -> Result<Option<ExtensionAgentOperation>> {
    if manifest.operations.is_empty() {
        if requested.is_some() {
            bail!("extension '{}' does not declare operations", manifest.id);
        }
        return Ok(None);
    }
    if let Some(id) = requested {
        return manifest
            .operations
            .iter()
            .find(|operation| operation.id == id)
            .cloned()
            .map(Some)
            .ok_or_else(|| anyhow!("extension '{}' has no operation '{id}'", manifest.id));
    }
    Ok(manifest.operations.first().cloned())
}

fn merge_json(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Object(base), Value::Object(overlay)) => {
            for (key, value) in overlay {
                merge_json(base.entry(key).or_insert(Value::Null), value);
            }
        }
        (base, overlay) => *base = overlay,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_rejects_entry_traversal() {
        let error = parse_manifest(
            r#"{"id":"test","name":"Test","version":"1","description":"","entry":"../outside.js"}"#,
        )
        .unwrap_err();
        assert!(error.to_string().contains("manifest directory"));
    }

    #[test]
    fn config_overlay_preserves_nested_defaults() {
        let mut base = serde_json::json!({"timeout": 1000, "modes": {"clte": true, "tecl": false}});
        merge_json(&mut base, serde_json::json!({"modes": {"tecl": true}}));
        assert_eq!(
            base,
            serde_json::json!({"timeout": 1000, "modes": {"clte": true, "tecl": true}})
        );
    }

    #[test]
    fn race_actions_require_multiple_requests() {
        let action = ExtensionAction {
            id: "race".into(),
            label: "Race".into(),
            mode: ExtensionActionMode::Race,
            target: None,
            request: None,
            requests: vec!["GET / HTTP/1.1\r\n\r\n".into()],
            options: SendOptions::default(),
        };
        assert!(validate_action(&action, &Target::new("localhost", 80, false)).is_err());
    }
}
