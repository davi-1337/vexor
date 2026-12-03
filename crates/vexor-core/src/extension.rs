//! JavaScript extension discovery, active-request jobs, evidence and findings.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

use crate::config::Paths;
use crate::engine::VexorEngine;
use crate::events::Event;
use crate::extension_runtime::{invoke, validate as validate_javascript};
use crate::http_raw::{
    parse_request, send, send_pipeline, send_race, RawExchange, SendOptions, Target,
};
use crate::model::{now, FlowId, Headers, Severity};

const MAX_ACTIONS_PER_CALLBACK: usize = 64;
const MAX_TOTAL_ACTIONS: usize = 512;
const MAX_RACE_REQUESTS: usize = 64;
const MAX_REQUEST_BYTES: usize = 1024 * 1024;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const MAX_JS_BODY_BYTES: usize = 256 * 1024;
const MAX_LOGS_PER_JOB: usize = 2000;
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

#[derive(Clone, Debug, Serialize, Deserialize)]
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
    pub default_config: Value,
    #[serde(default)]
    pub config_schema: Value,
    #[serde(default)]
    pub operations: Vec<ExtensionAgentOperation>,
}

fn default_entry() -> String {
    "extension.js".into()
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

#[derive(Default)]
pub struct ExtensionManager {
    definitions: RwLock<BTreeMap<String, ExtensionDefinition>>,
    load_errors: RwLock<Vec<String>>,
    jobs: Mutex<HashMap<String, Arc<ExtensionJob>>>,
    tasks: Mutex<HashMap<String, JoinHandle<()>>>,
}

impl ExtensionManager {
    pub fn new(paths: &Paths) -> Arc<Self> {
        let manager = Arc::new(Self::default());
        manager.reload(paths);
        manager
    }

    pub fn reload(&self, paths: &Paths) {
        let mut definitions = BTreeMap::new();
        let mut errors = Vec::new();
        for (manifest, source) in embedded_extensions() {
            match parse_manifest(manifest) {
                Ok(manifest) => {
                    definitions.insert(
                        manifest.id.clone(),
                        ExtensionDefinition {
                            info: ExtensionInfo {
                                manifest,
                                builtin: true,
                                source_path: None,
                            },
                            source: source.into(),
                        },
                    );
                }
                Err(error) => errors.push(format!("embedded extension: {error:#}")),
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            load_extension_dir(&cwd.join("extensions"), &mut definitions, &mut errors);
        }
        load_extension_dir(&paths.home.join("extensions"), &mut definitions, &mut errors);
        load_extension_dir(
            &paths.project_dir.join("extensions"),
            &mut definitions,
            &mut errors,
        );
        *self.definitions.write() = definitions;
        *self.load_errors.write() = errors;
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
        self.definitions
            .read()
            .values()
            .map(|definition| definition.info.clone())
            .collect()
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
        self.reload(paths);
        self.document(&id)
            .ok_or_else(|| anyhow!("extension '{id}' was saved but could not be reloaded"))
    }

    pub fn delete(&self, paths: &Paths, id: &str) -> Result<bool> {
        validate_extension_id(id)?;
        let mut roots = vec![paths.project_dir.join("extensions")];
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
        let mut snapshot = job.snapshot.lock();
        if snapshot.logs.len() >= MAX_LOGS_PER_JOB {
            let excess = snapshot.logs.len() - MAX_LOGS_PER_JOB + 1;
            snapshot.logs.drain(..excess);
        }
        snapshot.logs.push(ExtensionLog {
            ts: now(),
            level: level.into(),
            message: message.into(),
            action_id,
        });
        drop(snapshot);
        engine.emit(Event::ExtensionsChanged);
    }
}

fn embedded_extensions() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            include_str!("../../../extensions/request-smuggler/manifest.json"),
            include_str!("../../../extensions/request-smuggler/extension.js"),
        ),
        (
            include_str!("../../../extensions/race-condition/manifest.json"),
            include_str!("../../../extensions/race-condition/extension.js"),
        ),
        (
            include_str!("../../../extensions/authorization-matrix/manifest.json"),
            include_str!("../../../extensions/authorization-matrix/extension.js"),
        ),
        (
            include_str!("../../../extensions/auto-repeater/manifest.json"),
            include_str!("../../../extensions/auto-repeater/extension.js"),
        ),
    ]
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
    definitions: &mut BTreeMap<String, ExtensionDefinition>,
    errors: &mut Vec<String>,
) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    let mut directories: Vec<PathBuf> = entries
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    directories.sort();
    for directory in directories {
        let manifest_path = directory.join("manifest.json");
        let loaded = (|| -> Result<ExtensionDefinition> {
            let manifest_raw = std::fs::read_to_string(&manifest_path)
                .with_context(|| format!("read {}", manifest_path.display()))?;
            let manifest = parse_manifest(&manifest_raw)?;
            let source_path = directory.join(&manifest.entry);
            let source = std::fs::read_to_string(&source_path)
                .with_context(|| format!("read {}", source_path.display()))?;
            Ok(ExtensionDefinition {
                info: ExtensionInfo {
                    manifest,
                    builtin: false,
                    source_path: Some(source_path.display().to_string()),
                },
                source,
            })
        })();
        match loaded {
            Ok(definition) => {
                definitions.insert(definition.info.manifest.id.clone(), definition);
            }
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
    summary: String,
    #[serde(default)]
    steps_to_reproduce: String,
    #[serde(default)]
    impact: String,
    #[serde(default)]
    flow_ids: Vec<FlowId>,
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
