//! Local HTTP/WebSocket API server, client, and MCP server for Vexor.

pub mod client;
pub mod mcp;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use vexor_core::browser::{LaunchBrowserOptions, MouseKind};
use vexor_core::codec::Transform;
use vexor_core::config::{MatchReplaceRule, Scope, Settings};
use vexor_core::extension::{ExtensionRunRequest, ExtensionSaveRequest};
use vexor_core::http_raw::{SendOptions, Target};
use vexor_core::intercept::{InterceptAction, InterceptResolution};
use vexor_core::intruder::IntruderConfig;
use vexor_core::model::{FlowId, HttpRequest, HttpResponse, Severity};
use vexor_core::VexorEngine;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiInfo {
    pub addr: String,
    pub token: String,
    pub pid: u32,
    pub project: String,
    pub ca_cert: String,
}

pub struct ApiHandle {
    pub info: ApiInfo,
    api_file: PathBuf,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl ApiHandle {
    pub fn shutdown(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        let _ = std::fs::remove_file(&self.api_file);
    }
}

impl Drop for ApiHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Clone)]
struct AppState {
    engine: Arc<VexorEngine>,
    token: String,
}

#[derive(Debug)]
struct ApiError(anyhow::Error, StatusCode);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.1, Json(json!({ "error": self.0.to_string() }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(err: anyhow::Error) -> Self {
        ApiError(err, StatusCode::BAD_REQUEST)
    }
}

type ApiResult<T> = std::result::Result<Json<T>, ApiError>;

pub async fn start_api_server(engine: Arc<VexorEngine>, bind: Option<&str>) -> Result<ApiHandle> {
    let bind_addr = bind.unwrap_or("127.0.0.1:0");
    let listener = TcpListener::bind(bind_addr).await?;
    let local: SocketAddr = listener.local_addr()?;
    let token = uuid::Uuid::new_v4().to_string();

    let paths = engine.paths();
    let info = ApiInfo {
        addr: local.to_string(),
        token: token.clone(),
        pid: std::process::id(),
        project: paths.project.clone(),
        ca_cert: paths.ca_cert().display().to_string(),
    };

    paths.ensure()?;
    let api_file = paths.api_file();
    std::fs::write(&api_file, serde_json::to_string_pretty(&info)?)?;

    let state = AppState { engine, token };
    let protected = Router::new()
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/projects", get(list_projects))
        .route("/api/v1/projects/switch", post(switch_project))
        .route("/api/v1/projects/:name", delete(delete_project))
        .route("/api/v1/proxy/start", post(proxy_start))
        .route("/api/v1/proxy/stop", post(proxy_stop))
        .route("/api/v1/flows", get(list_flows))
        .route("/api/v1/flows/clear", post(clear_flows))
        .route("/api/v1/flows/:id", get(get_flow).delete(delete_flow))
        .route("/api/v1/flows/:id/meta", post(annotate_flow))
        .route("/api/v1/flows/:id/ws", get(get_flow_ws))
        .route("/api/v1/sitemap", get(get_sitemap))
        .route("/api/v1/intercept", get(list_intercept))
        .route("/api/v1/intercept/toggle", post(toggle_intercept))
        .route("/api/v1/intercept/resolve_all", post(resolve_all_intercept))
        .route("/api/v1/intercept/:rid/resolve", post(resolve_intercept))
        .route("/api/v1/repeater", get(list_repeater))
        .route("/api/v1/repeater/tabs", post(create_repeater_tab))
        .route("/api/v1/repeater/tabs/:id", delete(delete_repeater_tab))
        .route("/api/v1/repeater/send", post(send_repeater))
        .route("/api/v1/http/send", post(send_ad_hoc_http))
        .route("/api/v1/findings", get(list_findings).post(create_finding))
        .route("/api/v1/findings/clear", post(clear_findings))
        .route("/api/v1/findings/:id", put(update_finding).delete(delete_finding))
        .route("/api/v1/intruder/jobs", get(list_intruder))
        .route("/api/v1/intruder/start", post(start_intruder))
        .route("/api/v1/intruder/jobs/:id", get(get_intruder_job))
        .route("/api/v1/intruder/jobs/:id/cancel", post(cancel_intruder_job))
        .route("/api/v1/extensions", get(list_extensions))
        .route("/api/v1/extensions/store", get(list_extension_store))
        .route("/api/v1/extensions/install", post(install_extension))
        .route("/api/v1/extensions/reload", post(reload_extensions))
        .route("/api/v1/extensions/validate", post(validate_extension))
        .route("/api/v1/extensions/start", post(start_extension))
        .route("/api/v1/extensions/logging", get(list_extension_logging))
        .route("/api/v1/extensions/logging/clear", post(clear_extension_logging))
        .route("/api/v1/extensions/:id", get(get_extension_document).put(save_extension).delete(delete_extension))
        .route("/api/v1/extensions/:id/enable", post(enable_extension))
        .route("/api/v1/extensions/:id/uninstall", post(uninstall_extension))
        .route("/api/v1/extensions/:id/output", get(get_extension_output))
        .route("/api/v1/extensions/:id/output/clear", post(clear_extension_output))
        .route("/api/v1/extensions/:id/ui", get(get_extension_ui))
        .route("/api/v1/extensions/:id/action", post(run_extension_ui_action))
        .route("/api/v1/extensions/:id/context-menu", post(run_extension_context_menu))
        .route("/api/v1/extensions/jobs", get(list_extension_jobs))
        .route("/api/v1/extensions/jobs/:id", get(get_extension_job))
        .route("/api/v1/extensions/jobs/:id/cancel", post(cancel_extension_job))
        .route("/api/v1/browsers", get(list_browsers))
        .route("/api/v1/browsers/detected", get(list_detected_browsers))
        .route("/api/v1/browsers/launch", post(launch_browser))
        .route("/api/v1/browsers/kill-all", post(kill_all_browsers))
        .route("/api/v1/browsers/:id/stop", post(stop_browser))
        .route("/api/v1/browsers/:id/data_dir", post(change_browser_data_dir))
        .route("/api/v1/browsers/:id/navigate", post(browser_navigate))
        .route("/api/v1/browsers/:id/reload", post(browser_reload))
        .route("/api/v1/browsers/:id/back", post(browser_back))
        .route("/api/v1/browsers/:id/forward", post(browser_forward))
        .route("/api/v1/browsers/:id/tabs", post(browser_tabs))
        .route("/api/v1/browsers/:id/snapshot", get(browser_snapshot))
        .route("/api/v1/browsers/:id/screenshot", get(browser_screenshot))
        .route("/api/v1/browsers/:id/click", post(browser_click))
        .route("/api/v1/browsers/:id/type", post(browser_type))
        .route("/api/v1/browsers/:id/press", post(browser_press))
        .route("/api/v1/browsers/:id/scroll", post(browser_scroll))
        .route("/api/v1/browsers/:id/eval", post(browser_eval))
        .route("/api/v1/browsers/:id/cookies", get(browser_cookies))
        .route("/api/v1/browsers/:id/mouse", post(browser_mouse))
        .route("/api/v1/browsers/:id/key", post(browser_key))
        .route("/api/v1/decode", post(decode_payload))
        .route("/api/v1/compare", post(compare_texts))
        .route("/api/v1/patterns/search", post(search_patterns))
        .route("/api/v1/patterns/rules", put(put_pattern_rules))
        .route("/api/v1/settings", get(get_settings).put(put_settings))
        .route("/api/v1/scope", put(put_scope))
        .route("/api/v1/match_replace", put(put_match_replace))
        .route("/api/v1/logs", get(get_logs))
        .route("/api/v1/events", get(ws_events))
        .layer(middleware::from_fn_with_state(state.clone(), auth_middleware));

    let app = Router::new()
        .route("/health", get(health))
        .merge(protected)
        .with_state(state);

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    Ok(ApiHandle {
        info,
        api_file,
        shutdown_tx: Some(shutdown_tx),
    })
}

async fn auth_middleware(
    State(state): State<AppState>,
    req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let bearer_ok = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| t == state.token)
        .unwrap_or(false);

    let query_ok = req
        .uri()
        .query()
        .map(|q| {
            q.split('&').any(|kv| {
                kv.split_once('=')
                    .map(|(k, v)| k == "token" && v == state.token)
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false);

    if bearer_ok || query_ok {
        next.run(req).await
    } else {
        (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response()
    }
}

async fn health() -> Json<Value> {
    Json(json!({ "ok": true, "service": "vexor" }))
}

async fn get_status(State(s): State<AppState>) -> ApiResult<Value> {
    let settings = s.engine.settings();
    let paths = s.engine.paths();
    let (_, total_flows) = s.engine.query_flows("", 0, 0, false)?;
    Ok(Json(json!({
        "home": paths.home,
        "project": paths.project,
        "project_dir": paths.project_dir,
        "ca_cert": paths.ca_cert(),
        "proxy": s.engine.proxy_status(),
        "intercept_requests": settings.intercept_requests,
        "intercept_responses": settings.intercept_responses,
        "intercept_pending": s.engine.intercept.len(),
        "browsers": s.engine.browsers.list(),
        "total_flows": total_flows,
    })))
}

async fn list_projects(State(s): State<AppState>) -> ApiResult<Value> {
    let paths = s.engine.paths();
    Ok(Json(json!({
        "active": paths.project,
        "home": paths.home,
        "projects_root": paths.projects_root(),
        "projects": s.engine.list_projects(),
    })))
}

#[derive(Deserialize)]
struct SwitchProjectReq {
    name: String,
}

async fn switch_project(State(s): State<AppState>, Json(b): Json<SwitchProjectReq>) -> ApiResult<Value> {
    let info = s.engine.switch_project(&b.name).await?;
    Ok(Json(json!({ "project": info })))
}

async fn delete_project(State(s): State<AppState>, Path(name): Path<String>) -> ApiResult<Value> {
    s.engine.delete_project(&name)?;
    Ok(Json(json!({ "ok": true })))
}

async fn proxy_start(State(s): State<AppState>) -> ApiResult<Value> {
    let st = s.engine.start_proxy().await?;
    Ok(Json(json!({ "proxy": st })))
}

async fn proxy_stop(State(s): State<AppState>) -> ApiResult<Value> {
    s.engine.stop_proxy().await;
    Ok(Json(json!({ "proxy": s.engine.proxy_status() })))
}

#[derive(Deserialize)]
struct FlowsQuery {
    #[serde(default)]
    q: String,
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    scope_only: bool,
}
fn default_limit() -> usize {
    100
}

async fn list_flows(State(s): State<AppState>, Query(q): Query<FlowsQuery>) -> ApiResult<Value> {
    let (flows, total) = s.engine.query_flows(&q.q, q.limit.min(2000), q.offset, q.scope_only)?;
    Ok(Json(json!({ "total": total, "flows": flows })))
}

async fn get_flow(State(s): State<AppState>, Path(id): Path<FlowId>) -> ApiResult<Value> {
    let flow = s
        .engine
        .get_flow(id)?
        .ok_or_else(|| ApiError(anyhow::anyhow!("flow {id} not found"), StatusCode::NOT_FOUND))?;
    let req_decoded = String::from_utf8_lossy(&flow.request.decoded_body()).to_string();
    let resp_decoded = flow
        .response
        .as_ref()
        .map(|r| String::from_utf8_lossy(&r.decoded_body()).to_string());
    let curl = to_curl(&flow.request);
    Ok(Json(json!({
        "flow": flow,
        "req_raw": String::from_utf8_lossy(&flow.request.to_raw()),
        "resp_raw": flow.response.as_ref().map(|r| String::from_utf8_lossy(&r.to_raw_decoded()).to_string()),
        "req_body_decoded": req_decoded,
        "resp_body_decoded": resp_decoded,
        "curl": curl,
    })))
}

pub fn to_curl(req: &HttpRequest) -> String {
    let mut parts = vec![format!("curl -i -s -k -X {}", shell_escape(&req.method))];
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        parts.push(format!("-H {}", shell_escape(&format!("{k}: {v}"))));
    }
    if !req.body.is_empty() {
        let body = String::from_utf8_lossy(&req.decoded_body()).to_string();
        parts.push(format!("--data-raw {}", shell_escape(&body)));
    }
    parts.push(shell_escape(&req.url()));
    parts.join(" \\\n  ")
}

fn shell_escape(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[derive(Deserialize)]
struct MetaReq {
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    notes: String,
    highlight: Option<String>,
}

async fn annotate_flow(State(s): State<AppState>, Path(id): Path<FlowId>, Json(m): Json<MetaReq>) -> ApiResult<Value> {
    let sum = s.engine.annotate_flow(id, m.tags, m.notes, m.highlight)?;
    Ok(Json(json!({ "flow": sum })))
}

async fn delete_flow(State(s): State<AppState>, Path(id): Path<FlowId>) -> ApiResult<Value> {
    s.engine.delete_flows(&[id])?;
    Ok(Json(json!({ "ok": true })))
}

async fn clear_flows(State(s): State<AppState>) -> ApiResult<Value> {
    s.engine.clear_flows()?;
    Ok(Json(json!({ "ok": true })))
}

async fn get_flow_ws(State(s): State<AppState>, Path(id): Path<FlowId>) -> ApiResult<Value> {
    let msgs = s.engine.get_ws_messages(Some(id), 500)?;
    Ok(Json(json!({ "messages": msgs })))
}

#[derive(Deserialize)]
struct SitemapQuery {
    #[serde(default)]
    scope_only: bool,
}

async fn get_sitemap(State(s): State<AppState>, Query(q): Query<SitemapQuery>) -> ApiResult<Value> {
    Ok(Json(json!({ "roots": s.engine.sitemap(q.scope_only) })))
}

async fn list_intercept(State(s): State<AppState>) -> ApiResult<Value> {
    Ok(Json(json!({ "items": s.engine.intercept_list() })))
}

#[derive(Deserialize)]
struct ToggleInterceptReq {
    requests: Option<bool>,
    responses: Option<bool>,
}

async fn toggle_intercept(State(s): State<AppState>, Json(b): Json<ToggleInterceptReq>) -> ApiResult<Value> {
    let st = s.engine.set_intercept(b.requests, b.responses)?;
    Ok(Json(json!({
        "intercept_requests": st.intercept_requests,
        "intercept_responses": st.intercept_responses,
    })))
}

#[derive(Deserialize)]
struct ResolveReq {
    action: InterceptAction,
    request: Option<HttpRequest>,
    response: Option<HttpResponse>,
}

async fn resolve_intercept(State(s): State<AppState>, Path(rid): Path<String>, Json(b): Json<ResolveReq>) -> ApiResult<Value> {
    let ok = s.engine.intercept_resolve(
        &rid,
        InterceptResolution {
            action: b.action,
            request: b.request,
            response: b.response,
        },
    );
    Ok(Json(json!({ "resolved": ok })))
}

#[derive(Deserialize)]
struct ResolveAllReq {
    action: InterceptAction,
}

async fn resolve_all_intercept(State(s): State<AppState>, Json(b): Json<ResolveAllReq>) -> ApiResult<Value> {
    let count = s.engine.intercept_resolve_all(b.action);
    Ok(Json(json!({ "resolved_count": count })))
}

async fn list_repeater(State(s): State<AppState>) -> ApiResult<Value> {
    Ok(Json(json!({ "tabs": s.engine.repeater_tabs() })))
}

#[derive(Deserialize)]
struct CreateRepeaterTab {
    name: Option<String>,
    from_flow: Option<FlowId>,
    target: Option<Target>,
    raw_request: Option<String>,
    options: Option<SendOptions>,
}

async fn create_repeater_tab(State(s): State<AppState>, Json(b): Json<CreateRepeaterTab>) -> ApiResult<Value> {
    let tab = if let Some(fid) = b.from_flow {
        let mut t = s.engine.repeater_from_flow(fid)?;
        if let Some(n) = b.name.filter(|x| !x.trim().is_empty()) {
            t.name = n;
            let _ = s.engine.repeater_update_tab(t.clone());
        }
        t
    } else if let (Some(target), Some(raw_request)) = (b.target, b.raw_request) {
        let name = b.name.unwrap_or_else(|| format!("Tab {}", target.host));
        s.engine.repeater_create_custom_tab(name, target, raw_request, b.options)
    } else {
        s.engine.repeater_new_tab(b.name)
    };
    Ok(Json(json!({ "tab": tab })))
}

async fn delete_repeater_tab(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    s.engine.repeater_close_tab(&id);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct RepeaterSendReq {
    tab_id: Option<String>,
    target: Target,
    raw_request: String,
    #[serde(default)]
    options: SendOptions,
}

async fn send_repeater(State(s): State<AppState>, Json(b): Json<RepeaterSendReq>) -> ApiResult<Value> {
    let entry = s
        .engine
        .repeater_send(b.tab_id.as_deref(), b.target, b.raw_request, b.options)
        .await;
    Ok(Json(json!({
        "entry": entry,
        "resp_raw": entry.response.as_ref().map(|r| String::from_utf8_lossy(&r.to_raw_decoded()).to_string()),
    })))
}

#[derive(Deserialize)]
struct AdHocSendReq {
    target: Target,
    raw_request: String,
    #[serde(default)]
    options: SendOptions,
}

async fn send_ad_hoc_http(State(s): State<AppState>, Json(b): Json<AdHocSendReq>) -> ApiResult<Value> {
    let entry = s.engine.send_ad_hoc(b.target, b.raw_request, b.options).await;
    Ok(Json(json!({
        "entry": entry,
        "resp_raw": entry.response.as_ref().map(|r| String::from_utf8_lossy(&r.to_raw_decoded()).to_string()),
    })))
}

async fn list_findings(State(s): State<AppState>) -> ApiResult<Value> {
    Ok(Json(json!({ "findings": s.engine.findings()? })))
}

#[derive(Deserialize)]
struct CreateFindingReq {
    severity: Severity,
    title: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    path: String,
    summary: String,
    steps_to_reproduce: String,
    impact: String,
    #[serde(default)]
    flow_ids: Vec<FlowId>,
}

async fn create_finding(State(s): State<AppState>, Json(b): Json<CreateFindingReq>) -> ApiResult<Value> {
    let f = s.engine.add_finding(
        b.severity,
        b.title,
        b.host,
        b.path,
        b.summary,
        b.steps_to_reproduce,
        b.impact,
        b.flow_ids,
    )?;
    let markdown = f.to_markdown();
    Ok(Json(json!({ "finding": f, "markdown": markdown })))
}

async fn update_finding(
    State(s): State<AppState>,
    Path(id): Path<i64>,
    Json(b): Json<CreateFindingReq>,
) -> ApiResult<Value> {
    let f = s.engine.update_finding(
        id,
        b.severity,
        b.title,
        b.host,
        b.path,
        b.summary,
        b.steps_to_reproduce,
        b.impact,
        b.flow_ids,
    )?;
    let markdown = f.to_markdown();
    Ok(Json(json!({ "finding": f, "markdown": markdown })))
}

async fn delete_finding(State(s): State<AppState>, Path(id): Path<i64>) -> ApiResult<Value> {
    s.engine.delete_finding(id)?;
    Ok(Json(json!({ "ok": true })))
}

async fn clear_findings(State(s): State<AppState>) -> ApiResult<Value> {
    s.engine.clear_findings()?;
    Ok(Json(json!({ "ok": true })))
}

async fn list_intruder(State(s): State<AppState>) -> ApiResult<Value> {
    Ok(Json(json!({ "jobs": s.engine.intruder_jobs() })))
}

async fn start_intruder(State(s): State<AppState>, Json(cfg): Json<IntruderConfig>) -> ApiResult<Value> {
    let job = s.engine.intruder_start(cfg)?;
    Ok(Json(json!({ "job": job })))
}

async fn get_intruder_job(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    let (status, results) = s
        .engine
        .intruder_job_detail(&id)
        .ok_or_else(|| ApiError(anyhow::anyhow!("job {id} not found"), StatusCode::NOT_FOUND))?;
    Ok(Json(json!({ "status": status, "results": results })))
}

async fn cancel_intruder_job(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    Ok(Json(json!({ "cancelled": s.engine.intruder_cancel(&id) })))
}

async fn list_extensions(State(s): State<AppState>) -> ApiResult<Value> {
    Ok(Json(json!({
        "extensions": s.engine.extension_list(),
        "errors": s.engine.extension_load_errors(),
    })))
}

async fn reload_extensions(State(s): State<AppState>) -> ApiResult<Value> {
    s.engine.extension_reload();
    Ok(Json(json!({
        "extensions": s.engine.extension_list(),
        "errors": s.engine.extension_load_errors(),
    })))
}

async fn get_extension_document(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    let document = s
        .engine
        .extension_document(&id)
        .ok_or_else(|| ApiError(anyhow::anyhow!("extension {id} not found"), StatusCode::NOT_FOUND))?;
    Ok(Json(json!({ "document": document })))
}

async fn validate_extension(State(s): State<AppState>, Json(request): Json<ExtensionSaveRequest>) -> ApiResult<Value> {
    s.engine.extension_validate(request)?;
    Ok(Json(json!({ "valid": true })))
}

async fn save_extension(
    State(s): State<AppState>,
    Path(id): Path<String>,
    Json(request): Json<ExtensionSaveRequest>,
) -> ApiResult<Value> {
    if request.manifest.id != id {
        return Err(ApiError(anyhow::anyhow!("manifest id must match the URL id"), StatusCode::BAD_REQUEST));
    }
    let document = s.engine.extension_save(request)?;
    Ok(Json(json!({ "document": document })))
}

async fn delete_extension(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    let deleted = s.engine.extension_delete(&id)?;
    Ok(Json(json!({
        "deleted": deleted,
        "extensions": s.engine.extension_list(),
        "errors": s.engine.extension_load_errors(),
    })))
}

async fn list_extension_store(State(s): State<AppState>) -> ApiResult<Value> {
    Ok(Json(json!({
        "store": s.engine.extension_store_catalog(),
    })))
}

#[derive(Deserialize)]
struct ExtensionInstallReq {
    catalog_id: Option<String>,
    url: Option<String>,
    dir: Option<PathBuf>,
}

async fn install_extension(
    State(s): State<AppState>,
    Json(req): Json<ExtensionInstallReq>,
) -> ApiResult<Value> {
    let info = if let Some(id) = req.catalog_id.filter(|v| !v.trim().is_empty()) {
        s.engine.extension_install_from_catalog(&id)?
    } else if let Some(url) = req.url.filter(|v| !v.trim().is_empty()) {
        s.engine.extension_install_from_url(&url).await?
    } else if let Some(dir) = req.dir {
        s.engine.extension_install_from_dir(&dir)?
    } else {
        return Err(ApiError(
            anyhow::anyhow!("provide catalog_id, url, or dir"),
            StatusCode::BAD_REQUEST,
        ));
    };
    Ok(Json(json!({
        "extension": info,
        "extensions": s.engine.extension_list(),
    })))
}

#[derive(Deserialize)]
struct ExtensionEnableReq {
    enabled: bool,
}

async fn enable_extension(
    State(s): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ExtensionEnableReq>,
) -> ApiResult<Value> {
    let info = s.engine.extension_set_enabled(&id, req.enabled)?;
    Ok(Json(json!({
        "extension": info,
        "extensions": s.engine.extension_list(),
    })))
}

async fn uninstall_extension(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    let uninstalled = s.engine.extension_uninstall(&id)?;
    Ok(Json(json!({
        "uninstalled": uninstalled,
        "extensions": s.engine.extension_list(),
    })))
}

async fn get_extension_output(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    Ok(Json(json!({ "logs": s.engine.extension_output(&id) })))
}

async fn clear_extension_output(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    s.engine.extension_clear_output(&id);
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct ExtensionUiQuery {
    #[serde(default = "default_tab_id")]
    tab_id: String,
}

fn default_tab_id() -> String {
    "main".into()
}

async fn get_extension_ui(
    State(s): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<ExtensionUiQuery>,
) -> ApiResult<Value> {
    let ui = s.engine.extension_render_ui(&id, &q.tab_id);
    Ok(Json(json!({ "ui": ui })))
}

#[derive(Deserialize)]
struct ExtensionUiActionReq {
    #[serde(default = "default_tab_id")]
    tab_id: String,
    action: String,
    #[serde(default)]
    payload: Value,
}

async fn run_extension_ui_action(
    State(s): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ExtensionUiActionReq>,
) -> ApiResult<Value> {
    s.engine
        .extension_ui_action(&id, &req.tab_id, &req.action, req.payload)?;
    let ui = s.engine.extension_render_ui(&id, &req.tab_id);
    Ok(Json(json!({ "ok": true, "ui": ui })))
}

#[derive(Deserialize)]
struct ExtensionContextMenuReq {
    menu_id: String,
    flow_id: FlowId,
}

async fn run_extension_context_menu(
    State(s): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<ExtensionContextMenuReq>,
) -> ApiResult<Value> {
    s.engine
        .extension_context_menu(&id, &req.menu_id, req.flow_id)?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct ExtensionLoggingQuery {
    #[serde(default = "default_extension_log_limit")]
    limit: usize,
    #[serde(default)]
    offset: usize,
    job_id: Option<String>,
}

fn default_extension_log_limit() -> usize {
    200
}

async fn list_extension_logging(
    State(s): State<AppState>,
    Query(query): Query<ExtensionLoggingQuery>,
) -> ApiResult<Value> {
    let flows = s.engine.extension_flows(
        query.limit.clamp(1, 500),
        query.offset,
        query.job_id.as_deref(),
    )?;
    Ok(Json(json!({ "flows": flows })))
}

async fn clear_extension_logging(State(s): State<AppState>) -> ApiResult<Value> {
    s.engine.clear_extension_flows()?;
    Ok(Json(json!({ "ok": true })))
}

async fn start_extension(State(s): State<AppState>, Json(request): Json<ExtensionRunRequest>) -> ApiResult<Value> {
    let job = s.engine.extension_start(request)?;
    Ok(Json(json!({ "job": job })))
}

async fn list_extension_jobs(State(s): State<AppState>) -> ApiResult<Value> {
    Ok(Json(json!({ "jobs": s.engine.extension_jobs() })))
}

async fn get_extension_job(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    let job = s
        .engine
        .extension_job(&id)
        .ok_or_else(|| ApiError(anyhow::anyhow!("extension job {id} not found"), StatusCode::NOT_FOUND))?;
    Ok(Json(json!({ "job": job })))
}

async fn cancel_extension_job(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    Ok(Json(json!({ "cancelled": s.engine.extension_cancel(&id) })))
}

async fn list_browsers(State(s): State<AppState>) -> ApiResult<Value> {
    Ok(Json(json!({
        "browsers": s.engine.browsers.list(),
        "profiles": s.engine.browser_profiles(),
    })))
}

async fn list_detected_browsers(State(s): State<AppState>) -> ApiResult<Value> {
    Ok(Json(json!({
        "detected": s.engine.detected_browsers(),
        "profiles": s.engine.browser_profiles(),
    })))
}

async fn launch_browser(State(s): State<AppState>, Json(opts): Json<LaunchBrowserOptions>) -> ApiResult<Value> {
    let b = s.engine.launch_browser(opts).await?;
    Ok(Json(json!({ "browser": b })))
}

async fn stop_browser(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    s.engine.stop_browser(&id).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn kill_all_browsers(State(s): State<AppState>) -> ApiResult<Value> {
    s.engine.stop_all_browsers().await;
    Ok(Json(json!({ "ok": true, "browsers": [] })))
}

#[derive(Deserialize)]
struct DataDirReq {
    data_dir: PathBuf,
}

async fn change_browser_data_dir(State(s): State<AppState>, Path(id): Path<String>, Json(b): Json<DataDirReq>) -> ApiResult<Value> {
    let info = s.engine.change_browser_data_dir(&id, b.data_dir).await?;
    Ok(Json(json!({ "browser": info })))
}

#[derive(Deserialize)]
struct NavReq {
    url: String,
}

async fn browser_navigate(State(s): State<AppState>, Path(id): Path<String>, Json(b): Json<NavReq>) -> ApiResult<Value> {
    let r = s.engine.browsers.navigate(&id, &b.url).await?;
    Ok(Json(r))
}

async fn browser_reload(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    let r = s.engine.browsers.reload(&id).await?;
    Ok(Json(r))
}

async fn browser_back(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    s.engine.browsers.history_go(&id, -1).await?;
    Ok(Json(json!({ "ok": true })))
}

async fn browser_forward(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    s.engine.browsers.history_go(&id, 1).await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct TabsActionReq {
    action: String,
    tab_id: Option<String>,
    url: Option<String>,
}

async fn browser_tabs(State(s): State<AppState>, Path(id): Path<String>, Json(b): Json<TabsActionReq>) -> ApiResult<Value> {
    let info = match b.action.as_str() {
        "new" => s.engine.browsers.new_tab(&id, b.url.as_deref()).await?,
        "activate" => {
            let tid = b.tab_id.ok_or_else(|| anyhow::anyhow!("missing tab_id"))?;
            s.engine.browsers.activate_tab(&id, &tid).await?
        }
        "close" => {
            let tid = b.tab_id.ok_or_else(|| anyhow::anyhow!("missing tab_id"))?;
            s.engine.browsers.close_tab(&id, &tid).await?
        }
        other => return Err(anyhow::anyhow!("unknown tab action: {other}").into()),
    };
    Ok(Json(json!({ "browser": info })))
}

async fn browser_snapshot(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    let snap = s.engine.browsers.snapshot(&id).await?;
    Ok(Json(snap))
}

async fn browser_screenshot(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    let png = s.engine.browsers.screenshot(&id).await?;
    Ok(Json(json!({ "png_base64": STANDARD.encode(&png) })))
}

#[derive(Deserialize)]
struct ClickReq {
    selector: Option<String>,
    x: Option<f32>,
    y: Option<f32>,
}

async fn browser_click(State(s): State<AppState>, Path(id): Path<String>, Json(b): Json<ClickReq>) -> ApiResult<Value> {
    let v = s.engine.browsers.click(&id, b.selector.as_deref(), b.x, b.y).await?;
    Ok(Json(v))
}

#[derive(Deserialize)]
struct TypeReq {
    selector: Option<String>,
    text: String,
    #[serde(default)]
    clear: bool,
    #[serde(default)]
    submit: bool,
}

async fn browser_type(State(s): State<AppState>, Path(id): Path<String>, Json(b): Json<TypeReq>) -> ApiResult<Value> {
    s.engine
        .browsers
        .type_text(&id, b.selector.as_deref(), &b.text, b.clear, b.submit)
        .await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct PressReq {
    key: String,
}

async fn browser_press(State(s): State<AppState>, Path(id): Path<String>, Json(b): Json<PressReq>) -> ApiResult<Value> {
    s.engine.browsers.press_key(&id, &b.key).await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct ScrollReq {
    #[serde(default)]
    dx: f32,
    #[serde(default)]
    dy: f32,
}

async fn browser_scroll(State(s): State<AppState>, Path(id): Path<String>, Json(b): Json<ScrollReq>) -> ApiResult<Value> {
    s.engine.browsers.scroll(&id, b.dx, b.dy).await?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct EvalReq {
    expression: String,
}

async fn browser_eval(State(s): State<AppState>, Path(id): Path<String>, Json(b): Json<EvalReq>) -> ApiResult<Value> {
    let v = s.engine.browsers.eval(&id, &b.expression).await?;
    Ok(Json(json!({ "result": v })))
}

async fn browser_cookies(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    let cookies = s.engine.browsers.cookies(&id).await?;
    Ok(Json(json!({ "cookies": cookies })))
}

#[derive(Deserialize)]
struct MouseReq {
    kind: MouseKind,
    x: f32,
    y: f32,
    #[serde(default = "default_btn")]
    button: String,
    #[serde(default)]
    buttons: i32,
    #[serde(default = "default_clicks")]
    click_count: i32,
    #[serde(default)]
    delta_x: f32,
    #[serde(default)]
    delta_y: f32,
    #[serde(default)]
    modifiers: i32,
}
fn default_btn() -> String {
    "left".into()
}
fn default_clicks() -> i32 {
    1
}

async fn browser_mouse(State(s): State<AppState>, Path(id): Path<String>, Json(b): Json<MouseReq>) -> ApiResult<Value> {
    s.engine.browser_mouse(
        &id,
        b.kind,
        b.x,
        b.y,
        &b.button,
        b.buttons,
        b.click_count,
        b.delta_x,
        b.delta_y,
        b.modifiers,
    )?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct KeyReq {
    kind: String,
    key: String,
    code: String,
    text: Option<String>,
    #[serde(default)]
    modifiers: i32,
}

async fn browser_key(State(s): State<AppState>, Path(id): Path<String>, Json(b): Json<KeyReq>) -> ApiResult<Value> {
    s.engine
        .browser_key(&id, &b.kind, &b.key, &b.code, b.text.as_deref(), b.modifiers)?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct DecodeReq {
    transform: Transform,
    input: String,
}

async fn decode_payload(Json(b): Json<DecodeReq>) -> ApiResult<Value> {
    let out = b.transform.apply(&b.input).map_err(|e| anyhow::anyhow!(e))?;
    Ok(Json(json!({ "output": out })))
}

#[derive(Deserialize)]
struct CompareReq {
    left: String,
    right: String,
}

async fn compare_texts(State(s): State<AppState>, Json(b): Json<CompareReq>) -> ApiResult<Value> {
    Ok(Json(serde_json::to_value(s.engine.compare(&b.left, &b.right)).unwrap()))
}

#[derive(Deserialize)]
struct PatternSearchReq {
    pattern: String,
    #[serde(default = "default_true")]
    regex: bool,
    #[serde(default = "default_true")]
    case_insensitive: bool,
    #[serde(default)]
    target: vexor_core::patterns::PatternTarget,
    #[serde(default = "default_pattern_limit")]
    limit: usize,
}
fn default_true() -> bool {
    true
}
fn default_pattern_limit() -> usize {
    200
}

async fn search_patterns(State(s): State<AppState>, Json(b): Json<PatternSearchReq>) -> ApiResult<Value> {
    let hits = s
        .engine
        .search_pattern(&b.pattern, b.regex, b.case_insensitive, b.target, b.limit.min(1000))?;
    Ok(Json(json!({ "count": hits.len(), "hits": hits })))
}

async fn put_pattern_rules(
    State(s): State<AppState>,
    Json(rules): Json<Vec<vexor_core::patterns::PatternRule>>,
) -> ApiResult<Vec<vexor_core::patterns::PatternRule>> {
    s.engine.set_pattern_rules(rules.clone())?;
    Ok(Json(rules))
}

async fn get_settings(State(s): State<AppState>) -> ApiResult<Settings> {
    Ok(Json(s.engine.settings()))
}

async fn put_settings(State(s): State<AppState>, Json(settings): Json<Settings>) -> ApiResult<Settings> {
    s.engine.update_settings(settings.clone())?;
    Ok(Json(settings))
}

async fn put_scope(State(s): State<AppState>, Json(scope): Json<Scope>) -> ApiResult<Scope> {
    s.engine.set_scope(scope.clone())?;
    Ok(Json(scope))
}

async fn put_match_replace(State(s): State<AppState>, Json(rules): Json<Vec<MatchReplaceRule>>) -> ApiResult<Vec<MatchReplaceRule>> {
    s.engine.set_match_replace(rules.clone())?;
    Ok(Json(rules))
}

async fn get_logs(State(s): State<AppState>) -> ApiResult<Value> {
    Ok(Json(json!({ "logs": s.engine.logs() })))
}

async fn ws_events(State(s): State<AppState>, ws: WebSocketUpgrade) -> Response {
    ws.on_upgrade(move |socket| handle_ws(s.engine, socket))
}

async fn handle_ws(engine: Arc<VexorEngine>, socket: WebSocket) {
    let (mut sink, mut stream) = socket.split();
    let mut rx = engine.subscribe_events();
    let send_task = tokio::spawn(async move {
        while let Ok(ev) = rx.recv().await {
            if let Ok(txt) = serde_json::to_string(&ev) {
                if sink.send(Message::Text(txt)).await.is_err() {
                    break;
                }
            }
        }
    });
    while let Some(Ok(_)) = stream.next().await {}
    send_task.abort();
}
