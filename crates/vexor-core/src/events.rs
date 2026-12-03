//! Engine events broadcast to the GUI, the API WebSocket and MCP clients.

use serde::{Deserialize, Serialize};

use crate::browser::BrowserInfo;
use crate::intercept::InterceptItem;
use crate::intruder::JobStatus;
use crate::model::*;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProxyStatus {
    pub running: bool,
    pub listen: String,
    pub pid: Option<u32>,
    pub error: Option<String>,
    pub mitmdump: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    FlowNew { flow: FlowSummary },
    FlowUpdated { flow: FlowSummary },
    FlowsDeleted { ids: Vec<FlowId> },
    FlowsCleared,
    InterceptQueued { item: InterceptItem },
    InterceptResolved { rid: String },
    WsMessage { message: WsMessage },
    FindingsChanged,
    Log { entry: LogEntry },
    ProxyStatus { status: ProxyStatus },
    Browsers { browsers: Vec<BrowserInfo> },
    BrowserDialog { browser: String, tab: String, kind: String, message: String, url: String },
    RepeaterChanged,
    ExtensionsChanged,
    ExtensionNotify { extension_id: String, message: String },
    ExtensionNavigate { target: String },
    Intruder { job: JobStatus },
    SettingsChanged,
    ProjectChanged { project: String },
}

/// A screencast frame from a browser tab (JPEG).
#[derive(Clone, Debug)]
pub struct Frame {
    pub browser: String,
    pub tab: String,
    pub jpeg: Vec<u8>,
    /// CSS-pixel size of the page viewport the frame represents.
    pub device_width: f32,
    pub device_height: f32,
    pub offset_top: f32,
    pub ts: f64,
}
