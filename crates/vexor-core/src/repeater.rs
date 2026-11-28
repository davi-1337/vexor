//! Repeater state: tabs, request templates, and per-tab send history.

use serde::{Deserialize, Serialize};

use crate::http_raw::{SendOptions, Target, WireProtocol};
use crate::model::{now, Flow, FlowId, HttpResponse};

pub const DEFAULT_COLLECTION: &str = "Default";

fn default_collection() -> String {
    DEFAULT_COLLECTION.to_string()
}

fn default_open() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RepeaterEntry {
    pub id: String,
    pub ts: f64,
    pub flow_id: Option<FlowId>,
    pub target: Target,
    pub request_raw: String,
    #[serde(default)]
    pub protocol: WireProtocol,
    pub response: Option<HttpResponse>,
    pub elapsed_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RepeaterTab {
    pub id: String,
    pub name: String,
    #[serde(default = "default_collection")]
    pub collection: String,
    /// Closed tabs stay in their collection; closing only removes them from the workspace.
    #[serde(default = "default_open")]
    pub open: bool,
    pub target: Target,
    pub request_raw: String,
    pub options: SendOptions,
    pub history: Vec<RepeaterEntry>,
}

impl RepeaterTab {
    pub fn blank(idx: usize) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name: format!("Tab {idx}"),
            collection: default_collection(),
            open: true,
            target: Target::new("example.com", 443, true),
            request_raw: "GET / HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Vexor/0.1\r\nAccept: */*\r\n\r\n".into(),
            options: SendOptions::default(),
            history: Vec::new(),
        }
    }

    pub fn from_flow(flow: &Flow) -> Self {
        let req = &flow.request;
        let name = format!("{} {}", req.method, req.path_only().chars().take(24).collect::<String>());
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            name,
            collection: default_collection(),
            open: true,
            target: Target::from_request(req),
            request_raw: String::from_utf8_lossy(&req.to_raw()).to_string(),
            options: SendOptions::default(),
            history: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct RepeaterState {
    pub tabs: Vec<RepeaterTab>,
}

impl RepeaterState {
    pub fn ensure_non_empty(&mut self) {
        if self.tabs.is_empty() {
            self.tabs.push(RepeaterTab::blank(1));
        }
        for tab in &mut self.tabs {
            let collection = tab.collection.trim();
            if collection.is_empty() {
                tab.collection = default_collection();
            } else if collection.len() != tab.collection.len() {
                tab.collection = collection.to_string();
            }
        }
    }

    pub fn new_tab(&mut self, name: Option<String>) -> &RepeaterTab {
        let idx = self.tabs.len() + 1;
        let mut tab = RepeaterTab::blank(idx);
        if let Some(n) = name {
            tab.name = n;
        }
        tab.history.reserve(8);
        self.tabs.push(tab);
        self.tabs.last().unwrap()
    }

    pub fn push_history(&mut self, tab_id: &str, entry: RepeaterEntry) {
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            tab.history.push(entry);
            if tab.history.len() > 50 {
                let drop_n = tab.history.len() - 50;
                tab.history.drain(..drop_n);
            }
        }
    }
}

pub fn make_entry(
    target: Target,
    request_raw: String,
    flow_id: Option<FlowId>,
    protocol: WireProtocol,
    res: anyhow::Result<crate::http_raw::RawExchange>,
) -> RepeaterEntry {
    match res {
        Ok(ex) => RepeaterEntry {
            id: uuid::Uuid::new_v4().to_string(),
            ts: now(),
            flow_id,
            target,
            request_raw,
            protocol: ex.protocol,
            response: Some(ex.response),
            elapsed_ms: Some(ex.elapsed_ms),
            ttfb_ms: Some(ex.ttfb_ms),
            error: None,
        },
        Err(e) => RepeaterEntry {
            id: uuid::Uuid::new_v4().to_string(),
            ts: now(),
            flow_id,
            target,
            request_raw,
            protocol,
            response: None,
            elapsed_ms: None,
            ttfb_ms: None,
            error: Some(e.to_string()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_tab_defaults_to_open_in_default_collection() {
        let tab = RepeaterTab::blank(1);
        let mut value = serde_json::to_value(tab).unwrap();
        let object = value.as_object_mut().unwrap();
        object.remove("open");
        object.remove("collection");
        let decoded: RepeaterTab = serde_json::from_value(value).unwrap();
        assert!(decoded.open);
        assert_eq!(decoded.collection, DEFAULT_COLLECTION);
    }
}
