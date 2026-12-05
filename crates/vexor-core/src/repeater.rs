//! Repeater state: tabs, request templates, and per-tab send history.

use std::collections::BTreeMap;

use anyhow::{anyhow, ensure, Result};
use serde::{Deserialize, Serialize};

use crate::http_raw::{SendOptions, Target, WireProtocol};
use crate::model::{now, Flow, FlowId, HttpResponse};

pub const DEFAULT_COLLECTION: &str = "Default";

fn default_collection() -> String {
    DEFAULT_COLLECTION.to_string()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepeaterCollection {
    pub name: String,
    pub collapsed: bool,
}

pub(crate) enum CollectionChange<'a> {
    Create(&'a str),
    Rename(&'a str, &'a str),
    Delete(&'a str),
    SetCollapsed(&'a str, bool),
}

fn default_collections() -> BTreeMap<String, bool> {
    BTreeMap::from([(default_collection(), false)])
}

fn register_tab_collection(collections: &mut BTreeMap<String, bool>, name: &mut String) {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        DEFAULT_COLLECTION.clone_into(name);
    } else if trimmed.len() != name.len() {
        *name = trimmed.to_owned();
    }
    if !collections.contains_key(name) {
        collections.insert(name.clone(), false);
    }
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
    /// Send settings at the time of the request; absent in older project histories.
    #[serde(default)]
    pub options: Option<SendOptions>,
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RepeaterState {
    pub tabs: Vec<RepeaterTab>,
    /// Name to collapsed flag, independent of tab membership.
    #[serde(default = "default_collections")]
    collections: BTreeMap<String, bool>,
}

impl Default for RepeaterState {
    fn default() -> Self {
        Self { tabs: Vec::new(), collections: default_collections() }
    }
}

impl RepeaterState {
    pub fn ensure_non_empty(&mut self) {
        if self.tabs.is_empty() {
            self.tabs.push(RepeaterTab::blank(1));
        }
        for tab in &mut self.tabs {
            register_tab_collection(&mut self.collections, &mut tab.collection);
        }
    }

    pub fn new_tab(&mut self, name: Option<String>) -> &RepeaterTab {
        self.new_tab_in_collection(name, default_collection())
    }

    pub(crate) fn new_tab_in_collection(&mut self, name: Option<String>, mut collection: String) -> &RepeaterTab {
        register_tab_collection(&mut self.collections, &mut collection);
        let idx = self.tabs.len() + 1;
        let mut tab = RepeaterTab::blank(idx);
        tab.collection = collection;
        if let Some(n) = name {
            tab.name = n;
        }
        tab.history.reserve(8);
        self.tabs.push(tab);
        self.tabs.last().unwrap()
    }

    /// Editor saves must not replace history appended since the last UI refresh.
    pub(crate) fn update_draft(&mut self, draft: &RepeaterTab) -> Result<()> {
        let tab = self.tabs.iter_mut().find(|t| t.id == draft.id)
            .ok_or_else(|| anyhow!("tab '{}' not found", draft.id))?;
        tab.request_raw.clone_from(&draft.request_raw);
        tab.target.clone_from(&draft.target);
        tab.options.clone_from(&draft.options);
        tab.name.clone_from(&draft.name);
        tab.collection.clone_from(&draft.collection);
        register_tab_collection(&mut self.collections, &mut tab.collection);
        Ok(())
    }

    pub(crate) fn upsert_tab(&mut self, mut tab: RepeaterTab) {
        register_tab_collection(&mut self.collections, &mut tab.collection);
        if let Some(slot) = self.tabs.iter_mut().find(|t| t.id == tab.id) {
            *slot = tab;
        } else {
            self.tabs.push(tab);
        }
    }

    pub(crate) fn has_collection(&self, name: &str) -> bool {
        self.collections.contains_key(name)
    }

    pub(crate) fn collections(&self) -> Vec<RepeaterCollection> {
        self.collections.iter().map(|(name, &collapsed)| RepeaterCollection {
            name: name.clone(),
            collapsed,
        }).collect()
    }

    /// Commit membership and metadata together, undoing only those fields if storage fails.
    pub(crate) fn change_collection(
        &mut self,
        change: CollectionChange<'_>,
        save: impl FnOnce(&Self) -> Result<()>,
    ) -> Result<()> {
        let (old, new) = match change {
            CollectionChange::Create(name) => (None, Some(name.trim())),
            CollectionChange::Rename(old, new) => (Some(old.trim()), Some(new.trim())),
            CollectionChange::Delete(name) => (Some(name.trim()), None),
            CollectionChange::SetCollapsed(name, collapsed) => {
                let name = name.trim();
                let flag = self.collections.get_mut(name)
                    .ok_or_else(|| anyhow!("collection '{name}' not found"))?;
                let previous = std::mem::replace(flag, collapsed);
                if let Err(error) = save(self) {
                    *self.collections.get_mut(name).unwrap() = previous;
                    return Err(error);
                }
                return Ok(());
            }
        };
        if let Some(name) = new {
            ensure!(!name.is_empty(), "collection name cannot be empty");
            ensure!(!self.collections.contains_key(name), "collection '{name}' already exists");
        }
        let previous = if let Some(name) = old {
            ensure!(name != DEFAULT_COLLECTION, "cannot rename or delete the Default collection");
            Some(self.collections.remove_entry(name).ok_or_else(|| anyhow!("collection '{name}' not found"))?)
        } else {
            None
        };
        if let Some(name) = new {
            let collapsed = previous.as_ref().is_some_and(|(_, flag)| *flag);
            self.collections.insert(name.to_owned(), collapsed);
        }
        let mut moved = Vec::new();
        if let Some(old) = old {
            let destination = new.unwrap_or(DEFAULT_COLLECTION);
            for (index, tab) in self.tabs.iter_mut().enumerate() {
                if tab.collection == old {
                    destination.clone_into(&mut tab.collection);
                    moved.push(index);
                }
            }
        }
        if let Err(error) = save(self) {
            if let Some(name) = new {
                self.collections.remove(name);
            }
            if let Some((name, collapsed)) = previous {
                for index in moved {
                    self.tabs[index].collection.clone_from(&name);
                }
                self.collections.insert(name, collapsed);
            }
            return Err(error);
        }
        Ok(())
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
    options: SendOptions,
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
            options: Some(options),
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
            protocol: if options.http2 { WireProtocol::Http2 } else { WireProtocol::Http1 },
            options: Some(options),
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

    #[test]
    fn legacy_history_entry_has_no_recorded_options() {
        let entry: RepeaterEntry = serde_json::from_value(serde_json::json!({
            "id": "past", "ts": 1.0, "target": Target::new("localhost", 80, false),
            "request_raw": "GET / HTTP/1.1\r\n\r\n", "protocol": "http2"
        })).unwrap();
        assert!(entry.options.is_none());
        assert_eq!(entry.protocol, WireProtocol::Http2);
    }

    #[test]
    fn repeater_collection_rejections_and_failed_saves_leave_state_unchanged() {
        use CollectionChange::*;
        let mut state = RepeaterState::default();
        state.new_tab(None);
        state.new_tab_in_collection(None, "Notes".into());
        state.change_collection(SetCollapsed("Notes", true), |_| Ok(())).unwrap();
        let before = serde_json::to_value(&state).unwrap();
        for change in [
            Create("  "), Create(" Notes "), Rename("Notes", " "), Rename("Notes", " Notes"),
            Rename("Notes", "Default"), Rename("Default ", "New"), Delete(" Default"),
            Rename("Missing", "New"), Delete("Missing"), SetCollapsed("Missing", false),
        ] {
            assert!(state.change_collection(change, |_| panic!("invalid edit reached storage")).is_err());
        }
        for change in [Create("New"), Rename("Notes", "New"), Delete("Notes"), SetCollapsed("Notes", false)] {
            assert!(state.change_collection(change, |_| Err(anyhow!("write failed"))).is_err());
            assert_eq!(serde_json::to_value(&state).unwrap(), before);
        }
    }
}
