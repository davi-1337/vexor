//! Intercept queue for pausing, inspecting, editing, forwarding, or dropping
//! requests and responses before they continue through mitmproxy.

use std::collections::{HashMap, VecDeque};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;

use crate::model::{HttpRequest, HttpResponse};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum InterceptPhase {
    Request,
    Response,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InterceptItem {
    pub rid: String,
    pub uid: String,
    pub phase: InterceptPhase,
    pub browser: Option<String>,
    pub ts: f64,
    pub request: HttpRequest,
    pub response: Option<HttpResponse>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InterceptAction {
    Forward,
    Drop,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InterceptResolution {
    pub action: InterceptAction,
    pub request: Option<HttpRequest>,
    pub response: Option<HttpResponse>,
}

struct PendingEntry {
    item: InterceptItem,
    tx: oneshot::Sender<InterceptResolution>,
}

/// Thread-safe FIFO queue of intercepted flows waiting for human or AI action.
#[derive(Default)]
pub struct InterceptQueue {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    order: VecDeque<String>,
    entries: HashMap<String, PendingEntry>,
}

impl InterceptQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, item: InterceptItem) -> oneshot::Receiver<InterceptResolution> {
        let (tx, rx) = oneshot::channel();
        let rid = item.rid.clone();
        let mut inner = self.inner.lock();
        inner.order.push_back(rid.clone());
        inner.entries.insert(rid, PendingEntry { item, tx });
        rx
    }

    pub fn list(&self) -> Vec<InterceptItem> {
        let inner = self.inner.lock();
        inner
            .order
            .iter()
            .filter_map(|rid| inner.entries.get(rid).map(|e| e.item.clone()))
            .collect()
    }

    pub fn get(&self, rid: &str) -> Option<InterceptItem> {
        self.inner.lock().entries.get(rid).map(|e| e.item.clone())
    }

    pub fn len(&self) -> usize {
        self.inner.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn resolve(&self, rid: &str, resolution: InterceptResolution) -> bool {
        let entry = {
            let mut inner = self.inner.lock();
            inner.order.retain(|id| id != rid);
            inner.entries.remove(rid)
        };
        if let Some(entry) = entry {
            let _ = entry.tx.send(resolution);
            true
        } else {
            false
        }
    }

    pub fn resolve_all(&self, action: InterceptAction) -> Vec<String> {
        let drained: Vec<(String, PendingEntry)> = {
            let mut inner = self.inner.lock();
            let order: Vec<String> = inner.order.drain(..).collect();
            let mut out = Vec::with_capacity(order.len());
            for rid in order {
                if let Some(entry) = inner.entries.remove(&rid) {
                    out.push((rid, entry));
                }
            }
            out
        };
        let mut rids = Vec::with_capacity(drained.len());
        for (rid, entry) in drained {
            let _ = entry.tx.send(InterceptResolution {
                action: action.clone(),
                request: None,
                response: None,
            });
            rids.push(rid);
        }
        rids
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn queue_fifo_and_resolve() {
        let q = InterceptQueue::new();
        let item = InterceptItem {
            rid: "r1".into(),
            uid: "u1".into(),
            phase: InterceptPhase::Request,
            browser: Some("b1".into()),
            ts: 1.0,
            request: HttpRequest::default(),
            response: None,
        };
        let rx = q.push(item);
        assert_eq!(q.len(), 1);
        assert!(q.resolve(
            "r1",
            InterceptResolution {
                action: InterceptAction::Forward,
                request: None,
                response: None,
            }
        ));
        assert_eq!(q.len(), 0);
        let res = rx.await.unwrap();
        assert!(matches!(res.action, InterceptAction::Forward));
    }
}
