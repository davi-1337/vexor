//! Hierarchical Site Map built from captured flows.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::model::{FlowId, FlowSummary};

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct SiteMapNode {
    pub name: String,
    pub path: String,
    pub methods: BTreeSet<String>,
    pub statuses: BTreeSet<u16>,
    pub flow_ids: Vec<FlowId>,
    pub count: usize,
    pub in_scope: bool,
    pub children: BTreeMap<String, SiteMapNode>,
}

/// Builds a tree grouped by `scheme://authority` -> path segments.
pub fn build_sitemap(flows: &[FlowSummary]) -> Vec<SiteMapNode> {
    let mut roots: BTreeMap<String, SiteMapNode> = BTreeMap::new();

    for f in flows {
        let default_port = (f.scheme == "https" && f.port == 443) || (f.scheme == "http" && f.port == 80);
        let host_label = if default_port {
            format!("{}://{}", f.scheme, f.host)
        } else {
            format!("{}://{}:{}", f.scheme, f.host, f.port)
        };
        let root = roots.entry(host_label.clone()).or_insert_with(|| SiteMapNode {
            name: host_label,
            path: "/".into(),
            in_scope: f.in_scope,
            ..Default::default()
        });
        root.in_scope |= f.in_scope;
        root.count += 1;

        let path_only = f.path.split(['?', '#']).next().unwrap_or("/");
        let segments: Vec<&str> = path_only.split('/').filter(|s| !s.is_empty()).collect();
        if segments.is_empty() {
            root.methods.insert(f.method.clone());
            if let Some(st) = f.status {
                root.statuses.insert(st);
            }
            root.flow_ids.push(f.id);
            continue;
        }

        let mut cur = root;
        let mut acc = String::new();
        for (idx, seg) in segments.iter().enumerate() {
            acc.push('/');
            acc.push_str(seg);
            let child = cur.children.entry((*seg).to_string()).or_insert_with(|| SiteMapNode {
                name: (*seg).to_string(),
                path: acc.clone(),
                in_scope: f.in_scope,
                ..Default::default()
            });
            child.in_scope |= f.in_scope;
            child.count += 1;
            if idx + 1 == segments.len() {
                child.methods.insert(f.method.clone());
                if let Some(st) = f.status {
                    child.statuses.insert(st);
                }
                child.flow_ids.push(f.id);
            }
            cur = child;
        }
    }

    roots.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_hierarchy() {
        let flows = vec![
            FlowSummary {
                id: 1,
                scheme: "https".into(),
                host: "api.test".into(),
                port: 443,
                method: "GET".into(),
                path: "/v1/users?page=1".into(),
                status: Some(200),
                in_scope: true,
                ..Default::default()
            },
            FlowSummary {
                id: 2,
                scheme: "https".into(),
                host: "api.test".into(),
                port: 443,
                method: "POST".into(),
                path: "/v1/users".into(),
                status: Some(201),
                in_scope: true,
                ..Default::default()
            },
        ];
        let tree = build_sitemap(&flows);
        assert_eq!(tree.len(), 1);
        assert_eq!(tree[0].name, "https://api.test");
        let users = &tree[0].children["v1"].children["users"];
        assert_eq!(users.count, 2);
        assert!(users.methods.contains("GET"));
        assert!(users.methods.contains("POST"));
        assert_eq!(users.flow_ids, vec![1, 2]);
    }
}
