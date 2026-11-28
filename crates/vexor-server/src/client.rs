//! HTTP client used by `vexor` CLI and `vexor mcp` to talk to a running Vexor
//! instance via `~/.vexor/api.json`.

use std::path::Path;

use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use serde_json::Value;

use crate::ApiInfo;

#[derive(Clone)]
pub struct VexorClient {
    base_url: String,
    token: String,
    http: reqwest::Client,
}

impl VexorClient {
    pub fn from_api_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("could not read {} (is Vexor running?)", path.display()))?;
        let info: ApiInfo = serde_json::from_str(&raw)?;
        Ok(Self::new(format!("http://{}", info.addr), info.token))
    }

    pub fn new(base_url: String, token: String) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            token,
            http: reqwest::Client::new(),
        }
    }

    pub async fn is_alive(&self) -> bool {
        self.http
            .get(format!("{}/health", self.base_url))
            .timeout(std::time::Duration::from_millis(800))
            .send()
            .await
            .map(|r| r.status().is_success())
            .unwrap_or(false)
    }

    pub async fn get(&self, path: &str) -> Result<Value> {
        let resp = self
            .http
            .get(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await?;
        parse_json(resp).await
    }

    pub async fn post<B: Serialize>(&self, path: &str, body: &B) -> Result<Value> {
        let resp = self
            .http
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await?;
        parse_json(resp).await
    }

    pub async fn put<B: Serialize>(&self, path: &str, body: &B) -> Result<Value> {
        let resp = self
            .http
            .put(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .json(body)
            .send()
            .await?;
        parse_json(resp).await
    }

    pub async fn delete(&self, path: &str) -> Result<Value> {
        let resp = self
            .http
            .delete(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await?;
        parse_json(resp).await
    }
}

async fn parse_json(resp: reqwest::Response) -> Result<Value> {
    let status = resp.status();
    let v: Value = resp.json().await.map_err(|e| anyhow!("invalid API response: {e}"))?;
    if !status.is_success() {
        let msg = v.get("error").and_then(|e| e.as_str()).unwrap_or("API error");
        bail!("{status}: {msg}");
    }
    Ok(v)
}

pub fn urlencoded(s: &str) -> String {
    vexor_core::codec::url_encode(s)
}
