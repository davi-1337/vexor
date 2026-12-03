//! SQLite persistence for flows, WebSocket messages, findings and settings.

use std::path::Path;

use anyhow::Result;
use parking_lot::Mutex;
use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::model::*;

pub struct Store {
    conn: Mutex<Connection>,
    reports: Mutex<()>,
}

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    uid TEXT NOT NULL,
    ts REAL NOT NULL,
    source TEXT NOT NULL,
    browser TEXT,
    client TEXT,
    req_json TEXT NOT NULL,
    req_body BLOB,
    resp_json TEXT,
    resp_body BLOB,
    error TEXT,
    duration_ms REAL,
    edited INTEGER NOT NULL DEFAULT 0,
    is_websocket INTEGER NOT NULL DEFAULT 0,
    tags TEXT NOT NULL DEFAULT '[]',
    notes TEXT NOT NULL DEFAULT '',
    highlight TEXT
);
CREATE INDEX IF NOT EXISTS flows_uid ON flows(uid);
CREATE TABLE IF NOT EXISTS ws_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id INTEGER NOT NULL,
    ts REAL NOT NULL,
    from_client INTEGER NOT NULL,
    is_text INTEGER NOT NULL,
    content BLOB
);
CREATE INDEX IF NOT EXISTS ws_flow ON ws_messages(flow_id);
CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#;

/// Request/response metadata stored as JSON; bodies are stored as BLOBs.
#[derive(serde::Serialize, serde::Deserialize)]
struct ReqMeta {
    scheme: String,
    host: String,
    port: u16,
    method: String,
    path: String,
    http_version: String,
    headers: Headers,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RespMeta {
    status: u16,
    reason: String,
    http_version: String,
    headers: Headers,
}

fn req_meta(r: &HttpRequest) -> String {
    serde_json::to_string(&ReqMeta {
        scheme: r.scheme.clone(),
        host: r.host.clone(),
        port: r.port,
        method: r.method.clone(),
        path: r.path.clone(),
        http_version: r.http_version.clone(),
        headers: r.headers.clone(),
    })
    .unwrap()
}

fn resp_meta(r: &HttpResponse) -> String {
    serde_json::to_string(&RespMeta {
        status: r.status,
        reason: r.reason.clone(),
        http_version: r.http_version.clone(),
        headers: r.headers.clone(),
    })
    .unwrap()
}

fn row_to_flow(row: &Row) -> rusqlite::Result<Flow> {
    let req: ReqMeta = serde_json::from_str(&row.get::<_, String>("req_json")?).unwrap_or(ReqMeta {
        scheme: "http".into(),
        host: String::new(),
        port: 80,
        method: "GET".into(),
        path: "/".into(),
        http_version: "HTTP/1.1".into(),
        headers: vec![],
    });
    let resp_json: Option<String> = row.get("resp_json")?;
    let response = resp_json.and_then(|j| serde_json::from_str::<RespMeta>(&j).ok()).map(|m| HttpResponse {
        status: m.status,
        reason: m.reason,
        http_version: m.http_version,
        headers: m.headers,
        body: row.get::<_, Option<Vec<u8>>>("resp_body").ok().flatten().unwrap_or_default(),
    });
    Ok(Flow {
        id: row.get("id")?,
        uid: row.get("uid")?,
        ts: row.get("ts")?,
        source: FlowSource::parse(&row.get::<_, String>("source")?),
        browser: row.get("browser")?,
        client: row.get("client")?,
        request: HttpRequest {
            scheme: req.scheme,
            host: req.host,
            port: req.port,
            method: req.method,
            path: req.path,
            http_version: req.http_version,
            headers: req.headers,
            body: row.get::<_, Option<Vec<u8>>>("req_body")?.unwrap_or_default(),
        },
        response,
        error: row.get("error")?,
        duration_ms: row.get("duration_ms")?,
        edited: row.get::<_, i64>("edited")? != 0,
        is_websocket: row.get::<_, i64>("is_websocket")? != 0,
        tags: serde_json::from_str(&row.get::<_, String>("tags")?).unwrap_or_default(),
        notes: row.get("notes")?,
        highlight: row.get("highlight")?,
    })
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        Ok(Store { conn: Mutex::new(conn), reports: Mutex::new(()) })
    }

    pub fn in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.execute_batch(SCHEMA)?;
        Ok(Store { conn: Mutex::new(conn), reports: Mutex::new(()) })
    }

    pub fn insert_flow(&self, f: &Flow) -> Result<FlowId> {
        let c = self.conn.lock();
        c.execute(
            "INSERT INTO flows (uid, ts, source, browser, client, req_json, req_body, resp_json, resp_body, error, duration_ms, edited, is_websocket, tags, notes, highlight)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                f.uid,
                f.ts,
                f.source.as_str(),
                f.browser,
                f.client,
                req_meta(&f.request),
                f.request.body,
                f.response.as_ref().map(resp_meta),
                f.response.as_ref().map(|r| r.body.clone()),
                f.error,
                f.duration_ms,
                f.edited as i64,
                f.is_websocket as i64,
                serde_json::to_string(&f.tags)?,
                f.notes,
                f.highlight,
            ],
        )?;
        Ok(c.last_insert_rowid())
    }

    pub fn set_response(&self, id: FlowId, resp: &HttpResponse, duration_ms: Option<f64>) -> Result<()> {
        self.conn.lock().execute(
            "UPDATE flows SET resp_json = ?1, resp_body = ?2, duration_ms = ?3 WHERE id = ?4",
            params![resp_meta(resp), resp.body, duration_ms, id],
        )?;
        Ok(())
    }

    pub fn set_error(&self, id: FlowId, error: &str) -> Result<()> {
        self.conn.lock().execute("UPDATE flows SET error = ?1 WHERE id = ?2", params![error, id])?;
        Ok(())
    }

    pub fn set_websocket(&self, id: FlowId) -> Result<()> {
        self.conn.lock().execute("UPDATE flows SET is_websocket = 1 WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn set_meta(&self, id: FlowId, tags: &[String], notes: &str, highlight: Option<&str>) -> Result<()> {
        self.conn.lock().execute(
            "UPDATE flows SET tags = ?1, notes = ?2, highlight = ?3 WHERE id = ?4",
            params![serde_json::to_string(tags)?, notes, highlight, id],
        )?;
        Ok(())
    }

    pub fn get_flow(&self, id: FlowId) -> Result<Option<Flow>> {
        let c = self.conn.lock();
        Ok(c.query_row("SELECT * FROM flows WHERE id = ?1", params![id], row_to_flow).optional()?)
    }

    /// Calls `f` for every stored flow (in id order) without holding them all in memory.
    pub fn for_each_flow(&self, mut f: impl FnMut(Flow)) -> Result<()> {
        let c = self.conn.lock();
        let mut stmt = c.prepare("SELECT * FROM flows ORDER BY id")?;
        let rows = stmt.query_map([], row_to_flow)?;
        for r in rows {
            f(r?);
        }
        Ok(())
    }

    pub fn list_extension_flows(&self, limit: usize, offset: usize, job_id: Option<&str>) -> Result<Vec<FlowSummary>> {
        let c = self.conn.lock();
        let limit = limit.clamp(1, 1000) as i64;
        let offset = offset as i64;
        let mut out = Vec::new();
        if let Some(job_id) = job_id {
            let client = format!("extension:{job_id}");
            let mut stmt = c.prepare(
                "SELECT * FROM flows WHERE source = 'extension' AND client = ?1 ORDER BY id DESC LIMIT ?2 OFFSET ?3",
            )?;
            for row in stmt.query_map(params![client, limit, offset], row_to_flow)? {
                out.push(row?.summary(false));
            }
        } else {
            let mut stmt = c.prepare(
                "SELECT * FROM flows WHERE source = 'extension' ORDER BY id DESC LIMIT ?1 OFFSET ?2",
            )?;
            for row in stmt.query_map(params![limit, offset], row_to_flow)? {
                out.push(row?.summary(false));
            }
        }
        Ok(out)
    }

    pub fn clear_extension_flows(&self) -> Result<()> {
        self.conn.lock().execute_batch(
            "DELETE FROM ws_messages WHERE flow_id IN (SELECT id FROM flows WHERE source = 'extension');
             DELETE FROM flows WHERE source = 'extension';",
        )?;
        Ok(())
    }

    pub fn delete_flows(&self, ids: &[FlowId]) -> Result<()> {
        let mut c = self.conn.lock();
        let tx = c.transaction()?;
        for id in ids {
            tx.execute("DELETE FROM flows WHERE id = ?1", params![id])?;
            tx.execute("DELETE FROM ws_messages WHERE flow_id = ?1", params![id])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn clear_flows(&self) -> Result<()> {
        self.conn.lock().execute_batch(
            "DELETE FROM ws_messages WHERE flow_id IN (SELECT id FROM flows WHERE source != 'extension');
             DELETE FROM flows WHERE source != 'extension';",
        )?;
        Ok(())
    }

    pub fn insert_ws(&self, m: &WsMessage) -> Result<i64> {
        let c = self.conn.lock();
        c.execute(
            "INSERT INTO ws_messages (flow_id, ts, from_client, is_text, content) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![m.flow_id, m.ts, m.from_client as i64, m.is_text as i64, m.content],
        )?;
        Ok(c.last_insert_rowid())
    }

    pub fn list_ws(&self, flow_id: Option<FlowId>, limit: usize) -> Result<Vec<WsMessage>> {
        let c = self.conn.lock();
        let map = |row: &Row| -> rusqlite::Result<WsMessage> {
            Ok(WsMessage {
                id: row.get(0)?,
                flow_id: row.get(1)?,
                ts: row.get(2)?,
                from_client: row.get::<_, i64>(3)? != 0,
                is_text: row.get::<_, i64>(4)? != 0,
                content: row.get::<_, Option<Vec<u8>>>(5)?.unwrap_or_default(),
            })
        };
        let mut out = Vec::new();
        if let Some(fid) = flow_id {
            let mut stmt = c.prepare(
                "SELECT id, flow_id, ts, from_client, is_text, content FROM ws_messages WHERE flow_id = ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            for r in stmt.query_map(params![fid, limit as i64], map)? {
                out.push(r?);
            }
        } else {
            let mut stmt = c.prepare(
                "SELECT id, flow_id, ts, from_client, is_text, content FROM ws_messages ORDER BY id DESC LIMIT ?1",
            )?;
            for r in stmt.query_map(params![limit as i64], map)? {
                out.push(r?);
            }
        }
        out.reverse();
        Ok(out)
    }

    pub fn list_findings(&self) -> Result<Vec<Finding>> {
        Ok(self.kv_get_json::<Vec<Finding>>("reports").unwrap_or_default())
    }

    pub fn save_findings(&self, findings: &[Finding]) -> Result<()> {
        self.kv_set_json("reports", &findings)
    }

    pub fn insert_finding(&self, f: &Finding) -> Result<i64> {
        let _write = self.reports.lock();
        let mut list = self.list_findings()?;
        let next_id = list.iter().map(|x| x.id).max().unwrap_or(0) + 1;
        let mut item = f.clone();
        item.id = next_id;
        list.push(item);
        self.save_findings(&list)?;
        Ok(next_id)
    }

    pub fn update_finding(&self, f: &Finding) -> Result<bool> {
        let _write = self.reports.lock();
        let mut list = self.list_findings()?;
        if let Some(slot) = list.iter_mut().find(|x| x.id == f.id) {
            *slot = f.clone();
            self.save_findings(&list)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn delete_finding(&self, id: i64) -> Result<()> {
        let _write = self.reports.lock();
        let mut list = self.list_findings()?;
        list.retain(|x| x.id != id);
        self.save_findings(&list)
    }

    pub fn clear_findings(&self) -> Result<()> {
        let _write = self.reports.lock();
        self.save_findings(&[])
    }

    pub fn kv_get(&self, key: &str) -> Result<Option<String>> {
        let c = self.conn.lock();
        Ok(c.query_row("SELECT value FROM kv WHERE key = ?1", params![key], |r| r.get(0)).optional()?)
    }

    pub fn kv_set(&self, key: &str, value: &str) -> Result<()> {
        self.conn.lock().execute(
            "INSERT INTO kv (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn kv_get_json<T: serde::de::DeserializeOwned>(&self, key: &str) -> Option<T> {
        self.kv_get(key).ok().flatten().and_then(|s| serde_json::from_str(&s).ok())
    }

    pub fn kv_set_json<T: serde::Serialize>(&self, key: &str, value: &T) -> Result<()> {
        self.kv_set(key, &serde_json::to_string(value)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let s = Store::in_memory().unwrap();
        let mut f = Flow {
            uid: "x".into(),
            ts: 1.0,
            request: HttpRequest {
                scheme: "https".into(),
                host: "example.com".into(),
                port: 443,
                method: "POST".into(),
                path: "/a?b=1".into(),
                http_version: "HTTP/1.1".into(),
                headers: vec![("Host".into(), "example.com".into())],
                body: b"hello".to_vec(),
            },
            ..Default::default()
        };
        f.id = s.insert_flow(&f).unwrap();
        let resp = HttpResponse { status: 200, reason: "OK".into(), http_version: "HTTP/1.1".into(), headers: vec![], body: b"world".to_vec() };
        s.set_response(f.id, &resp, Some(12.0)).unwrap();
        let g = s.get_flow(f.id).unwrap().unwrap();
        assert_eq!(g.request.body, b"hello");
        assert_eq!(g.response.unwrap().body, b"world");
    }
}
