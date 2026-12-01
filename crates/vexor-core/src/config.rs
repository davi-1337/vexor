//! Paths, `$HOME/.vexor` multi-project persistence, settings, scope and match & replace rules.

use std::path::{Path, PathBuf};

use regex::Regex;
use serde::{Deserialize, Serialize};

/// Cross-platform on-disk layout under `$HOME/.vexor` (`%USERPROFILE%\.vexor` on Windows):
///
/// ```text
/// ~/.vexor/
///   state.json               active & recent projects across restarts
///   mitmproxy/               mitmproxy confdir (CA certificate lives here)
///   vexor_addon.py           bridge addon (rewritten on every start)
///   api.json                 address + token of the running engine (for CLI / AI)
///   projects/<name>/
///     vexor.db               SQLite: flows, bodies, WS messages, findings, repeater, intruder, settings
///     browsers/<profile>/    isolated browser profiles (user-data-dirs)
/// ```
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Paths {
    pub home: PathBuf,
    pub project: String,
    pub project_dir: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct GlobalState {
    pub active_project: String,
    #[serde(default)]
    pub recent_projects: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProjectInfo {
    pub name: String,
    pub dir: String,
    pub db_path: String,
    pub size_bytes: u64,
    pub active: bool,
    pub updated_ts: Option<u64>,
}

/// Resolves `$HOME/.vexor` consistently across macOS, Linux, and Windows.
pub fn default_vexor_home() -> PathBuf {
    if let Some(h) = std::env::var_os("VEXOR_HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(h);
    }
    if let Some(h) = dirs::home_dir() {
        return h.join(".vexor");
    }
    if let Some(h) = std::env::var_os("HOME").filter(|s| !s.is_empty()) {
        return PathBuf::from(h).join(".vexor");
    }
    if let Some(h) = std::env::var_os("USERPROFILE").filter(|s| !s.is_empty()) {
        return PathBuf::from(h).join(".vexor");
    }
    PathBuf::from(".vexor")
}

/// Validates and normalizes a project name so it is safe as a folder name on Windows, macOS, and Linux.
pub fn sanitize_project_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("project name cannot be empty".into());
    }
    if trimmed == "." || trimmed == ".." {
        return Err("invalid project name".into());
    }
    let clean: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else if c.is_whitespace() {
                '-'
            } else {
                '_'
            }
        })
        .collect();
    let clean = clean.trim_matches('.').to_string();
    if clean.is_empty() {
        return Err("project name must contain alphanumeric characters".into());
    }
    Ok(clean)
}

impl Paths {
    pub fn new(home: Option<PathBuf>, project: &str) -> Self {
        let home = home.unwrap_or_else(default_vexor_home);
        let is_explicit_path = Path::new(project).is_absolute()
            || project.contains('/')
            || project.contains('\\');
        let (name, project_dir) = if is_explicit_path {
            let pb = PathBuf::from(project);
            let n = pb
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "default".into());
            (n, pb)
        } else {
            let safe = sanitize_project_name(project).unwrap_or_else(|_| "default".into());
            let dir = home.join("projects").join(&safe);
            (safe, dir)
        };
        Paths { home, project: name, project_dir }
    }

    /// Resolves the project to open: uses `explicit_project` if given, otherwise
    /// reads `$HOME/.vexor/state.json` (`active_project`), falling back to `"default"`.
    pub fn resolve(home: Option<PathBuf>, explicit_project: Option<&str>) -> Self {
        let home_dir = home.unwrap_or_else(default_vexor_home);
        if let Some(p) = explicit_project.filter(|s| !s.trim().is_empty()) {
            let paths = Self::new(Some(home_dir), p);
            let _ = paths.save_active_project();
            return paths;
        }
        let state_path = home_dir.join("state.json");
        let saved = std::fs::read_to_string(&state_path)
            .ok()
            .and_then(|s| serde_json::from_str::<GlobalState>(&s).ok())
            .map(|st| st.active_project)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "default".into());
        let paths = Self::new(Some(home_dir), &saved);
        let _ = paths.save_active_project();
        paths
    }

    pub fn projects_root(&self) -> PathBuf {
        self.home.join("projects")
    }
    pub fn state_file(&self) -> PathBuf {
        self.home.join("state.json")
    }
    pub fn db(&self) -> PathBuf {
        self.project_dir.join("vexor.db")
    }
    pub fn browsers_dir(&self) -> PathBuf {
        self.project_dir.join("browsers")
    }
    pub fn mitm_confdir(&self) -> PathBuf {
        self.home.join("mitmproxy")
    }
    pub fn addon(&self) -> PathBuf {
        self.home.join("vexor_addon.py")
    }
    pub fn api_file(&self) -> PathBuf {
        self.home.join("api.json")
    }
    pub fn ca_cert(&self) -> PathBuf {
        self.mitm_confdir().join("mitmproxy-ca-cert.pem")
    }

    pub fn ensure(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(self.projects_root())?;
        std::fs::create_dir_all(&self.project_dir)?;
        std::fs::create_dir_all(self.browsers_dir())?;
        std::fs::create_dir_all(self.mitm_confdir())?;
        Ok(())
    }

    pub fn save_active_project(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.home)?;
        let mut st: GlobalState = std::fs::read_to_string(self.state_file())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        st.active_project = self.project.clone();
        st.recent_projects.retain(|p| p != &self.project);
        st.recent_projects.insert(0, self.project.clone());
        st.recent_projects.truncate(20);
        if let Ok(json) = serde_json::to_string_pretty(&st) {
            std::fs::write(self.state_file(), json)?;
        }
        Ok(())
    }

    pub fn list_projects(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.projects_root())
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| e.path().is_dir())
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect()
            })
            .unwrap_or_default();
        if !v.contains(&self.project) {
            v.push(self.project.clone());
        }
        v.sort();
        v
    }

    pub fn list_project_infos(&self) -> Vec<ProjectInfo> {
        let names = self.list_projects();
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            let dir = self.projects_root().join(&name);
            let db = dir.join("vexor.db");
            let meta = std::fs::metadata(&db).ok();
            let size_bytes = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let updated_ts = meta
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            out.push(ProjectInfo {
                active: name == self.project,
                name,
                dir: dir.display().to_string(),
                db_path: db.display().to_string(),
                size_bytes,
                updated_ts,
            });
        }
        out
    }

    pub fn delete_project_dir(&self, name: &str) -> anyhow::Result<()> {
        let safe = sanitize_project_name(name).map_err(|e| anyhow::anyhow!(e))?;
        if safe == self.project {
            anyhow::bail!("cannot delete the currently active project '{safe}'");
        }
        let target = self.projects_root().join(&safe);
        if target.exists() {
            std::fs::remove_dir_all(&target)?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq)]
pub struct Scope {
    /// Patterns: `example.com`, `*.example.com`, `api.example.com:8443/v1`, or
    /// `re:<regex>` matched against the full URL. Empty = everything in scope.
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.to_ascii_lowercase();
    let t = text.to_ascii_lowercase();
    let parts: Vec<&str> = p.split('*').collect();
    if parts.len() == 1 {
        return p == t;
    }
    let mut pos = 0;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if i == 0 {
            if !t.starts_with(part) {
                return false;
            }
            pos = part.len();
        } else if let Some(found) = t[pos..].find(part) {
            pos += found + part.len();
        } else {
            return false;
        }
    }
    parts.last().map(|l| l.is_empty() || t.ends_with(l)).unwrap_or(true)
}

pub fn scope_pattern_matches(pattern: &str, host: &str, port: u16, path: &str, url: &str) -> bool {
    let pattern = pattern.trim();
    if pattern.is_empty() {
        return false;
    }
    if let Some(re) = pattern.strip_prefix("re:") {
        return Regex::new(&format!("(?i){re}")).map(|r| r.is_match(url)).unwrap_or(false);
    }
    let pattern = pattern.trim_start_matches("https://").trim_start_matches("http://");
    let (hostport, ppath) = match pattern.find('/') {
        Some(i) => (&pattern[..i], Some(&pattern[i..])),
        None => (pattern, None),
    };
    let (phost, pport) = match hostport.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => (h, p.parse::<u16>().ok()),
        _ => (hostport, None),
    };
    let host_ok = glob_match(phost, host) || (phost.starts_with("*.") && host.eq_ignore_ascii_case(&phost[2..]));
    host_ok && pport.map(|p| p == port).unwrap_or(true) && ppath.map(|pp| path.starts_with(pp)).unwrap_or(true)
}

impl Scope {
    pub fn is_empty(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }

    pub fn contains(&self, host: &str, port: u16, path: &str, url: &str) -> bool {
        let included = self.include.is_empty() || self.include.iter().any(|p| scope_pattern_matches(p, host, port, path, url));
        included && !self.exclude.iter().any(|p| scope_pattern_matches(p, host, port, path, url))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct MatchReplaceRule {
    pub enabled: bool,
    /// req_header | req_body | req_first_line | resp_header | resp_body
    pub target: String,
    pub pattern: String,
    pub replace: String,
    pub regex: bool,
    #[serde(default)]
    pub comment: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub proxy_host: String,
    pub proxy_port: u16,
    /// e.g. `http://127.0.0.1:8081` — chain to another proxy (Burp, corporate...)
    pub upstream_proxy: Option<String>,
    /// Hosts (regex) to pass through without TLS interception.
    pub ignore_hosts: Vec<String>,
    pub intercept_requests: bool,
    pub intercept_responses: bool,
    /// VQL filter: only intercept matching requests (empty = all).
    pub intercept_filter: String,
    pub intercept_only_in_scope: bool,
    pub scope: Scope,
    pub match_replace: Vec<MatchReplaceRule>,
    #[serde(default)]
    pub pattern_rules: Vec<crate::patterns::PatternRule>,
    /// Hide out-of-scope traffic from history (still recorded).
    pub history_only_in_scope: bool,
    /// Don't record flows matching this VQL filter at all (noise: telemetry, fonts...).
    pub drop_filter: String,
    pub browser_executable: Option<String>,
    pub browser_width: u32,
    pub browser_height: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            proxy_host: "127.0.0.1".into(),
            proxy_port: 8080,
            upstream_proxy: None,
            ignore_hosts: vec![],
            intercept_requests: false,
            intercept_responses: false,
            intercept_filter: String::new(),
            intercept_only_in_scope: false,
            scope: Scope::default(),
            match_replace: vec![],
            pattern_rules: crate::patterns::builtin_presets(),
            history_only_in_scope: false,
            drop_filter: String::new(),
            browser_executable: None,
            browser_width: 1280,
            browser_height: 800,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scope_patterns() {
        assert!(scope_pattern_matches("*.example.com", "api.example.com", 443, "/", ""));
        assert!(scope_pattern_matches("*.example.com", "example.com", 443, "/", ""));
        assert!(!scope_pattern_matches("*.example.com", "example.org", 443, "/", ""));
        assert!(scope_pattern_matches("example.com:8443/v1", "example.com", 8443, "/v1/users", ""));
        assert!(!scope_pattern_matches("example.com:8443/v1", "example.com", 443, "/v1/users", ""));
        assert!(scope_pattern_matches("re:^https://x\\.com/api", "x.com", 443, "/api", "https://x.com/api/a"));
        let s = Scope { include: vec!["*.t.com".into()], exclude: vec!["cdn.t.com".into()] };
        assert!(s.contains("a.t.com", 443, "/", ""));
        assert!(!s.contains("cdn.t.com", 443, "/", ""));
    }

    #[test]
    fn active_project_state_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let p1 = Paths::resolve(Some(tmp.path().to_path_buf()), Some("bugbounty-alpha"));
        p1.ensure().unwrap();
        assert_eq!(p1.project, "bugbounty-alpha");
        assert!(p1.db().starts_with(tmp.path().join("projects").join("bugbounty-alpha")));

        // Reopening with None restores "bugbounty-alpha" from state.json
        let p2 = Paths::resolve(Some(tmp.path().to_path_buf()), None);
        assert_eq!(p2.project, "bugbounty-alpha");
    }
}
