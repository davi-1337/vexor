//! Paths, project settings, scope and match & replace rules.

use std::path::{Path, PathBuf};

use regex::Regex;
use serde::{Deserialize, Serialize};

/// On-disk layout:
///
/// ```text
/// ~/.vexor/
///   mitmproxy/               mitmproxy confdir (CA certificate lives here)
///   vexor_addon.py           bridge addon (rewritten on every start)
///   api.json                 address + token of the running engine (for CLI / AI)
///   projects/<name>/
///     vexor.db               flows, findings, settings
///     browsers/<profile>/    default browser profiles (user data dirs)
/// ```
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Paths {
    pub home: PathBuf,
    pub project: String,
    pub project_dir: PathBuf,
}

impl Paths {
    pub fn new(home: Option<PathBuf>, project: &str) -> Self {
        let home = home
            .or_else(|| std::env::var_os("VEXOR_HOME").map(PathBuf::from))
            .unwrap_or_else(|| dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")).join(".vexor"));
        let project_dir = if Path::new(project).is_absolute() || project.contains(std::path::MAIN_SEPARATOR) {
            PathBuf::from(project)
        } else {
            home.join("projects").join(project)
        };
        let name = project_dir.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| project.into());
        Paths { home, project: name, project_dir }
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
        std::fs::create_dir_all(&self.project_dir)?;
        std::fs::create_dir_all(self.browsers_dir())?;
        std::fs::create_dir_all(self.mitm_confdir())?;
        Ok(())
    }

    pub fn list_projects(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.home.join("projects"))
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| e.path().is_dir())
                    .map(|e| e.file_name().to_string_lossy().to_string())
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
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
    // simple '*' glob, case-insensitive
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
    /// Hide out-of-scope traffic from history (still recorded).
    pub history_only_in_scope: bool,
    /// Don't record flows matching this VQL filter at all (noise: telemetry, fonts...).
    pub drop_filter: String,
    pub scanner_enabled: bool,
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
            history_only_in_scope: false,
            drop_filter: String::new(),
            scanner_enabled: true,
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
}
