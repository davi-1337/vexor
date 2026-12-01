//! Intruder: parameterized batch HTTP request runner with Sniper,
//! BatteringRam, Pitchfork and ClusterBomb payload expansion.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use crate::http_raw::{send, SendOptions, Target};
use crate::model::{now, FlowId};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AttackType {
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}

impl Default for AttackType {
    fn default() -> Self {
        AttackType::Sniper
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntruderConfig {
    pub name: String,
    pub target: Target,
    /// Raw HTTP request containing `§default§` markers.
    pub template: String,
    pub attack_type: AttackType,
    pub payload_sets: Vec<Vec<String>>,
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    #[serde(default)]
    pub delay_ms: u64,
    #[serde(default)]
    pub grep: Option<String>,
    #[serde(default)]
    pub grep_regex: bool,
    #[serde(default)]
    pub grep_extract: Option<String>,
    #[serde(default)]
    pub options: SendOptions,
    #[serde(default = "default_true")]
    pub record_flows: bool,
}

fn default_concurrency() -> usize {
    8
}
fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct IntruderResult {
    pub index: usize,
    pub payloads: Vec<String>,
    pub status: Option<u16>,
    pub length: Option<usize>,
    pub words: Option<usize>,
    pub lines: Option<usize>,
    pub elapsed_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub grep_match: bool,
    #[serde(default)]
    pub grep_extracted: Option<String>,
    pub error: Option<String>,
    pub flow_id: Option<FlowId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobStatus {
    pub id: String,
    pub name: String,
    pub attack_type: AttackType,
    pub running: bool,
    pub cancelled: bool,
    pub done: usize,
    pub total: usize,
    pub started_at: f64,
    pub finished_at: Option<f64>,
    pub error: Option<String>,
}

pub struct IntruderJob {
    pub status: JobStatus,
    pub results: Vec<IntruderResult>,
    pub cancel: Arc<AtomicBool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SavedIntruderJob {
    pub status: JobStatus,
    pub results: Vec<IntruderResult>,
}

/// Splits a template on `§...§` markers into alternating literal segments and default values.
pub fn parse_template(template: &str) -> Result<(Vec<String>, Vec<String>)> {
    let mut literals = Vec::new();
    let mut defaults = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find('§') {
        literals.push(rest[..start].to_string());
        let after = &rest[start + '§'.len_utf8()..];
        let Some(end) = after.find('§') else {
            bail!("unclosed § payload marker in template");
        };
        defaults.push(after[..end].to_string());
        rest = &after[end + '§'.len_utf8()..];
    }
    literals.push(rest.to_string());
    Ok((literals, defaults))
}

/// Generates `(rendered_request, payloads_used)` tuples for the configured attack type.
pub fn expand_requests(cfg: &IntruderConfig) -> Result<Vec<(String, Vec<String>)>> {
    let (literals, defaults) = parse_template(&cfg.template)?;
    let positions = defaults.len();
    if positions == 0 {
        bail!("template has no §...§ payload positions");
    }
    let sets: Vec<Vec<String>> = cfg
        .payload_sets
        .iter()
        .map(|s| s.iter().filter(|x| !x.is_empty()).cloned().collect())
        .collect();

    let render = |vals: &[String]| -> String {
        let mut s = String::new();
        for (i, lit) in literals.iter().enumerate() {
            s.push_str(lit);
            if i < vals.len() {
                s.push_str(&vals[i]);
            }
        }
        s
    };

    let mut out = Vec::new();
    match cfg.attack_type {
        AttackType::Sniper => {
            let list = sets.first().filter(|v| !v.is_empty()).ok_or_else(|| anyhow::anyhow!("payload set 1 is empty"))?;
            for pos in 0..positions {
                for p in list {
                    let mut vals = defaults.clone();
                    vals[pos] = p.clone();
                    out.push((render(&vals), vec![p.clone()]));
                }
            }
        }
        AttackType::BatteringRam => {
            let list = sets.first().filter(|v| !v.is_empty()).ok_or_else(|| anyhow::anyhow!("payload set 1 is empty"))?;
            for p in list {
                let vals = vec![p.clone(); positions];
                out.push((render(&vals), vec![p.clone()]));
            }
        }
        AttackType::Pitchfork => {
            if sets.len() < positions {
                bail!("Pitchfork requires {} payload sets (got {})", positions, sets.len());
            }
            let min_len = sets[..positions].iter().map(|s| s.len()).min().unwrap_or(0);
            if min_len == 0 {
                bail!("payload sets cannot be empty");
            }
            for i in 0..min_len {
                let vals: Vec<String> = (0..positions).map(|p| sets[p][i].clone()).collect();
                out.push((render(&vals), vals));
            }
        }
        AttackType::ClusterBomb => {
            if sets.len() < positions {
                bail!("ClusterBomb requires {} payload sets (got {})", positions, sets.len());
            }
            if sets[..positions].iter().any(|s| s.is_empty()) {
                bail!("payload sets cannot be empty");
            }
            let mut combos: Vec<Vec<String>> = vec![Vec::new()];
            for set in &sets[..positions] {
                let mut next = Vec::new();
                for prefix in &combos {
                    for item in set {
                        let mut c = prefix.clone();
                        c.push(item.clone());
                        next.push(c);
                        if next.len() > 25_000 {
                            bail!("ClusterBomb expansion exceeds 25,000 requests safety cap");
                        }
                    }
                }
                combos = next;
            }
            for vals in combos {
                out.push((render(&vals), vals));
            }
        }
    }
    Ok(out)
}

pub async fn execute_one(
    target: &Target,
    raw: &str,
    opts: &SendOptions,
    grep: Option<&str>,
    grep_regex: bool,
    grep_extract: Option<&str>,
    delay_ms: u64,
    cancel: &AtomicBool,
) -> (IntruderResult, Option<crate::http_raw::RawExchange>) {
    if cancel.load(Ordering::Relaxed) {
        return (
            IntruderResult {
                index: 0,
                payloads: vec![],
                status: None,
                length: None,
                words: None,
                lines: None,
                elapsed_ms: None,
                ttfb_ms: None,
                grep_match: false,
                grep_extracted: None,
                error: Some("cancelled".into()),
                flow_id: None,
            },
            None,
        );
    }
    if delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
    }
    match send(target, raw.as_bytes(), opts).await {
        Ok(ex) => {
            let decoded = ex.response.decoded_body();
            let text = String::from_utf8_lossy(&decoded);
            let grep_match = grep
                .filter(|g| !g.is_empty())
                .map(|g| {
                    if grep_regex {
                        regex::Regex::new(g).map(|r| r.is_match(&text)).unwrap_or(false)
                    } else {
                        text.contains(g)
                    }
                })
                .unwrap_or(false);
            let grep_extracted = grep_extract.filter(|e| !e.is_empty()).and_then(|pat| {
                regex::Regex::new(pat).ok().and_then(|r| {
                    r.captures(&text).map(|cap| {
                        cap.get(1)
                            .or_else(|| cap.get(0))
                            .map(|m| m.as_str().chars().take(120).collect())
                            .unwrap_or_default()
                    })
                })
            });
            let res = IntruderResult {
                index: 0,
                payloads: vec![],
                status: Some(ex.response.status),
                length: Some(ex.response.body.len()),
                words: Some(text.split_whitespace().count()),
                lines: Some(text.lines().count()),
                elapsed_ms: Some(ex.elapsed_ms),
                ttfb_ms: Some(ex.ttfb_ms),
                grep_match,
                grep_extracted,
                error: None,
                flow_id: None,
            };
            (res, Some(ex))
        }
        Err(e) => (
            IntruderResult {
                index: 0,
                payloads: vec![],
                status: None,
                length: None,
                words: None,
                lines: None,
                elapsed_ms: None,
                ttfb_ms: None,
                grep_match: false,
                grep_extracted: None,
                error: Some(e.to_string()),
                flow_id: None,
            },
            None,
        ),
    }
}

pub fn initial_job_status(id: String, cfg: &IntruderConfig, total: usize) -> JobStatus {
    JobStatus {
        id,
        name: if cfg.name.trim().is_empty() {
            format!("Intruder {}", cfg.target)
        } else {
            cfg.name.clone()
        },
        attack_type: cfg.attack_type,
        running: true,
        cancelled: false,
        done: 0,
        total,
        started_at: now(),
        finished_at: None,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_all_attack_types() {
        let base = |attack_type, payload_sets| IntruderConfig {
            name: "test".into(),
            target: Target::new("example.com", 443, true),
            template: "GET /items?a=§1§&b=§2§ HTTP/1.1\r\nHost: example.com\r\n\r\n".into(),
            attack_type,
            payload_sets,
            concurrency: 2,
            delay_ms: 0,
            grep: None,
            grep_regex: false,
            grep_extract: None,
            options: SendOptions::default(),
            record_flows: false,
        };

        let sniper = expand_requests(&base(AttackType::Sniper, vec![vec!["x".into(), "y".into()]])).unwrap();
        assert_eq!(sniper.len(), 4);
        assert!(sniper[0].0.contains("a=x&b=2"));
        assert!(sniper[2].0.contains("a=1&b=x"));

        let ram = expand_requests(&base(AttackType::BatteringRam, vec![vec!["x".into(), "y".into()]])).unwrap();
        assert_eq!(ram.len(), 2);
        assert!(ram[0].0.contains("a=x&b=x"));

        let pitch = expand_requests(&base(
            AttackType::Pitchfork,
            vec![vec!["a1".into(), "a2".into()], vec!["b1".into(), "b2".into()]],
        ))
        .unwrap();
        assert_eq!(pitch.len(), 2);
        assert!(pitch[1].0.contains("a=a2&b=b2"));

        let bomb = expand_requests(&base(
            AttackType::ClusterBomb,
            vec![vec!["1".into(), "2".into()], vec!["a".into(), "b".into()]],
        ))
        .unwrap();
        assert_eq!(bomb.len(), 4);
    }
}
