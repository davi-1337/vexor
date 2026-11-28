//! Text diffing helper shared by the Comparer UI, API, CLI and MCP tools.

use serde::{Deserialize, Serialize};
use similar::{ChangeTag, TextDiff};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DiffKind {
    Equal,
    Insert,
    Delete,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiffLine {
    pub kind: DiffKind,
    pub text: String,
    pub left_line: Option<usize>,
    pub right_line: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DiffSummary {
    pub added: usize,
    pub removed: usize,
    pub unchanged: usize,
    pub lines: Vec<DiffLine>,
}

pub fn diff_lines(left: &str, right: &str) -> DiffSummary {
    let diff = TextDiff::from_lines(left, right);
    let mut lines = Vec::new();
    let mut added = 0;
    let mut removed = 0;
    let mut unchanged = 0;

    for change in diff.iter_all_changes() {
        let kind = match change.tag() {
            ChangeTag::Equal => {
                unchanged += 1;
                DiffKind::Equal
            }
            ChangeTag::Insert => {
                added += 1;
                DiffKind::Insert
            }
            ChangeTag::Delete => {
                removed += 1;
                DiffKind::Delete
            }
        };
        lines.push(DiffLine {
            kind,
            text: change.value().trim_end_matches('\n').to_string(),
            left_line: change.old_index().map(|i| i + 1),
            right_line: change.new_index().map(|i| i + 1),
        });
    }

    DiffSummary { added, removed, unchanged, lines }
}
