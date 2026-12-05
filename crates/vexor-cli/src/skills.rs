//! Install the version-matched Vexor Agent Skill bundled with the CLI.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

const SKILL_NAME: &str = "vexor";

const SKILL_FILES: &[(&str, &str)] = &[
    ("SKILL.md", include_str!("../assets/skills/vexor/SKILL.md")),
    (
        "references/browser-profiles.md",
        include_str!("../assets/skills/vexor/references/browser-profiles.md"),
    ),
    (
        "references/cli-and-api.md",
        include_str!("../assets/skills/vexor/references/cli-and-api.md"),
    ),
    (
        "references/extensions.md",
        include_str!("../assets/skills/vexor/references/extensions.md"),
    ),
    (
        "references/http2.md",
        include_str!("../assets/skills/vexor/references/http2.md"),
    ),
    (
        "references/mcp-tools.md",
        include_str!("../assets/skills/vexor/references/mcp-tools.md"),
    ),
    (
        "references/release-and-installation.md",
        include_str!("../assets/skills/vexor/references/release-and-installation.md"),
    ),
    (
        "references/skills-installation.md",
        include_str!("../assets/skills/vexor/references/skills-installation.md"),
    ),
    (
        "references/smuggling.md",
        include_str!("../assets/skills/vexor/references/smuggling.md"),
    ),
    (
        "references/troubleshooting.md",
        include_str!("../assets/skills/vexor/references/troubleshooting.md"),
    ),
    (
        "references/vql.md",
        include_str!("../assets/skills/vexor/references/vql.md"),
    ),
    (
        "references/workflows.md",
        include_str!("../assets/skills/vexor/references/workflows.md"),
    ),
];

#[derive(Debug, Clone, clap::Args)]
pub struct InstallOptions {
    /// Skills root. The `vexor` directory is created inside it.
    #[arg(long, value_name = "SKILLS_DIR")]
    pub target: Option<PathBuf>,
    /// Install under `~/.agents/skills` instead of the current project.
    #[arg(long, conflicts_with = "target")]
    pub global: bool,
    /// Replace an existing `vexor` skill directory.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug)]
pub struct InstallReport {
    pub target: PathBuf,
    pub files: usize,
}

pub fn install(options: InstallOptions) -> Result<InstallReport> {
    let skills_root = if let Some(target) = options.target {
        target
    } else if options.global {
        dirs::home_dir()
            .context("could not resolve the current user's home directory")?
            .join(".agents/skills")
    } else {
        std::env::current_dir()
            .context("could not resolve the current directory")?
            .join(".agents/skills")
    };

    install_at(&skills_root, options.force)
}

fn install_at(skills_root: &Path, force: bool) -> Result<InstallReport> {
    let target = skills_root.join(SKILL_NAME);
    if target.exists() && !force {
        bail!(
            "Vexor skill already exists at {}; run with --force to update it",
            target.display()
        );
    }

    fs::create_dir_all(skills_root)
        .with_context(|| format!("create skills directory {}", skills_root.display()))?;

    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temporary = skills_root.join(format!(".vexor-skill-{}-{suffix}", std::process::id()));
    if temporary.exists() {
        fs::remove_dir_all(&temporary)
            .with_context(|| format!("clear temporary skill directory {}", temporary.display()))?;
    }

    let write_result = (|| -> Result<()> {
        for (relative, content) in SKILL_FILES {
            let mut destination = temporary.clone();
            for component in relative.split('/') {
                destination.push(component);
            }
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent)
                    .with_context(|| format!("create {}", parent.display()))?;
            }
            fs::write(&destination, content)
                .with_context(|| format!("write {}", destination.display()))?;
        }
        Ok(())
    })();

    if let Err(error) = write_result {
        let _ = fs::remove_dir_all(&temporary);
        return Err(error);
    }

    if target.exists() {
        fs::remove_dir_all(&target)
            .with_context(|| format!("replace existing skill {}", target.display()))?;
    }
    fs::rename(&temporary, &target).with_context(|| {
        format!(
            "move installed skill {} to {}",
            temporary.display(),
            target.display()
        )
    })?;

    Ok(InstallReport {
        target,
        files: SKILL_FILES.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_every_bundled_file() {
        let root = tempfile::tempdir().unwrap();
        let report = install_at(root.path(), false).unwrap();

        assert_eq!(report.files, SKILL_FILES.len());
        assert!(report.target.join("SKILL.md").is_file());
        assert!(report
            .target
            .join("references/browser-profiles.md")
            .is_file());
        assert!(report
            .target
            .join("references/extensions.md")
            .is_file());
        assert!(report
            .target
            .join("references/skills-installation.md")
            .is_file());
        for (relative, _) in SKILL_FILES {
            let path = relative
                .split('/')
                .fold(report.target.clone(), |path, part| path.join(part));
            assert!(path.is_file(), "missing installed file {}", path.display());
        }
    }

    #[test]
    fn refuses_existing_skill_without_force_and_replaces_with_force() {
        let root = tempfile::tempdir().unwrap();
        let first = install_at(root.path(), false).unwrap();
        let marker = first.target.join("SKILL.md");
        fs::write(&marker, "custom edit").unwrap();

        let error = install_at(root.path(), false).unwrap_err();
        assert!(error.to_string().contains("--force"));
        assert_eq!(fs::read_to_string(&marker).unwrap(), "custom edit");

        let replaced = install_at(root.path(), true).unwrap();
        assert_eq!(replaced.files, SKILL_FILES.len());
        assert!(fs::read_to_string(replaced.target.join("SKILL.md"))
            .unwrap()
            .contains("# Vexor Operator Skill"));
    }
}
