use anyhow::{Context, Result};
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

const ENTRY: &str = include_str!("vexor.desktop");
const ICON: &[u8] = include_bytes!("../../assets/vexor.svg");

fn exec_value(gui: &Path) -> String {
    if let Some(path) = gui.to_str() {
        if !path.contains(['%', '=']) && !path.chars().any(char::is_control) {
            // Double-quote the single Exec argument. Desktop string escaping
            // is decoded first, then the Exec argument quoting is decoded.
            let mut arg = String::from("\"");
            for c in path.chars() {
                match c {
                    '\\' => arg.push_str(r"\\\\"),
                    '"' | '$' | '`' => {
                        arg.push_str(r"\\");
                        arg.push(c);
                    }
                    _ => arg.push(c),
                }
            }
            arg.push('"');
            return arg;
        }
    }

    // Some Unix paths cannot name an executable in a desktop entry: it
    // must be UTF-8, '=' is forbidden, and '%' introduces field codes.
    // Pass only octal digits to a fixed POSIX shell expression. The suffix
    // preserves trailing newlines through command substitution; %% is the
    // desktop-entry spelling of a literal percent.
    let mut arg = String::from(r#"/bin/sh -c "p=\\$(printf '"#);
    for b in gui.as_os_str().as_bytes() {
        write!(arg, r"\\\\{b:03o}").unwrap();
    }
    arg.push_str(r#"_'); exec \\"\\${p%%_}\\"""#);
    arg
}

fn replace(path: &Path, content: &[u8]) -> Result<()> {
    let dir = path.parent().context("missing launcher file directory")?;
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(content)?;
    file.persist(path)
        .with_context(|| format!("installing {}", path.display()))?;
    Ok(())
}

pub(super) fn install(gui: &Path) -> Result<PathBuf> {
    let data = env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|home| home.join(".local/share"))
        })
        .context("set an absolute XDG_DATA_HOME or HOME to install the Vexor launcher")?;
    replace(&data.join("icons/hicolor/scalable/apps/vexor.svg"), ICON)?;
    let path = data.join("applications/vexor.desktop");
    let entry = ENTRY.replace("/usr/bin/vexor-gui", &exec_value(gui));
    replace(&path, entry.as_bytes())?;
    Ok(path)
}
