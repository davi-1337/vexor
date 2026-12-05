use anyhow::{bail, ensure, Context, Result};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

const CARGO_MARKER: &str = "Contents/Resources/cargo-install";

pub(super) fn install(gui: &Path) -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    let home = Path::new(&home);
    ensure!(home.is_absolute(), "HOME must be an absolute path");
    let applications = home.join("Applications");
    fs::create_dir_all(&applications)?;
    let dest = applications.join("Vexor.app");

    // Stage on the same filesystem so failed updates leave the old bundle usable.
    let staging = tempfile::tempdir_in(&applications)?;
    let app = staging.path().join("Vexor.app");
    let contents = app.join("Contents");
    fs::create_dir_all(contents.join("MacOS"))?;
    fs::create_dir(contents.join("Resources"))?;
    fs::write(
        contents.join("Info.plist"),
        include_str!("Info.plist.in").replace(
            "@NUMERIC_VERSION@",
            concat!(
                env!("CARGO_PKG_VERSION_MAJOR"),
                ".",
                env!("CARGO_PKG_VERSION_MINOR"),
                ".",
                env!("CARGO_PKG_VERSION_PATCH")
            ),
        ),
    )?;
    fs::write(
        contents.join("Resources/vexor.icns"),
        include_bytes!("../../assets/vexor.icns"),
    )?;
    fs::write(app.join(CARGO_MARKER), b"")?;
    // Link by path, not inode: Cargo can replace either binary independently.
    symlink(gui, contents.join("MacOS/vexor-gui"))?;
    symlink(gui.with_file_name("vexor"), contents.join("MacOS/vexor"))?;

    match dest.symlink_metadata() {
        Ok(meta) if meta.is_dir() && dest.join(CARGO_MARKER).is_file() => {
            exchange(&app, &dest).context("updating Vexor.app")?;
        }
        Ok(_) => bail!(
            "{} already exists and is not a Cargo-installed Vexor.app; move it aside first",
            dest.display()
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::rename(&app, &dest)?,
        Err(e) => return Err(e.into()),
    }
    Ok(dest)
}

// std::fs::rename cannot replace a nonempty bundle. macOS can exchange the
// two directory entries atomically; the TempDir then cleans up the old copy.
fn exchange(first: &Path, second: &Path) -> io::Result<()> {
    let first = CString::new(first.as_os_str().as_bytes())?;
    let second = CString::new(second.as_os_str().as_bytes())?;
    // SAFETY: both pointers refer to live, nul-terminated paths for the call.
    if unsafe { libc::renamex_np(first.as_ptr(), second.as_ptr(), libc::RENAME_SWAP) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
