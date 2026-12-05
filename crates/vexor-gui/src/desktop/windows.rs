use std::{
    env, fs,
    io::Write,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{bail, Context, Result};

// Resolve the user's Programs known folder (it can be redirected). Pass paths as data,
// not PowerShell source: Cargo roots can contain spaces, quotes and dollar signs.
const MAKE_SHORTCUT: &str = r#"
$ErrorActionPreference = 'Stop'
$programs = [Environment]::GetFolderPath('Programs', 'Create')
if (!$programs) { throw 'Cannot locate the current user Start Menu' }
$path = [IO.Path]::Combine($programs, 'Vexor (Cargo).lnk')
$shell = New-Object -ComObject WScript.Shell
$link = $shell.CreateShortcut($path)
$link.TargetPath = $env:VEXOR_SHORTCUT_EXE
$link.Arguments = ''
$link.WorkingDirectory = [IO.Path]::GetDirectoryName($env:VEXOR_SHORTCUT_EXE)
$link.IconLocation = $env:VEXOR_SHORTCUT_ICON + ',0'
$link.Description = 'Open Vexor'
$link.Save()
$bytes = [Text.Encoding]::UTF8.GetBytes($path)
[Console]::OpenStandardOutput().Write($bytes, 0, $bytes.Length)
"#;

pub(super) fn install(gui: &Path) -> Result<PathBuf> {
    let local = env::var_os("LOCALAPPDATA").context("LOCALAPPDATA is not set")?;
    let icons = PathBuf::from(local).join("Vexor").join("CargoLauncher");
    fs::create_dir_all(&icons).context("creating the Cargo launcher icon directory")?;
    let icon = icons.join("vexor.ico");
    let mut tmp = tempfile::NamedTempFile::new_in(&icons)?;
    tmp.write_all(include_bytes!("../../assets/vexor.ico"))?;
    tmp.persist(&icon).context("installing the Cargo launcher icon")?;

    // Windows PowerShell and Windows Script Host are included with desktop Windows.
    // Do not resolve powershell.exe against a user-controlled current directory.
    let windows = env::var_os("SystemRoot").context("SystemRoot is not set")?;
    let ps = PathBuf::from(windows).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let output = Command::new(ps)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            MAKE_SHORTCUT,
        ])
        .env("VEXOR_SHORTCUT_EXE", gui)
        .env("VEXOR_SHORTCUT_ICON", icon)
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .output()
        .context("starting Windows PowerShell to create the Start Menu shortcut")?;
    if !output.status.success() {
        bail!(
            "creating the Start Menu shortcut: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let path = String::from_utf8(output.stdout).context("decoding Start Menu shortcut path")?;
    Ok(PathBuf::from(path))
}
