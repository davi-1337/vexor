//! Register the installed GUI without opening the engine, proxy, or a window.
use anyhow::Result;

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod platform;
#[cfg(windows)]
#[path = "windows.rs"]
mod platform;

pub(crate) fn install() -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        let launcher = platform::install(&std::env::current_exe()?)?;
        println!("Installed Vexor: {}", launcher.display());
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    anyhow::bail!("Desktop registration supports macOS, Linux, and Windows")
}
