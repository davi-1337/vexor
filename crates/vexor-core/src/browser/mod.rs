pub mod cdp;
pub mod manager;

pub use manager::{
    detect_browsers, list_profile_dirs, BrowserInfo, BrowserManager, DetectedBrowser,
    LaunchBrowserOptions, MouseKind, TabInfo,
};
