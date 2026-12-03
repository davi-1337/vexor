//! Native high-DPI typography loader for Vexor GUI.
//!
//! Automatically detects crisp, modern system UI (San Francisco / Inter / Segoe UI)
//! and developer monospace fonts (JetBrains Mono / SF Mono / Fira Code / Cascadia Mono)
//! while preserving egui's bundled fonts as fallbacks for Unicode symbols.

use std::path::{Path, PathBuf};

use egui::{Context, FontData, FontDefinitions, FontFamily};

#[derive(Clone, Debug, Default)]
pub struct LoadedFonts {
    pub ui_name: String,
    pub mono_name: String,
}

fn expand_home(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}

fn first_existing(candidates: &[(&str, &str)]) -> Option<(&'static str, Vec<u8>)> {
    for &(label, raw_path) in candidates {
        let p = expand_home(raw_path);
        if is_valid_ttf_or_otf(&p) {
            if let Ok(bytes) = std::fs::read(&p) {
                // Leak-free: label is already `'static` via caller table, but here
                // we match through the static slice below.
                let _ = label;
                return Some((static_label_for(raw_path), bytes));
            }
        }
    }
    None
}

fn is_valid_ttf_or_otf(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    matches!(
        path.extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("ttf" | "otf")
    )
}

const UI_CANDIDATES: &[(&str, &str)] = &[
    // User-installed Inter (cross-platform)
    ("Inter", "~/Library/Fonts/Inter-Regular.ttf"),
    ("Inter", "/Library/Fonts/Inter-Regular.ttf"),
    ("Inter", "~/.local/share/fonts/Inter-Regular.ttf"),
    ("Inter", "/usr/share/fonts/truetype/inter/Inter-Regular.ttf"),
    ("Inter", "/usr/share/fonts/TTF/Inter-Regular.ttf"),
    // macOS native San Francisco
    ("SF Pro", "/System/Library/Fonts/SFNS.ttf"),
    ("SF Compact", "/System/Library/Fonts/SFCompact.ttf"),
    // Windows native Segoe UI
    ("Segoe UI", "C:\\Windows\\Fonts\\segoeui.ttf"),
    // Linux clean sans fallbacks
    ("Noto Sans", "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf"),
    ("Noto Sans", "/usr/share/fonts/noto/NotoSans-Regular.ttf"),
    ("DejaVu Sans", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
];

const MONO_CANDIDATES: &[(&str, &str)] = &[
    // User-installed JetBrains Mono / Fira Code / Geist Mono
    ("JetBrains Mono", "~/Library/Fonts/JetBrainsMono-Regular.ttf"),
    ("JetBrains Mono", "~/Library/Fonts/JetBrainsMonoNerdFont-Regular.ttf"),
    ("JetBrains Mono", "/Library/Fonts/JetBrainsMono-Regular.ttf"),
    ("JetBrains Mono", "~/.local/share/fonts/JetBrainsMono-Regular.ttf"),
    ("JetBrains Mono", "/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Regular.ttf"),
    ("JetBrains Mono", "/usr/share/fonts/TTF/JetBrainsMono-Regular.ttf"),
    ("Fira Code", "~/Library/Fonts/FiraCode-Regular.ttf"),
    ("Fira Code", "/usr/share/fonts/truetype/fira/FiraCode-Regular.ttf"),
    // macOS native SF Mono
    ("SF Mono", "/System/Library/Fonts/SFNSMono.ttf"),
    // Windows native Cascadia / Consolas
    ("Cascadia Mono", "C:\\Windows\\Fonts\\CascadiaMono.ttf"),
    ("Consolas", "C:\\Windows\\Fonts\\consola.ttf"),
    // Linux clean mono fallbacks
    ("DejaVu Sans Mono", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"),
];

fn static_label_for(raw_path: &str) -> &'static str {
    for &(label, path) in UI_CANDIDATES.iter().chain(MONO_CANDIDATES.iter()) {
        if path == raw_path {
            return label;
        }
    }
    "System"
}

/// Installs the sharpest available system UI and monospace fonts into `ctx`,
/// keeping egui's built-in fonts as fallbacks for icons and Unicode glyphs.
pub fn install_fonts(ctx: &Context) -> LoadedFonts {
    let mut defs = FontDefinitions::default();
    let mut loaded = LoadedFonts {
        ui_name: "Built-in Sans".into(),
        mono_name: "Built-in Mono".into(),
    };

    if let Some((name, bytes)) = first_existing(UI_CANDIDATES) {
        let key = "vexor_ui_sans".to_string();
        defs.font_data.insert(key.clone(), FontData::from_owned(bytes));
        defs.families.entry(FontFamily::Proportional).or_default().insert(0, key);
        loaded.ui_name = name.to_string();
    }

    if let Some((name, bytes)) = first_existing(MONO_CANDIDATES) {
        let key = "vexor_code_mono".to_string();
        defs.font_data.insert(key.clone(), FontData::from_owned(bytes));
        defs.families.entry(FontFamily::Monospace).or_default().insert(0, key);
        loaded.mono_name = name.to_string();
    }

    ctx.set_fonts(defs);
    loaded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installs_fonts_and_renders_frame_cleanly() {
        let ctx = Context::default();
        let loaded = install_fonts(&ctx);
        assert!(!loaded.ui_name.is_empty());
        assert!(!loaded.mono_name.is_empty());

        let _ = ctx.run(egui::RawInput::default(), |ctx| {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.label("Vexor HTTP Proxy ● ▶ ⏸ ⌘K");
                ui.monospace("GET /api/v1/health HTTP/1.1");
            });
        });
    }
}
