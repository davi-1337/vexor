use super::{input::Input, Page, Pixels, Tile};
use std::io::Cursor;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, ensure, Context, Result};
use image::ImageDecoder;
use serde_json::{json, Value};
use tokio::sync::oneshot;
use vexor_core::browser::{cdp::Cdp, detect_browsers};
use vexor_core::codec::{b64_decode, b64_encode};

const DOCUMENT: &str = "<!doctype html><html><head><meta charset=utf-8><meta http-equiv=Content-Security-Policy content=\"default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-src 'none'; object-src 'none'; connect-src 'none'\"><meta http-equiv=x-dns-prefetch-control content=off></head><body></body></html>";
const PROJECT_STATIC: &str = include_str!("static_document.js");
const DEADLINE: Duration = Duration::from_secs(15);
const MAX_PIXELS: u32 = 8 * 1024 * 1024;

pub(super) fn render(input: Input, tile_side: u32, mut cancelled: oneshot::Receiver<()>) -> Result<Pixels> {
    ensure!(tile_side >= 128, "the GPU texture limit is below 128 pixels");
    let markup = input.decode()?;
    let executable = detect_browsers().into_iter().next().context("no Chromium-family browser found")?.path;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let mut dir = tempfile::Builder::new();
    dir.prefix("vexor-offline-");
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        dir.permissions(std::fs::Permissions::from_mode(0o700));
    }
    // Chromium creates Unix sockets under TMPDIR; macOS's long per-user path can
    // exceed sockaddr_un's limit once we append the private temp directory.
    #[cfg(target_os = "macos")]
    let temp = dir.tempdir_in("/tmp")?;
    #[cfg(not(target_os = "macos"))]
    let temp = dir.tempdir()?;
    let mut chrome = None;
    let mut cdp = None;
    let outcome = rt.block_on(async {
        let job = async {
            let child = chrome.insert(Browser::launch(&executable, temp.path())?);
            let ws = child.endpoint(temp.path()).await?;
            let cdp = cdp.insert(Cdp::connect(&ws).await?);
            capture(cdp, markup, tile_side).await
        };
        let outcome = tokio::select! {
            biased;
            _ = &mut cancelled => Err(anyhow!("preview cancelled")),
            r = tokio::time::timeout(DEADLINE, job) => r.unwrap_or_else(|_| Err(anyhow!("preview exceeded its 15-second render limit"))),
        };
        if let Some(cdp) = &cdp {
            cdp.send("Browser.close", json!({}), None);
            if let Some(browser) = &mut chrome {
                let end = Instant::now() + Duration::from_millis(800);
                while matches!(browser.0.try_wait(), Ok(None)) && Instant::now() < end {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
        outcome
    });
    drop(chrome); // Kill and reap if Chromium did not exit normally. Delete its profile last.
    drop(cdp);
    drop(rt);
    temp.close().context("removing the disposable browser profile")?;
    outcome
}

struct Browser(Child);

impl Browser {
    fn launch(executable: &str, temp: &Path) -> Result<Self> {
        let mut command = Command::new(executable);
        // Never use the managed browser, a system proxy, an existing profile or --no-sandbox.
        // The unresolvable proxy also covers speculative connections outside a target's CDP
        // network domain. Remove Chromium's implicit loopback proxy exception explicitly.
        command.args([
            "--headless=new", "--remote-debugging-address=127.0.0.1", "--remote-debugging-port=0",
            "--incognito", "--no-first-run", "--no-default-browser-check", "--disable-extensions",
            "--disable-sync", "--disable-component-update", "--disable-background-networking",
            "--disable-domain-reliability", "--disable-client-side-phishing-detection", "--disable-default-apps",
            "--disable-breakpad", "--disable-crash-reporter", "--disable-crashpad-for-testing",
            "--disable-logging", "--noerrdialogs", "--password-store=basic", "--use-mock-keychain",
            "--metrics-recording-only", "--disable-quic", "--disable-gpu", "--no-pings", "--hide-scrollbars",
            "--proxy-server=http://offline.invalid:9", "--proxy-bypass-list=<-loopback>",
            "--host-resolver-rules=MAP * ~NOTFOUND", "--dns-prefetch-disable",
            "--disable-features=OptimizationHints,MediaRouter,PreconnectToSearch,Prerender2,Translate",
        ]);
        let mut profile = std::ffi::OsString::from("--user-data-dir=");
        profile.push(temp.join("profile"));
        command.arg(profile).arg("about:blank")
            .env("XDG_CONFIG_HOME", temp).env("XDG_CACHE_HOME", temp)
            .env("TMPDIR", temp).env("TMP", temp).env("TEMP", temp)
            .env_remove("SSLKEYLOGFILE").env_remove("CHROME_LOG_FILE")
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        #[cfg(unix)] {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        #[cfg(windows)] {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000); // CREATE_NO_WINDOW
        }
        Ok(Self(command.spawn().context("starting sandboxed Chromium")?))
    }

    async fn endpoint(&mut self, temp: &Path) -> Result<String> {
        let path = temp.join("profile/DevToolsActivePort");
        loop {
            if let Some(status) = self.0.try_wait()? {
                bail!("sandboxed Chromium exited before opening DevTools ({status})");
            }
            if let Ok(info) = std::fs::read_to_string(&path) {
                let mut lines = info.lines();
                if let (Some(port), Some(path)) = (lines.next(), lines.next()) {
                    let port: u16 = port.parse().context("invalid private DevTools port")?;
                    ensure!(port != 0 && path.strip_prefix("/devtools/browser/").is_some_and(|id|
                        !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')),
                        "invalid private DevTools endpoint");
                    return Ok(format!("ws://127.0.0.1:{port}{path}"));
                }
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            #[cfg(unix)] unsafe {
                // We created this process group. Kill helpers too when the browser is wedged.
                libc::kill(-(self.0.id() as i32), libc::SIGKILL);
            }
            #[cfg(windows)] {
                use std::os::windows::process::CommandExt;
                let _ = Command::new("taskkill.exe").args(["/F", "/T", "/PID", &self.0.id().to_string()])
                    .creation_flags(0x08000000).stdout(Stdio::null()).stderr(Stdio::null()).status();
            }
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key].as_str().ok_or_else(|| anyhow!("Chromium did not return {key}"))
}

async fn capture(cdp: &Cdp, markup: String, tile_side: u32) -> Result<Pixels> {
    let target = cdp.call("Target.createTarget", json!({"url":"about:blank"}), None).await?;
    let session = cdp.call("Target.attachToTarget", json!({"targetId":field(&target,"targetId")?,"flatten":true}), None).await?;
    let session = Some(field(&session, "sessionId")?);
    let call = |method, params| cdp.call(method, params, session);
    call("Emulation.setScriptExecutionDisabled", json!({"value":true})).await?;
    call("Emulation.setDeviceMetricsOverride", json!({"width":960,"height":720,"deviceScaleFactor":1,"mobile":false})).await?;
    call("Network.enable", json!({})).await?;
    call("Network.setBypassServiceWorker", json!({"bypass":true})).await?;
    call("Network.emulateNetworkConditions", json!({"offline":true,"latency":0,"downloadThroughput":0,"uploadThroughput":0})).await?;
    // Only trusted, constant markup is navigated to. A data URL gives the live preview an
    // opaque origin and does not expose a file, a captured URL or the capture in history.
    let url = format!("data:text/html;base64,{}", b64_encode(DOCUMENT.as_bytes()));
    let nav = call("Page.navigate", json!({"url":url})).await?;
    ensure!(nav.get("errorText").is_none(), "Chromium could not open its offline page");
    let object_id = loop {
        let doc = call("Runtime.evaluate", json!({"expression":"location.protocol === 'data:' && document.readyState === 'complete' && document.querySelector('meta[http-equiv=Content-Security-Policy]') ? document : null"})).await?;
        if let Some(id) = doc["result"]["objectId"].as_str() { break id.to_owned(); }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    call("Network.setBlockedURLs", json!({"urls":["*"]})).await?;
    // Fail closed: no Fetch request is ever continued, including subsequent navigations.
    call("Fetch.enable", json!({"patterns":[{"urlPattern":"*"}]})).await?;
    call("Animation.enable", json!({})).await?;
    call("Animation.setPlaybackRate", json!({"playbackRate":0})).await?;
    // This fixed DevTools function is privileged inspector code, not a script in the
    // document. Script execution stays disabled before, during and after projection.
    let projected = call("Runtime.callFunctionOn", json!({"objectId":object_id,"functionDeclaration":PROJECT_STATIC,
        "arguments":[{"value":markup}],"returnByValue":true})).await?;
    if let Some(exception) = projected.get("exceptionDetails") {
        let detail = exception["exception"]["description"].as_str().unwrap_or("");
        if detail.contains("128-level preview nesting limit") { bail!("HTML exceeds the 128-level preview nesting limit"); }
        if detail.contains("30,000-node preview limit") { bail!("HTML exceeds the 30,000-node preview limit"); }
        bail!("Chromium could not construct the inert document");
    }
    let metrics = call("Page.getLayoutMetrics", json!({})).await?;
    let dimension = |name: &str| -> Result<u32> {
        let v = metrics["cssContentSize"][name].as_f64().context("missing CSS layout metrics")?;
        ensure!(v.is_finite() && v > 0.0, "invalid CSS layout metrics");
        Ok(v.ceil() as u32)
    };
    let content = [dimension("width")?, dimension("height")?];
    let width = content[0].min(1920);
    let height = content[1].min(8192).min(MAX_PIXELS / width);
    let mut page = Page { size: [width, height], content, tiles: Vec::new() };
    for y in (0..height).step_by(tile_side as usize) {
        for x in (0..width).step_by(tile_side as usize) {
            let w = tile_side.min(width - x);
            let h = tile_side.min(height - y);
            let mut shot = call("Page.captureScreenshot", json!({"format":"png","fromSurface":true,"captureBeyondViewport":true,
                "clip":{"x":x,"y":y,"width":w,"height":h,"scale":1}})).await?;
            let data = shot["data"].take();
            let data = data.as_str().context("missing screenshot")?;
            ensure!(data.len() <= 6 * 1024 * 1024, "Chromium screenshot exceeded its tile budget");
            let png = b64_decode(data).context("invalid screenshot encoding")?;
            let decoder = image::codecs::png::PngDecoder::new(Cursor::new(png))?;
            ensure!(decoder.dimensions() == (w, h), "Chromium returned unexpected tile dimensions");
            let rgba = image::DynamicImage::from_decoder(decoder)?.into_rgba8();
            page.tiles.push(Tile { x, y, image: egui::ColorImage::from_rgba_unmultiplied([w as usize,h as usize], rgba.as_raw()) });
        }
    }
    Ok(page)
}

#[cfg(test)]
mod tests;
