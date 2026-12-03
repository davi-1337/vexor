//! Native Rust-stable implementation of the Tern Surface Protocol (TSP v1)
//! wire layer, TTY handshake/event loop, and plain-text fallback.
//!
//! Protocol specification: https://docs.stencil.so/tern/protocol/index.html
//! Framing: `ESC _ tsp;<verb>[;k=v]*;<body> ESC \` (chunked at 64 KiB).

use std::io::{self, Write};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

pub const TSP_VERSION: u32 = 1;
pub const APC_LIMIT: usize = 65_536;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct WireNode {
    pub id: String,
    pub k: String,
    #[serde(default, skip_serializing_if = "Map::is_empty")]
    pub p: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub c: Vec<WireNode>,
}

impl WireNode {
    pub fn new(id: impl Into<String>, kind: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            k: kind.into(),
            p: Map::new(),
            c: Vec::new(),
        }
    }

    pub fn prop(mut self, key: impl Into<String>, val: Value) -> Self {
        self.p.insert(key.into(), val);
        self
    }

    pub fn child(mut self, node: WireNode) -> Self {
        self.c.push(node);
        self
    }

    pub fn children(mut self, nodes: Vec<WireNode>) -> Self {
        self.c.extend(nodes);
        self
    }
}

/// Encodes one TSP message into APC frame(s): `ESC _ tsp;<verb>[;c=..;m=1];<body> ESC \`.
pub fn encode_apc(verb: &str, body: &str, max_chunk: usize) -> Vec<String> {
    let limit = max_chunk.max(1024);
    if body.len() <= limit {
        return vec![format!("\x1b_tsp;{verb};{body}\x1b\\")];
    }
    let cid = format!("c{}", body.len());
    let bytes = body.as_bytes();
    let mut frames = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        let mut end = (offset + limit).min(bytes.len());
        while end > offset && !body.is_char_boundary(end) {
            end -= 1;
        }
        let slice = &body[offset..end];
        let more = end < bytes.len();
        if more {
            frames.push(format!("\x1b_tsp;{verb};c={cid};m=1;{slice}\x1b\\"));
        } else {
            frames.push(format!("\x1b_tsp;{verb};c={cid};{slice}\x1b\\"));
        }
        offset = end;
    }
    frames
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TspInput {
    /// A TSP event from Tern (`click`, `select`, `action`, `close`, etc.)
    Event {
        kind: String,
        node_id: String,
        value: Option<String>,
    },
    /// Raw keyboard input in interactive mode
    Key(String),
}

/// Decodes any complete `ESC _ tsp;... ESC \` packets or keystrokes from `buf`.
pub fn decode_inputs(buf: &mut Vec<u8>) -> Vec<TspInput> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        // Check for APC start: ESC _
        if buf.len() >= 2 && buf[0] == 0x1b && buf[1] == b'_' {
            // Find ST terminator: ESC \
            if let Some(pos) = buf[2..].windows(2).position(|w| w == [0x1b, b'\\']) {
                let end = 2 + pos;
                let payload = String::from_utf8_lossy(&buf[2..end]).into_owned();
                buf.drain(..end + 2);
                if let Some(rest) = payload.strip_prefix("tsp;") {
                    if let Some((verb, body)) = rest.split_once(';') {
                        if verb == "e" {
                            if let Ok(v) = serde_json::from_str::<Value>(body) {
                                let kind = v
                                    .get("t")
                                    .or_else(|| v.get("event"))
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                let node_id = v
                                    .get("id")
                                    .or_else(|| v.get("node"))
                                    .and_then(|x| x.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                let value = v
                                    .get("value")
                                    .or_else(|| v.get("row"))
                                    .or_else(|| v.get("tab"))
                                    .or_else(|| v.get("item"))
                                    .and_then(|x| x.as_str())
                                    .map(String::from);
                                out.push(TspInput::Event { kind, node_id, value });
                            }
                        }
                    }
                }
                continue;
            }
            // Incomplete APC packet; wait for more bytes
            break;
        }

        // Arrow keys & Shift-Tab: ESC [ ...
        if buf[0] == 0x1b {
            if buf.len() == 1 {
                buf.drain(..1);
                out.push(TspInput::Key("escape".into()));
                continue;
            }
            if buf[1] == b'[' {
                if buf.len() < 3 {
                    break;
                }
                let key = match buf[2] {
                    b'A' => "up",
                    b'B' => "down",
                    b'C' => "right",
                    b'D' => "left",
                    b'Z' => "shift+tab",
                    _ => "",
                };
                buf.drain(..3);
                if !key.is_empty() {
                    out.push(TspInput::Key(key.into()));
                }
                continue;
            }
            buf.drain(..1);
            out.push(TspInput::Key("escape".into()));
            continue;
        }

        let b = buf.remove(0);
        let key = match b {
            0x03 => "ctrl+c".to_string(),
            0x09 => "tab".to_string(),
            b'\r' | b'\n' => "enter".to_string(),
            0x20..=0x7e => (b as char).to_string(),
            _ => continue,
        };
        out.push(TspInput::Key(key));
    }
    out
}

pub struct TspSession {
    surface_id: String,
    seq: u64,
    apc_limit: usize,
    rendered_root_ids: Vec<String>,
    buf: Vec<u8>,
    #[cfg(unix)]
    orig_termios: Option<libc::termios>,
}

impl TspSession {
    /// Probes the terminal with TSP `hello`. Returns `Ok(None)` cleanly when
    /// running outside Tern (no reply within 120ms or non-TTY stdout).
    pub fn connect(app: &str, ver: &str) -> io::Result<Option<Self>> {
        if !is_tty() {
            return Ok(None);
        }
        if std::env::var("TERN_TSP").as_deref() == Ok("0")
            || std::env::var_os("STY").is_some_and(|v| !v.is_empty())
            || std::env::var_os("ZELLIJ").is_some_and(|v| !v.is_empty())
        {
            return Ok(None);
        }

        #[cfg(unix)]
        let orig_termios = enable_raw_mode()?;

        let hello = json!({
            "q": "hello",
            "v": [TSP_VERSION],
            "app": app,
            "ver": ver,
        });
        write_apc("q", &hello.to_string(), APC_LIMIT)?;

        // Wait up to 120ms for Tern's `tsp;r;...` hello reply
        let mut buf = Vec::new();
        let deadline = Instant::now() + Duration::from_millis(120);
        let mut apc_limit = APC_LIMIT;
        let mut connected = false;

        while Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            if read_stdin_timeout(&mut buf, rem)? > 0 {
                let s = String::from_utf8_lossy(&buf);
                if let Some(start) = s.find("\x1b_tsp;r;") {
                    if let Some(end_rel) = s[start + 8..].find("\x1b\\") {
                        let json_str = &s[start + 8..start + 8 + end_rel];
                        if let Ok(v) = serde_json::from_str::<Value>(json_str) {
                            if v.get("v").and_then(|x| x.as_u64()).is_some() {
                                if let Some(lim) = v.get("apc").and_then(|x| x.as_u64()) {
                                    apc_limit = lim as usize;
                                }
                                connected = true;
                                buf.clear();
                                break;
                            }
                        }
                    }
                }
            }
        }

        if !connected {
            // Clear any echoed APC bytes on terminals that don't swallow ESC _
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(b"\r\x1b[2K");
            let _ = stdout.flush();
            #[cfg(unix)]
            restore_termios(orig_termios);
            return Ok(None);
        }

        Ok(Some(Self {
            surface_id: "vexor-main".into(),
            seq: 0,
            apc_limit,
            rendered_root_ids: Vec::new(),
            buf,
            #[cfg(unix)]
            orig_termios,
        }))
    }

    pub fn open_screen(&mut self, title: &str) -> io::Result<()> {
        let open = json!({
            "id": self.surface_id,
            "mode": "screen",
            "title": title,
            "font": "sans",
            "closable": true,
        });
        write_apc("o", &open.to_string(), self.apc_limit)
    }

    pub fn open_flow(&mut self, title: &str) -> io::Result<()> {
        let open = json!({
            "id": self.surface_id,
            "mode": "flow",
            "title": title,
            "font": "sans",
            "listen": false,
        });
        write_apc("o", &open.to_string(), self.apc_limit)
    }

    pub fn render(&mut self, main_nodes: Vec<WireNode>, dock_nodes: Vec<WireNode>) -> io::Result<()> {
        self.seq += 1;
        let mut ops: Vec<Value> = Vec::new();
        for old_id in self.rendered_root_ids.drain(..) {
            ops.push(json!(["del", old_id]));
        }
        for node in main_nodes {
            let id = node.id.clone();
            self.rendered_root_ids.push(id.clone());
            ops.push(json!(["add", id, "main", Value::Null, node]));
        }
        for node in dock_nodes {
            let id = node.id.clone();
            self.rendered_root_ids.push(id.clone());
            ops.push(json!(["add", id, "dock", Value::Null, node]));
        }
        let frame = json!({
            "sf": self.surface_id,
            "s": self.seq,
            "ops": ops,
        });
        write_apc("f", &frame.to_string(), self.apc_limit)
    }

    pub fn next_input(&mut self, timeout: Duration) -> io::Result<Option<TspInput>> {
        let decoded = decode_inputs(&mut self.buf);
        if let Some(first) = decoded.into_iter().next() {
            return Ok(Some(first));
        }
        if read_stdin_timeout(&mut self.buf, timeout)? > 0 {
            let decoded = decode_inputs(&mut self.buf);
            return Ok(decoded.into_iter().next());
        }
        Ok(None)
    }

    pub fn close(mut self) -> io::Result<()> {
        let close = json!({ "id": self.surface_id });
        let _ = write_apc("c", &close.to_string(), self.apc_limit);
        #[cfg(unix)]
        {
            restore_termios(self.orig_termios.take());
        }
        Ok(())
    }
}

impl Drop for TspSession {
    fn drop(&mut self) {
        #[cfg(unix)]
        restore_termios(self.orig_termios.take());
    }
}

fn write_apc(verb: &str, body: &str, limit: usize) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    for frame in encode_apc(verb, body, limit) {
        stdout.write_all(frame.as_bytes())?;
    }
    stdout.flush()
}

fn is_tty() -> bool {
    #[cfg(unix)]
    unsafe {
        libc::isatty(libc::STDIN_FILENO) == 1 && libc::isatty(libc::STDOUT_FILENO) == 1
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(unix)]
fn enable_raw_mode() -> io::Result<Option<libc::termios>> {
    unsafe {
        let mut orig: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(libc::STDIN_FILENO, &mut orig) != 0 {
            return Ok(None);
        }
        let mut raw = orig;
        raw.c_lflag &= !(libc::ICANON | libc::ECHO);
        raw.c_cc[libc::VMIN] = 0;
        raw.c_cc[libc::VTIME] = 0;
        let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw);
        Ok(Some(orig))
    }
}

#[cfg(unix)]
fn restore_termios(orig: Option<libc::termios>) {
    if let Some(t) = orig {
        unsafe {
            let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &t);
        }
    }
}

fn read_stdin_timeout(buf: &mut Vec<u8>, timeout: Duration) -> io::Result<usize> {
    #[cfg(unix)]
    {
        let mut pfd = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        let rc = unsafe { libc::poll(&mut pfd, 1, ms) };
        if rc <= 0 {
            return Ok(0);
        }
        let mut tmp = [0u8; 4096];
        let n = unsafe { libc::read(libc::STDIN_FILENO, tmp.as_mut_ptr().cast(), tmp.len()) };
        if n > 0 {
            buf.extend_from_slice(&tmp[..n as usize]);
            return Ok(n as usize);
        }
        Ok(0)
    }
    #[cfg(not(unix))]
    {
        let _ = (buf, timeout);
        std::thread::sleep(timeout);
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_single_and_chunked_apc_frames() {
        let small = encode_apc("q", "{\"q\":\"hello\"}", 65536);
        assert_eq!(small.len(), 1);
        assert_eq!(small[0], "\x1b_tsp;q;{\"q\":\"hello\"}\x1b\\");

        let big_body = "x".repeat(2500);
        let chunks = encode_apc("f", &big_body, 1024);
        assert_eq!(chunks.len(), 3);
        assert!(chunks[0].contains(";m=1;"));
        assert!(chunks[1].contains(";m=1;"));
        assert!(!chunks[2].contains(";m=1;"));
    }

    #[test]
    fn decodes_tsp_events_and_keys() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"\x1b_tsp;e;{\"t\":\"click\",\"id\":\"refresh\"}\x1b\\\x1b[A\tq");
        let events = decode_inputs(&mut buf);
        assert_eq!(
            events,
            vec![
                TspInput::Event {
                    kind: "click".into(),
                    node_id: "refresh".into(),
                    value: None,
                },
                TspInput::Key("up".into()),
                TspInput::Key("tab".into()),
                TspInput::Key("q".into()),
            ]
        );
    }
}
