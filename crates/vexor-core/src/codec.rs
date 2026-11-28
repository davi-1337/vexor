//! Encoding helpers: content-encoding, URL / base64 / hex / HTML codecs,
//! JWT decoding, hashing and the Decoder "smart decode".

use std::io::Read;

use base64::{engine::general_purpose, Engine};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::{Deserialize, Serialize};

/// Removes `Content-Encoding` (gzip, deflate, br, zstd; comma-separated chains).
/// Returns the input unchanged when decoding fails.
pub fn decode_body(encoding: Option<&str>, body: &[u8]) -> Vec<u8> {
    let Some(enc) = encoding else { return body.to_vec() };
    let mut data = body.to_vec();
    for e in enc.split(',').rev() {
        let e = e.trim().to_ascii_lowercase();
        let decoded = match e.as_str() {
            "gzip" | "x-gzip" => {
                let mut out = Vec::new();
                flate2::read::MultiGzDecoder::new(&data[..]).read_to_end(&mut out).ok().map(|_| out)
            }
            "deflate" => {
                let mut out = Vec::new();
                if flate2::read::ZlibDecoder::new(&data[..]).read_to_end(&mut out).is_ok() {
                    Some(out)
                } else {
                    let mut out = Vec::new();
                    flate2::read::DeflateDecoder::new(&data[..]).read_to_end(&mut out).ok().map(|_| out)
                }
            }
            "br" => {
                let mut out = Vec::new();
                brotli::Decompressor::new(&data[..], 4096).read_to_end(&mut out).ok().map(|_| out)
            }
            "zstd" => zstd::stream::decode_all(&data[..]).ok(),
            "identity" | "" => Some(data.clone()),
            _ => None,
        };
        match decoded {
            Some(d) => data = d,
            None => return body.to_vec(),
        }
    }
    data
}

pub fn parse_query(q: &str) -> Vec<(String, String)> {
    q.split('&')
        .filter(|s| !s.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (url_decode(k), url_decode(v))
        })
        .collect()
}

const URL_SAFE: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');

pub fn url_encode(s: &str) -> String {
    utf8_percent_encode(s, URL_SAFE).to_string()
}

pub fn url_encode_all(s: &str) -> String {
    s.bytes().map(|b| format!("%{b:02X}")).collect()
}

pub fn url_decode(s: &str) -> String {
    percent_decode_str(&s.replace('+', " ")).decode_utf8_lossy().to_string()
}

pub fn b64_encode(data: &[u8]) -> String {
    general_purpose::STANDARD.encode(data)
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let t: String = s.trim().chars().filter(|c| !c.is_whitespace()).collect();
    general_purpose::STANDARD
        .decode(&t)
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(t.trim_end_matches('=')))
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(t.trim_end_matches('=')))
        .or_else(|_| general_purpose::URL_SAFE.decode(&t))
        .ok()
}

pub fn html_encode(s: &str) -> String {
    html_escape::encode_quoted_attribute(s).to_string()
}

pub fn html_decode(s: &str) -> String {
    html_escape::decode_html_entities(s).to_string()
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let t: String = s
        .trim()
        .trim_start_matches("0x")
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    hex::decode(t).ok()
}

pub fn unicode_escape(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_string() } else { format!("\\u{:04x}", c as u32) })
        .collect()
}

pub fn unicode_unescape(s: &str) -> String {
    let re = regex::Regex::new(r"\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})").unwrap();
    re.replace_all(s, |c: &regex::Captures| {
        let h = c.get(1).or_else(|| c.get(2)).unwrap().as_str();
        u32::from_str_radix(h, 16).ok().and_then(char::from_u32).map(String::from).unwrap_or_default()
    })
    .to_string()
}

/// Decodes a JWT into pretty header / payload JSON (signature not verified).
pub fn jwt_decode(token: &str) -> Option<String> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() < 2 {
        return None;
    }
    let dec = |p: &str| -> Option<serde_json::Value> {
        let bytes = general_purpose::URL_SAFE_NO_PAD.decode(p.trim_end_matches('=')).ok()?;
        serde_json::from_slice(&bytes).ok()
    };
    let header = dec(parts[0])?;
    let payload = dec(parts[1])?;
    let mut out = String::new();
    out.push_str("// header\n");
    out.push_str(&serde_json::to_string_pretty(&header).ok()?);
    out.push_str("\n// payload\n");
    out.push_str(&serde_json::to_string_pretty(&payload).ok()?);
    if let Some(exp) = payload.get("exp").and_then(|v| v.as_i64()) {
        if let Some(dt) = chrono::DateTime::from_timestamp(exp, 0) {
            out.push_str(&format!("\n// exp = {} UTC", dt.format("%Y-%m-%d %H:%M:%S")));
        }
    }
    if parts.len() > 2 {
        out.push_str(&format!("\n// signature ({} chars, unverified)", parts[2].len()));
    }
    Some(out)
}

pub fn hash(alg: &str, data: &[u8]) -> Option<String> {
    use sha2::Digest;
    Some(match alg {
        "md5" => hex::encode(md5::Md5::digest(data)),
        "sha1" => hex::encode(sha1::Sha1::digest(data)),
        "sha256" => hex::encode(sha2::Sha256::digest(data)),
        "sha512" => hex::encode(sha2::Sha512::digest(data)),
        _ => return None,
    })
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Transform {
    UrlEncode,
    UrlEncodeAll,
    UrlDecode,
    Base64Encode,
    Base64Decode,
    HexEncode,
    HexDecode,
    HtmlEncode,
    HtmlDecode,
    UnicodeEscape,
    UnicodeUnescape,
    JwtDecode,
    Md5,
    Sha1,
    Sha256,
    Sha512,
    Smart,
}

impl Transform {
    pub const ALL: &'static [Transform] = &[
        Transform::Smart,
        Transform::UrlEncode,
        Transform::UrlEncodeAll,
        Transform::UrlDecode,
        Transform::Base64Encode,
        Transform::Base64Decode,
        Transform::HexEncode,
        Transform::HexDecode,
        Transform::HtmlEncode,
        Transform::HtmlDecode,
        Transform::UnicodeEscape,
        Transform::UnicodeUnescape,
        Transform::JwtDecode,
        Transform::Md5,
        Transform::Sha1,
        Transform::Sha256,
        Transform::Sha512,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Transform::UrlEncode => "URL encode",
            Transform::UrlEncodeAll => "URL encode (all)",
            Transform::UrlDecode => "URL decode",
            Transform::Base64Encode => "Base64 encode",
            Transform::Base64Decode => "Base64 decode",
            Transform::HexEncode => "Hex encode",
            Transform::HexDecode => "Hex decode",
            Transform::HtmlEncode => "HTML encode",
            Transform::HtmlDecode => "HTML decode",
            Transform::UnicodeEscape => "Unicode escape",
            Transform::UnicodeUnescape => "Unicode unescape",
            Transform::JwtDecode => "JWT decode",
            Transform::Md5 => "MD5",
            Transform::Sha1 => "SHA-1",
            Transform::Sha256 => "SHA-256",
            Transform::Sha512 => "SHA-512",
            Transform::Smart => "Smart decode",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let v = serde_json::Value::String(s.to_string());
        serde_json::from_value(v).ok()
    }

    pub fn apply(&self, input: &str) -> Result<String, String> {
        let bytes = input.as_bytes();
        let lossy = |b: Vec<u8>| String::from_utf8_lossy(&b).to_string();
        match self {
            Transform::UrlEncode => Ok(url_encode(input)),
            Transform::UrlEncodeAll => Ok(url_encode_all(input)),
            Transform::UrlDecode => Ok(url_decode(input)),
            Transform::Base64Encode => Ok(b64_encode(bytes)),
            Transform::Base64Decode => b64_decode(input).map(lossy).ok_or_else(|| "invalid base64".into()),
            Transform::HexEncode => Ok(hex::encode(bytes)),
            Transform::HexDecode => hex_decode(input).map(lossy).ok_or_else(|| "invalid hex".into()),
            Transform::HtmlEncode => Ok(html_encode(input)),
            Transform::HtmlDecode => Ok(html_decode(input)),
            Transform::UnicodeEscape => Ok(unicode_escape(input)),
            Transform::UnicodeUnescape => Ok(unicode_unescape(input)),
            Transform::JwtDecode => jwt_decode(input).ok_or_else(|| "not a JWT".into()),
            Transform::Md5 => Ok(hash("md5", bytes).unwrap()),
            Transform::Sha1 => Ok(hash("sha1", bytes).unwrap()),
            Transform::Sha256 => Ok(hash("sha256", bytes).unwrap()),
            Transform::Sha512 => Ok(hash("sha512", bytes).unwrap()),
            Transform::Smart => Ok(smart_decode(input).1),
        }
    }
}

fn printable_ratio(s: &str) -> f32 {
    if s.is_empty() {
        return 0.0;
    }
    let good = s.chars().filter(|c| !c.is_control() || c.is_whitespace()).count();
    good as f32 / s.chars().count() as f32
}

/// Repeatedly decodes the most likely encoding (JWT, URL, base64, hex, HTML,
/// unicode escapes). Returns the chain of steps applied and the final output.
pub fn smart_decode(input: &str) -> (Vec<&'static str>, String) {
    let mut steps = Vec::new();
    let mut cur = input.trim().to_string();
    for _ in 0..8 {
        if let Some(j) = jwt_decode(&cur) {
            steps.push("jwt");
            return (steps, j);
        }
        let next: Option<(&'static str, String)> = if cur.contains('%') && url_decode(&cur) != cur {
            Some(("url", url_decode(&cur)))
        } else if cur.contains("&#") || cur.contains("&lt;") || cur.contains("&quot;") || cur.contains("&amp;") {
            let d = html_decode(&cur);
            (d != cur).then_some(("html", d))
        } else if cur.contains("\\u") || cur.contains("\\x") {
            let d = unicode_unescape(&cur);
            (d != cur).then_some(("unicode", d))
        } else if cur.len() >= 4
            && cur.len() % 2 == 0
            && cur.chars().all(|c| c.is_ascii_hexdigit())
            && cur.chars().any(|c| c.is_ascii_alphabetic())
        {
            hex_decode(&cur)
                .map(|b| String::from_utf8_lossy(&b).to_string())
                .filter(|s| printable_ratio(s) > 0.95)
                .map(|s| ("hex", s))
        } else if cur.len() >= 4
            && cur.chars().all(|c| c.is_ascii_alphanumeric() || "+/=-_".contains(c))
        {
            b64_decode(&cur)
                .and_then(|b| String::from_utf8(b).ok())
                .filter(|s| printable_ratio(s) > 0.95 && !s.is_empty())
                .map(|s| ("base64", s))
        } else {
            None
        };
        match next {
            Some((step, d)) if d != cur => {
                steps.push(step);
                cur = d;
            }
            _ => break,
        }
    }
    (steps, cur)
}

/// Pretty-prints JSON bodies; returns None when the input is not JSON.
pub fn pretty_json(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    serde_json::to_string_pretty(&v).ok()
}

/// Is this byte slice (mostly) printable text?
pub fn is_text(data: &[u8]) -> bool {
    if data.is_empty() {
        return true;
    }
    let sample = &data[..data.len().min(4096)];
    match std::str::from_utf8(sample) {
        Ok(_) => true,
        Err(e) => {
            // tolerate a multibyte char cut at the end of the sample
            e.valid_up_to() + 4 >= sample.len()
        }
    }
}

pub fn hexdump(data: &[u8], max: usize) -> String {
    let mut out = String::new();
    for (i, chunk) in data[..data.len().min(max)].chunks(16).enumerate() {
        out.push_str(&format!("{:08x}  ", i * 16));
        for j in 0..16 {
            if j < chunk.len() {
                out.push_str(&format!("{:02x} ", chunk[j]));
            } else {
                out.push_str("   ");
            }
            if j == 7 {
                out.push(' ');
            }
        }
        out.push(' ');
        for b in chunk {
            out.push(if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '.' });
        }
        out.push('\n');
    }
    if data.len() > max {
        out.push_str(&format!("... {} more bytes\n", data.len() - max));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn smart_decode_chain() {
        let s = url_encode(&b64_encode(b"hello world <script>"));
        let (steps, out) = smart_decode(&s);
        assert_eq!(out, "hello world <script>");
        assert_eq!(steps, vec!["url", "base64"]);
    }

    #[test]
    fn gzip_roundtrip() {
        use std::io::Write;
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(b"vexor").unwrap();
        let gz = e.finish().unwrap();
        assert_eq!(decode_body(Some("gzip"), &gz), b"vexor");
    }

    #[test]
    fn jwt() {
        let t = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMiLCJleHAiOjE5MDAwMDAwMDB9.sig";
        let d = jwt_decode(t).unwrap();
        assert!(d.contains("\"sub\": \"123\""));
    }
}
