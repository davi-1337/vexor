//! Byte-exact HTTP/1.x client used by Repeater and Intruder.
//!
//! Requests are written to the socket exactly as given (optionally fixing
//! line endings and `Content-Length`), which makes it suitable for request
//! smuggling, malformed-header and parser-differential testing.

use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use http::{HeaderName, HeaderValue, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::model::{header_get, Headers, HttpRequest, HttpResponse};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

impl Target {
    pub fn new(host: impl Into<String>, port: u16, tls: bool) -> Self {
        Target { host: host.into(), port, tls }
    }

    pub fn from_request(r: &HttpRequest) -> Self {
        Target { host: r.host.clone(), port: r.port, tls: r.is_tls() }
    }

    /// Parses `https://host:port` / `host:port` / `host` (defaults to https).
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        let (tls, rest) = if let Some(r) = s.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("http://") {
            (false, r)
        } else {
            (true, s)
        };
        let rest = rest.split('/').next().unwrap_or(rest);
        if rest.is_empty() {
            bail!("empty target");
        }
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => match p.parse::<u16>() {
                Ok(p) => (h.trim_matches(['[', ']']).to_string(), p),
                Err(_) => (rest.to_string(), if tls { 443 } else { 80 }),
            },
            _ => (rest.to_string(), if tls { 443 } else { 80 }),
        };
        Ok(Target { host, port, tls })
    }

    pub fn url_base(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        let default = (self.tls && self.port == 443) || (!self.tls && self.port == 80);
        if default {
            format!("{scheme}://{}", self.host)
        } else {
            format!("{scheme}://{}:{}", self.host, self.port)
        }
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.url_base())
    }
}

fn split_head(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(p) = find(raw, b"\r\n\r\n") {
        (&raw[..p], &raw[p + 4..])
    } else if let Some(p) = find(raw, b"\n\n") {
        (&raw[..p], &raw[p + 2..])
    } else {
        (raw, &[])
    }
}

pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Parses an editor-style raw request into a structured request.
pub fn parse_request(raw: &[u8], target: &Target) -> Result<HttpRequest> {
    let (head, body) = split_head(raw);
    let head = String::from_utf8_lossy(head);
    let mut lines = head.lines();
    let first = lines.next().ok_or_else(|| anyhow!("empty request"))?.trim();
    let mut parts = first.splitn(3, ' ');
    let method = parts.next().filter(|m| !m.is_empty()).ok_or_else(|| anyhow!("missing method"))?;
    let mut path = parts.next().unwrap_or("/").to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").trim().to_string();
    let mut headers: Headers = Vec::new();
    for l in lines {
        let l = l.trim_end_matches('\r');
        if l.is_empty() {
            continue;
        }
        if let Some((k, v)) = l.split_once(':') {
            headers.push((k.trim().to_string(), v.trim_start().to_string()));
        }
    }
    // absolute-form request line
    let mut tgt = target.clone();
    if path.starts_with("http://") || path.starts_with("https://") {
        if let Ok(u) = url::Url::parse(&path) {
            tgt = Target {
                host: u.host_str().unwrap_or(&tgt.host).to_string(),
                port: u.port_or_known_default().unwrap_or(tgt.port),
                tls: u.scheme() == "https",
            };
            path = format!("{}{}", u.path(), u.query().map(|q| format!("?{q}")).unwrap_or_default());
        }
    }
    Ok(HttpRequest {
        scheme: if tgt.tls { "https".into() } else { "http".into() },
        host: tgt.host,
        port: tgt.port,
        method: method.to_string(),
        path,
        http_version: version,
        headers,
        body: body.to_vec(),
    })
}

/// Returns the end of the head (excluding the blank-line separator) and the first body byte.
fn head_span(raw: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = find(raw, b"\r\n\r\n") {
        Some((pos, pos + 4))
    } else {
        find(raw, b"\n\n").map(|pos| (pos, pos + 2))
    }
}

fn starts_with_ascii_case(line: &[u8], prefix: &[u8]) -> bool {
    line.len() >= prefix.len() && line[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Rewrites Content-Length while preserving the request's existing line endings and body.
fn update_content_length_exact(raw: &mut Vec<u8>) {
    let Some((head_end, body_start)) = head_span(raw) else {
        return;
    };
    let head = raw[..head_end].to_vec();
    let body_len = raw.len().saturating_sub(body_start);
    let head_text = String::from_utf8_lossy(&head);
    let mut lines = head_text.lines();
    let request_line = lines.next().unwrap_or("").trim_end_matches('\r');
    let method = request_line
        .split_ascii_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    let has_content_length = lines.clone().any(|line| {
        starts_with_ascii_case(line.trim_end_matches('\r').as_bytes(), b"content-length:")
    });
    let chunked = lines.any(|line| {
        let line = line.trim_end_matches('\r').to_ascii_lowercase();
        line.starts_with("transfer-encoding:") && line.contains("chunked")
    });
    let needs_content_length = !chunked
        && (body_len > 0 || matches!(method.as_str(), "POST" | "PUT" | "PATCH"));
    if chunked || (!has_content_length && !needs_content_length) {
        return;
    }

    let mut out = Vec::with_capacity(raw.len() + 32);
    let mut position = 0usize;
    while position < head.len() {
        let line_feed = find(&head[position..], b"\n");
        let line_end = line_feed.map(|offset| position + offset).unwrap_or(head.len());
        let content_end = if line_end > position && head[line_end - 1] == b'\r' {
            line_end - 1
        } else {
            line_end
        };
        let ending_end = if line_feed.is_some() { line_end + 1 } else { line_end };
        let content = &head[position..content_end];
        if starts_with_ascii_case(content, b"content-length:") {
            out.extend_from_slice(b"Content-Length: ");
            out.extend_from_slice(body_len.to_string().as_bytes());
        } else {
            out.extend_from_slice(content);
        }
        out.extend_from_slice(&head[content_end..ending_end]);
        position = ending_end;
    }

    if !has_content_length {
        let separator: &[u8] = if find(&head, b"\r\n").is_some() { b"\r\n" } else { b"\n" };
        if !out.ends_with(b"\n") {
            out.extend_from_slice(separator);
        }
        out.extend_from_slice(format!("Content-Length: {body_len}").as_bytes());
    }
    out.extend_from_slice(&raw[head_end..]);
    *raw = out;
}

/// Prepares a request for the wire.
///
/// - `normalize_line_endings`: rewrite the head with CRLF separators.
/// - `update_content_length`: recompute `Content-Length` unless chunked. When normalization is
///   disabled this preserves the existing line endings and updates only the header value.
///
/// With both options disabled the original bytes are sent verbatim, including malformed
/// separators, duplicate headers, and an incorrect or missing `Content-Length`.
pub fn prepare(raw: &[u8], normalize_line_endings: bool, update_content_length: bool) -> Vec<u8> {
    if !normalize_line_endings {
        let mut out = raw.to_vec();
        if update_content_length {
            update_content_length_exact(&mut out);
        }
        return out;
    }

    let (head, body) = split_head(raw);
    let head = String::from_utf8_lossy(head);
    let mut lines: Vec<String> = head.lines().map(|l| l.trim_end_matches('\r').to_string()).collect();
    while lines.last().map(|l| l.is_empty()).unwrap_or(false) {
        lines.pop();
    }
    if update_content_length {
        let chunked = lines
            .iter()
            .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));
        if !chunked {
            let method = lines.first().and_then(|l| l.split(' ').next()).unwrap_or("").to_ascii_uppercase();
            let idx = lines.iter().position(|l| l.to_ascii_lowercase().starts_with("content-length:"));
            let needs = !body.is_empty() || matches!(method.as_str(), "POST" | "PUT" | "PATCH");
            match (idx, needs) {
                (Some(i), _) => lines[i] = format!("Content-Length: {}", body.len()),
                (None, true) => lines.push(format!("Content-Length: {}", body.len())),
                _ => {}
            }
        }
    }
    let mut out = lines.join("\r\n").into_bytes();
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    out
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SendOptions {
    pub timeout_ms: u64,
    /// Experimental HTTP/2 transport (ALPN h2 over TLS, prior knowledge for cleartext).
    pub http2: bool,
    /// Normalize request line endings to CRLF and reconstruct the head.
    pub normalize_line_endings: bool,
    /// Recompute Content-Length. Disable for exact/malformed wire tests.
    pub update_content_length: bool,
    /// Override SNI (defaults to the target host).
    pub sni: Option<String>,
    pub max_response_bytes: usize,
}

impl Default for SendOptions {
    fn default() -> Self {
        SendOptions {
            timeout_ms: 30_000,
            http2: false,
            normalize_line_endings: true,
            update_content_length: true,
            sni: None,
            max_response_bytes: 64 * 1024 * 1024,
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum WireProtocol {
    #[default]
    Http1,
    Http2,
}

impl WireProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http1 => "HTTP/1.1",
            Self::Http2 => "HTTP/2",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RawExchange {
    pub target: Target,
    pub protocol: WireProtocol,
    #[serde(with = "crate::model::b64")]
    pub request_bytes: Vec<u8>,
    pub response: HttpResponse,
    pub elapsed_ms: f64,
    pub ttfb_ms: f64,
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn build_tls_config(http2: bool) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("tls versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify(provider)))
        .with_no_client_auth();
    cfg.alpn_protocols = if http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Arc::new(cfg)
}

static TLS_HTTP1: LazyLock<Arc<rustls::ClientConfig>> = LazyLock::new(|| build_tls_config(false));
static TLS_HTTP2: LazyLock<Arc<rustls::ClientConfig>> = LazyLock::new(|| build_tls_config(true));

fn tls_config(http2: bool) -> Arc<rustls::ClientConfig> {
    if http2 {
        TLS_HTTP2.clone()
    } else {
        TLS_HTTP1.clone()
    }
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

struct PreparedHttp2 {
    request: http::Request<()>,
    body: Vec<u8>,
}

fn authority_for(target: &Target) -> String {
    let host = if target.host.contains(':') && !target.host.starts_with('[') {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    let default_port = (target.tls && target.port == 443) || (!target.tls && target.port == 80);
    if default_port {
        host
    } else {
        format!("{host}:{}", target.port)
    }
}

fn prepare_http2(raw: &[u8], target: &Target, opts: &SendOptions) -> Result<PreparedHttp2> {
    let mut parsed = parse_request(raw, target)?;
    let body = std::mem::take(&mut parsed.body);
    let scheme = if target.tls { "https" } else { "http" };
    let path = if parsed.path.starts_with('/') { parsed.path.clone() } else { format!("/{}", parsed.path) };
    let uri = format!("{scheme}://{}{path}", authority_for(target))
        .parse::<http::Uri>()
        .with_context(|| format!("invalid HTTP/2 URI for path {path:?}"))?;
    let method = http::Method::from_bytes(parsed.method.as_bytes())
        .with_context(|| format!("invalid HTTP/2 method {:?}", parsed.method))?;

    let mut headers = http::HeaderMap::new();
    let mut had_content_length = false;
    for (name, value) in parsed.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(lower.as_str(), "connection" | "proxy-connection" | "keep-alive" | "upgrade") {
            continue;
        }
        if opts.update_content_length && lower == "transfer-encoding" {
            continue;
        }
        if lower == "content-length" {
            had_content_length = true;
            if opts.update_content_length {
                continue;
            }
        }
        let header_name = HeaderName::from_bytes(lower.as_bytes())
            .with_context(|| format!("invalid HTTP/2 header name {name:?}"))?;
        let header_value = HeaderValue::from_bytes(value.as_bytes())
            .with_context(|| format!("invalid HTTP/2 header value for {name}"))?;
        headers.append(header_name, header_value);
    }
    if opts.update_content_length {
        let method_needs_length = matches!(parsed.method.as_str(), "POST" | "PUT" | "PATCH");
        if had_content_length || method_needs_length || !body.is_empty() {
            headers.append(
                http::header::CONTENT_LENGTH,
                HeaderValue::from_str(&body.len().to_string()).expect("decimal content length"),
            );
        }
    }

    let mut builder = http::Request::builder()
        .method(method)
        .uri(uri)
        .version(http::Version::HTTP_2);
    *builder.headers_mut().expect("request builder headers") = headers;
    let request = builder.body(()).context("build HTTP/2 request")?;
    Ok(PreparedHttp2 { request, body })
}

async fn send_h2_exchange(
    target: &Target,
    prepared: PreparedHttp2,
    opts: &SendOptions,
    start: Instant,
) -> Result<(HttpResponse, f64)> {
    let tcp = TcpStream::connect((target.host.as_str(), target.port))
        .await
        .with_context(|| format!("connect {}:{}", target.host, target.port))?;
    tcp.set_nodelay(true).ok();
    let io: Box<dyn Io> = if target.tls {
        let sni = opts.sni.clone().unwrap_or_else(|| target.host.clone());
        let name = rustls::pki_types::ServerName::try_from(sni.clone())
            .map_err(|_| anyhow!("invalid SNI {sni}"))?;
        let stream = tokio_rustls::TlsConnector::from(tls_config(true))
            .connect(name, tcp)
            .await
            .context("TLS handshake")?;
        let alpn = stream.get_ref().1.alpn_protocol();
        if alpn != Some(b"h2".as_slice()) {
            bail!("server did not negotiate HTTP/2 via ALPN (got {alpn:?})");
        }
        Box::new(stream)
    } else {
        Box::new(tcp)
    };

    let (mut client, connection) = h2::client::handshake(io).await.context("HTTP/2 handshake failed")?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let result = async {
        let PreparedHttp2 { request, body } = prepared;
        let (response_future, mut stream) = client
            .send_request(request, body.is_empty())
            .context("HTTP/2 send request failed")?;
        if !body.is_empty() {
            let data = Bytes::from(body);
            stream.reserve_capacity(data.len());
            while stream.capacity() < data.len() {
                match std::future::poll_fn(|context| stream.poll_capacity(context)).await {
                    Some(Ok(_)) => {}
                    Some(Err(error)) => return Err(anyhow!("HTTP/2 request body flow control: {error}")),
                    None => bail!("HTTP/2 stream closed before the request body was sent"),
                }
            }
            stream.send_data(data, true).context("HTTP/2 send data failed")?;
        }
        let response = response_future.await.context("HTTP/2 response failed")?;
        let ttfb = start.elapsed().as_secs_f64() * 1000.0;
        let status = StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let headers: Headers = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    value.to_str().map(String::from).unwrap_or_else(|_| String::from_utf8_lossy(value.as_bytes()).to_string()),
                )
            })
            .collect();
        let mut incoming = response.into_body();
        let mut body = Vec::new();
        while let Some(chunk) = incoming.data().await {
            let chunk = chunk.context("HTTP/2 response body failed")?;
            if body.len() >= opts.max_response_bytes {
                break;
            }
            let take = (opts.max_response_bytes - body.len()).min(chunk.len());
            body.extend_from_slice(&chunk[..take]);
        }
        Ok((
            HttpResponse {
                status: status.as_u16(),
                reason: status.canonical_reason().unwrap_or("").to_string(),
                http_version: "HTTP/2.0".into(),
                headers,
                body,
            },
            ttfb,
        ))
    }
    .await;
    connection_task.abort();
    result
}

/// Sends raw request bytes to `target` and reads one response.
pub async fn send(target: &Target, raw: &[u8], opts: &SendOptions) -> Result<RawExchange> {
    let timeout = Duration::from_millis(opts.timeout_ms.max(100));
    let start = Instant::now();
    if opts.http2 {
        let prepared = prepare_http2(raw, target, opts)?;
        let request_bytes = prepare(raw, true, opts.update_content_length);
        let (response, ttfb) = tokio::time::timeout(timeout, send_h2_exchange(target, prepared, opts, start))
            .await
            .map_err(|_| anyhow!("timed out after {} ms", timeout.as_millis()))??;
        return Ok(RawExchange {
            target: target.clone(),
            protocol: WireProtocol::Http2,
            request_bytes,
            response,
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
            ttfb_ms: ttfb,
        });
    }

    let bytes = prepare(raw, opts.normalize_line_endings, opts.update_content_length);
    let is_head = bytes.len() >= 4 && bytes[..4].eq_ignore_ascii_case(b"HEAD");
    let fut = async {
        let tcp = TcpStream::connect((target.host.as_str(), target.port))
            .await
            .with_context(|| format!("connect {}:{}", target.host, target.port))?;
        tcp.set_nodelay(true).ok();
        let mut io: Box<dyn Io> = if target.tls {
            let sni = opts.sni.clone().unwrap_or_else(|| target.host.clone());
            let name = rustls::pki_types::ServerName::try_from(sni.clone())
                .map_err(|_| anyhow!("invalid SNI {sni}"))?;
            let conn = tokio_rustls::TlsConnector::from(tls_config(false))
                .connect(name, tcp)
                .await
                .context("TLS handshake")?;
            Box::new(conn)
        } else {
            Box::new(tcp)
        };
        io.write_all(&bytes).await?;
        io.flush().await?;
        read_response(&mut io, is_head, opts.max_response_bytes, start).await
    };
    let (response, ttfb) = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow!("timed out after {} ms", timeout.as_millis()))??;
    Ok(RawExchange {
        target: target.clone(),
        protocol: WireProtocol::Http1,
        request_bytes: bytes,
        response,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
        ttfb_ms: ttfb,
    })
}

/// Sends requests on independent connections and releases their final byte through a barrier.
/// All but the last byte is written and flushed first so connection and TLS latency do not
/// determine which request reaches the application first.
pub async fn send_race(target: &Target, raws: &[String], opts: &SendOptions) -> Vec<(usize, Result<RawExchange>)> {
    if raws.is_empty() {
        return Vec::new();
    }
    let barrier = Arc::new(tokio::sync::Barrier::new(raws.len()));
    let timeout = Duration::from_millis(opts.timeout_ms.max(100));
    let tasks = raws.iter().enumerate().map(|(index, raw)| {
        let target = target.clone();
        let barrier = barrier.clone();
        let bytes = prepare(raw.as_bytes(), opts.normalize_line_endings, opts.update_content_length);
        let is_head = bytes.len() >= 4 && bytes[..4].eq_ignore_ascii_case(b"HEAD");
        async move {
            let result = tokio::time::timeout(timeout, async {
                if bytes.is_empty() {
                    bail!("empty request");
                }
                let tcp = TcpStream::connect((target.host.as_str(), target.port))
                    .await
                    .with_context(|| format!("connect {}:{}", target.host, target.port))?;
                tcp.set_nodelay(true).ok();
                let mut io: Box<dyn Io> = if target.tls {
                    let sni = opts.sni.clone().unwrap_or_else(|| target.host.clone());
                    let name = rustls::pki_types::ServerName::try_from(sni.clone())
                        .map_err(|_| anyhow!("invalid SNI {sni}"))?;
                    let stream = tokio_rustls::TlsConnector::from(tls_config(false))
                        .connect(name, tcp)
                        .await
                        .context("TLS handshake")?;
                    Box::new(stream)
                } else {
                    Box::new(tcp)
                };
                let (prefix, final_byte) = bytes.split_at(bytes.len() - 1);
                io.write_all(prefix).await?;
                io.flush().await?;
                barrier.wait().await;
                let start = Instant::now();
                io.write_all(final_byte).await?;
                io.flush().await?;
                let (response, ttfb) = read_response(&mut io, is_head, opts.max_response_bytes, start).await?;
                Ok(RawExchange {
                    target: target.clone(),
                    protocol: WireProtocol::Http1,
                    request_bytes: bytes,
                    response,
                    elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
                    ttfb_ms: ttfb,
                })
            })
            .await
            .map_err(|_| anyhow!("timed out after {} ms", timeout.as_millis()))
            .and_then(|result| result);
            (index, result)
        }
    });
    // Each task returns its own error rather than cancelling the other racers.
    futures_util::future::join_all(tasks)
        .await
        .into_iter()
        .map(|(index, result)| (index, result))
        .collect()
}

/// Sends multiple requests back-to-back over one HTTP/1.1 connection and reads
/// their responses in order. No request is delayed for the prior response.
pub async fn send_pipeline(
    target: &Target,
    raws: &[String],
    opts: &SendOptions,
) -> Result<Vec<RawExchange>> {
    if opts.http2 {
        bail!("pipeline transport only supports HTTP/1.1");
    }
    if raws.is_empty() {
        return Ok(Vec::new());
    }
    let timeout = Duration::from_millis(opts.timeout_ms.max(100));
    let prepared: Vec<Vec<u8>> = raws
        .iter()
        .map(|raw| prepare(raw.as_bytes(), opts.normalize_line_endings, opts.update_content_length))
        .collect();
    let start = Instant::now();
    let fut = async {
        let tcp = TcpStream::connect((target.host.as_str(), target.port))
            .await
            .with_context(|| format!("connect {}:{}", target.host, target.port))?;
        tcp.set_nodelay(true).ok();
        let mut io: Box<dyn Io> = if target.tls {
            let sni = opts.sni.clone().unwrap_or_else(|| target.host.clone());
            let name = rustls::pki_types::ServerName::try_from(sni.clone())
                .map_err(|_| anyhow!("invalid SNI {sni}"))?;
            let stream = tokio_rustls::TlsConnector::from(tls_config(false))
                .connect(name, tcp)
                .await
                .context("TLS handshake")?;
            Box::new(stream)
        } else {
            Box::new(tcp)
        };
        for bytes in &prepared {
            io.write_all(bytes).await?;
        }
        io.flush().await?;
        let mut buffer = Vec::with_capacity(16 * 1024);
        let mut exchanges = Vec::with_capacity(prepared.len());
        for (raw, bytes) in raws.iter().zip(&prepared) {
            let request_start = Instant::now();
            let is_head = bytes.len() >= 4 && bytes[..4].eq_ignore_ascii_case(b"HEAD");
            let (response, ttfb) = read_response_buffered(&mut io, &mut buffer, is_head, opts.max_response_bytes, start).await?;
            exchanges.push(RawExchange {
                target: target.clone(),
                protocol: WireProtocol::Http1,
                request_bytes: bytes.clone(),
                response,
                elapsed_ms: request_start.elapsed().as_secs_f64() * 1000.0,
                ttfb_ms: ttfb,
            });
            let _ = raw;
        }
        Ok::<_, anyhow::Error>(exchanges)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| anyhow!("pipeline timed out after {} ms", timeout.as_millis()))?
}

async fn read_response(io: &mut Box<dyn Io>, is_head: bool, max: usize, start: Instant) -> Result<(HttpResponse, f64)> {
    let mut buffer = Vec::with_capacity(16 * 1024);
    read_response_buffered(io, &mut buffer, is_head, max, start).await
}

async fn read_response_buffered(
    io: &mut Box<dyn Io>,
    buffer: &mut Vec<u8>,
    is_head: bool,
    max: usize,
    start: Instant,
) -> Result<(HttpResponse, f64)> {
    let mut tmp = vec![0u8; 32 * 1024];
    let mut ttfb = None;
    loop {
        let mut hdrs = [httparse::EMPTY_HEADER; 256];
        let mut resp = httparse::Response::new(&mut hdrs);
        match resp.parse(buffer) {
            Ok(httparse::Status::Complete(n)) => {
                let status = resp.code.unwrap_or(0);
                let reason = resp.reason.unwrap_or("").to_string();
                let version = format!("HTTP/1.{}", resp.version.unwrap_or(1));
                let headers: Headers = resp
                    .headers
                    .iter()
                    .map(|h| (h.name.to_string(), String::from_utf8_lossy(h.value).to_string()))
                    .collect();
                if (100..200).contains(&status) && status != 101 {
                    buffer.drain(..n);
                    continue;
                }
                buffer.drain(..n);
                let no_body = is_head || status == 204 || status == 304 || status == 101;
                let chunked = header_get(&headers, "transfer-encoding")
                    .map(|v| v.to_ascii_lowercase().contains("chunked"))
                    .unwrap_or(false);
                let clen = header_get(&headers, "content-length").and_then(|v| v.trim().parse::<usize>().ok());
                let mut body = Vec::new();
                if !no_body {
                    if chunked {
                        body = read_chunked_buffered(io, buffer, max).await?;
                    } else if let Some(len) = clen {
                        let mut remaining = len;
                        while remaining > 0 {
                            if !buffer.is_empty() {
                                let take = remaining.min(buffer.len());
                                let bytes: Vec<u8> = buffer.drain(..take).collect();
                                let keep = max.saturating_sub(body.len()).min(bytes.len());
                                body.extend_from_slice(&bytes[..keep]);
                                remaining -= take;
                                continue;
                            }
                            let count = io.read(&mut tmp).await?;
                            if count == 0 {
                                break;
                            }
                            let take = remaining.min(count);
                            let keep = max.saturating_sub(body.len()).min(take);
                            body.extend_from_slice(&tmp[..keep]);
                            remaining -= take;
                            if take < count {
                                buffer.splice(0..0, tmp[take..count].iter().copied());
                            }
                        }
                    } else {
                        body.extend(buffer.drain(..));
                        loop {
                            let count = match io.read(&mut tmp).await {
                                Ok(count) => count,
                                Err(_) => 0,
                            };
                            if count == 0 || body.len() >= max {
                                break;
                            }
                            let keep = max.saturating_sub(body.len()).min(count);
                            body.extend_from_slice(&tmp[..keep]);
                        }
                    }
                }
                let ttfb = ttfb.unwrap_or_else(|| start.elapsed().as_secs_f64() * 1000.0);
                return Ok((HttpResponse { status, reason, http_version: version, headers, body }, ttfb));
            }
            Ok(httparse::Status::Partial) => {}
            Err(e) => {
                if !buffer.is_empty() {
                    bail!(
                        "invalid HTTP response: {e}: {:?}",
                        String::from_utf8_lossy(&buffer[..buffer.len().min(200)])
                    );
                }
            }
        }
        let count = io.read(&mut tmp).await?;
        if ttfb.is_none() {
            ttfb = Some(start.elapsed().as_secs_f64() * 1000.0);
        }
        if count == 0 {
            if buffer.is_empty() {
                bail!("connection closed without response");
            }
            bail!("connection closed mid-response");
        }
        buffer.extend_from_slice(&tmp[..count]);
        if buffer.len() > 1024 * 1024 && find(buffer, b"\r\n\r\n").is_none() {
            bail!("response head too large");
        }
    }
}

async fn read_chunked_buffered(io: &mut Box<dyn Io>, pending: &mut Vec<u8>, max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = vec![0u8; 32 * 1024];
    async fn fill(io: &mut Box<dyn Io>, pending: &mut Vec<u8>, tmp: &mut [u8]) -> Result<bool> {
        let count = io.read(tmp).await?;
        if count == 0 {
            return Ok(false);
        }
        pending.extend_from_slice(&tmp[..count]);
        Ok(true)
    }
    loop {
        let line_end = loop {
            if let Some(position) = find(pending, b"\r\n") {
                break position;
            }
            if !fill(io, pending, &mut tmp).await? {
                return Ok(out);
            }
        };
        let size_line = String::from_utf8_lossy(&pending[..line_end]).to_string();
        let size = usize::from_str_radix(size_line.split(';').next().unwrap_or("0").trim(), 16)
            .map_err(|_| anyhow!("bad chunk size {size_line:?}"))?;
        pending.drain(..line_end + 2);
        if size == 0 {
            loop {
                let trailer_end = loop {
                    if let Some(position) = find(pending, b"\r\n") {
                        break Some(position);
                    }
                    if !fill(io, pending, &mut tmp).await? {
                        break None;
                    }
                };
                let Some(trailer_end) = trailer_end else {
                    return Ok(out);
                };
                pending.drain(..trailer_end + 2);
                if trailer_end == 0 {
                    return Ok(out);
                }
            }
        }
        while pending.len() < size + 2 {
            if !fill(io, pending, &mut tmp).await? {
                let keep = max.saturating_sub(out.len()).min(pending.len().min(size));
                out.extend_from_slice(&pending[..keep]);
                pending.clear();
                return Ok(out);
            }
        }
        let keep = max.saturating_sub(out.len()).min(size);
        out.extend_from_slice(&pending[..keep]);
        pending.drain(..size + 2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_fixes_length_and_crlf() {
        let raw = b"POST /x HTTP/1.1\nHost: a\nContent-Length: 1\n\nhello";
        let out = prepare(raw, true, true);
        assert_eq!(out, b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello");
    }

    #[test]
    fn prepare_exact_wire_preserves_bytes() {
        let raw = b"POST /x HTTP/1.1\nHost: a\nContent-Length: 1\n\nhello";
        let out = prepare(raw, false, false);
        assert_eq!(out, raw);
    }

    #[test]
    fn prepare_exact_wire_can_update_only_content_length() {
        let raw = b"POST /x HTTP/1.1\nHost: a\nContent-Length: 1\n\nhello";
        let out = prepare(raw, false, true);
        assert_eq!(out, b"POST /x HTTP/1.1\nHost: a\nContent-Length: 5\n\nhello");
    }

    #[test]
    fn prepare_exact_wire_inserts_missing_content_length() {
        let raw = b"POST /x HTTP/1.1\r\nHost: a\r\n\r\nhello";
        let out = prepare(raw, false, true);
        assert_eq!(out, b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello");
    }

    #[test]
    fn prepare_exact_wire_rewrites_duplicate_lengths_and_preserves_crlf() {
        let raw = b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nhello";
        let out = prepare(raw, false, true);
        assert_eq!(
            out,
            b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello"
        );
    }

    #[test]
    fn old_send_options_deserialize_with_safe_defaults() {
        let options: SendOptions = serde_json::from_str(
            r#"{"timeout_ms":1500,"update_content_length":false,"sni":null,"max_response_bytes":1024}"#,
        )
        .unwrap();
        assert!(options.normalize_line_endings);
        assert!(!options.update_content_length);
        assert!(!options.http2);
    }

    #[test]
    fn parse_absolute_form() {
        let r = parse_request(b"GET http://foo.com:8080/a?b HTTP/1.1\r\n\r\n", &Target::new("x", 443, true)).unwrap();
        assert_eq!(r.host, "foo.com");
        assert_eq!(r.port, 8080);
        assert_eq!(r.path, "/a?b");
        assert!(!r.is_tls());
    }

    #[test]
    fn target_parse() {
        assert_eq!(Target::parse("https://a.com").unwrap(), Target::new("a.com", 443, true));
        assert_eq!(Target::parse("http://a.com:8080/x").unwrap(), Target::new("a.com", 8080, false));
        assert_eq!(Target::parse("a.com:8443").unwrap(), Target::new("a.com", 8443, true));
    }

    #[tokio::test]
    async fn exact_wire_roundtrip_sends_lf_verbatim() {
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let raw = b"POST /smuggle HTTP/1.1\nHost: localhost\nContent-Length: 1\n\nhello";
        let expected = raw.to_vec();
        let expected_len = expected.len();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut captured = Vec::new();
            let mut chunk = [0u8; 1024];
            while captured.len() < expected_len {
                let len = socket.read(&mut chunk).await.unwrap();
                if len == 0 {
                    break;
                }
                captured.extend_from_slice(&chunk[..len]);
            }
            let _ = tx.send(captured);
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });

        let options = SendOptions {
            normalize_line_endings: false,
            update_content_length: false,
            ..SendOptions::default()
        };
        let exchange = send(&Target::new("127.0.0.1", port, false), raw, &options).await.unwrap();
        assert_eq!(exchange.response.status, 200);
        assert_eq!(rx.await.unwrap(), expected);
    }

    #[tokio::test]
    async fn http2_prior_knowledge_roundtrip() {
        use bytes::Bytes;
        use http::Response;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut connection = h2::server::handshake(socket).await.unwrap();
            let mut tx = Some(tx);
            while let Some(accepted) = connection.accept().await {
                let (request, mut respond) = accepted.unwrap();
                let tx = tx.take();
                tokio::spawn(async move {
                    let path = request.uri().path().to_string();
                    let content_length = request
                        .headers()
                        .get("content-length")
                        .and_then(|value| value.to_str().ok())
                        .map(String::from);
                    let mut request_body = request.into_body();
                    let mut received = Vec::new();
                    while let Some(chunk) = request_body.data().await {
                        received.extend_from_slice(&chunk.unwrap());
                    }
                    if let Some(tx) = tx {
                        let _ = tx.send((path, content_length, received));
                    }
                    let response = Response::builder()
                        .status(200)
                        .header("x-protocol", "h2")
                        .body(())
                        .unwrap();
                    let mut stream = respond.send_response(response, false).unwrap();
                    stream.send_data(Bytes::from_static(b"hello h2"), true).unwrap();
                });
            }
        });

        let raw = b"POST /h2 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\n\r\nhello";
        let options = SendOptions {
            http2: true,
            update_content_length: true,
            ..SendOptions::default()
        };
        let exchange = send(&Target::new("127.0.0.1", port, false), raw, &options).await.unwrap();
        assert_eq!(exchange.protocol, WireProtocol::Http2);
        assert_eq!(exchange.response.status, 200);
        assert_eq!(exchange.response.http_version, "HTTP/2.0");
        assert_eq!(exchange.response.body, b"hello h2");
        let (path, content_length, body) = rx.await.unwrap();
        assert_eq!(path, "/h2");
        assert_eq!(content_length.as_deref(), Some("5"));
        assert_eq!(body, b"hello");
    }

    #[test]
    fn http2_is_disabled_by_default() {
        assert!(!SendOptions::default().http2);
    }

    #[test]
    fn http2_preserves_mutated_content_length() {
        let raw = b"POST /h2 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nhello";
        let target = Target::new("localhost", 80, false);
        let opts = SendOptions { http2: true, update_content_length: false, ..SendOptions::default() };
        let prepared = prepare_http2(raw, &target, &opts).unwrap();
        assert_eq!(prepared.body, b"hello");
        let lengths: Vec<&str> = prepared
            .request
            .headers()
            .get_all(http::header::CONTENT_LENGTH)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        assert_eq!(lengths, vec!["1", "2"]);
        assert_eq!(prepared.request.uri().path(), "/h2");
    }

    #[tokio::test]
    async fn roundtrip_local_server() {
        use tokio::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 1024];
            let _ = s.read(&mut b).await.unwrap();
            s.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
                .await
                .unwrap();
        });
        let ex = send(&Target::new("127.0.0.1", port, false), b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", &SendOptions::default())
            .await
            .unwrap();
        assert_eq!(ex.response.status, 200);
        assert_eq!(ex.response.body, b"hello world");
    }

    #[tokio::test]
    async fn pipeline_preserves_the_next_response() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (captured_tx, captured_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            let mut chunk = [0u8; 1024];
            while received.windows(4).filter(|window| *window == b"\r\n\r\n").count() < 2 {
                let count = socket.read(&mut chunk).await.unwrap();
                if count == 0 {
                    break;
                }
                received.extend_from_slice(&chunk[..count]);
            }
            let _ = captured_tx.send(received);
            socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none\
                      HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ntwo\r\n0\r\n\r\n",
                )
                .await
                .unwrap();
        });
        let requests = vec![
            "GET /one HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n".to_string(),
            "GET /two HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_string(),
        ];
        let exchanges = send_pipeline(
            &Target::new("127.0.0.1", port, false),
            &requests,
            &SendOptions::default(),
        )
        .await
        .unwrap();
        let captured = captured_rx.await.unwrap();
        assert_eq!(captured.windows(4).filter(|window| *window == b"GET ").count(), 2);
        assert_eq!(exchanges.len(), 2);
        assert_eq!(exchanges[0].response.body, b"one");
        assert_eq!(exchanges[1].response.body, b"two");
    }
}
