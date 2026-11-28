# Experimental HTTP/2 Send Mode

HTTP/2 is an **opt-in experimental transport** for Vexor Logger/Repeater. It is **off by
default**. Ordinary Repeater and Logger traffic remains byte-exact HTTP/1.1 with the same
defaults as before.

Use this reference when testing HTTP/2 negotiation, H2.CL-style desynchronization,
HTTP/1-to-H2 downgrade behavior, or whether a stack accepts a mutated Content-Length.
Read [../SKILL.md](../SKILL.md) first for mandatory authorization, evidence, Logger, Repeater,
and finding rules. For HTTP/1.1 exact-wire smuggling and parser differentials, see
[smuggling.md](smuggling.md).

## Activate HTTP/2

| Surface | How |
|---|---|
| Repeater GUI | Enable **HTTP/2 (experimental)** in the request toolbar. |
| MCP `vexor_http_send` | Set `"options": { "http2": true, ... }`. |
| MCP `vexor_repeater_send` / `vexor_repeater_create` | Same `options` object. |
| REST `/api/v1/http/send`, `/api/v1/repeater/send`, `/tabs` | Same `options.http2` field. |
| CLI | `vexor http <target> <file> --http2` or `vexor repeater <target> <file> --http2`. |
| Existing tab | Enable the checkbox and send again; options persist in the tab. |

HTTP/2 is selected per send/tab. There is no global default switch.

## Transport behavior

- **TLS**: ALPN offers `h2` (with `http/1.1` as fallback). Vexor requires the server to
  negotiate `h2`; otherwise the send fails instead of silently using HTTP/1.1.
- **Cleartext**: HTTP/2 prior knowledge (h2c). Vexor does **not** perform
  `Upgrade: h2c` negotiation; the first bytes are the HTTP/2 connection preface.
- **TLS certificate verification** is disabled for this local testing client, just like
  HTTP/1.1 raw sends. `options.sni` still controls SNI.
- **Redirects, cookies, Browser state, Match & Replace, and Intercept do not apply.**
  Supply every required header explicitly.
- **Timeout** covers connection, TLS, handshake, request, response headers, and body.

The response appears normally in Repeater/History. The flow `http_version` is set to
`HTTP/2`, and the Repeater history entry exposes `protocol: "http2"` (older entries
default to `http1`). The Repeater response toolbar shows an `HTTP/2` badge.

## Request conversion

The editor still speaks the HTTP/1.1-shaped raw format because that is how operators and
captured traffic are represented. In HTTP/2 mode it is converted to:

- `:method` from the request method;
- `:scheme` from target TLS;
- `:authority` from target host/port;
- `:path` from the request path;
- regular headers from the raw editor;
- DATA from the body.

Rules and limitations:

1. HTTP/1 connection-specific headers are removed (`connection`, `proxy-connection`,
   `keep-alive`, `upgrade`).
2. HTTP header names are normalized to lowercase; invalid names/values fail before send.
3. `normalize_line_endings` and Exact Wire do **not** describe HTTP/2 frames. HTTP/2 is
   binary framing and has no CRLF line endings. The flag is ignored in H2 mode.
4. With `update_content_length: true`, Vexor removes existing Content-Length/
   Transfer-Encoding headers and writes one accurate Content-Length for the DATA body.
5. With `update_content_length: false`, Existing Content-Length values are preserved,
   including duplicate values. This is the mutation mode for H2.CL-style tests. The DATA
   body is still the editor body.
6. The Rust `h2` stack rejects illegal connection-specific headers, including
   `transfer-encoding`. Therefore H2.TE header injection is **not supported** by this
   experimental client. Use HTTP/1.1 exact-wire mode for TE.CL/CL.TE HTTP/1 tests or a
   dedicated lower-level HTTP/2 frame tool if raw H2 frames are required.
7. The client cannot author arbitrary HPACK blocks, malformed frame lengths, custom
   SETTINGS/PING behavior, arbitrary pseudo-headers, extended CONNECT, or HTTP/3.
8. The Escaped/Hex request views show the HTTP/1.1-shaped source. They do **not** expose
   generated HPACK/frame bytes. This is explicitly surfaced in the UI as
   “HTTP/2 source view / HPACK frames hidden”.
9. Request bodies are sent with h2 flow control. Large bodies are supported, subject to
   timeout and `max_response_bytes`.

## H2.CL mutation example

Capture a normal request and inspect the exact identity/request headers first. Then choose
one controlled mutation:

```json
{
  "target": {
    "host": "front-end.example.test",
    "port": 443,
    "tls": true
  },
  "raw_request": "POST /v1/transfer HTTP/1.1\r\nHost: front-end.example.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\nGET /admin HTTP/1.1\r\nHost: front-end.example.test\r\n\r\n",
  "options": {
    "http2": true,
    "normalize_line_endings": false,
    "update_content_length": false,
    "timeout_ms": 30000,
    "max_response_bytes": 67108864
  }
}
```

The HTTP/2 client sends the declared Content-Length separately from the DATA body. The
server/front-end may accept, reject, or desynchronize according to its own parser. Vexor
only transmits; the target's behavior is the observation.

This client cannot inject a Transfer-Encoding header because the h2 stack rejects it.
Do not claim an H2.TE test was performed with this path.

## Safe comparison workflow

1. Capture the HTTP/1.1 baseline and inspect it with `vexor_flow_get`.
2. In a new Repeater tab, keep the baseline unchanged and record the exact headers/body.
3. Enable HTTP/2 only for the comparison send.
4. Set `update_content_length` according to the hypothesis:
   - true: valid H2 request with corrected body length;
   - false: preserve the raw CL value(s) for mutation.
5. Send once, inspect status/headers/body and the resulting flow.
6. Send the matching HTTP/1.1 request in a separate tab and compare with `vexor_compare`.
7. Annotate both flows. Create a finding only after confirming observable impact and
   reproducibility; cite flow IDs from the active project.

Do not leave HTTP/2 enabled on tabs used for ordinary baseline/HTTP1 operations—toggle it
back off or use a separate tab.

## Evidence and history

- HTTP/2 sends are recorded as `source=logger` or `source=repeater` like any other direct
  send.
- If the request cannot be represented as a flow, `entry.flow_id` may be null; keep the
  raw request and result notes, and do not invent a flow ID.
- The History table may render `req_raw` as HTTP/1.1-shaped text. `flow.http_version` and
  `entry.protocol` are the authoritative protocol indicators.
- Capture the full status, response headers, and body bytes; do not cite a Repeater protocol
  badge as proof of target behavior by itself.

## Troubleshooting

| Symptom | Meaning / action |
|---|---|
| TLS server negotiates `http/1.1` | Vexor refuses to silently downgrade; the target did not advertise h2. Check the host/SNI or use HTTP/1.1 intentionally. |
| `HTTP/2 handshake failed` | Server does not speak prior-knowledge h2 on cleartext, or ALPN/endpoint is wrong. Use TLS with an h2-capable host or confirm h2c. |
| `HTTP/2 send request failed: malformed headers` | A header is illegal in HTTP/2 (for example Transfer-Encoding/Connection), or a header name/value is invalid. Remove it; H2.TE is not representable through this client. |
| `HTTP/2 response failed` / stream reset | The server rejected the stream, often because the CL mutation was detected or the endpoint is protocol-incompatible. Inspect response/error and compare with HTTP/1.1. |
| Empty/odd response body | The h2 body was reset or capped by `max_response_bytes`. Read status/headers and retry only with authorization and a reasoned limit. |
| No flow in History | The raw input failed to parse into a flow ID, or the tab was not saved. Keep the raw request and error; do not cite a nonexistent ID. |
| Server works in browser but not Repeater | Repeater does not carry browser cookies, client hints, redirects, or JavaScript state. Copy required headers explicitly. |

## Safety boundaries

- Use isolated test targets for desync, CL mutation, and parser differential experiments.
- Do not run HTTP/2 mutation tests against production or shared customer traffic without
  explicit authorization.
- Keep request volume low. Do not automate broad pseudo-header or frame fuzzing with this
  client; it is not a frame fuzzer.
- Exact-wire HTTP/1.1 remains the default and is the appropriate mode for CRLF/header
  byte-exact tests. HTTP/2 is experimental and opt-in.
