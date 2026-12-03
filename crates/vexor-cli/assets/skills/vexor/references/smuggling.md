# Smuggling and Parser-Differential Testing

This guide covers HTTP/1.1 request smuggling, parser differentials, and how to use Vexor
without Vexor's proxy or normalization becoming the experiment. Read
[../SKILL.md](../SKILL.md) and [http2.md](http2.md) first. Only test authorized,
isolated targets.

## What Vexor can and cannot observe

The Repeater and Logger raw clients connect **directly to the target**; they do not pass
through Vexor's mitmproxy listener. Exact-wire HTTP/1.1 mode writes the editor bytes
verbatim. This is intentional: Vexor's proxy, Match & Replace, and HTTP/1 normalization
must not interfere with the attack payload.

A backend-level smuggled request is generated **inside the target’s front-end/back-end
connection**. It is not a second browser/API request and normally does not create a second
Vexor HTTP History row. Do not expect Vexor to magically show the backend’s private
request. Evidence can be:

- a second HTTP response arriving on the same target connection;
- a response to a canary/pipelined request that was never sent as a client request;
- a timing difference between benign and malformed variants;
- target/back-end logs in an authorized lab;
- a status/body/header differential that proves the second request was processed.

Vexor records the outbound raw exchange and its response. The local smuggling validation
test in `vexor-core` uses a mock parser and confirms that one exact-wire payload containing
two request lines arrives unchanged and is parsed as two requests by the mock. This proves
the transport is not normalizing the payload; it does not prove any real target is
vulnerable.

## Use the raw path, not the browser proxy, for malformed payloads

Use Repeater/Logger exact-wire mode:

1. Set the tab target host/port/TLS.
2. Disable **Normalize CRLF** and **Recalculate Content-Length**, or use **Exact wire**.
3. Enable experimental HTTP/2 only if the endpoint requires h2.
4. Send the crafted payload as a single raw request.
5. Inspect the complete response, error, and any extra response bytes.
6. Use HTTP History to confirm the outbound flow and protocol.

For HTTP/1.1:

```json
"options": {
  "http2": false,
  "normalize_line_endings": false,
  "update_content_length": false,
  "timeout_ms": 30000,
  "max_response_bytes": 67108864
}
```

For HTTP/2, `http2:true`; keep `update_content_length:false` when testing H2.CL-style
mutation. The current h2 stack rejects Transfer-Encoding, so H2.TE cannot be emitted by
this client. See [http2.md](http2.md).

## Basic payload shape

A deliberately malformed CL/TE probe can place a second request after a chunk terminator:

```http
POST / HTTP/1.1
Host: target.example.test
Content-Length: 4
Transfer-Encoding: chunked

0

GET /canary HTTP/1.1
Host: target.example.test

```

Send the exact bytes from a file/stdin or the Repeater editor. The key is not the literal
payload above; it is that the target’s front-end and back-end disagree on framing.

Do not assume a response means success. Verify the front-end/back-end path in an isolated
authorized lab and use a harmless canary endpoint or log marker.

## Parser-differential workflow

1. **Baseline**: send a normal request and record status, headers, body length, timing,
   and exact flow ID.
2. **Framing mutation**: change only one axis at a time—CL value, TE placement, line
   endings, duplicate headers, method, or h2 mode.
3. **Canary**: if permitted, smuggle a request to a harmless endpoint and look for its
   response or a backend log.
4. **Connection observations**: use a small number of sequential runs; a desynced
   front-end/back-end connection can poison later requests. Stop and reset the target when
   behavior changes.
5. **Diff**: use `vexor_compare` on decoded responses when the same endpoint can be made
   deterministic. Timing and connection effects may matter more than a text diff.
6. **Evidence**: annotate the exact outbound flow ID and cite any response/backend evidence.
   A malformed payload alone is not a finding.

## Local automated validation

The core test suite includes:

```text
engine_sends_smuggling_payload_verbatim_and_target_parses_two_requests
```

It starts a local mock parser, sends a CL/TE payload through the engine’s exact-wire path,
asserts the target parser sees two request lines, asserts the bytes are unchanged, and
verifies the outbound exchange was recorded. Run it without opening the GUI:

```bash
cargo test -p vexor-core --lib engine::tests::engine_sends_smuggling_payload_verbatim_and_target_parses_two_requests -- --nocapture
```

This test validates transport integrity. It does not test a remote target and must not be
reported as a vulnerability.

## HTTP/2 parser differentials

Use HTTP/2 mode for:

- H2.CL-style tests where a Content-Length header is preserved while DATA carries a body;
- comparing an HTTP/1.1 baseline against a valid h2 request;
- downgrade tests through a front-end that handles both protocols.

Not supported by the h2 client:

- arbitrary HPACK blocks or table manipulation;
- malformed frame boundaries/lengths;
- H2.TE header injection (the h2 stack rejects Transfer-Encoding);
- extended CONNECT or HTTP/3.

If a test requires raw HTTP/2 frames, it needs a lower-level frame tool. Do not pretend
that normal h2 requests test malformed frame handling.

## Operational safety

- Use isolated lab targets for desync tests. Do not run against production or shared
  infrastructure without explicit authorization.
- Keep one variable per send and a low request rate.
- Reset/bounce the target connection when a front-end/back-end desync is suspected and
  authorized.
- Avoid automated mass probes; connection poisoning can affect other users.
- Never claim that “two rows in Vexor” is required for a smuggling finding. Backend
  behavior, response queues, timing, and controlled logs are the evidence; confirm with
  the target environment.
