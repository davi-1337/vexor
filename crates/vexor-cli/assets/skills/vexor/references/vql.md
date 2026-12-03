# VQL (Vexor Query Language) Reference

VQL is the single filter language for HTTP History, Intercept Filter, Drop Filter, the
`vexor flows` CLI, the local REST API, and the `vexor_flows_search` MCP tool. It is
implemented once in `crates/vexor-core/src/filter.rs`; the UI and every client therefore
see identical semantics. This reference describes the implemented behavior, not an
idealized query language.

## Contents

- [Execution model](#execution-model)
- [Grammar and precedence](#grammar-and-precedence)
- [Quoting and escaping](#quoting-and-escaping)
- [Operators](#operators)
- [Field reference](#field-reference)
- [Status classes and numbers](#status-classes-and-numbers)
- [Full-text fields and cost](#full-text-fields-and-cost)
- [Pagination and performance](#pagination-and-performance)
- [Scope and project isolation](#scope-and-project-isolation)
- [Recipes](#recipes)
- [Evidence recipes for findings](#evidence-recipes-for-findings)
- [Anti-patterns](#anti-patterns)

## Execution model

A query is parsed into an expression tree. Empty or whitespace-only input is `True` and
matches every flow. Each expression is evaluated against a lightweight `FlowSummary`
(newest flow first), and only fields in the full-text set cause the engine to load the
complete flow from SQLite.

- Simple fields (`host`, `method`, `status`, `len`, `browser`, ...) never load a body.
- Full fields (`req`, `resp`, `body`, `reqbody`, `header`, `reqheader`, `respheader`,
  `param`) lazily load the full flow at most once per flow per query.
- AND/OR short-circuit left to right. Put cheap, selective terms first.
- An invalid query is an error (`VQL syntax error: ...`), not an empty result set.

`vexor_flows_search` returns `{ "total": <matched count>, "flows": [<summary>...] }`.
`total` is the number of matching flows before `limit`/`offset`.

## Grammar and precedence

```text
query      := or_expr
or_expr    := and_expr (("or" | "||" | "|") and_expr)*
and_expr   := unary (("and" | "&&" | "&")? unary)*      # juxtaposition is AND
unary      := ("not" | "!") unary | "-" term | "(" or_expr ")" | term
term       := bare_word | key op value
op         := ":" | "=" | "!=" | "~" | ">" | ">=" | "<" | "<="
              (":>=", ":<=", ":>", ":<", ":~", ":=" are accepted aliases)
```

Precedence, strongest to weakest:

1. `not` / `!` / leading `-`
2. AND: `and`, `&&`, `&`, or whitespace
3. OR: `or`, `||`, `|`

Consequences:

- `a or b and c` is `a or (b and c)`.
- `not a and b` is `(not a) and b`.
- Parenthesize any mixed OR/AND expression.
- `-term` is negation only when the token starts with `-` and has more than one
  character. `-ext:png` means "not extension png".

Examples:

```text
host:api.target.example.com method:POST status:2xx -ext:png -ext:css -ext:js
path~"^/api/v[0-9]+/(users|accounts)" and (status:>=500 or error:true)
resp:"access_token" mime:json browser:b2 scope:true
(method:PUT or method:DELETE) has:params -scope:false
```

## Quoting and escaping

- Space separates terms; use `"..."` or `'...'` for values containing spaces.
- Backslash escapes the active quote and backslash. Other backslashes are preserved, so
  regex escapes such as `\d`, `\.`, `\/` work inside quotes.
- An unterminated quote is a parse error.
- A quote that starts a token makes that whole token a bare URL match. Compare:
  - `path:"foo bar"` — key `path`, contains value `foo bar`.
  - `"path:foo bar"` — bare URL match for the literal phrase `path:foo bar`.
- Parentheses at a token boundary group expressions. Parentheses inside a word (for
  example regex groups) are kept as part of the value; whitespace resets that nesting.
  Quote regexes that contain spaces or ambiguous parentheses.
- Key names are case-insensitive. String matching is case-insensitive for `:`/`=`/`!=`
  (ASCII folding); regexes are compiled with `(?i)`.
- `key:` with an empty value is a contains-empty test and matches everything. Do not use
  it as "field present"; use `has:...` or a positive value.

## Operators

| Operator | String semantics | Numeric semantics |
|---|---|---|
| `:` | Case-insensitive substring; for `mime`, matches full MIME or MIME kind | Exact value, inclusive `A-B` range, `Nxx` class, or comma list |
| `=` | Case-insensitive exact equality | Same numeric matching as `:` |
| `!=` | Case-insensitive **not exactly equal** (not "does not contain") | Numeric inequality; range/class values always evaluate true |
| `~` | Case-insensitive regular expression | Regex against the decimal string |
| `>`, `>=`, `<`, `<=` | Not useful on strings; parses numeric value | Numeric comparison |

Important details:

- `host:example.com` is a substring test and also matches `example.com.evil.test`.
  Prefer `host=api.target.example.com` when exactness matters.
- For header fields, any matching header line satisfies a positive operator. `!=` means
  "no header line contains the value". Prefer `-reqheader:"x-csrf-token"` for absence.
- For the multi-valued `tag` field, a positive operator matches any tag. `tag!=x` is true
  if any tag differs from `x`, so use `-tag:x` to mean "no tag matches x".
- Boolean values are false for `false`, `no`, `0`, `n` (case-insensitive); any other
  value is true. `!=` inverts the boolean comparison.
- A numeric field that is absent (pending response, no duration) never matches a numeric
  comparison, including `!=`. Use `has:resp`/`-has:resp` to split complete from pending
  flows.
- A numeric `!=` whose right side is a range or class (`2xx`, `400-499`) parses as a
  number, fails, and returns true for every flow that has that numeric field. Never use
  `status!=2xx`; use `-status:2xx`.

## Field reference

### Cheap summary fields

| Key | Exact semantics | Examples |
|---|---|---|
| `id` | Flow ID, project-local autoincrement | `id:>=1200`, `id:2255` |
| `host` | Request hostname without port | `host:api.target.example.com` |
| `method` | Request method | `method:POST`, `(method:PUT or method:PATCH)` |
| `path` | Path including query string; no fragment | `path:/v1/account`, `path~"^/graphql"` |
| `url` | Full URL (`scheme://authority/path?query`) | `url:oauth`, `url~"^https://api\\."` |
| `status` | Response status code; absent for pending/errored-before-response flows | `status:200`, `status:2xx`, `status:400-499`, `status:>=500` |
| `mime` | Full response `Content-Type` (lowercase, no parameters) or MIME kind; empty when no response | `mime:json`, `mime:html`, `mime:script`, `mime:image` |
| `ext` | Lowercase extension of the last path segment, max 8 chars; empty when none | `ext:php`, `-ext:png`, `-ext:woff2` |
| `len` | Raw response body length in bytes (before content decoding); absent when no response | `len:>5000`, `len:0` |
| `reqlen` | Raw request body length in bytes; always present (0 allowed) | `reqlen:>0`, `reqlen:0` |
| `time` | Response duration in milliseconds; absent when not recorded | `time:>1000`, `time:>=5000` |
| `port` | Destination port | `port:8443`, `port:443` |
| `scheme` | `http` or `https` (WebSocket upgrades normally use `https`) | `scheme:http` |
| `source` | `proxy`, `logger`, `repeater`, or `intruder` | `source:logger`, `-source:proxy` |
| `browser` | Vexor browser ID (`b1`, `b2`, ...); empty for Logger, Repeater, Intruder, and unattributed proxy traffic | `browser:b2`, `-browser:b1` |
| `title` | Decoded HTML `<title>`, first 64 KiB, max 120 chars; only for HTML | `title:Dashboard` |
| `tag` | Any user/AI tag on the flow | `tag:idor`, `-tag:noise` |
| `color` | Highlight color string | `color:red` |
| `scope` | Whether the flow is in current scope | `scope:true`, `-scope:false` |
| `edited` | True when Intercept modified this proxy flow | `edited:true` |
| `ws` | True for a WebSocket handshake flow | `ws:true` |
| `error` | True/false boolean, or substring match on error text | `error:true`, `error:"TLS handshake"` |
| `has` | Presence test; see below | `has:resp`, `has:params` |

`mime` kinds produced by the engine: `HTML`, `JSON`, `script`, `CSS`, `image`, `XML`,
`text`, `font`, `binary`, and empty. `mime:json` matches both `application/json` and the
`JSON` kind. JSON served as `text/plain` has kind `text`; search the body instead.

`has` accepted values:

| Value | True when |
|---|---|
| `resp` / `response` | A response status exists (same as `status` being present) |
| `params` / `param` | The URL has a query string **or** the request body is non-empty (a heuristic, not parsed parameter names) |
| `notes` / `note` | Flow notes are non-empty. Notes text is not otherwise searchable |
| `tags` / `tag` | At least one tag exists |
| `error` | An error string exists |

Anything else in `has:` is false. `has` ignores the operator; negate the whole term with
`-has:resp` or `not has:note`. There is no `notes:` text field, no `host:port`
combination, and no `workspace`/`project` field: projects are isolated by the active
project, not filtered inside one query.

### Full-flow fields

These load the complete flow from SQLite.

| Key | Exact semantics | Cost notes |
|---|---|---|
| `req` | Raw HTTP/1.1-style request: request line, headers, body. HTTP/2/3 is normalized to HTTP/1.1 and a `Host` header is synthesized if absent | Scans headers and raw body |
| `reqbody` | Decoded request body only (`Content-Encoding` removed) | Narrower than `req` |
| `resp` | Decoded raw response: status line, headers, body. `Content-Encoding` is removed when decoding changes the body and `Content-Length` is adjusted; unsupported encodings fall back to raw bytes | Scans all headers plus body; expensive |
| `body` | Decoded response body only | Preferred over `resp` for body-only searches |
| `header` | Request **and** response header lines formatted as `Name: value` | Scans both directions |
| `reqheader` | Request header lines only | Narrower than `header` |
| `respheader` | Response header lines only | Narrower than `header` |
| `param` | Parameter **names** from the URL query, `application/x-www-form-urlencoded` body, or top-level keys of a JSON object body | Does not parse multipart, nested JSON, XML, or JSON arrays |

Full-field details:

- `resp` and `body` are false when the flow has no response.
- Header matching is over rendered lines, so `respheader:"set-cookie"` and
  `respheader:"access-control-allow-origin: *"` both work. Duplicate headers are
  separate lines.
- `param` is name-only. `param:redirect_uri` matches a query or form key; it does not
  match a value.
- Regex values are compiled once with the `(?i)` flag. Invalid regexes fail the query.
- Full-field evaluation is lazy and cached per flow, but each matching candidate flow is
  loaded separately.

## Status classes and numbers

Numeric matching is shared by `status`, `len`, `reqlen`, `time`, `port`, and `id`.

| Form | Meaning | Example |
|---|---|---|
| `N` | Exact numeric value | `status:204`, `port:8443` |
| `A-B` | Inclusive range | `status:400-499`, `len:100-1000` |
| `Nxx` | Hundreds class; exactly three characters ending in `xx` | `status:2xx` = 200-299, `status:5xx` = 500-599 |
| `N,M,...` | Comma-separated exact values | `status:200,201,302` |
| `>N`, `>=N`, `<N`, `<=N` | Comparison | `status:>=500`, `len:>10000`, `time:<250` |

Only one hyphen is interpreted as a range. `status:2xx` is preferred over
`status:200-299` for readability; both work. `status:20` does not match 200.
`status:0xx` is syntactically valid but no real HTTP response uses it.

## Full-text fields and cost

The engine evaluates the summary first and loads the full flow only when a term in the
full-flow set is reached. Costs to keep in mind:

- `body:` reads and decodes the response body; `resp:` additionally scans response
  headers and the status line. Prefer `body:` unless you need header text in the same
  term.
- `req:` scans request headers and raw body; `reqbody:` is cheaper for body-only text.
- `header:` scans and formats every header line in both directions; use `reqheader:` or
  `respheader:` when the direction is known.
- `param:` parses the query, form body, or top-level JSON object for every candidate.
- Negation does not avoid the load: `-resp:"secret"` still loads and scans each flow.
- OR branches can force a load even when the other branch matches, depending on order.
- A cheap term first in an AND clause prevents the load for non-matching flows.
- There is no full-text index. VQL scans candidate summaries in memory and loads bodies
  on demand. Narrow with `host`, `path`, `method`, `status`, `mime`, `browser`, and
  `source` before using body terms.
- Binary bodies are compared through lossy UTF-8 conversion; do not use text searches to
  prove the absence of bytes in binary content.
- Response titles are extracted only for HTML and only from the first 64 KiB.

## Pagination and performance

`vexor_flows_search` arguments:

```json
{ "query": "browser:b2 mime:json", "limit": 20, "offset": 0, "scope_only": true }
```

- MCP default `limit` is 50. The REST API default is 100; the API clamps `limit` to 2000.
- MCP default `offset` is 0.
- Results are newest-first by capture order.
- `total` is the full matched count; `limit` and `offset` apply after matching.
- `limit: 0` returns no flows but still returns `total`; use it to count before paging.
- Offsets are not stable while traffic is being captured. For deterministic evidence
  windows, filter by `id` or `time` rather than relying on large offsets:
  - `id:>=1200 and id:<=1280`
  - `id:>2200 source:logger`
- Paging does not cache the result set; each call re-evaluates the query.
- `scope_only: true` filters out-of-scope flows before matching, and `total` then counts
  only in-scope matches.
- Avoid `limit` above ~200 and never dump the full history into a conversation. Fetch
  summaries, choose IDs, then use `vexor_flow_get` for the few flows that matter.

## Scope and project isolation

- Scope is a project setting. `include` empty means "everything", then `exclude`
  removes matches. Patterns are case-insensitive and support:
  - `example.com`, `*.example.com` (also matches the apex), `api.example.com:8443/v1`
    (port and path prefix), and `re:<regex>` against the full URL.
- `scope:true` and `scope:false` use the scope computed at capture/settings-update time.
  Changing scope recomputes existing summaries.
- `scope_only` is an external pre-filter; it is not part of the VQL string.
- VQL never crosses projects. Flow IDs, findings, Repeater tabs, and scope belong to the
  active project. The same numeric flow ID can exist in another project and refer to a
  different flow. Confirm `vexor_status.project` before using an ID as evidence.
- `source:logger`, `source:repeater`, and `source:intruder` flows are recorded even when
  the proxy's `drop_filter` would discard equivalent proxy traffic. They are not tagged
  with a `browser` ID.
- `history_only_in_scope` is a UI display default, not a storage or API filter. Use
  `scope_only` or `scope:true` explicitly.

## Recipes

### Inventory and triage

```text
# JavaScript-heavy application traffic without static assets
browser:b2 -ext:png -ext:jpg -ext:jpeg -ext:gif -ext:css -ext:js -ext:woff -ext:woff2 -ext:svg

# JSON API calls
mime:json (status:2xx or status:4xx) -ext:map

# Completed vs pending/errored
has:resp
-has:resp

# Server errors and client errors
status:5xx
status:4xx -path:/logout

# Slow and large responses
time:>2000
len:>1000000

# WebSocket handshakes
ws:true

# Exact host, then narrow by path
host=api.target.example.com path:/v1/
```

### Sources and tools

```text
source:proxy browser:b2          # managed-browser traffic only
source:logger                    # one-off raw requests
source:repeater                  # persistent Repeater sends
source:intruder                  # Intruder results
-browser:b1                      # includes Logger/Repeater/Intruder (browser is empty)
```

To find traffic that is not from a managed browser, combine source terms instead of an
empty `browser:` term:

```text
(source:logger or source:repeater or source:intruder)
```

### Authentication and session material

```text
respheader:"set-cookie"
reqheader:"authorization"
reqheader:"authorization: bearer"
respheader:"www-authenticate"
resp:"eyJ"                        # JWT-looking base64 payload
param:state
param:redirect_uri
reqbody:"grant_type=password"
```

Use `vexor_flow_get` and `vexor_decode` for values. Never paste real tokens or cookies
into notes, findings, or chat.

### Object access and authorization

```text
# Candidate object endpoints with parameters
has:params (method:GET or method:PUT or method:PATCH or method:DELETE) mime:json

# A specific object across identities
path:/v1/account/123 (browser:b1 or browser:b2 or source:logger)

# Tenant/account identifiers in JSON bodies
reqbody:"account_id" method:POST

# Baseline and exploit evidence already tagged
tag:idor
(tag:baseline or tag:exploit)
```

### Browser, Logger, and Repeater together

```text
browser:b1 path:/v1/account/123            # browser-observed baseline
source:logger path:/v1/account/123         # controlled replay under another identity
source:repeater path:/v1/account/123       # persistent tab evidence
source:logger status:2xx mime:json         # successful logger probes
```

### Findings evidence

```text
# All flows cited in a report (use the actual IDs)
(id:42 or id:57)
id:>=42 and id:<=57

# Confirmed evidence sets
tag:confirmed
tag:idor and tag:confirmed
```

## Evidence recipes for findings

Use these as starting points, then replace IDs and hosts with the task's authorized
target and the IDs you actually inspected.

### Browser + Logger IDOR/BOLA

1. Confirm both identities and objects were observed:

   ```text
   path:/v1/account/123 (browser:b1 or browser:b2)
   ```

2. Confirm the controlled replay that proves cross-user access:

   ```text
   source:logger path:/v1/account/123 status:2xx mime:json
   ```

3. Fetch each result with `vexor_flow_get`, verify the identity in the request
   (`Authorization`/`Cookie`) and the other user's data in the decoded response, then
   annotate:

   ```json
   {
     "id": 57,
     "tags": ["idor", "exploit", "confirmed"],
     "notes": "User B request to User A object 123 returned User A data",
     "highlight": "red"
   }
   ```

   `vexor_flow_annotate` replaces the flow's metadata. Read the current tags, notes, and
   highlight first and resend all of them; omitting a field clears it.

4. Cite both baseline and exploit flow IDs in the finding. Keep IDs from the active
   project only.

### Repeater-backed finding

```text
source:repeater path:/v1/account/123 tag:confirmed
```

Repeater evidence is appropriate when the exploit depends on byte-level iteration or a
persistent human-reviewable tab. Do not create a tab just to make a finding look formal.

### Browser-only UI finding

```text
browser:b2 (path:/settings or path:/admin) status:2xx
resp:"<script" browser:b2
param:redirect_uri (path:/oauth or path:/authorize)
```

For XSS, prefer a unique benign marker in the request and verify reflected/stored
rendering in the DOM. The finding must cite the request flow and the response flow that
contains the marker; a screenshot alone is not sufficient evidence.

### Negative controls

```text
path:/v1/account/124 source:logger status:2xx    # object owned by the caller
path:/v1/account/123 source:logger status:403    # expected denial when secure
```

An authorization finding is not confirmed until the same request shape succeeds for the
wrong identity/object and the negative control behaves as expected.

## Anti-patterns

| Anti-pattern | Problem | Correct approach |
|---|---|---|
| `status!=2xx` | Numeric minus-class comparison returns true for every completed flow | `-status:2xx` |
| `host:example.com` | Substring also matches lookalike domains | `host=example.com` or scope |
| `browser:b1` for "all browser traffic" | It excludes unattributed Logger/Repeater/Intruder flows, and `b1` also matches `b10` | `browser=b1` for one exact ID; `source:proxy` when you mean proxy traffic |
| `browser:` (empty value) | Contains-empty matches every flow | Use positive IDs or source terms |
| `mime:` (empty value) | Matches everything | Use a concrete MIME or `has:resp` |
| `resp:"token"` first in a broad query | Loads and scans every body | Narrow with host/path/status/source first |
| `header:"cookie"` | Scans both directions | `reqheader:"cookie"` or `respheader:"set-cookie"` |
| `param:redirect_uri=https://...` | `param` matches names, not values | `param:redirect_uri` then inspect the flow |
| `notes:"admin"` | No notes text field exists | `has:notes` then `vexor_flow_get` |
| `"path:foo bar"` | Quoting the whole term makes it a bare URL phrase, not a `path` term | Quote only the value: `path:"foo bar"` |
| `a or b and c` | AND binds tighter than OR | Parenthesize |
| Huge `limit` / no pagination | Floods context and hides the evidence | Count with `limit:0`, page small, fetch exact IDs |
| Large unanchored regex over full bodies | Each candidate scans bytes; many full-body candidates multiply cost | Anchor and simplify; narrow with summary fields first |
| Searching binary with text terms | Lossy UTF-8 conversion | Inspect metadata or decode explicitly |
| Citing flow IDs from another project | IDs are project-local and can collide | Verify `vexor_status.project`, re-query in the active project |
