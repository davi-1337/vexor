# VQL (Vexor Query Language) Reference

VQL filters flows in the Desktop UI (`HTTP History`, `Intercept Filter`, `Drop Filter`), the `vexor flows` CLI, and the `vexor_flows_search` MCP tool.

## Syntax

- Terms have the form `key<op>value`:
  - `:` — case-insensitive substring / smart match (`host:api`, `status:2xx`, `status:400-499`)
  - `=` — case-insensitive exact match (`method=POST`)
  - `!=` — not equal (`status!=200`)
  - `~` — regular expression (`path~"^/api/v[0-9]+/users"`)
  - `>`, `>=`, `<`, `<=` — numeric comparisons (`status>=500`, `len>10000`, `time>=500`)
- Bare words match the full URL (`graphql` is shorthand for `url:graphql`).
- Boolean combinators:
  - Space or `and` / `&&` -> logical AND
  - `or` / `||` -> logical OR
  - `-term`, `!term`, or `not <expr>` -> negation
  - Parentheses `(...)` group expressions

## Fields

| Key | Description | Examples |
|-----|-------------|----------|
| `host` | Request hostname | `host:api.example.com` |
| `method` | HTTP method | `method:POST`, `(method:PUT or method:DELETE)` |
| `path` | Path + query string | `path:/v1/admin`, `path~"^/graphql"` |
| `url` | Full URL | `url:oauth` |
| `status` | HTTP status code / class / range | `status:200`, `status:2xx`, `status:400-499`, `status:>=500` |
| `mime` | MIME type or category (`html`, `json`, `script`, `xml`, `image`) | `mime:json` |
| `ext` | URL file extension | `-ext:png -ext:woff2 -ext:css` |
| `browser` | Managed Vexor browser ID | `browser:b1`, `browser:b2` |
| `source` | `proxy`, `logger`, `repeater`, or `intruder` | `source:logger`, `source:repeater` |
| `scope` | In-scope boolean | `scope:true` |
| `len` / `reqlen` | Response / request body length in bytes | `len:>5000`, `reqlen:>0` |
| `time` | Response duration in milliseconds | `time:>1000` |
| `port` / `scheme` | Destination port / `http` or `https` | `port:8443`, `scheme:http` |
| `req` | Raw request text (headers + body) | `req:"Authorization: Bearer"` |
| `resp` | Decoded raw response text (headers + body) | `resp:"eyJ"` |
| `body` / `reqbody` | Decoded response / request body | `body:"admin":true` |
| `header` / `reqheader` / `respheader` | Header lines | `respheader:"set-cookie"` |
| `param` | URL query or form parameter name | `param:redirect_uri` |
| `tag` / `color` | User/AI flow tag or highlight color | `tag:idor`, `color:red` |
| `title` | HTML `<title>` | `title:Dashboard` |
| `ws` / `edited` / `error` | Booleans (`true` / `false`) | `ws:true`, `edited:true` |
| `has` | `resp`, `params`, `notes`, `tags`, `error` | `has:params`, `has:notes` |
