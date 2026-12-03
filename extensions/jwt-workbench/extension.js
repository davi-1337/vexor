const JWT_RE = /\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\b/;

function defaultState(storage) {
  const s = storage && typeof storage === "object" ? storage : {};
  return {
    token: typeof s.token === "string" ? s.token : "",
    original_token: typeof s.original_token === "string" ? s.original_token : "",
    header_json: typeof s.header_json === "string" ? s.header_json : "",
    payload_json: typeof s.payload_json === "string" ? s.payload_json : "",
    signature: typeof s.signature === "string" ? s.signature : "",
    source_flow_id: s.source_flow_id || null,
    source_target: s.source_target || null,
    source_raw_request: typeof s.source_raw_request === "string" ? s.source_raw_request : ""
  };
}

function decodeTokenInto(state, rawToken) {
  const trimmed = String(rawToken || "").trim().replace(/^Bearer\s+/i, "");
  state.token = trimmed;
  const parts = trimmed.split(".");
  if (parts.length < 2) {
    state.header_json = "";
    state.payload_json = "";
    state.signature = "";
    return false;
  }
  const hRaw = vexor.base64UrlDecode(parts[0]);
  const pRaw = vexor.base64UrlDecode(parts[1]);
  const hObj = vexor.safeJson(hRaw, null);
  const pObj = vexor.safeJson(pRaw, null);
  state.header_json = hObj ? JSON.stringify(hObj, null, 2) : hRaw;
  state.payload_json = pObj ? JSON.stringify(pObj, null, 2) : pRaw;
  state.signature = parts[2] || "";
  return Boolean(hObj || pObj);
}

function rebuildToken(state, keepSignature) {
  const hObj = vexor.safeJson(state.header_json, null);
  const pObj = vexor.safeJson(state.payload_json, null);
  const hStr = hObj ? JSON.stringify(hObj) : state.header_json;
  const pStr = pObj ? JSON.stringify(pObj) : state.payload_json;
  const sig = keepSignature ? state.signature : "";
  state.token = `${vexor.base64UrlEncode(hStr)}.${vexor.base64UrlEncode(pStr)}.${sig}`;
  if (!keepSignature) state.signature = "";
}

function auditToken(state) {
  const issues = [];
  const h = vexor.safeJson(state.header_json, null);
  const p = vexor.safeJson(state.payload_json, null);
  if (!h || !p) return issues;
  const alg = String(h.alg || "").toLowerCase();
  if (!alg || alg === "none") {
    issues.push({ level: "error", text: "Algorithm is 'none' or missing — unsigned token!" });
  } else if (alg.startsWith("hs")) {
    issues.push({ level: "warn", text: `Symmetric HMAC (${h.alg}) — test weak secret / RS256->HS256 confusion.` });
  }
  if (!state.signature) {
    issues.push({ level: "error", text: "Signature segment is empty." });
  }
  if (h.jku || h.x5u) {
    issues.push({ level: "error", text: `Header contains external key URL (${h.jku ? "jku" : "x5u"}) — SSRF / key injection vector.` });
  }
  if (h.jwk) {
    issues.push({ level: "warn", text: "Header embeds inline 'jwk' public key — test self-signed key injection." });
  }
  if (h.kid) {
    issues.push({ level: "info", text: `Header has kid='${h.kid}' — test path traversal or SQL injection.` });
  }
  if (typeof p.exp !== "number") {
    issues.push({ level: "warn", text: "No 'exp' (expiration) claim — token may never expire." });
  } else {
    const nowSec = Math.floor(Date.now() / 1000);
    if (p.exp < nowSec) {
      issues.push({ level: "info", text: `Token expired at unix ${p.exp} (${nowSec - p.exp}s ago).` });
    }
  }
  return issues;
}

globalThis.VexorExtension = {
  onContextMenu({ menu_id, flow, storage }) {
    const state = defaultState(storage);
    if (menu_id !== "extract-jwt") return {};
    const combined = `${flow.raw_request || ""}\n${flow.raw_response || ""}`;
    const match = combined.match(JWT_RE);
    if (!match) {
      return {
        notify: `No JWT found in Flow #${flow.id || "?"}`
      };
    }
    const found = match[0];
    state.original_token = found;
    state.source_flow_id = flow.id || null;
    state.source_target = flow.target || null;
    state.source_raw_request = flow.raw_request || "";
    decodeTokenInto(state, found);
    return {
      storage: state,
      open_tab: "ext:jwt-workbench:main",
      notify: `Loaded JWT from Flow #${flow.id || "?"} into JWT Workbench.`
    };
  },

  renderUi({ storage }) {
    const state = defaultState(storage);
    const issues = auditToken(state);
    const h = vexor.safeJson(state.header_json, null);
    const p = vexor.safeJson(state.payload_json, null);

    const blocks = [
      {
        type: "toolbar",
        items: [
          { type: "button", id: "decode", label: "Decode Token", style: "primary" },
          { type: "button", id: "attack-alg-none", label: "Forge alg: none", style: "danger" },
          { type: "button", id: "attack-strip-sig", label: "Strip Signature", style: "secondary" },
          { type: "button", id: "attack-admin", label: "Elevate role -> admin", style: "secondary" },
          { type: "button", id: "rebuild", label: "Rebuild from JSON", style: "secondary" },
          { type: "button", id: "load-sample", label: "Load Sample", style: "secondary" },
          ...(state.source_raw_request && state.source_target
            ? [{ type: "button", id: "send-repeater", label: "Send Tampered Request -> Repeater", style: "primary" }]
            : [])
        ]
      },
      {
        type: "metrics",
        items: [
          { label: "Algorithm", value: h && h.alg ? String(h.alg) : "-", level: h && String(h.alg).toLowerCase() === "none" ? "error" : "info" },
          { label: "Signature", value: state.signature ? `${state.signature.length} chars` : "UNSIGNED", level: state.signature ? "success" : "warn" },
          { label: "Audit Signals", value: String(issues.length), level: issues.some(i => i.level === "error") ? "error" : (issues.length ? "warn" : "success") },
          { label: "Linked Flow", value: state.source_flow_id ? `#${state.source_flow_id}` : "Manual", level: "neutral" }
        ]
      },
      {
        type: "multiline",
        id: "token",
        label: "Encoded JWT (paste Bearer or raw eyJ... token)",
        value: state.token,
        rows: 3,
        monospace: true
      }
    ];

    if (issues.length > 0) {
      blocks.push({
        type: "card",
        title: "Security Audit",
        blocks: issues.map(i => ({ type: "status", label: i.level.toUpperCase(), level: i.level, detail: i.text }))
      });
    }

    blocks.push({
      type: "columns",
      columns: [
        [
          {
            type: "multiline",
            id: "header_json",
            label: "Decoded Header (JSON)",
            value: state.header_json,
            rows: 10,
            monospace: true
          }
        ],
        [
          {
            type: "multiline",
            id: "payload_json",
            label: "Decoded Payload Claims (JSON)",
            value: state.payload_json,
            rows: 10,
            monospace: true
          }
        ]
      ]
    });

    if (p) {
      const claimRows = Object.keys(p).map(k => ({
        key: k,
        value: typeof p[k] === "object" ? JSON.stringify(p[k]) : String(p[k])
      }));
      blocks.push({
        type: "key_values",
        title: "Parsed Claims",
        items: claimRows
      });
    }

    return {
      title: "JWT Workbench",
      subtitle: "Decode, audit, and tamper JSON Web Tokens — right-click any HTTP History flow to send a JWT straight here",
      blocks
    };
  },

  onUiAction({ action, payload, storage }) {
    const state = defaultState(storage);
    const p = payload || {};
    if (action === "token") {
      decodeTokenInto(state, p.value);
      return { storage: state };
    }
    if (action === "header_json") {
      state.header_json = String(p.value ?? "");
      return { storage: state };
    }
    if (action === "payload_json") {
      state.payload_json = String(p.value ?? "");
      return { storage: state };
    }
    if (action === "decode") {
      const ok = decodeTokenInto(state, state.token);
      return { storage: state, notify: ok ? "JWT decoded." : "Could not parse JWT structure." };
    }
    if (action === "load-sample") {
      const sampleH = vexor.base64UrlEncode(JSON.stringify({ alg: "HS256", typ: "JWT", kid: "key-2026" }));
      const sampleP = vexor.base64UrlEncode(JSON.stringify({ sub: "user-42", email: "alice@example.com", role: "user", iat: 1700000000 }));
      const sample = `${sampleH}.${sampleP}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c`;
      state.original_token = sample;
      decodeTokenInto(state, sample);
      return { storage: state, notify: "Loaded sample JWT." };
    }
    if (action === "attack-alg-none") {
      const hObj = vexor.safeJson(state.header_json, { typ: "JWT" }) || { typ: "JWT" };
      hObj.alg = "none";
      state.header_json = JSON.stringify(hObj, null, 2);
      rebuildToken(state, false);
      return { storage: state, notify: "Forged alg:none unsigned JWT." };
    }
    if (action === "attack-strip-sig") {
      rebuildToken(state, false);
      return { storage: state, notify: "Stripped JWT signature." };
    }
    if (action === "attack-admin") {
      const pObj = vexor.safeJson(state.payload_json, {}) || {};
      pObj.role = "admin";
      pObj.admin = true;
      state.payload_json = JSON.stringify(pObj, null, 2);
      rebuildToken(state, false);
      return { storage: state, notify: "Updated claims (role=admin, admin=true) & rebuilt unsigned JWT." };
    }
    if (action === "rebuild") {
      rebuildToken(state, true);
      return { storage: state, notify: "Rebuilt JWT from edited Header & Payload." };
    }
    if (action === "send-repeater") {
      if (!state.source_raw_request || !state.source_target) {
        return { notify: "No source flow linked. Right-click a flow in HTTP History first." };
      }
      const replaced = state.original_token && state.token
        ? state.source_raw_request.split(state.original_token).join(state.token)
        : state.source_raw_request;
      return {
        send_to_repeater: [{
          name: `JWT Tamper · #${state.source_flow_id || "custom"}`,
          target: state.source_target,
          raw_request: replaced
        }],
        open_tab: "repeater",
        notify: "Sent request with tampered JWT to Repeater."
      };
    }
    return {};
  }
};
