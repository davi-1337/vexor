const RULES = [
  { id: "aws-access-key", name: "AWS Access Key ID", severity: "high", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: "github-pat", name: "GitHub Personal Access Token", severity: "high", regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{24,}\b/g },
  { id: "stripe-secret", name: "Stripe Live Secret Key", severity: "critical", regex: /\bsk_live_[0-9a-zA-Z]{20,}\b/g },
  { id: "slack-token", name: "Slack API Token", severity: "high", regex: /\bxox[baprs]-[0-9A-Za-z-]{10,48}\b/g },
  { id: "google-api-key", name: "Google API Key", severity: "medium", regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g },
  { id: "private-key", name: "PEM Private Key", severity: "critical", regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g },
  { id: "jwt-token", name: "JSON Web Token (JWT)", severity: "info", regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/g },
  { id: "basic-auth", name: "Basic Auth Header", severity: "medium", regex: /Authorization:\s*Basic\s+[A-Za-z0-9+/=]{8,}/gi },
  { id: "generic-secret", name: "Hardcoded Secret / API Key", severity: "medium", regex: /["'](?:api_?key|secret_?key|client_?secret|access_?token|private_?key)["']\s*:\s*["']([^"'\s]{12,})["']/gi },
  { id: "debug-trace", name: "Stack Trace / Debug Leak", severity: "low", regex: /(?:Traceback \(most recent call last\):|at [A-Za-z0-9_$.]+\([^\n]+\.(?:java|js|ts|py|rb):\d+\)|SQLSTATE\[[0-9A-Z]+\])/g }
];

function defaultState(storage) {
  const s = storage && typeof storage === "object" ? storage : {};
  return {
    active: s.active !== false,
    auto_findings: Boolean(s.auto_findings),
    scope_only: Boolean(s.scope_only),
    filter: typeof s.filter === "string" ? s.filter : "",
    scanned_flows: Number(s.scanned_flows || 0),
    selected_hit_id: s.selected_hit_id || null,
    hits: Array.isArray(s.hits) ? s.hits : []
  };
}

function redactPreview(val) {
  const s = String(val || "");
  if (s.length <= 42) return s;
  return s.slice(0, 26) + "..." + s.slice(-10);
}

function scanFlowData(flow, state, config) {
  const newHits = [];
  const existingKeys = new Set(state.hits.map(h => `${h.rule_id}|${h.host}|${h.sample}`));
  const reqText = flow.raw_request || "";
  const respText = flow.raw_response || "";
  const sources = [
    { location: "request", text: reqText },
    { location: "response", text: respText }
  ];

  for (const src of sources) {
    if (!src.text) continue;
    for (const rule of RULES) {
      rule.regex.lastIndex = 0;
      let match;
      let perRule = 0;
      while ((match = rule.regex.exec(src.text)) !== null && perRule < 3) {
        const sample = match[0];
        const key = `${rule.id}|${flow.host}|${sample}`;
        if (!existingKeys.has(key)) {
          existingKeys.add(key);
          const start = Math.max(0, match.index - 40);
          const end = Math.min(src.text.length, match.index + sample.length + 40);
          newHits.push({
            id: `${flow.id || 0}-${rule.id}-${Date.now()}-${perRule}`,
            flow_id: flow.id || null,
            rule_id: rule.id,
            rule: rule.name,
            severity: rule.severity,
            location: src.location,
            method: flow.method || "GET",
            host: flow.host || "",
            path: flow.path || "/",
            url: flow.url || "",
            sample,
            preview: redactPreview(sample),
            context: src.text.slice(start, end),
            target: flow.target || null,
            raw_request: reqText
          });
        }
        perRule++;
      }
    }
  }

  // Also check permissive CORS with credentials
  if (flow.response && Array.isArray(flow.response.headers)) {
    const acao = vexor.getHeader(flow.response.headers, "access-control-allow-origin");
    const acac = vexor.getHeader(flow.response.headers, "access-control-allow-credentials");
    if (acao && acac && acac.toLowerCase() === "true" && (acao === "*" || acao === "null")) {
      const sample = `ACAO: ${acao} + ACAC: true`;
      const key = `cors-creds|${flow.host}|${sample}`;
      if (!existingKeys.has(key)) {
        existingKeys.add(key);
        newHits.push({
          id: `${flow.id || 0}-cors-${Date.now()}`,
          flow_id: flow.id || null,
          rule_id: "cors-creds",
          rule: "Permissive CORS + Credentials",
          severity: "high",
          location: "response",
          method: flow.method || "GET",
          host: flow.host || "",
          path: flow.path || "/",
          url: flow.url || "",
          sample,
          preview: sample,
          context: `Access-Control-Allow-Origin: ${acao}\nAccess-Control-Allow-Credentials: ${acac}`,
          target: flow.target || null,
          raw_request: reqText
        });
      }
    }
  }

  state.scanned_flows += 1;
  if (newHits.length > 0) {
    state.hits = [...newHits, ...state.hits].slice(0, 200);
    if (!state.selected_hit_id) {
      state.selected_hit_id = state.hits[0].id;
    }
  }

  const flow_updates = [];
  const findings = [];
  const logs = [];

  if (newHits.length > 0) {
    const hasHigh = newHits.some(h => h.severity === "critical" || h.severity === "high");
    if (flow.id && config.highlight_flows !== false) {
      flow_updates.push({
        flow_id: flow.id,
        add_tags: ["secret-hit", ...newHits.map(h => h.rule_id).slice(0, 3)],
        highlight: hasHigh ? "red" : "amber",
        note: `Secret Hunter: ${newHits.map(h => h.rule).join(", ")}`
      });
    }
    if (state.auto_findings || config.auto_findings) {
      for (const hit of newHits) {
        if (hit.severity === "critical" || hit.severity === "high") {
          findings.push({
            severity: hit.severity,
            title: `${hit.rule} exposed on ${hit.host}${hit.path}`,
            summary: `Detected ${hit.rule} in HTTP ${hit.location} for ${hit.method} ${hit.url || hit.path}.`,
            steps_to_reproduce: `Inspect Flow #${hit.flow_id || "N/A"} (${hit.location}). Matched value preview: ${hit.preview}`,
            impact: "Exposed credentials or secrets can allow unauthorized API access or account compromise.",
            flow_ids: hit.flow_id ? [hit.flow_id] : []
          });
        }
      }
    }
    logs.push({
      level: hasHigh ? "warn" : "info",
      message: `Flow #${flow.id || "?"} (${flow.host}${flow.path}): ${newHits.length} hit(s) — ${newHits.map(h => h.rule).join(", ")}`
    });
  }

  return {
    storage: state,
    flow_updates,
    findings,
    logs,
    badge: state.hits.length > 0
      ? { text: String(state.hits.length), level: state.hits.some(h => h.severity === "critical" || h.severity === "high") ? "error" : "warn" }
      : null,
    newHits
  };
}

function severityLevel(sev) {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warn";
  if (sev === "low") return "info";
  return "neutral";
}

globalThis.VexorExtension = {
  onFlow({ flow, storage, config }) {
    const state = defaultState(storage);
    if (!state.active) return {};
    if (state.scope_only && !flow.in_scope) return {};
    const out = scanFlowData(flow, state, config || {});
    return {
      storage: out.storage,
      flow_updates: out.flow_updates,
      findings: out.findings,
      logs: out.logs,
      badge: out.badge
    };
  },

  onContextMenu({ menu_id, flow, storage, config }) {
    const state = defaultState(storage);
    if (menu_id === "scan-flow") {
      const out = scanFlowData(flow, state, config || {});
      return {
        storage: out.storage,
        flow_updates: out.flow_updates,
        findings: out.findings,
        logs: out.logs,
        badge: out.badge,
        open_tab: "ext:secret-hunter:main",
        notify: out.newHits.length > 0
          ? `Secret Hunter found ${out.newHits.length} item(s) in Flow #${flow.id}`
          : `Secret Hunter: no new secrets in Flow #${flow.id}`
      };
    }
    return {};
  },

  renderUi({ storage }) {
    const state = defaultState(storage);
    const q = state.filter.trim().toLowerCase();
    const visible = state.hits.filter(h =>
      !q ||
      h.rule.toLowerCase().includes(q) ||
      h.host.toLowerCase().includes(q) ||
      h.path.toLowerCase().includes(q) ||
      h.sample.toLowerCase().includes(q) ||
      h.severity.toLowerCase().includes(q)
    );
    const selected = visible.find(h => h.id === state.selected_hit_id) || visible[0] || null;
    const highCount = state.hits.filter(h => h.severity === "critical" || h.severity === "high").length;

    const blocks = [
      {
        type: "toolbar",
        items: [
          { type: "status", label: state.active ? "LIVE HOOK ON" : "PAUSED", level: state.active ? "success" : "warn" },
          { type: "button", id: "toggle-active", label: state.active ? "Pause Live Scan" : "Resume Live Scan", style: state.active ? "secondary" : "primary" },
          { type: "checkbox", id: "toggle-scope", label: "In-scope only", value: state.scope_only },
          { type: "checkbox", id: "toggle-auto-findings", label: "Auto-create Findings", value: state.auto_findings },
          { type: "input", id: "filter", label: "Filter", value: state.filter, placeholder: "Filter by rule, host, severity..." },
          { type: "button", id: "clear-hits", label: "Clear Hits", style: "danger" }
        ]
      },
      {
        type: "metrics",
        items: [
          { label: "Total Hits", value: String(state.hits.length), level: state.hits.length > 0 ? "warn" : "neutral" },
          { label: "Critical / High", value: String(highCount), level: highCount > 0 ? "error" : "success" },
          { label: "Flows Scanned", value: String(state.scanned_flows), level: "info" },
          { label: "Active Rules", value: String(RULES.length + 1), level: "neutral" }
        ]
      },
      {
        type: "table",
        title: `Detected Secrets & Tokens (${visible.length})`,
        action: "select-hit",
        columns: ["Severity", "Rule", "Flow", "Location", "Host", "Path", "Preview"],
        rows: visible.map(h => ({
          id: h.id,
          selected: selected && selected.id === h.id,
          cells: [
            { text: h.severity.toUpperCase(), level: severityLevel(h.severity) },
            h.rule,
            h.flow_id ? `#${h.flow_id}` : "-",
            h.location,
            h.host,
            h.path,
            h.preview
          ]
        }))
      }
    ];

    if (selected) {
      blocks.push({
        type: "card",
        title: `Selected Hit: ${selected.rule}`,
        blocks: [
          {
            type: "toolbar",
            items: [
              { type: "button", id: "promote-finding", label: "Save as Finding", style: "primary", payload: { id: selected.id } },
              ...(selected.raw_request && selected.target
                ? [{ type: "button", id: "send-repeater", label: "Send Flow to Repeater", style: "secondary", payload: { id: selected.id } }]
                : [])
            ]
          },
          {
            type: "key_values",
            items: [
              { key: "Severity", value: selected.severity.toUpperCase() },
              { key: "Endpoint", value: `${selected.method} ${selected.host}${selected.path}` },
              { key: "Location", value: selected.location },
              { key: "Flow ID", value: selected.flow_id ? `#${selected.flow_id}` : "N/A" }
            ]
          },
          { type: "code", title: "Matched Value", language: "text", content: selected.sample },
          { type: "code", title: "Surrounding Context", language: "text", content: selected.context }
        ]
      });
    } else {
      blocks.push({
        type: "text",
        muted: true,
        text: "Browse targets through Vexor Proxy or Managed Browsers, or right-click any flow in HTTP History -> Extensions -> Scan Flow for Secrets."
      });
    }

    return {
      title: "Secret & Token Hunter",
      subtitle: "Passive Burp-style extension running on live traffic via Vexor's onFlow hook",
      blocks
    };
  },

  onUiAction({ action, payload, storage }) {
    const state = defaultState(storage);
    const p = payload || {};
    if (action === "toggle-active") {
      state.active = !state.active;
      return {
        storage: state,
        notify: state.active ? "Secret Hunter live scanning resumed." : "Secret Hunter live scanning paused."
      };
    }
    if (action === "toggle-scope") {
      state.scope_only = Boolean(p.value);
      return { storage: state };
    }
    if (action === "toggle-auto-findings") {
      state.auto_findings = Boolean(p.value);
      return { storage: state };
    }
    if (action === "filter") {
      state.filter = String(p.value ?? "");
      return { storage: state };
    }
    if (action === "select-hit") {
      state.selected_hit_id = p.row_id || p.id || null;
      return { storage: state };
    }
    if (action === "clear-hits") {
      state.hits = [];
      state.selected_hit_id = null;
      return { storage: state, badge: null, notify: "Secret Hunter hits cleared." };
    }
    if (action === "promote-finding") {
      const hit = state.hits.find(h => h.id === (p.id || state.selected_hit_id));
      if (!hit) return {};
      return {
        findings: [{
          severity: hit.severity,
          title: `${hit.rule} on ${hit.host}${hit.path}`,
          summary: `Secret Hunter detected ${hit.rule} in the HTTP ${hit.location} of ${hit.method} ${hit.host}${hit.path}.`,
          steps_to_reproduce: `Inspect Flow #${hit.flow_id || "N/A"}. Matched token preview: ${hit.preview}`,
          impact: "Exposed tokens, API keys, or secrets may grant unauthorized access to protected resources.",
          flow_ids: hit.flow_id ? [hit.flow_id] : []
        }],
        notify: `Saved '${hit.rule}' to Findings.`,
        open_tab: "findings"
      };
    }
    if (action === "send-repeater") {
      const hit = state.hits.find(h => h.id === (p.id || state.selected_hit_id));
      if (!hit || !hit.target || !hit.raw_request) return {};
      return {
        send_to_repeater: [{
          name: `Secret · ${hit.host}${hit.path}`,
          target: hit.target,
          raw_request: hit.raw_request
        }],
        open_tab: "repeater",
        notify: "Sent flow to Repeater."
      };
    }
    return {};
  }
};
