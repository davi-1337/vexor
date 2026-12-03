// Active authorization / IDOR / BOLA matrix for Vexor.
// The privileged request is the baseline; configured roles replay object variants.

function utf8Size(value) {
  let size = 0;
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code < 0x80) size += 1;
    else if (code < 0x800) size += 2;
    else if (code >= 0xd800 && code <= 0xdbff && index + 1 < value.length) {
      size += 4;
      index++;
    } else size += 3;
  }
  return size;
}

function parseTemplate(raw) {
  const separator = raw.includes('\r\n\r\n') ? '\r\n\r\n' : '\n\n';
  const split = raw.indexOf(separator);
  const head = split >= 0 ? raw.slice(0, split) : raw;
  const body = split >= 0 ? raw.slice(split + separator.length) : '';
  const lines = head.replace(/\r\n/g, '\n').split('\n');
  const first = lines.shift() || 'GET / HTTP/1.1';
  const parts = first.split(/\s+/);
  return {
    method: parts[0] || 'GET',
    path: parts[1] || '/',
    version: parts[2] || 'HTTP/1.1',
    headers: lines.filter(line => line.trim() !== ''),
    body
  };
}

function safeHeader(value) {
  return String(value).replace(/[\r\n]/g, '');
}

function roleHeaders(role) {
  const headers = {};
  if (Array.isArray(role.headers)) {
    for (const header of role.headers) {
      if (header && header.name) headers[String(header.name)] = safeHeader(header.value || '');
    }
  } else if (role.headers && typeof role.headers === 'object') {
    for (const [name, value] of Object.entries(role.headers)) headers[name] = safeHeader(value);
  }
  if (role.cookies && typeof role.cookies === 'object') {
    const cookie = Object.entries(role.cookies).map(([name, value]) => name + '=' + safeHeader(value)).join('; ');
    if (cookie) headers.Cookie = cookie;
  }
  return headers;
}

function replacePlaceholders(value, role, variant, index) {
  return String(value)
    .split('{{value}}').join(variant)
    .split('{{index}}').join(String(index + 1))
    .split('{{role}}').join(role.name);
}

function requestForRole(template, config, role, variant, index) {
  const path = replacePlaceholders(template.path, role, variant, index);
  const body = replacePlaceholders(template.body, role, variant, index);
  const extra = roleHeaders(role);
  const extraLower = new Set(Object.keys(extra).map(name => name.toLowerCase()));
  const remove = new Set((role.remove_headers || []).map(name => String(name).toLowerCase()));
  const lines = [template.method + ' ' + path + ' ' + template.version];
  for (const line of template.headers) {
    const name = line.split(':', 1)[0].trim();
    const lower = name.toLowerCase();
    if (lower === 'content-length' || lower === 'transfer-encoding') continue;
    if (remove.has(lower) || extraLower.has(lower)) continue;
    lines.push(line.replace(/\{\{value\}\}/g, variant).replace(/\{\{index\}\}/g, String(index + 1)).replace(/\{\{role\}\}/g, role.name));
  }
  for (const [name, value] of Object.entries(extra)) {
    if (!remove.has(name.toLowerCase())) lines.push(name + ': ' + value);
  }
  if (body.length || ['POST', 'PUT', 'PATCH'].includes(template.method.toUpperCase())) {
    lines.push('Content-Length: ' + utf8Size(body));
  }
  lines.push('Connection: close');
  return lines.join('\r\n') + '\r\n\r\n' + body;
}

function normalizeRoles(config) {
  const roles = [];
  for (const configured of Array.isArray(config.roles) ? config.roles : []) {
    if (!configured || !configured.name) continue;
    roles.push({
      name: String(configured.name),
      expected: configured.expected === 'allowed' ? 'allowed' : 'denied',
      headers: roleHeaders(configured),
      remove_headers: Array.isArray(configured.remove_headers) ? configured.remove_headers.map(String) : []
    });
  }
  if (config.include_unauthenticated && !roles.some(role => role.name.toLowerCase() === 'unauthenticated')) {
    roles.push({
      name: 'unauthenticated',
      expected: 'denied',
      headers: {},
      remove_headers: ['authorization', 'cookie']
    });
  }
  return roles.slice(0, 16);
}

function summarize(result) {
  const exchange = (result.exchanges || [])[0] || {};
  const response = exchange.response || null;
  return {
    actionId: result.action_id,
    status: response ? response.status : null,
    body: response ? String(response.body || '') : '',
    length: response ? response.body_bytes : 0,
    headers: response ? response.headers : [],
    timedOut: Boolean(exchange.timed_out),
    error: exchange.error || null,
    flowIds: result.flow_ids || [],
    flowId: exchange.flow_id || null
  };
}

function statusSuccess(status, config) {
  if (status === null || status === undefined) return false;
  if ((config.deny_statuses || []).includes(status)) return false;
  if ((config.success_statuses || []).length) return config.success_statuses.includes(status);
  return status >= 200 && status < 300;
}

function tokenSet(body) {
  const tokens = String(body || '').toLowerCase().match(/[a-z0-9_.:@/-]{2,}/g) || [];
  const set = new Set();
  for (let index = 0; index < tokens.length; index++) {
    set.add(tokens[index]);
    if (index + 1 < tokens.length) set.add(tokens[index] + '|' + tokens[index + 1]);
  }
  return set;
}

function similarity(left, right) {
  if (left === right) return 1;
  const a = tokenSet(left);
  const b = tokenSet(right);
  if (!a.size && !b.size) return 1;
  let intersection = 0;
  for (const token of a) if (b.has(token)) intersection++;
  return intersection / Math.max(1, a.size + b.size - intersection);
}

function accessOutcome(observation, privileged, config) {
  const body = observation.body || '';
  const markerHit = config.success_marker ? body.includes(config.success_marker) : false;
  const markerFailed = config.failure_marker ? body.includes(config.failure_marker) : false;
  const allowed = !markerFailed && (markerHit || statusSuccess(observation.status, config));
  const denied = (config.deny_statuses || []).includes(observation.status) || markerFailed;
  const ratio = similarity(privileged.body, body);
  return { allowed, denied, ratio };
}

function tabsFor(state) {
  const rows = state.rows.map(row => [
    row.role,
    row.expected,
    row.variant || '(none)',
    row.status === null ? 'ERR' : String(row.status),
    Math.round((row.similarity || 0) * 100) + '%',
    { text: row.verdict, level: row.level }
  ]);
  return [
    {
      id: 'authorization-matrix',
      title: 'Authorization matrix',
      blocks: [
        {
          type: 'key_values',
          items: [
            { key: 'Operation', value: state.operation || 'matrix' },
            { key: 'Privileged status', value: state.privileged ? String(state.privileged.status) : 'pending' },
            { key: 'Roles', value: String(state.roles.length) },
            { key: 'Variants', value: String(state.variants.length) },
            { key: 'Confirmations', value: String(state.config.confirmations) }
          ]
        },
        {
          type: 'table',
          columns: ['Role', 'Expected', 'Variant', 'Status', 'Similarity', 'Verdict'],
          rows: rows.length ? rows : [['queued', '-', '-', '-', '-', 'waiting']]
        }
      ]
    },
    {
      id: 'authorization-roles',
      title: 'Configured roles',
      blocks: [
        { type: 'text', text: 'Only header names are displayed here. Credential values never appear in custom tabs or findings.' },
        {
          type: 'table',
          columns: ['Role', 'Expected', 'Injected headers', 'Removed headers'],
          rows: state.roles.map(role => [
            role.name,
            role.expected,
            Object.keys(role.headers).join(', ') || '(none)',
            (role.remove_headers || []).join(', ') || '(none)'
          ])
        }
      ]
    }
  ];
}

function withTabs(step, state) {
  step.tabs = tabsFor(state);
  return step;
}

function roleAction(state) {
  const role = state.roles[state.roleIndex];
  const variant = state.variants[state.variantIndex];
  const round = state.confirmRound;
  const phase = round > 0 ? 'confirm-' + round : 'initial';
  const raw = requestForRole(state.template, state.config, role, variant, state.variantIndex);
  return {
    id: 'role-' + state.roleIndex + '-variant-' + state.variantIndex + '-' + phase,
    label: role.name + ' / ' + (variant || 'baseline object') + ' / ' + phase,
    mode: 'single',
    request: raw,
    options: {
      timeout_ms: state.config.timeout_ms,
      http2: false,
      normalize_line_endings: true,
      update_content_length: true,
      max_response_bytes: 1048576
    }
  };
}

function matrixRow(state, role, observation, outcome, verdict, level) {
  const key = state.roleIndex + ':' + state.variantIndex;
  const row = {
    key,
    role: role.name,
    expected: role.expected,
    variant: state.variants[state.variantIndex],
    status: observation.status,
    similarity: outcome.ratio,
    verdict,
    level
  };
  const existing = state.rows.findIndex(item => item.key === key);
  if (existing >= 0) state.rows[existing] = row;
  else state.rows.push(row);
}

function makeFinding(state, role, observation, outcome) {
  const privilegedFlowIds = (state.privileged && state.privileged.flowIds) || [];
  const flowIds = Array.from(new Set(privilegedFlowIds.concat(observation.flowIds || [], state.confirmFlowIds || [])));
  return {
    severity: 'high',
    title: 'Broken access control: ' + role.name + ' reached a privileged object',
    summary: 'The privileged baseline and the ' + role.name + ' role both received an allowed response for the same request variant. Response similarity was ' + Math.round(outcome.ratio * 100) + '%, and the bypass reproduced for ' + state.config.confirmations + ' round(s). Expected access: denied.',
    steps_to_reproduce: 'Open the linked privileged baseline and role evidence. Send the same request with the ' + role.name + ' credentials or anonymous context, using the configured object variant. Observe the same protected content or success marker while the role should be denied. Verify the object belongs to a different user or tenant before reporting.',
    impact: 'A role that should not have access can read or act on another user or tenant object. This is consistent with IDOR/BOLA or missing server-side authorization and may expose sensitive data or privileged state changes.',
    flow_ids: flowIds
  };
}

function nextAction(state) {
  if (state.roleIndex >= state.roles.length) {
    return withTabs({ state, actions: [], logs: [{ level: 'info', message: 'Authorization matrix completed.' }] }, state);
  }
  return withTabs({ state, actions: [roleAction(state)], logs: [] }, state);
}

function advance(state) {
  state.confirmRound = 0;
  state.candidate = false;
  state.confirmFlowIds = [];
  state.variantIndex++;
  if (state.variantIndex >= state.variants.length) {
    state.variantIndex = 0;
    state.roleIndex++;
  }
  return nextAction(state);
}

globalThis.VexorExtension = {
  start({ context }) {
    const config = context.config;
    config.timeout_ms = Math.max(500, Math.min(30000, Number(config.timeout_ms) || 7000));
    config.confirmations = Math.max(1, Math.min(5, Math.floor(Number(config.confirmations) || 2)));
    const threshold = Number(config.similarity_threshold) || 90;
    config.similarity_threshold = threshold > 1 ? threshold / 100 : threshold;
    config.success_statuses = Array.isArray(config.success_statuses) ? config.success_statuses.map(Number) : [];
    config.deny_statuses = Array.isArray(config.deny_statuses) ? config.deny_statuses.map(Number) : [401, 403, 404];
    config.include_unauthenticated = Boolean(config.include_unauthenticated);
    config.success_marker = String(config.success_marker || '');
    config.failure_marker = String(config.failure_marker || '');
    config.stop_on_finding = Boolean(config.stop_on_finding);
    const roles = normalizeRoles(config);
    const variants = Array.isArray(config.variants) && config.variants.length ? config.variants.map(String) : [''];
    const template = parseTemplate(context.raw_request);
    const state = {
      phase: 'privileged',
      config,
      roles,
      variants: variants.slice(0, 16),
      template,
      operation: context.operation || 'matrix',
      privileged: null,
      roleIndex: 0,
      variantIndex: 0,
      confirmRound: 0,
      candidate: false,
      confirmFlowIds: [],
      rows: []
    };
    if (!roles.length) {
      return withTabs({
        state,
        actions: [],
        logs: [{ level: 'error', message: 'No roles configured. Add roles as JSON: [{"name":"user-b","expected":"denied","headers":{"Cookie":"session=..."}}]' }]
      }, state);
    }
    return withTabs({
      state,
      actions: [{
        id: 'privileged-baseline',
        label: 'Privileged baseline',
        mode: 'single',
        request: context.raw_request,
        options: {
          timeout_ms: config.timeout_ms,
          http2: false,
          normalize_line_endings: true,
          update_content_length: true,
          max_response_bytes: 1048576
        }
      }],
      logs: [{ level: 'warn', message: 'Active authorization testing started with ' + roles.length + ' role(s). Use isolated authorized test accounts and data.' }]
    }, state);
  },

  onResult({ state, result }) {
    const observation = summarize(result);

    if (state.phase === 'privileged') {
      state.privileged = observation;
      if (!observation.status || !statusSuccess(observation.status, state.config)) {
        return withTabs({
          state,
          actions: [],
          logs: [{ level: 'error', message: 'Privileged baseline was not successful; authorization tests aborted. Configure a valid privileged request.' }]
        }, state);
      }
      state.phase = 'roles';
      return nextAction(state);
    }

    const role = state.roles[state.roleIndex];
    const outcome = accessOutcome(observation, state.privileged, state.config);
    const isInitial = state.confirmRound === 0;
    const highSimilarity = outcome.ratio >= state.config.similarity_threshold || observation.body === state.privileged.body;
    const bypassCandidate = role.expected === 'denied' && outcome.allowed && !outcome.denied && highSimilarity;

    if (isInitial) {
      state.candidate = bypassCandidate;
      state.confirmFlowIds = observation.flowIds || [];
      if (!bypassCandidate) {
        const verdict = outcome.denied || !outcome.allowed ? 'enforced' : 'review';
        const level = verdict === 'enforced' ? 'success' : 'warn';
        matrixRow(state, role, observation, outcome, verdict, level);
        return advance(state);
      }
      matrixRow(state, role, observation, outcome, 'candidate', 'warn');
      if (state.config.confirmations > 1) {
        state.confirmRound = 1;
        return withTabs({
          state,
          actions: [roleAction(state)],
          logs: [{ level: 'warn', message: role.name + ' matched the privileged response; replaying for confirmation.' }]
        }, state);
      }
    } else {
      state.confirmFlowIds = (state.confirmFlowIds || []).concat(observation.flowIds || []);
      if (!bypassCandidate) {
        matrixRow(state, role, observation, outcome, 'not reproducible', 'info');
        return advance(state);
      }
      if (state.confirmRound < state.config.confirmations) {
        state.confirmRound++;
        return withTabs({
          state,
          actions: [roleAction(state)],
          logs: [{ level: 'info', message: 'Bypass confirmation round ' + state.confirmRound + ' passed.' }]
        }, state);
      }
    }

    if (state.confirmRound < state.config.confirmations) {
      state.confirmRound++;
      return withTabs({
        state,
        actions: [roleAction(state)],
        logs: [{ level: 'info', message: 'Bypass confirmation round ' + state.confirmRound + ' passed.' }]
      }, state);
    }

    matrixRow(state, role, observation, outcome, 'BYPASSED', 'error');
    const finding = makeFinding(state, role, observation, outcome);
    if (state.config.stop_on_finding) {
      return withTabs({
        state: { ...state, roleIndex: state.roles.length },
        actions: [],
        findings: [finding],
        logs: [{ level: 'warn', message: 'Confirmed authorization bypass for ' + role.name + '.' }]
      }, state);
    }
    const step = advance(state);
    step.findings = [finding];
    return step;
  }
};
