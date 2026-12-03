// Vexor active HTTP request smuggling extension.
// The Rust runner owns network I/O; this file builds probes and validates outcomes.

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
  const originalBody = split >= 0 ? raw.slice(split + separator.length) : '';
  const lines = head.replace(/\r\n/g, '\n').split('\n');
  const first = lines.shift() || 'POST / HTTP/1.1';
  const parts = first.split(/\s+/);
  return {
    method: parts[0] || 'POST',
    path: parts[1] || '/',
    headers: lines.filter(line => {
      const name = line.split(':', 1)[0].trim().toLowerCase();
      return name && !['content-length', 'transfer-encoding', 'connection', 'proxy-connection'].includes(name);
    }),
    originalBody
  };
}

function permuteTE(name) {
  const header = 'Transfer-Encoding: chunked';
  switch (name) {
    case 'vanilla': return header;
    case 'underjoin1': return header.replace('-', '_');
    case 'spacejoin1': return header.replace('-', ' ');
    case 'space1': return header.replace(':', ' :');
    case 'nameprefix1': return 'Foo: bar\r\n ' + header;
    case 'nameprefix2': return 'Foo: bar\r\n\t' + header;
    case 'valueprefix1': return header + ' ';
    case 'nospace1': return header.replace(' ', '');
    case 'linewrapped1': return header.replace(' ', '\n ');
    case 'doublewrapped': return header.replace(' ', '\r\n \r\n ');
    case 'gareth1': return header.replace(':', '\n :');
    case 'badsetupCR': return 'Foo: bar\r' + header;
    case 'badsetupLF': return 'Foo: bar\n' + header;
    case 'vertwrap': return header + '\n\u000b';
    case 'tabwrap': return header + '\r\n\t';
    case 'multiCase': return 'tRANSFER-eNCODING: CHUNKED';
    case 'UPPERCASE': return header.toUpperCase();
    case '0dwrap': return 'Foo: bar\r\n\r' + header;
    case '0dspam': return header.slice(0, 3) + '\r' + header.slice(3);
    case 'connection': return 'Connection: Transfer-Encoding\r\n' + header;
    case 'spjunk': return header.replace(':', ' x:');
    case 'backslash': return header.replace('-', '\\');
    case '0dsuffix': return header + '\r';
    case 'tabsuffix': return header + '\t';
    default: throw new Error('Unknown TE permutation: ' + name);
  }
}

function request(template, config, permutation, lengthOffset, malformedClose, appendX) {
  const originalBody = template.originalBody || 'x=y';
  const ending = malformedClose ? '1\r\nZ\r\nQ\r\n\r\n' : '0\r\n\r\n';
  const body = utf8Size(originalBody).toString(16) + '\r\n' + originalBody + '\r\n' + ending + (appendX ? 'X' : '');
  // The reference TE.CL probe applies the offset before appending X.
  const contentLength = Math.max(0, utf8Size(body) + lengthOffset - (appendX ? 1 : 0));
  const method = config.convert_get_to_post ? 'POST' : template.method;
  const lines = [method + ' ' + template.path + ' HTTP/1.1'].concat(template.headers);
  lines.push(permuteTE(permutation));
  lines.push('Content-Length: ' + contentLength);
  lines.push('Connection: close');
  return lines.join('\r\n') + '\r\n\r\n' + body;
}

function probeAction(id, label, raw, config) {
  return {
    id,
    label,
    mode: 'single',
    request: raw,
    options: {
      timeout_ms: config.timeout_ms,
      http2: false,
      normalize_line_endings: false,
      update_content_length: false,
      max_response_bytes: 1048576
    }
  };
}

function exchange(result) {
  return result && result.exchanges && result.exchanges[0];
}

function responded(result) {
  const item = exchange(result);
  return Boolean(item && item.response && !item.timed_out);
}

function timedOut(result) {
  const item = exchange(result);
  return Boolean(item && item.timed_out);
}

function summarize(result) {
  const item = exchange(result) || {};
  return {
    id: result.action_id,
    timedOut: Boolean(item.timed_out),
    status: item.response ? item.response.status : null,
    error: item.error || null,
    elapsedMs: item.elapsed_ms || result.elapsed_ms,
    flowIds: (result.flow_ids || [])
  };
}

function buildPlan(config) {
  const selected = new Set(config.techniques || []);
  const permutations = config.permutations || ['vanilla'];
  const plan = [];
  for (const permutation of permutations) {
    const families = [];
    if (permutation === 'vanilla') {
      if (selected.has('CL.TE')) families.push('CL.TE');
      if (selected.has('TE.CL')) families.push('TE.CL');
    } else if (selected.has('TE.TE')) {
      families.push('CL.TE', 'TE.CL');
    }
    for (const family of families) plan.push({ family, permutation });
  }
  return plan;
}

function familyActions(state, phase, round) {
  const current = state.plan[state.index];
  const prefix = 'f' + state.index + '-' + phase + (round === undefined ? '' : '-' + round) + '-';
  const template = state.template;
  const config = state.config;
  const permutation = current.permutation;
  const make = (step, offset, malformed, appendX) => probeAction(
    prefix + step,
    current.family + ' / ' + permutation + ' / ' + phase + ' / ' + step,
    request(template, config, permutation, offset, malformed, appendX),
    config
  );
  if (phase === 'confirm') return [make('candidate', current.family === 'CL.TE' ? -6 : 1, current.family === 'CL.TE', current.family === 'TE.CL'), make('control', 0, false, false)];
  if (current.family === 'CL.TE') return [make('control', 0, false, false), make('break', 0, true, false), make('candidate', -6, true, false)];
  return [make('control', 0, false, false), make('candidate', 1, false, true)];
}

function beginFamily(state, index) {
  state.index = index;
  if (index >= state.plan.length) return { state, actions: [] };
  state.phase = 'probe';
  const current = state.plan[index];
  return {
    state,
    actions: familyActions(state, 'probe'),
    logs: [{ level: 'info', message: 'Testing ' + current.family + ' with ' + current.permutation }]
  };
}

function familyFlowIds(state) {
  const prefix = 'f' + state.index + '-';
  const ids = new Set(state.baselineFlowIds || []);
  for (const [id, observation] of Object.entries(state.observations || {})) {
    if (id.startsWith(prefix)) for (const flow of observation.flowIds || []) ids.add(flow);
  }
  return Array.from(ids);
}

function findingFor(state) {
  const current = state.plan[state.index];
  const confirmations = state.confirm.results.filter(item => item.vulnerable).length;
  return {
    severity: 'high',
    title: 'HTTP request smuggling: ' + current.family + ' (' + current.permutation + ')',
    summary: 'Active differential testing found a repeatable parser discrepancy. The desynchronization probe timed out while its synchronized and malformed-request controls returned responses. Technique: ' + current.family + '; Transfer-Encoding permutation: ' + current.permutation + '; confirmed rounds: ' + confirmations + '.',
    steps_to_reproduce: 'Open the linked flows and compare the synchronized control, malformed control and candidate probe. Replay the candidate with byte-exact Content-Length and Transfer-Encoding preserved. The candidate should time out while every control returns a response. Confirm only in an environment you are authorized to test; desynchronization probes can affect other users of a shared connection.',
    impact: 'Front-end and back-end servers appear to disagree about request boundaries. This can permit request queue poisoning, bypass of front-end controls, response confusion and attacks against other users depending on the deployment.',
    flow_ids: familyFlowIds(state)
  };
}

function finishFamily(state, vulnerable) {
  const finding = vulnerable ? findingFor(state) : null;
  const step = vulnerable && state.config.stop_on_finding ? { state, actions: [] } : beginFamily(state, state.index + 1);
  if (finding) step.findings = [finding];
  return step;
}

globalThis.VexorExtension = {
  start({ context }) {
    const config = context.config;
    config.timeout_ms = Math.max(500, Math.min(30000, Number(config.timeout_ms) || 4000));
    config.confirmations = Math.max(1, Math.min(5, Math.floor(Number(config.confirmations) || 2)));
    config.techniques = Array.isArray(config.techniques) ? config.techniques : [];
    config.permutations = Array.isArray(config.permutations) && config.permutations.length ? config.permutations : ['vanilla'];
    const template = parseTemplate(context.raw_request);
    const state = { phase: 'baseline', config, template, plan: [], index: -1, observations: {}, baselineFlowIds: [] };
    return {
      state,
      actions: [probeAction('baseline', 'Synchronized baseline', request(template, config, 'vanilla', 0, false, false), config)],
      logs: [{ level: 'warn', message: 'Active desynchronization testing started. Use only on authorized targets; shared connections may be affected.' }]
    };
  },

  onResult({ state, result }) {
    state.observations = state.observations || {};
    state.observations[result.action_id] = summarize(result);
    const observation = state.observations[result.action_id];

    if (state.phase === 'baseline') {
      state.baselineFlowIds = observation.flowIds || [];
      if (!responded(result)) {
        return { state, actions: [], logs: [{ level: 'error', message: 'Baseline did not return a response; probes aborted to avoid unreliable timeout conclusions.' }] };
      }
      state.plan = buildPlan(state.config);
      if (!state.plan.length) return { state, actions: [], logs: [{ level: 'warn', message: 'No techniques selected.' }] };
      return beginFamily(state, 0);
    }

    if (state.phase === 'probe') {
      if (!result.action_id.endsWith('-candidate')) return { state, actions: [] };
      const current = state.plan[state.index];
      const control = state.observations['f' + state.index + '-probe-control'];
      const breakControl = state.observations['f' + state.index + '-probe-break'];
      const controlOk = control && !control.timedOut && control.status !== null;
      const breakOk = current.family === 'TE.CL' || (breakControl && !breakControl.timedOut && breakControl.status !== null);
      const vulnerable = observation.timedOut && controlOk && breakOk;
      if (!vulnerable) {
        return finishFamily(state, false);
      }
      state.confirm = { round: 0, expected: state.config.confirmations, results: [] };
      state.phase = 'confirm';
      return { state, actions: familyActions(state, 'confirm', 0) };
    }

    if (state.phase === 'confirm') {
      if (result.action_id.endsWith('-candidate')) return { state, actions: [] };
      const round = state.confirm.round;
      const candidate = state.observations['f' + state.index + '-confirm-' + round + '-candidate'];
      const control = state.observations['f' + state.index + '-confirm-' + round + '-control'];
      const vulnerable = Boolean(candidate && candidate.timedOut && control && !control.timedOut && control.status !== null);
      state.confirm.results.push({ round: round + 1, vulnerable, candidate, control });
      if (round + 1 < state.confirm.expected) {
        state.confirm.round++;
        return { state, actions: familyActions(state, 'confirm', state.confirm.round) };
      }
      const confirmed = state.confirm.results.every(item => item.vulnerable);
      if (!confirmed) return finishFamily(state, false);
      return finishFamily(state, true);
    }

    return { state, actions: [] };
  }
};
