// Active race-condition and TOCTOU extension for Vexor.
// Uses independent pre-connected sockets with last-byte barrier synchronization.

function replaceAll(value, needle, replacement) {
  return value.split(needle).join(replacement);
}

function raceRequests(context, round) {
  const config = context.config;
  const requests = [];
  for (let index = 0; index < config.concurrency; index++) {
    const variant = config.variants.length ? config.variants[index % config.variants.length] : '';
    let raw = replaceAll(context.raw_request, '{{index}}', String(index + 1));
    raw = replaceAll(raw, '{{round}}', String(round + 1));
    raw = replaceAll(raw, '{{value}}', variant);
    requests.push(raw);
  }
  return requests;
}

function raceAction(context, round) {
  const exact = Boolean(context.config.exact_wire);
  return {
    id: 'race-' + round,
    label: 'Synchronized race round ' + (round + 1),
    mode: 'race',
    requests: raceRequests(context, round),
    options: {
      timeout_ms: context.config.timeout_ms,
      http2: false,
      normalize_line_endings: !exact,
      update_content_length: !exact,
      max_response_bytes: 2097152
    }
  };
}

function baselineAction(context) {
  return {
    id: 'baseline',
    label: 'Sequential baseline',
    mode: 'single',
    request: context.raw_request,
    options: {
      timeout_ms: context.config.timeout_ms,
      http2: false,
      normalize_line_endings: !context.config.exact_wire,
      update_content_length: !context.config.exact_wire,
      max_response_bytes: 2097152
    }
  };
}

function signature(item) {
  if (!item.response) return item.timed_out ? 'timeout' : 'error:' + (item.error || 'unknown');
  return item.response.status + ':' + item.response.body_bytes + ':' + item.response.body.slice(0, 160);
}

function isSuccess(item, context) {
  if (!item.response) return false;
  const config = context.config;
  const body = item.response.body || '';
  if (config.failure_marker && body.includes(config.failure_marker)) return false;
  if (config.success_marker) return body.includes(config.success_marker);
  if (config.accepted_statuses.length) return config.accepted_statuses.includes(item.response.status);
  return context.state && context.state.baselineStatus ? item.response.status === context.state.baselineStatus : item.response.status >= 200 && item.response.status < 400;
}

function analyzeRace(context, result) {
  const config = context.config;
  const rows = result.exchanges.map((item, index) => ({
    index,
    status: item.response ? item.response.status : null,
    success: isSuccess(item, context),
    signature: signature(item),
    variant: config.variants.length ? config.variants[index % config.variants.length] : '',
    timedOut: Boolean(item.timed_out),
    error: item.error || null,
    elapsedMs: item.elapsed_ms,
    flowId: item.flow_id || null
  }));
  const successful = rows.filter(row => row.success);
  const statuses = {};
  for (const row of rows) statuses[String(row.status || 'error')] = (statuses[String(row.status || 'error')] || 0) + 1;
  const uniqueSignatures = new Set(successful.map(row => row.signature));
  const successfulVariants = new Set(successful.map(row => row.variant).filter(Boolean));
  let candidate = false;
  if (config.mode === 'single_use') candidate = successful.length > config.expected_successes;
  else if (config.mode === 'toctou') {
    candidate = successful.length > 1 && (config.variants.length ? successfulVariants.size > 1 : uniqueSignatures.size > 1);
  } else if (config.mode === 'differential') {
    candidate = config.report_differential && new Set(rows.map(row => row.signature)).size > 1;
  }
  return { candidate, rows, successful: successful.length, statuses, uniqueSignatures: uniqueSignatures.size, successfulVariants: successfulVariants.size };
}

function finding(context, state) {
  const config = context.config;
  const confirmed = state.rounds.filter(round => round.candidate).length;
  const total = state.rounds.length;
  const maxSuccess = Math.max.apply(null, state.rounds.map(round => round.successful));
  const kind = config.mode === 'toctou' ? 'TOCTOU / race window' : config.mode === 'single_use' ? 'single-use race condition' : 'concurrent response differential';
  const details = state.rounds.map((round, index) => 'Round ' + (index + 1) + ': ' + round.successful + '/' + round.rows.length + ' accepted; statuses ' + JSON.stringify(round.statuses)).join('\n');
  return {
    severity: config.severity,
    title: 'Possible ' + kind,
    summary: 'Synchronized active requests produced a repeatable anomaly consistent with ' + kind + '. ' + confirmed + '/' + total + ' race rounds matched the configured condition; maximum accepted responses in one round: ' + maxSuccess + '.\n\n' + details,
    steps_to_reproduce: 'Review the sequential baseline and every linked race flow. Replay the same request set with the displayed concurrency, variants and body markers. Validate the resulting object or account state through an independent authorized request; response anomalies alone do not prove a business-logic impact.',
    impact: config.mode === 'toctou'
      ? 'A check and its dependent action may be separable by concurrent requests, potentially allowing inconsistent state, conflicting updates or bypass of one-time invariants.'
      : config.mode === 'single_use'
        ? 'An operation expected to succeed only a limited number of times succeeded concurrently beyond that limit. Depending on the operation, this could duplicate redemptions, votes, credits, transfers or other state changes.'
        : 'Concurrent requests repeatedly reached different outcomes, indicating a timing-dependent code path that requires manual business-logic validation.',
    flow_ids: Array.from(new Set(state.flowIds))
  };
}

globalThis.VexorExtension = {
  start({ context }) {
    const config = context.config;
    config.concurrency = Math.max(2, Math.min(64, Math.floor(Number(config.concurrency) || 12)));
    config.confirmations = Math.max(1, Math.min(5, Math.floor(Number(config.confirmations) || 2)));
    config.timeout_ms = Math.max(500, Math.min(30000, Number(config.timeout_ms) || 10000));
    config.expected_successes = Math.max(0, Math.min(64, Math.floor(Number(config.expected_successes) || 0)));
    config.variants = Array.isArray(config.variants) ? config.variants.map(String) : [];
    config.accepted_statuses = Array.isArray(config.accepted_statuses) ? config.accepted_statuses.map(Number).filter(status => status >= 100 && status <= 599) : [];
    context.state = { baselineStatus: null };
    return {
      state: { phase: 'baseline', rounds: [], flowIds: [], baselineFlowIds: [] },
      actions: [baselineAction(context)],
      logs: [{ level: 'warn', message: 'Active race testing started. Requests can change application state; use only on authorized targets and test data.' }]
    };
  },

  onResult({ context, state, result }) {
    state.flowIds = (state.flowIds || []).concat(result.flow_ids || []);
    if (state.phase === 'baseline') {
      const item = result.exchanges[0];
      if (!item || !item.response) return { state, actions: [], logs: [{ level: 'error', message: 'Baseline failed; race test aborted.' }] };
      state.baselineStatus = item.response.status;
      state.baselineFlowIds = result.flow_ids || [];
      state.phase = 'race';
      state.round = 0;
      return {
        state,
        actions: [raceAction(context, 0)],
        logs: [{ level: 'info', message: 'Baseline status ' + state.baselineStatus + '; releasing ' + context.config.concurrency + ' requests with last-byte synchronization.' }]
      };
    }

    context.state = state;
    const analysis = analyzeRace(context, result);
    state.rounds.push(analysis);
    const roundNumber = state.round + 1;
    const logs = [{
      level: analysis.candidate ? 'warn' : 'info',
      message: 'Race round ' + roundNumber + ': ' + analysis.successful + '/' + analysis.rows.length + ' accepted; ' + analysis.uniqueSignatures + ' distinct successful signatures; statuses ' + JSON.stringify(analysis.statuses)
    }];
    const totalRounds = 1 + context.config.confirmations;
    if (roundNumber < totalRounds) {
      // Always replay the baseline condition. A one-off anomaly is logged but is
      // not enough to create a Finding; confirmation requires every round.
      state.round++;
      return { state, actions: [raceAction(context, state.round)], logs };
    }
    const confirmed = state.rounds.length === totalRounds && state.rounds.every(round => round.candidate);
    if (!confirmed) {
      logs.push({ level: 'info', message: 'Race differential was not reproducible in every round; no Finding created.' });
      return { state, actions: [], logs };
    }
    return { state, actions: [], logs, findings: [finding(context, state)] };
  }
};
