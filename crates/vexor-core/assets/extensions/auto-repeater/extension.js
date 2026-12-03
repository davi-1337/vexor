// Lightweight AutoRepeater extension for Vexor.
// Replays a request with X -> Y transformation and compares baseline vs replayed responses.

function splitRequest(raw) {
  const sep = raw.includes('\r\n\r\n') ? '\r\n\r\n' : '\n\n';
  const idx = raw.indexOf(sep);
  if (idx === -1) return { head: raw, body: '', sep: '\r\n\r\n' };
  return { head: raw.slice(0, idx), body: raw.slice(idx + sep.length), sep };
}

function applyTextReplace(text, pattern, replacement, useRegex) {
  if (!pattern) return text;
  if (useRegex) {
    try {
      return text.replace(new RegExp(pattern, 'g'), replacement);
    } catch (_) {
      return text;
    }
  }
  return text.split(pattern).join(replacement);
}

function mutateRequest(raw, cfg) {
  const part = cfg.target_part || 'raw';
  const pat = cfg.match_pattern || '';
  const rep = cfg.replace_with || '';
  const useRegex = !!cfg.use_regex;

  if (part === 'raw') {
    return applyTextReplace(raw, pat, rep, useRegex);
  }

  const { head, body, sep } = splitRequest(raw);
  const lineSep = head.includes('\r\n') ? '\r\n' : '\n';
  const lines = head.split(/\r?\n/);

  if (part === 'path') {
    if (lines.length > 0) {
      const parts = lines[0].split(' ');
      if (parts.length >= 2) {
        parts[1] = applyTextReplace(parts[1], pat, rep, useRegex);
        lines[0] = parts.join(' ');
      }
    }
    return lines.join(lineSep) + sep + body;
  }

  if (part === 'body') {
    const newBody = applyTextReplace(body, pat, rep, useRegex);
    return head + sep + newBody;
  }

  if (part === 'header') {
    const hName = (cfg.header_name || '').trim();
    const hLower = hName.toLowerCase();
    if (!hLower) return raw;
    const out = [lines[0]];
    let matched = false;
    for (let i = 1; i < lines.length; i++) {
      const colon = lines[i].indexOf(':');
      if (colon > 0 && lines[i].slice(0, colon).trim().toLowerCase() === hLower) {
        matched = true;
        if (cfg.strip_header) {
          continue;
        }
        const curVal = lines[i].slice(colon + 1).trim();
        const nextVal = pat ? applyTextReplace(curVal, pat, rep, useRegex) : rep;
        out.push(`${hName}: ${nextVal}`);
      } else {
        out.push(lines[i]);
      }
    }
    if (!matched && !cfg.strip_header && rep) {
      out.push(`${hName}: ${rep}`);
    }
    return out.join(lineSep) + sep + body;
  }

  return raw;
}

globalThis.VexorExtension = {
  start({ context }) {
    const cfg = context.config || {};
    const mutated = mutateRequest(context.raw_request, cfg);
    const timeout_ms = cfg.timeout_ms || 6000;
    const changed = mutated !== context.raw_request;

    return {
      state: { baseline: null, changed },
      actions: [
        {
          id: 'baseline',
          label: 'Original (Baseline)',
          mode: 'single',
          request: context.raw_request,
          options: { timeout_ms, update_content_length: true }
        },
        {
          id: 'replayed',
          label: 'AutoReplayed (X -> Y)',
          mode: 'single',
          request: mutated,
          options: { timeout_ms, update_content_length: true }
        }
      ],
      logs: [
        {
          level: changed ? 'info' : 'warn',
          message: changed
            ? `AutoRepeater mutated request (${cfg.target_part || 'raw'}): comparing baseline vs replayed.`
            : 'Warning: replacement rule did not modify the base request.'
        }
      ]
    };
  },

  onResult({ state, result, context }) {
    const ex = result.exchanges[0] || {};
    const resp = ex.response || null;

    if (result.action_id === 'baseline') {
      const baseline = resp
        ? { status: resp.status, body_len: resp.body_len }
        : { status: null, body_len: 0, error: ex.error };
      return {
        state: { ...state, baseline },
        actions: [],
        logs: [{ level: 'info', message: `Baseline -> status=${baseline.status} len=${baseline.body_len}B` }]
      };
    }

    const base = state.baseline || { status: null, body_len: 0 };
    const repStatus = resp ? resp.status : null;
    const repLen = resp ? resp.body_len : 0;
    const delta = repLen - (base.body_len || 0);
    const threshold = (context.config && context.config.length_delta_threshold) || 64;
    const sameStatus = base.status !== null && base.status === repStatus;
    const similarLen = Math.abs(delta) <= threshold;
    const findings = [];

    if (
      state.changed &&
      context.config &&
      context.config.flag_same_status &&
      sameStatus &&
      repStatus >= 200 &&
      repStatus < 300 &&
      similarLen
    ) {
      findings.push({
        title: `AutoRepeater: identical ${repStatus} response after mutation`,
        severity: 'medium',
        description: `Baseline (${base.status}, ${base.body_len}B) and replayed (${repStatus}, ${repLen}B, delta ${delta >= 0 ? '+' : ''}${delta}B) returned nearly identical responses after replacing X -> Y.`,
        evidence: `Target: ${context.target.url_base}\nRule: ${context.config.target_part} (${context.config.match_pattern || context.config.header_name} -> ${context.config.strip_header ? '<stripped>' : context.config.replace_with})`
      });
    }

    const verdict = !resp
      ? 'ERROR'
      : repStatus === 401 || repStatus === 403
        ? 'BLOCKED'
        : sameStatus && similarLen
          ? 'SAME'
          : 'DIFFERENT';

    return {
      state,
      actions: [],
      findings,
      logs: [
        {
          level: verdict === 'SAME' ? 'warn' : 'info',
          message: `Replayed -> status=${repStatus} len=${repLen}B (delta=${delta >= 0 ? '+' : ''}${delta}B) · Verdict: ${verdict}`
        }
      ]
    };
  }
};
