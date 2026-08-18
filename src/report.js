// report.js — format findings for a human, worst-first.

import { SEVERITIES } from './rules.js';

const COLOR = {
  critical: '\x1b[41m\x1b[97m', // white on red
  high: '\x1b[31m',             // red
  medium: '\x1b[33m',          // yellow
  low: '\x1b[36m',             // cyan
  info: '\x1b[90m',            // grey
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
};

const LABEL = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
  info: 'INFO',
};

function sevRank(s) {
  const i = SEVERITIES.indexOf(s);
  return i === -1 ? 99 : i;
}

export function formatReport(findings, meta = {}) {
  const out = [];
  const color = meta.color !== false;
  const c = (k, s) => (color ? `${COLOR[k]}${s}${COLOR.reset}` : s);

  const sorted = [...findings].sort(
    (a, b) => sevRank(a.severity) - sevRank(b.severity) || a.source.localeCompare(b.source),
  );

  const counts = {};
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;

  out.push('');
  out.push(c('bold', `LeakCheck — ${meta.target || 'scan'}`));
  if (meta.scanned != null) out.push(c('dim', `${meta.scanned} resources scanned`));
  out.push('');

  if (findings.length === 0) {
    out.push(c('low', '  ✓ No exposed secrets or misconfigurations found by the current ruleset.'));
    out.push(c('dim', '    (Absence of a finding is not a guarantee — it means none of the known patterns matched.)'));
    out.push('');
    return out.join('\n');
  }

  // Summary line, worst-first.
  const summary = SEVERITIES.filter((s) => counts[s])
    .map((s) => c(s, `${counts[s]} ${LABEL[s]}`))
    .join('  ');
  out.push(`  ${summary}`);
  out.push('');

  for (const f of sorted) {
    const tag = c(f.severity, ` ${LABEL[f.severity]} `);
    out.push(`  ${tag} ${c('bold', f.title)}`);
    out.push(`        ${c('dim', 'where')}  ${f.source}${f.line ? `:${f.line}` : ''}`);
    out.push(`        ${c('dim', 'match')}  ${f.secret}`);
    out.push('');
  }

  // Exit-worthy verdict.
  const worst = SEVERITIES.find((s) => counts[s]);
  if (worst === 'critical' || worst === 'high') {
    out.push(c('critical', '  ⚠  Rotate any exposed key immediately — assume it is already compromised.'));
    out.push('');
  }
  return out.join('\n');
}

// Machine-readable form for the (future) web UI / CI use.
export function toJson(findings, meta = {}) {
  const counts = {};
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  return JSON.stringify({ meta, counts, findings }, null, 2);
}
