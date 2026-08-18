// scanText.js — run the ruleset over a blob of text (a JS bundle, an HTML
// page, or a source file). Source-agnostic on purpose: the same engine powers
// URL scanning and local-folder scanning.

import { RULES } from './rules.js';

// Show enough of a secret to recognise it, never enough to use it.
export function redact(str) {
  const s = String(str);
  if (s.length <= 12) return '****';
  return `${s.slice(0, 4)}…${s.slice(-4)} (${s.length} chars)`;
}

function lineOf(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}

// Returns an array of findings:
//   { ruleId, title, severity, secret (redacted), source, line }
export function scanText(text, source) {
  const findings = [];
  const seen = new Set(); // de-dupe identical secret within the same source

  for (const rule of RULES) {
    rule.regex.lastIndex = 0;
    let m;
    while ((m = rule.regex.exec(text)) !== null) {
      const raw = m[0];
      let fields = {};
      if (typeof rule.refine === 'function') {
        const r = rule.refine(raw);
        if (r === null) continue; // rule dropped it as a false positive
        fields = r;
      }
      const key = `${rule.id}:${raw}`;
      if (seen.has(key)) continue;
      seen.add(key);

      findings.push({
        ruleId: rule.id,
        title: fields.title || rule.title,
        severity: fields.severity || rule.severity,
        secret: redact(raw),
        source,
        line: lineOf(text, m.index),
      });
    }
  }
  return findings;
}
