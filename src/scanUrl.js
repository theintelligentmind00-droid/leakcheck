// scanUrl.js — scan a DEPLOYED site.
//
// Two passes, both using only publicly-served content (legally unambiguous —
// anyone's browser fetches exactly this):
//   1. Pull the HTML, extract inline <script> blocks and every linked .js
//      bundle, and scan all of it.
//   2. GET a short list of files that should never be public (.env, .git) on
//      the SAME origin. GET-only, no auth bypass, no injection — just asking
//      the server for a URL and seeing if it hands the file over.

import { scanText } from './scanText.js';
import { PATH_PROBES } from './rules.js';

const UA = 'LeakCheck/0.1 (+security-scan; passive)';
const FETCH_TIMEOUT_MS = 12000;

async function fetchText(url) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      headers: { 'user-agent': UA },
      redirect: 'follow',
      signal: ctl.signal,
    });
    const body = await res.text();
    return { status: res.status, body, contentType: res.headers.get('content-type') || '' };
  } catch (e) {
    return { status: 0, body: '', error: String(e.message || e) };
  } finally {
    clearTimeout(t);
  }
}

// Pull script srcs (both src="..." and src='...') and inline <script> bodies.
function extractScripts(html, baseUrl) {
  const srcs = [];
  const inline = [];
  const scriptTag = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = scriptTag.exec(html)) !== null) {
    const attrs = m[1];
    const body = m[2];
    const srcMatch = attrs.match(/\bsrc\s*=\s*["']([^"']+)["']/i);
    if (srcMatch) {
      try {
        srcs.push(new URL(srcMatch[1], baseUrl).href);
      } catch { /* malformed src */ }
    } else if (body.trim()) {
      inline.push(body);
    }
  }
  return { srcs, inline };
}

export async function scanUrl(rawUrl, { onProgress } = {}) {
  const url = rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`;
  const base = new URL(url);
  const findings = [];
  const errors = [];
  let resourcesScanned = 0;

  // Pass 1 — the page itself.
  onProgress?.(`Fetching ${url}`);
  const page = await fetchText(url);
  if (page.status === 0) {
    return { findings, errors: [`Could not fetch ${url}: ${page.error}`], resourcesScanned };
  }
  resourcesScanned++;
  findings.push(...scanText(page.body, url));

  const { srcs, inline } = extractScripts(page.body, url);
  for (const body of inline) {
    findings.push(...scanText(body, `${url} (inline script)`));
  }

  // Pass 1b — every linked JS bundle. Bundlers inline env vars here; this is
  // where the juicy leaks almost always live.
  for (const src of srcs) {
    onProgress?.(`Fetching bundle ${src}`);
    const js = await fetchText(src);
    if (js.status === 0) {
      errors.push(`Could not fetch ${src}: ${js.error}`);
      continue;
    }
    resourcesScanned++;
    findings.push(...scanText(js.body, src));
  }

  // Pass 2 — safe same-origin path probes.
  for (const probe of PATH_PROBES) {
    const target = new URL(probe.path, base.origin).href;
    onProgress?.(`Probing ${probe.path}`);
    const res = await fetchText(target);
    if (res.status === 200 && res.body && (!probe.mustContain || probe.mustContain.test(res.body))) {
      // Guard against SPA catch-all routes that return index.html for everything.
      const looksHtml = /<!doctype html|<html/i.test(res.body.slice(0, 200));
      if (looksHtml && probe.path.startsWith('/.env')) continue;
      findings.push({
        ruleId: `path-probe`,
        title: probe.title,
        severity: probe.severity,
        secret: `${probe.path} → HTTP 200 (${res.body.length} bytes served)`,
        source: target,
        line: 0,
      });
    }
  }

  return { findings, errors, resourcesScanned };
}
