// rules.test.js — verify detection logic with SYNTHETIC secrets only.
// Never put a real key in a test file (that would be the exact bug we hunt).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../src/scanText.js';

function ids(findings) {
  return findings.map((f) => f.ruleId).sort();
}
function bySeverity(findings, sev) {
  return findings.filter((f) => f.severity === sev);
}

// Build a syntactically-valid JWT with an arbitrary payload (unsigned/fake sig).
function makeJwt(payload) {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  return `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64(payload)}.ZmFrZXNpZ25hdHVyZQ`;
}

test('detects an AWS access key id', () => {
  const f = scanText('const k = "AKIAIOSFODNN7EXAMPLE";', 'x.js');
  assert.ok(ids(f).includes('aws-access-key-id'));
  assert.equal(bySeverity(f, 'critical').length >= 1, true);
});

test('detects a Stripe live secret key but not a test key', () => {
  const live = scanText('sk_live_' + 'a'.repeat(30), 'x.js');
  assert.ok(ids(live).includes('stripe-secret-live'));
  const test_ = scanText('sk_test_' + 'a'.repeat(30), 'x.js');
  assert.ok(!ids(test_).includes('stripe-secret-live'));
});

test('detects an Anthropic key and does not double-report it as OpenAI', () => {
  const f = scanText('sk-ant-api03-' + 'A'.repeat(40), 'x.js');
  const found = ids(f);
  assert.ok(found.includes('anthropic-key'));
  assert.ok(!found.includes('openai-key'), 'sk-ant- must not also match openai rule');
});

test('detects an OpenAI project key', () => {
  const f = scanText('OPENAI_KEY=sk-proj-' + 'b'.repeat(40), 'x.js');
  assert.ok(ids(f).includes('openai-key'));
});

test('detects a private key block', () => {
  const f = scanText('-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END', 'x.pem');
  assert.ok(ids(f).includes('private-key'));
});

test('classifies a Supabase service_role JWT as CRITICAL', () => {
  const jwt = makeJwt({ role: 'service_role', iss: 'supabase' });
  const f = scanText(`const key = "${jwt}"`, 'x.js');
  const jwtFinding = f.find((x) => x.ruleId === 'jwt');
  assert.ok(jwtFinding, 'jwt should be detected');
  assert.equal(jwtFinding.severity, 'critical');
  assert.match(jwtFinding.title, /service_role/);
});

test('classifies a Supabase anon JWT as INFO (public by design)', () => {
  const jwt = makeJwt({ role: 'anon', iss: 'supabase' });
  const f = scanText(`const key = "${jwt}"`, 'x.js');
  const jwtFinding = f.find((x) => x.ruleId === 'jwt');
  assert.ok(jwtFinding);
  assert.equal(jwtFinding.severity, 'info');
});

test('drops a non-JWT eyJ-lookalike (false positive control)', () => {
  // eyJ... that is not valid base64 JSON must be dropped by refine().
  const f = scanText('eyJnotreallyajwt.eyJalsonot.signature', 'x.js');
  assert.ok(!ids(f).includes('jwt'), 'garbage that only looks like a JWT must be dropped');
});

test('redacts the secret it reports (never emits the full value)', () => {
  const secret = 'AKIAIOSFODNN7EXAMPLE';
  const f = scanText(`k="${secret}"`, 'x.js');
  const finding = f.find((x) => x.ruleId === 'aws-access-key-id');
  assert.ok(finding);
  assert.ok(!finding.secret.includes(secret), 'full secret must not appear in the report');
  assert.match(finding.secret, /AKIA…/);
});

test('clean text produces zero findings', () => {
  const f = scanText('export function add(a, b) { return a + b; }', 'x.js');
  assert.equal(f.length, 0);
});

test('reports correct line number', () => {
  const text = 'line1\nline2\nconst k = "AKIAIOSFODNN7EXAMPLE";';
  const f = scanText(text, 'x.js');
  const finding = f.find((x) => x.ruleId === 'aws-access-key-id');
  assert.equal(finding.line, 3);
});
