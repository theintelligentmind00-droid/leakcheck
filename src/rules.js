// rules.js — high-precision secret & misconfig detectors.
//
// Design bias: PRECISION over recall. A security tool that cries wolf gets
// uninstalled after the third false positive. Every pattern here is anchored
// to a vendor's real key format, not a generic "looks secret-ish" heuristic.
//
// Each rule: { id, title, severity, regex, refine? }
//   severity: 'critical' | 'high' | 'medium' | 'low' | 'info'
//   refine(match): optional. Return null to DROP the finding (false positive),
//                  or an object to override fields (e.g. downgrade severity).

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

// --- helpers -----------------------------------------------------------------

// Decode a JWT payload without verifying the signature. Used to tell a
// Supabase service_role key (catastrophic) apart from an anon key (public by
// design). Returns the parsed payload object or null.
function decodeJwtPayload(token) {
  try {
    const part = token.split('.')[1];
    const b64 = part.replace(/-/g, '+').replace(/_/g, '/');
    const json = Buffer.from(b64, 'base64').toString('utf8');
    return JSON.parse(json);
  } catch {
    return null;
  }
}

// --- the ruleset -------------------------------------------------------------

export const RULES = [
  {
    id: 'private-key',
    title: 'Private cryptographic key',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
  },
  {
    id: 'aws-access-key-id',
    title: 'AWS Access Key ID',
    severity: 'critical',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
  },
  {
    id: 'anthropic-key',
    title: 'Anthropic API key',
    severity: 'critical',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    id: 'openai-key',
    title: 'OpenAI API key',
    severity: 'critical',
    regex: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g,
    refine(m) {
      // Anthropic keys also start with sk-ant-; let that rule own them.
      if (m.startsWith('sk-ant-')) return null;
      return {};
    },
  },
  {
    id: 'stripe-secret-live',
    title: 'Stripe live secret key',
    severity: 'critical',
    regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b/g,
  },
  {
    id: 'github-token',
    title: 'GitHub access token',
    severity: 'critical',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36,}\b|\bgithub_pat_[0-9A-Za-z_]{40,}\b/g,
  },
  {
    id: 'google-api-key',
    title: 'Google API key',
    severity: 'high',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    // Note in report: Firebase web keys use this format and are public BY
    // DESIGN — the real risk there is open database rules, flagged separately.
  },
  {
    id: 'slack-token',
    title: 'Slack token',
    severity: 'high',
    regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g,
  },
  {
    id: 'sendgrid-key',
    title: 'SendGrid API key',
    severity: 'high',
    regex: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
  },
  {
    id: 'twilio-key',
    title: 'Twilio API key',
    severity: 'high',
    regex: /\bSK[0-9a-fA-F]{32}\b/g,
  },
  {
    id: 'mapbox-secret',
    title: 'Mapbox secret token',
    severity: 'high',
    regex: /\bsk\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g,
  },
  {
    // JWTs are the interesting case: same shape, wildly different blast radius.
    // We decode and classify. This rule can emit critical / info / low.
    id: 'jwt',
    title: 'JSON Web Token',
    severity: 'low',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    refine(m) {
      const payload = decodeJwtPayload(m);
      if (!payload) return null; // not a real/parseable JWT
      const role = payload.role;
      const iss = String(payload.iss || '');
      const isSupabase = iss.includes('supabase') || role === 'service_role' || role === 'anon';
      if (role === 'service_role') {
        return {
          severity: 'critical',
          title: 'Supabase service_role key (full DB bypass) exposed',
        };
      }
      if (role === 'anon') {
        return {
          severity: 'info',
          title: 'Supabase anon key (public by design) — verify Row Level Security is ON',
        };
      }
      if (isSupabase) return { severity: 'medium', title: 'Supabase JWT' };
      return {}; // generic JWT, keep as low
    },
  },
];

// A findable path-probe list for URL mode. GET-only, same-origin, safe — these
// are files that should never be publicly served but frequently are.
export const PATH_PROBES = [
  { path: '/.env', severity: 'critical', title: 'Exposed .env file', mustContain: /=/ },
  { path: '/.env.local', severity: 'critical', title: 'Exposed .env.local file', mustContain: /=/ },
  { path: '/.env.production', severity: 'critical', title: 'Exposed .env.production file', mustContain: /=/ },
  { path: '/.git/HEAD', severity: 'high', title: 'Exposed .git directory (source disclosure)', mustContain: /ref:|[0-9a-f]{40}/ },
  { path: '/.git/config', severity: 'high', title: 'Exposed .git/config', mustContain: /\[core\]|repositoryformatversion/ },
];

export { SEVERITIES, decodeJwtPayload };
