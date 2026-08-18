# LeakCheck

Find exposed API keys, secrets, and misconfigured backends — in a deployed web
app or a local project folder — before someone else does.

Built because the cost of *creating* software dropped to near zero, but the cost
of *securing* it didn't. Millions of new builders are shipping apps with live
keys baked into the JS bundle and no idea it's happening.

## Install

Zero dependencies. Needs Node 18+.

```
git clone <this> && cd leakcheck
node bin/leakcheck.js --help
```

(Optionally `npm link` to get a global `leakcheck` command.)

## Use

```bash
# Scan a deployed site (its HTML + every linked JS bundle, plus safe path probes)
leakcheck https://my-app.vercel.app

# Scan a local project
leakcheck --local ./my-project
leakcheck --local .

# JSON output (for CI or tooling)
leakcheck --local . --json
```

Exit code is `2` when any critical/high finding exists — so it can gate CI.

## What it looks for

- **Live secret keys**: AWS, OpenAI, Anthropic, Stripe (live), GitHub, Google,
  Slack, SendGrid, Twilio, Mapbox — anchored to each vendor's real key format,
  not a generic "looks secret-ish" guess.
- **Supabase JWTs**, correctly classified: a `service_role` key is CRITICAL
  (full DB bypass); an `anon` key is INFO (public by design — the real risk is
  Row Level Security being off).
- **Private key blocks** (`-----BEGIN ... PRIVATE KEY-----`).
- **Exposed files** on a live site: `.env`, `.env.local`, `.env.production`,
  `.git/` — GET-only, same-origin, nothing intrusive.

## Design principles

1. **Precision over recall.** Every rule is anchored to a real key format. A
   scanner that cries wolf gets uninstalled.
2. **Secrets are always redacted** in output (`AKIA…MPLE`). A tool that prints
   full live keys to your terminal has itself leaked them.
3. **Zero dependencies.** A security tool with a 40-package dependency tree is a
   supply-chain risk wearing a security-tool costume.
4. **Passive by default.** It reads what any browser can already see and asks a
   server for a handful of URLs. No auth bypass, no injection, no exploitation.

## Status

v0.1 — CLI engine, 11 passing tests (`node --test`). Next: a paste-a-URL web
front end.
