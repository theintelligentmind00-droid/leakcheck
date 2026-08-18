#!/usr/bin/env node
// leakcheck — CLI entry.
//
//   leakcheck <url>                 scan a deployed site
//   leakcheck --local <path>        scan a local project folder
//   leakcheck --local .             scan the current directory
//   [--json]                        emit machine-readable JSON instead
//   [--no-color]                    plain output
//
// Exit code = 2 if any critical/high finding, 1 on error, 0 otherwise
// (so it can gate a CI pipeline).

import { scanUrl } from '../src/scanUrl.js';
import { scanLocal } from '../src/scanLocal.js';
import { formatReport, toJson } from '../src/report.js';
import { resolve } from 'node:path';

function parseArgs(argv) {
  const args = { _: [], local: false, json: false, color: true };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--local' || a === '-l') args.local = true;
    else if (a === '--json') args.json = true;
    else if (a === '--no-color') args.color = false;
    else if (a === '--help' || a === '-h') args.help = true;
    else args._.push(a);
  }
  return args;
}

const HELP = `LeakCheck 0.1 — find exposed secrets before someone else does.

Usage:
  leakcheck <url>              Scan a deployed website (its HTML + JS bundles).
  leakcheck --local <path>     Scan a local project folder.
  leakcheck --local .          Scan the current directory.

Options:
  --json        Output JSON (for CI or the web UI) instead of a report.
  --no-color    Disable ANSI colors.
  -h, --help    This help.

Examples:
  leakcheck https://my-app.vercel.app
  leakcheck --local ./my-project
`;

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || args._.length === 0) {
    process.stdout.write(HELP);
    process.exit(args.help ? 0 : 1);
  }

  const target = args._[0];
  const isTTY = process.stdout.isTTY;
  const progress = (msg) => {
    if (isTTY && !args.json) process.stderr.write(`\r\x1b[2K  … ${String(msg).slice(0, 70)}`);
  };

  let findings = [];
  let meta = {};
  try {
    if (args.local) {
      const root = resolve(target);
      const { findings: f, filesScanned } = await scanLocal(root, { onProgress: (n) => progress(`${n} files`) });
      findings = f;
      meta = { target: root, scanned: filesScanned };
    } else {
      const { findings: f, errors, resourcesScanned } = await scanUrl(target, { onProgress: progress });
      findings = f;
      meta = { target, scanned: resourcesScanned };
      if (errors?.length && !args.json) {
        for (const e of errors) process.stderr.write(`\r\x1b[2K  (note) ${e}\n`);
      }
    }
  } catch (e) {
    process.stderr.write(`\r\x1b[2K`);
    process.stderr.write(`Error: ${e.message || e}\n`);
    process.exit(1);
  }

  if (isTTY && !args.json) process.stderr.write('\r\x1b[2K');

  if (args.json) {
    process.stdout.write(toJson(findings, meta) + '\n');
  } else {
    process.stdout.write(formatReport(findings, { ...meta, color: args.color }) + '\n');
  }

  const worst = findings.some((f) => f.severity === 'critical' || f.severity === 'high');
  process.exit(worst ? 2 : 0);
}

main();
