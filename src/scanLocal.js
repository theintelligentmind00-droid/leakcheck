// scanLocal.js — walk a project folder and scan every source file.
//
// Skips dependency and VCS noise (node_modules, .git) — those are third-party
// and would drown real findings. Everything else, including built dist/ bundles
// (which is exactly where secrets get baked in at build time), is scanned.

import { readdir, readFile, stat } from 'node:fs/promises';
import { join, extname } from 'node:path';
import { scanText } from './scanText.js';

const SKIP_DIRS = new Set([
  'node_modules', '.git', '.svn', '.hg', '.cache',
  '.next', '.nuxt', '.venv', 'venv', '__pycache__', '.pytest_cache',
]);

// Binary-ish extensions we never want to regex-scan.
const SKIP_EXT = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.svg',
  '.mp4', '.mov', '.mp3', '.wav', '.pdf', '.zip', '.gz', '.tar',
  '.woff', '.woff2', '.ttf', '.eot', '.wasm', '.node',
]);

const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MB — skip anything larger

async function* walk(dir) {
  let entries;
  try {
    entries = await readdir(dir, { withFileTypes: true });
  } catch {
    return; // unreadable dir — skip silently
  }
  for (const entry of entries) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (SKIP_DIRS.has(entry.name)) continue;
      yield* walk(full);
    } else if (entry.isFile()) {
      if (SKIP_EXT.has(extname(entry.name).toLowerCase())) continue;
      yield full;
    }
  }
}

export async function scanLocal(rootDir, { onProgress } = {}) {
  const findings = [];
  let filesScanned = 0;
  for await (const file of walk(rootDir)) {
    let info;
    try {
      info = await stat(file);
    } catch {
      continue;
    }
    if (info.size > MAX_FILE_BYTES || info.size === 0) continue;
    let text;
    try {
      text = await readFile(file, 'utf8');
    } catch {
      continue; // unreadable / binary
    }
    filesScanned++;
    if (onProgress && filesScanned % 200 === 0) onProgress(filesScanned);
    const rel = file.replace(rootDir, '').replace(/^[\\/]/, '');
    findings.push(...scanText(text, rel));
  }
  return { findings, filesScanned };
}
