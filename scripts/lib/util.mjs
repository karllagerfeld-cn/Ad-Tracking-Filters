import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export const CACHE_DIR = path.join(ROOT, '.cache');
export const UPSTREAM_DIR = path.join(CACHE_DIR, 'upstream');
export const WORK_DIR = path.join(CACHE_DIR, 'work');
export const ADGUARD_DIR = path.join(ROOT, 'adguard');
export const REPORTS_DIR = path.join(ROOT, 'reports');

export function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

export function splitLines(raw) {
  return raw.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n').split('\n');
}

export function readLines(file) {
  return splitLines(fs.readFileSync(file, 'utf8'));
}

export function writeText(file, text) {
  ensureDir(path.dirname(file));
  fs.writeFileSync(file, `${text.replace(/\r\n?/g, '\n').replace(/\n+$/, '')}\n`, 'utf8');
}

export function sha256(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

export function isoStamp(date = new Date()) {
  return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export function versionStamp(date = new Date()) {
  const p = (n) => String(n).padStart(2, '0');
  return `${date.getUTCFullYear()}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}.${p(date.getUTCHours())}${p(date.getUTCMinutes())}`;
}

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/** Strip every leading metadata comment line (`!`) so only the rule body remains. */
export function stripLeadingComments(text) {
  const lines = splitLines(text);
  let i = 0;
  while (i < lines.length && lines[i].startsWith('!')) i += 1;
  return lines.slice(i).filter((line) => line !== '').join('\n');
}

/**
 * Deterministic ordering: exception rules first, then network rules, then
 * cosmetic rules, lexicographic inside every group. A stable order keeps the Git
 * diff of a 6-hourly rebuild as small as possible.
 */
export function sortRules(rules) {
  const decorated = rules.map((rule) => ({ rule, rank: ruleRank(rule) }));
  decorated.sort((a, b) => {
    if (a.rank !== b.rank) return a.rank - b.rank;
    if (a.rule < b.rule) return -1;
    if (a.rule > b.rule) return 1;
    return 0;
  });
  return decorated.map((item) => item.rule);
}

function ruleRank(rule) {
  if (rule.startsWith('@@')) return 0;
  if (rule.startsWith('#')) return 2;
  if (/##|#@#|#\?#|#\$#|#%#|\$\$/.test(rule)) return 2;
  return 1;
}

/**
 * Write the filter file only when its rule body actually changed, so a run with
 * identical upstream content does not bump `Last modified` and does not create an
 * empty commit in CI.
 *
 * The comparison deliberately ignores the whole metadata block (`! Title:`,
 * `! Version:`, `! Last modified:`, `! Total count:` ...) and only looks at the
 * rule body, so regenerating with a new timestamp never touches the file.
 */
export function writeRulesFile(file, headerLines, rules) {
  const body = rules.join('\n');
  const existing = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null;
  if (existing !== null && stripLeadingComments(existing) === body) {
    return { path: file, rules: rules.length, changed: false, bytes: Buffer.byteLength(existing), lastModified: (existing.match(/^! Last modified:\s*(.+)$/m) || [])[1] };
  }
  const text = `${headerLines.join('\n')}\n${body}\n`;
  writeText(file, text);
  return {
    path: file,
    rules: rules.length,
    changed: true,
    bytes: Buffer.byteLength(text),
    lastModified: (headerLines.find((line) => line.startsWith('! Last modified:')) || '').replace('! Last modified:', '').trim(),
  };
}

export function formatBytes(bytes) {
  if (bytes > 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
  if (bytes > 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}
