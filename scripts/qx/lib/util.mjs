import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
export const CACHE_DIR = path.join(ROOT, '.cache');
export const UPSTREAM_DIR = path.join(CACHE_DIR, 'qx-upstream');
export const OUT_DIR = path.join(ROOT, 'Quantumult-X');
export const REPORTS_DIR = path.join(ROOT, 'reports', 'qx');

export const OUTPUT_FILE = 'Anti-AdTracking-QX.list';
export const TITLE = 'Anti-AdTracking-QX';
export const HOMEPAGE = 'https://github.com/karllagerfeld-cn/Ad-Tracking-Filters';

export function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

export function splitLines(raw) {
  return raw.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n').split('\n');
}

export function writeText(file, text) {
  ensureDir(path.dirname(file));
  fs.writeFileSync(file, `${text.replace(/\r\n?/g, '\n').replace(/\n+$/, '')}\n`, 'utf8');
}

export function isoStamp(date = new Date()) {
  return date.toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export function formatBytes(bytes) {
  if (bytes > 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(2)} MB`;
  if (bytes > 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

/** Strip every leading `#` metadata line so only the rule body remains. */
export function stripHeader(text) {
  const lines = splitLines(text);
  let i = 0;
  while (i < lines.length && (lines[i].startsWith('#') || lines[i].trim() === '')) i += 1;
  return lines.slice(i).filter((line) => line.trim() !== '').join('\n');
}

export const TYPE_ORDER = {
  host: 0,
  'host-suffix': 1,
  'host-keyword': 2,
  'ip-cidr': 3,
  'ip6-cidr': 4,
  'ip-asn': 5,
  geoip: 6,
  'user-agent': 7,
};

export function compareRules(a, b) {
  const ta = TYPE_ORDER[a.type];
  const tb = TYPE_ORDER[b.type];
  if (ta !== tb) return ta - tb;
  if (a.value < b.value) return -1;
  if (a.value > b.value) return 1;
  return 0;
}

export function formatRule(rule) {
  return `${rule.type},${rule.value},reject`;
}

/**
 * Write the list only when the rule body changed. The whole `#` metadata block
 * (including `# Last modified:`) is ignored on purpose so that a rebuild with a
 * new timestamp never produces an empty commit.
 */
export function writeRulesFile(file, headerLines, ruleLines) {
  const body = ruleLines.join('\n');
  const existing = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : null;
  if (existing !== null && stripHeader(existing) === body) {
    return { changed: false, bytes: Buffer.byteLength(existing), total: ruleLines.length };
  }
  const text = `${headerLines.join('\n')}\n${body}\n`;
  writeText(file, text);
  return { changed: true, bytes: Buffer.byteLength(text), total: ruleLines.length };
}
