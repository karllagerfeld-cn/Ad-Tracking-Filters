import fs from 'node:fs';
import path from 'node:path';
import { domainToASCII } from 'node:url';
import compile from '@adguard/hostlist-compiler';
import { splitLines, ensureDir, WORK_DIR } from './util.mjs';

/**
 * Modifiers accepted by the AdGuard for Windows local DNS engine.
 * Server-only modifiers (`$client`, `$ctag`, `$respgeo`) are intentionally NOT
 * allowed here — they exist only in AdGuard Home / Private AdGuard DNS.
 */
export const DNS_MODIFIERS = new Set([
  'important',
  'badfilter',
  'denyallow',
  'dnstype',
  'dnsrewrite',
]);

/** Modifiers that only AdGuard Home / Private AdGuard DNS understand. */
export const HOME_ONLY_MODIFIERS = new Set(['client', 'ctag', 'respgeo']);

/** HTTP-only / cosmetic modifiers that must never appear in a DNS filter. */
const HTTP_MODIFIERS = new Set([
  'third-party',
  '~third-party',
  'first-party',
  'script',
  'image',
  'stylesheet',
  'object',
  'xmlhttprequest',
  'subdocument',
  'document',
  'font',
  'media',
  'websocket',
  'popup',
  'elemhide',
  'ehide',
  'generichide',
  'ghide',
  'specifichide',
  'shide',
  'content',
  'jsinject',
  'urlblock',
  'extension',
  'rewrite',
  'replace',
  'csp',
  'removeheader',
  'cookie',
  'app',
  'domain',
  'method',
  'header',
  'stealth',
  'denyallow-http',
]);

const COSMETIC_MARKER = /(##|#@#|#\?#|#@\?#|#\$#|#@\$#|#%#|#@%#|\$\$|\$@\$)/;
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const IPV6 = /^[0-9a-f:]+$/i;
const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const WILDCARD_LABEL = /^\*$/;

export function isIpLike(value) {
  return IPV4.test(value) || (value.includes(':') && IPV6.test(value));
}

/** Normalize an international domain name to punycode + lowercase. */
export function toAsciiDomain(domain) {
  const cleaned = domain.trim().replace(/\.$/, '').toLowerCase();
  if (cleaned === '') return '';
  if (/^[\x00-\x7f]+$/.test(cleaned)) return cleaned;
  try {
    return domainToASCII(cleaned) || '';
  } catch {
    return '';
  }
}

/** Hostname check that allows `*` labels (AdGuard DNS wildcards). */
export function isValidHostname(host) {
  if (!host || host.length > 253) return false;
  if (host.startsWith('.') || host.endsWith('.') || host.includes('..')) return false;
  const labels = host.split('.');
  if (labels.length < 2) return false;
  for (const label of labels) {
    if (WILDCARD_LABEL.test(label)) continue;
    if (!LABEL.test(label)) return false;
  }
  const tld = labels[labels.length - 1];
  if (WILDCARD_LABEL.test(tld)) return false;
  if (tld.length < 2) return false;
  if (!/^[a-z]{2,}$/.test(tld) && !tld.startsWith('xn--')) return false;
  return true;
}

/** Validate a `$modifier1,modifier2=value` suffix against the DNS modifier allowlist. */
function checkModifiers(modifierText) {
  const modifiers = [];
  for (const piece of modifierText.split(',')) {
    const trimmed = piece.trim();
    if (trimmed === '') return { ok: false, reason: 'empty modifier' };
    const name = trimmed.split('=')[0].trim();
    if (HTTP_MODIFIERS.has(name)) return { ok: false, reason: `HTTP modifier $${name} not supported by DNS engine` };
    if (HOME_ONLY_MODIFIERS.has(name)) return { ok: false, reason: `modifier $${name} is AdGuard Home only` };
    if (!DNS_MODIFIERS.has(name)) return { ok: false, reason: `unknown modifier $${name}` };
    modifiers.push(trimmed);
  }
  return { ok: true, modifiers };
}

/**
 * Inspect a single DNS rule and tell whether the AdGuard DNS engine accepts it.
 * @returns {{ok: boolean, reason?: string, rule?: string}}
 */
export function inspectDnsRule(rule) {
  const text = rule.trim();
  if (text === '') return { ok: false, reason: 'empty line' };
  if (text.startsWith('!') || text.startsWith('//')) return { ok: false, reason: 'comment line' };
  if (/[\u0000-\u001f]/.test(text)) return { ok: false, reason: 'control character' };
  if (/\s/.test(text)) return { ok: false, reason: 'whitespace inside rule' };
  if (COSMETIC_MARKER.test(text)) return { ok: false, reason: 'cosmetic / element-hiding rule' };

  // Regular-expression rules: `/regex/` optionally followed by `$modifiers`.
  if (text.startsWith('/')) {
    const lastSlash = text.lastIndexOf('/');
    if (lastSlash <= 0) return { ok: false, reason: 'malformed regular expression' };
    const pattern = text.slice(0, lastSlash + 1);
    const rest = text.slice(lastSlash + 1);
    if (pattern.length <= 2) return { ok: false, reason: 'malformed regular expression' };
    if (rest === '') return { ok: true, rule: text };
    if (!rest.startsWith('$')) return { ok: false, reason: 'malformed regular expression' };
    const checked = checkModifiers(rest.slice(1));
    if (!checked.ok) return checked;
    return { ok: true, rule: `${pattern}$${checked.modifiers.join(',')}` };
  }

  const exception = text.startsWith('@@');
  const body = exception ? text.slice(2) : text;

  if (!body.startsWith('||')) return { ok: false, reason: 'not a domain-anchored rule (path or plain URL)' };

  const dollar = body.indexOf('$');
  const pattern = dollar === -1 ? body : body.slice(0, dollar);
  const modifierText = dollar === -1 ? '' : body.slice(dollar + 1);

  if (!pattern.endsWith('^')) return { ok: false, reason: 'missing ^ separator (path rule)' };
  const host = pattern.slice(2, -1);
  if (host.includes('/')) return { ok: false, reason: 'path inside pattern (URL rule)' };
  if (!isValidHostname(host)) return { ok: false, reason: 'invalid domain name' };

  let modifiers = [];
  if (modifierText !== '') {
    const checked = checkModifiers(modifierText);
    if (!checked.ok) return checked;
    modifiers = checked.modifiers;
  }

  const ruleText = `${exception ? '@@' : ''}||${host}^${modifiers.length ? `$${modifiers.join(',')}` : ''}`;
  return { ok: true, rule: ruleText };
}

/**
 * Compile DNS sources with the official @adguard/hostlist-compiler.
 *
 * Transformation order matters: `Validate` runs before `Compress`, otherwise a
 * parent rule that Validate drops could already have swallowed its subdomains.
 */
export async function compileDnsList({ name, files }) {
  ensureDir(WORK_DIR);
  const compiled = await compile({
    name,
    sources: files.map((file) => ({
      name: path.basename(file),
      source: file,
      type: 'adblock',
      transformations: ['RemoveComments', 'TrimLines', 'RemoveEmptyLines'],
    })),
    transformations: ['RemoveComments', 'TrimLines', 'RemoveEmptyLines', 'Validate', 'Deduplicate', 'Compress'],
  });

  return compiled.filter((line) => !line.startsWith('!'));
}

/** Read the rule lines of a source file (comments and blanks removed). */
export function readDnsSourceRules(file) {
  return splitLines(fs.readFileSync(file, 'utf8'))
    .map((line) => line.trim())
    .filter((line) => line !== '' && !line.startsWith('!') && !line.startsWith('#') && !line.startsWith('//'));
}

/**
 * Refine a compiled DNS list: keep only rules the DNS engine accepts, and dedupe
 * once more after normalization.
 */
export function refineDnsRules(rules) {
  const kept = [];
  const rejected = [];
  const seen = new Set();

  for (const rule of rules) {
    if (rule.startsWith('!')) continue;
    const verdict = inspectDnsRule(rule);
    if (!verdict.ok) {
      rejected.push({ rule, reason: verdict.reason });
      continue;
    }
    const key = verdict.rule;
    if (seen.has(key)) continue;
    seen.add(key);
    kept.push(key);
  }

  return { rules: kept, rejected };
}

/**
 * Convert a raw bare-domain blocklist (ShadowWhisperer style) into `||domain^`.
 */
export function convertDomainList(text) {
  const stats = {
    inputLines: 0,
    comments: 0,
    empty: 0,
    duplicates: 0,
    invalid: 0,
    reasons: {},
    reasonSamples: {},
  };
  const seen = new Set();
  const rules = [];

  const note = (reason, sample) => {
    stats.reasons[reason] = (stats.reasons[reason] || 0) + 1;
    if (stats.reasonSamples[reason] === undefined) stats.reasonSamples[reason] = sample;
  };

  for (const raw of splitLines(text)) {
    stats.inputLines += 1;
    let line = raw.replace(/^\uFEFF/, '').trim();
    if (line.includes('#')) line = line.slice(0, line.indexOf('#')).trim();
    if (line === '') {
      stats.empty += 1;
      continue;
    }
    if (line.startsWith('//')) {
      stats.comments += 1;
      continue;
    }

    const tokens = line.split(/\s+/);
    let host = tokens[0];
    if (tokens.length > 1) {
      if (isIpLike(tokens[0]) && tokens[1]) {
        host = tokens[1];
      } else {
        stats.invalid += 1;
        note('unexpected extra tokens', line);
        continue;
      }
    }

    if (host.startsWith('||') && host.endsWith('^')) host = host.slice(2, -1);
    host = host.replace(/^\*\./, '').replace(/^\./, '');
    const ascii = toAsciiDomain(host);

    if (ascii === '' || ascii === 'localhost' || isIpLike(ascii) || !isValidHostname(ascii)) {
      stats.invalid += 1;
      note(ascii === 'localhost' ? 'localhost entry' : isIpLike(ascii) ? 'IP address' : 'invalid domain name', line);
      continue;
    }
    if (ascii !== host && host.includes('*')) {
      stats.invalid += 1;
      note('wildcard entry', line);
      continue;
    }

    const rule = `||${ascii}^`;
    if (seen.has(rule)) {
      stats.duplicates += 1;
      continue;
    }
    seen.add(rule);
    rules.push(rule);
  }

  stats.kept = rules.length;
  return { rules, stats };
}
