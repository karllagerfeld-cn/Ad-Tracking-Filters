import net from 'node:net';
import { domainToASCII } from 'node:url';
import { parse as parseDomain } from 'tldts';

/** Rule types that Quantumult X `[filter_remote]` accepts natively. */
export const QX_TYPES = new Set([
  'host',
  'host-suffix',
  'host-keyword',
  'ip-cidr',
  'ip6-cidr',
  'ip-asn',
  'geoip',
  'user-agent',
]);

/** Surge / Clash style aliases that occasionally leak into QX sources. */
const TYPE_ALIASES = {
  domain: 'host',
  'domain-suffix': 'host-suffix',
  'domain-keyword': 'host-keyword',
  'domain-wildcard': 'host-suffix',
  'ip-cidr6': 'ip6-cidr',
  'ip6-cidr': 'ip6-cidr',
  'ip-asn': 'ip-asn',
  geoip: 'geoip',
  'user-agent': 'user-agent',
  host: 'host',
  'host-suffix': 'host-suffix',
  'host-keyword': 'host-keyword',
  'ip-cidr': 'ip-cidr',
};

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

/**
 * Normalize and validate a hostname for `host` / `host-suffix` rules.
 * Rejects IPs, single-label names and anything that is itself a public suffix
 * (`com`, `co.uk`, `github.io` ...) because such a rule would nuke a whole TLD.
 */
export function normalizeHost(input) {
  let host = String(input).trim().toLowerCase().replace(/\.+$/, '');
  if (host === '') return { ok: false, reason: 'empty host' };
  if (/[\s,/$|^@]/.test(host)) return { ok: false, reason: 'illegal character in host' };
  host = host.replace(/^\*\./, '').replace(/^\./, '');
  if (host.includes(':')) return { ok: false, reason: 'IP address' };

  if (/[^\x00-\x7f]/.test(host)) {
    try {
      host = domainToASCII(host) || '';
    } catch {
      return { ok: false, reason: 'IDN conversion failed' };
    }
    if (host === '') return { ok: false, reason: 'IDN conversion failed' };
  }

  if (net.isIP(host)) return { ok: false, reason: 'IP address' };
  if (!host.includes('.')) return { ok: false, reason: 'single-label host' };
  if (host.length > 253) return { ok: false, reason: 'host too long' };

  const labels = host.split('.');
  for (const label of labels) {
    if (!LABEL.test(label)) return { ok: false, reason: 'invalid label' };
  }

  const parsed = parseDomain(host, { allowPrivateDomains: true });
  if (!parsed.publicSuffix || parsed.domain === null) {
    return {
      ok: false,
      reason: parsed.isPrivate ? 'private suffix apex (shared hosting)' : 'public suffix (TLD/eTLD)',
    };
  }
  if (parsed.publicSuffix === host) {
    return { ok: false, reason: 'public suffix (TLD/eTLD)' };
  }

  return { ok: true, host };
}

/** Validate `a.b.c.d/len` or an IPv6 CIDR; returns canonical text or a reason. */
export function normalizeCidr(input, family) {
  const text = String(input).trim();
  const slash = text.lastIndexOf('/');
  if (slash <= 0) return { ok: false, reason: 'missing prefix length' };
  const address = text.slice(0, slash);
  const prefixText = text.slice(slash + 1);
  if (!/^\d{1,3}$/.test(prefixText)) return { ok: false, reason: 'invalid prefix length' };
  const prefix = Number(prefixText);
  const version = net.isIP(address);
  if (version === 0) return { ok: false, reason: 'invalid IP address' };
  if (family === 'ip-cidr' && version !== 4) return { ok: false, reason: 'IPv6 address in ip-cidr' };
  if (family === 'ip6-cidr' && version !== 6) return { ok: false, reason: 'IPv4 address in ip6-cidr' };
  const max = version === 4 ? 32 : 128;
  if (prefix < 0 || prefix > max) return { ok: false, reason: 'prefix length out of range' };
  return { ok: true, value: `${address}/${prefix}` };
}

export function normalizeAsn(input) {
  const text = String(input).trim();
  if (!/^\d{1,10}$/.test(text)) return { ok: false, reason: 'invalid ASN' };
  return { ok: true, value: text };
}

export function normalizeGeoip(input) {
  const text = String(input).trim().toLowerCase();
  if (!/^[a-z]{2}$/.test(text)) return { ok: false, reason: 'invalid geoip code' };
  return { ok: true, value: text };
}

export function normalizeUserAgent(input) {
  const text = String(input).trim();
  if (!/^[^,\s]+$/.test(text)) return { ok: false, reason: 'user-agent value with spaces/commas' };
  return { ok: true, value: text };
}

/**
 * Parse one line of a Quantumult X / Surge style filter into `{type, value}`.
 * Policy and trailing options (`no-resolve`) are dropped on purpose: the output
 * list always uses `reject`, and `no-resolve` is not valid in `[filter_remote]`.
 */
export function normalizeQxLine(rawLine) {
  const line = rawLine.trim();
  if (line === '' || line.startsWith('#') || line.startsWith(';') || line.startsWith('//')) {
    return { ok: false, reason: 'comment or empty' };
  }
  if (line.startsWith('!') || line.startsWith('@@') || line.startsWith('||') || line.includes('##') || line.includes('#@#')) {
    return { ok: false, reason: 'AdGuard/ABP syntax mixed into QX source' };
  }
  if (line.startsWith('/')) return { ok: false, reason: 'regular expression not supported' };

  const parts = line.split(',');
  if (parts.length < 2) return { ok: false, reason: 'malformed rule' };
  const rawType = parts[0].trim().toLowerCase();
  const type = TYPE_ALIASES[rawType];
  if (!type || !QX_TYPES.has(type)) return { ok: false, reason: `unsupported rule type ${rawType}` };
  const value = parts[1].trim();
  if (value === '') return { ok: false, reason: 'empty rule value' };

  if (type === 'host' || type === 'host-suffix') {
    const host = normalizeHost(value);
    if (!host.ok) return host;
    return { ok: true, type, value: host.host };
  }
  if (type === 'host-keyword') {
    const keyword = value.toLowerCase();
    if (!/^[a-z0-9._-]{3,}$/.test(keyword)) return { ok: false, reason: 'invalid host-keyword' };
    return { ok: true, type, value: keyword };
  }
  if (type === 'ip-cidr' || type === 'ip6-cidr') {
    const cidr = normalizeCidr(value, type);
    if (!cidr.ok) return cidr;
    return { ok: true, type, value: cidr.value };
  }
  if (type === 'ip-asn') {
    const asn = normalizeAsn(value);
    if (!asn.ok) return asn;
    return { ok: true, type, value: asn.value };
  }
  if (type === 'geoip') {
    const geo = normalizeGeoip(value);
    if (!geo.ok) return geo;
    return { ok: true, type, value: geo.value };
  }
  const ua = normalizeUserAgent(value);
  if (!ua.ok) return ua;
  return { ok: true, type: 'user-agent', value: ua.value };
}
