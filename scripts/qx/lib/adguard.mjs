import { RuleParser } from '@adguard/agtree';
import { splitLines } from './util.mjs';
import { normalizeHost } from './rules.mjs';

const PARSE_OPTIONS = {
  tolerant: true,
  parseAbpSpecificRules: true,
  parseUboSpecificRules: false,
  parseHostRules: true,
};

/** `$important` / `$all` do not narrow the match: the rule still blocks the whole host. */
const HARMLESS_MODIFIERS = new Set(['important', 'all']);

const COSMETIC = /(##|#@#|#\?#|#@\?#|#\$#|#@\$#|#%#|#@%#|\$\$|\$@\$)/;

function modifierNames(ast) {
  const list = ast.modifiers?.children ?? [];
  return list.map((item) => String(item.name?.value ?? '').toLowerCase());
}

function hasValuedModifier(ast) {
  const list = ast.modifiers?.children ?? [];
  return list.some((item) => item.value !== undefined && item.value !== null);
}

/**
 * Parse the AdGuard Spyware filter and keep only rules that can be expressed as
 * `host-suffix,<domain>,reject` without widening the match.
 *
 * Everything else (cosmetic / CSS / JS, path rules, regexps, scoped modifiers,
 * hosts-style lines) is dropped rather than being coerced into a whole-domain
 * block; unconditional `@@||domain^` exceptions become the whitelist.
 */
export function parseAdGuardFilter(text) {
  const stats = {
    lines: 0,
    comments: 0,
    directives: 0,
    blank: 0,
    domains: 0,
    exceptions: 0,
    dropped: {
      cosmetic: 0,
      regex: 0,
      pathOrUrl: 0,
      scopedModifiers: 0,
      unsupportedSyntax: 0,
      invalidDomain: 0,
      publicSuffix: 0,
    },
    droppedSamples: {},
    directivesSeen: {},
  };

  const blockDomains = [];
  const exceptionDomains = new Set();

  const drop = (reason, line) => {
    stats.dropped[reason] = (stats.dropped[reason] || 0) + 1;
    if (stats.droppedSamples[reason] === undefined) stats.droppedSamples[reason] = line.slice(0, 160);
  };

  for (const raw of splitLines(text)) {
    stats.lines += 1;
    const line = raw.trim();
    if (line === '') {
      stats.blank += 1;
      continue;
    }
    if (line.startsWith('!#')) {
      stats.directives += 1;
      const name = line.slice(2).trim().split(/\s+/)[0] || 'unknown';
      stats.directivesSeen[name] = (stats.directivesSeen[name] || 0) + 1;
      continue;
    }
    if (line.startsWith('!')) {
      stats.comments += 1;
      continue;
    }
    if (line.startsWith('[') || line.startsWith(';') || line.startsWith('//')) {
      drop('unsupportedSyntax', line);
      continue;
    }
    if (COSMETIC.test(line)) {
      drop('cosmetic', line);
      continue;
    }
    if (line.startsWith('/')) {
      drop('regex', line);
      continue;
    }
    if (!line.startsWith('||') && !line.startsWith('@@')) {
      drop('unsupportedSyntax', line);
      continue;
    }

    let ast;
    try {
      ast = RuleParser.parse(line, PARSE_OPTIONS);
    } catch {
      drop('unsupportedSyntax', line);
      continue;
    }
    if (ast.category === 'Invalid' || ast.type === 'InvalidRule' || ast.type !== 'NetworkRule') {
      drop('unsupportedSyntax', line);
      continue;
    }

    const pattern = ast.pattern?.type === 'Value' ? String(ast.pattern.value) : '';
    const modifiers = modifierNames(ast);
    const hasValue = hasValuedModifier(ast);

    if (!modifiers.every((name) => HARMLESS_MODIFIERS.has(name)) || hasValue) {
      drop('scopedModifiers', line);
      continue;
    }
    if (pattern.includes('/') || pattern.includes('?')) {
      drop('pathOrUrl', line);
      continue;
    }
    if (!/^\|\|[a-z0-9*._-]+\^$/.test(pattern.toLowerCase())) {
      drop('unsupportedSyntax', line);
      continue;
    }

    const host = normalizeHost(pattern.slice(2, -1));
    if (!host.ok) {
      drop(host.reason === 'public suffix (TLD/eTLD)' ? 'publicSuffix' : 'invalidDomain', line);
      continue;
    }

    if (ast.exception) {
      stats.exceptions += 1;
      exceptionDomains.add(host.host);
    } else {
      stats.domains += 1;
      blockDomains.push(host.host);
    }
  }

  return { blockDomains, exceptionDomains, stats };
}
