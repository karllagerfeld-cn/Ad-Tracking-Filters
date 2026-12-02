/** Exact duplicate removal, keyed by `type,value`. */
export function dedupeRules(rules) {
  const seen = new Set();
  const kept = [];
  let duplicates = 0;
  for (const rule of rules) {
    const key = `${rule.type},${rule.value}`;
    if (seen.has(key)) {
      duplicates += 1;
      continue;
    }
    seen.add(key);
    kept.push(rule);
  }
  return { rules: kept, duplicates };
}

/** True when `domain` equals `suffix` or is a sub-domain of it. */
export function coveredBy(domain, suffix) {
  if (domain === suffix) return true;
  return domain.endsWith(`.${suffix}`);
}

function parentsOf(domain) {
  const parts = domain.split('.');
  const out = [];
  for (let i = 1; i < parts.length - 1; i += 1) out.push(parts.slice(i).join('.'));
  return out;
}

/** Drop every host / host-suffix rule already covered by an unconditional `@@` exception. */
export function applyWhitelist(rules, whitelist) {
  if (whitelist.size === 0) return { rules, removed: 0, samples: [] };
  const kept = [];
  const samples = [];
  let removed = 0;
  for (const rule of rules) {
    if (rule.type !== 'host' && rule.type !== 'host-suffix') {
      kept.push(rule);
      continue;
    }
    let hit = false;
    for (const suffix of whitelist) {
      if (coveredBy(rule.value, suffix)) {
        hit = true;
        break;
      }
    }
    if (hit) {
      removed += 1;
      if (samples.length < 5) samples.push(`${rule.type},${rule.value}`);
      continue;
    }
    kept.push(rule);
  }
  return { rules: kept, removed, samples };
}

/**
 * Parent-domain compression.
 *
 * If `host-suffix,example.com,reject` exists, then `host,sub.example.com,reject`
 * and `host-suffix,sub.example.com,reject` are redundant, and so is any deeper
 * suffix. Removing them keeps the list small enough for the iOS memory budget.
 */
export function compressDomains(rules) {
  const suffixSet = new Set();
  for (const rule of rules) {
    if (rule.type === 'host-suffix') suffixSet.add(rule.value);
  }

  const kept = [];
  const samples = { suffix: [], host: [] };
  let removedSuffix = 0;
  let removedHost = 0;

  for (const rule of rules) {
    if (rule.type === 'host-suffix') {
      const parents = parentsOf(rule.value);
      if (parents.some((parent) => suffixSet.has(parent))) {
        removedSuffix += 1;
        if (samples.suffix.length < 5) samples.suffix.push(rule.value);
        continue;
      }
      kept.push(rule);
      continue;
    }
    if (rule.type === 'host') {
      const covered =
        suffixSet.has(rule.value) || parentsOf(rule.value).some((parent) => suffixSet.has(parent));
      if (covered) {
        removedHost += 1;
        if (samples.host.length < 5) samples.host.push(rule.value);
        continue;
      }
      kept.push(rule);
      continue;
    }
    kept.push(rule);
  }

  return { rules: kept, removedSuffix, removedHost, removed: removedSuffix + removedHost, samples };
}
