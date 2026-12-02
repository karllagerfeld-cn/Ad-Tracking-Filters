import { RuleParser } from '@adguard/agtree';
import { Linter } from '@adguard/aglint';
import { splitLines } from './util.mjs';
import { preprocess, parsePlatformHint, hintMatchesTarget } from './preprocess.mjs';

export const AGLINT_CONFIG = {
  syntax: ['AdGuard'],
  rules: {
    'invalid-modifiers': 'error',
    'invalid-domain-list': 'error',
    'duplicated-modifiers': 'error',
    'no-invalid-css-syntax': 'error',
    'no-invalid-css-declaration': 'error',
    'if-closed': 'error',
    'unknown-preprocessor-directives': 'error',
    'unknown-hints-and-platforms': 'error',
  },
};

const PARSE_OPTIONS = {
  tolerant: true,
  parseAbpSpecificRules: true,
  parseUboSpecificRules: false,
  parseHostRules: true,
};

/**
 * Modifiers that are officially supported by AdGuard for Windows (CoreLibs) but
 * are still missing from the AGLint/AGTree compatibility table, which makes the
 * linter report them as "Non-existent modifier". They must not be dropped.
 *
 * - `$urltransform` — CoreLibs v1.15+
 * - `$xmlprune`     — documented for CoreLibs apps
 */
export const AGLINT_EXTRA_ALLOWED_MODIFIERS = ['urltransform', 'xmlprune'];

const AGLINT_FALSE_POSITIVE = new RegExp(
  `Non-existent modifier: '(?:${AGLINT_EXTRA_ALLOWED_MODIFIERS.join('|')})'`,
);

/** True for AGLint problems caused only by the lagging modifier table. */
export function isAgLintFalsePositive(problem) {
  return AGLINT_FALSE_POSITIVE.test(problem.message);
}

const COSMETIC_START = /^#[#@?$%]/;
const CONTROL_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
const PURE_DOMAIN_RULE = /^(@@)?\|\|([A-Za-z0-9.*_-]+)\^(\$[A-Za-z0-9,=_.|~*-]+)?$/;

export function isComment(text) {
  if (text.startsWith('!')) return true;
  if (text.startsWith('#')) return !COSMETIC_START.test(text);
  return false;
}

function parseRule(text) {
  try {
    return RuleParser.parse(text, PARSE_OPTIONS);
  } catch (error) {
    return { type: 'InvalidRule', category: 'Invalid', error };
  }
}

function reasonOf(error) {
  const message = String((error && error.message) || error || 'unknown parse error');
  return message.length > 90 ? `${message.slice(0, 87)}...` : message;
}

/** Exact-text key, plus a case-insensitive key for plain `||domain^` rules. */
export function dedupeKey(rule) {
  const match = rule.match(PURE_DOMAIN_RULE);
  if (match) {
    const [, exception, domain, modifiers = ''] = match;
    return `${exception || ''}||${domain.toLowerCase()}^${modifiers.toLowerCase()}`;
  }
  return rule;
}

function bucket(stats, name, sample, ruleText) {
  stats.reasons[name] = (stats.reasons[name] || 0) + 1;
  if (stats.reasonSamples[name] === undefined) stats.reasonSamples[name] = `${ruleText}`.slice(0, 200);
  if (sample) stats.reasonSamples[`${name}#note`] = sample;
}

/**
 * Clean, validate and collect rules of one general-purpose source.
 */
export function collectGeneralSource(source, label, totals) {
  const stats = {
    id: source.id,
    label,
    inputLines: 0,
    comments: 0,
    directives: 0,
    excludedByCondition: 0,
    excludedByPlatformHint: 0,
    empty: 0,
    invalid: 0,
    duplicate: 0,
    kept: 0,
    candidates: 0,
    reasons: {},
    reasonSamples: {},
    unknownFlags: new Set(),
    includes: 0,
    unbalancedDirectives: 0,
  };

  const lines = splitLines(source.text);
  stats.inputLines = lines.length;

  const ppStats = {
    directives: 0,
    includes: 0,
    excludedByCondition: 0,
    unbalancedDirectives: 0,
    unknownFlags: new Set(),
  };
  const { lines: filtered } = preprocess(lines, ppStats);

  stats.directives = ppStats.directives;
  stats.includes = ppStats.includes;
  stats.excludedByCondition = ppStats.excludedByCondition;
  stats.unbalancedDirectives = ppStats.unbalancedDirectives;
  for (const flag of ppStats.unknownFlags) stats.unknownFlags.add(flag);

  const rules = [];
  const seen = new Set();
  let pendingHint = null;

  for (const { text: candidate } of filtered) {
    const text = candidate.trim();

    if (text === '') {
      stats.empty += 1;
      continue;
    }

    const hint = parsePlatformHint(text);
    if (hint) {
      pendingHint = hint;
      stats.comments += 1;
      continue;
    }

    if (isComment(text)) {
      stats.comments += 1;
      continue;
    }

    if (CONTROL_CHARS.test(text)) {
      stats.invalid += 1;
      bucket(stats, 'control characters', 'non-printable character inside rule', text);
      pendingHint = null;
      continue;
    }

    if (pendingHint) {
      const keep = hintMatchesTarget(pendingHint);
      pendingHint = null;
      if (!keep) {
        stats.excludedByPlatformHint += 1;
        continue;
      }
    }

    const ast = parseRule(text);
    stats.candidates += 1;
    if (ast.category === 'Invalid' || ast.type === 'InvalidRule') {
      stats.invalid += 1;
      bucket(stats, 'syntax error', reasonOf(ast.error), text);
      continue;
    }
    if (ast.type === 'CommentRule' || ast.type === 'EmptyRule') {
      stats.comments += 1;
      continue;
    }
    if (ast.category === 'Network' && ast.type !== 'HostRule') {
      const pattern = text.replace(/^@@/, '').split('$')[0];
      // Regex patterns may legitimately contain spaces inside character classes.
      if (!pattern.startsWith('/') && /\s/.test(pattern)) {
        stats.invalid += 1;
        bucket(stats, 'whitespace in address pattern', 'whitespace inside the URL pattern', text);
        continue;
      }
    }

    const key = dedupeKey(text);
    if (seen.has(key)) {
      stats.duplicate += 1;
      continue;
    }
    seen.add(key);
    rules.push(text);
  }

  stats.kept = rules.length;
  stats.unknownFlags = [...stats.unknownFlags];
  totals.directives += stats.directives;
  return { rules, stats };
}

function severityIsError(problem) {
  return problem.severity === 'error' || problem.severity === 'fatal' || problem.severity === 2 || problem.severity === 3;
}

/**
 * Drop the rules that AGLint reports as errors (unknown modifiers, broken CSS,
 * invalid domain lists ...). Iterates because line numbers shift after each pass.
 */
export function lintAndDrop(rules, maxPasses = 6) {
  const linter = new Linter(true, AGLINT_CONFIG);
  const dropped = [];
  const falsePositives = [];
  let current = rules;

  for (let pass = 1; pass <= maxPasses; pass += 1) {
    const result = linter.lint(current.join('\n'));
    const errors = result.problems.filter(severityIsError);
    const bad = [];
    for (const problem of errors) {
      if (isAgLintFalsePositive(problem)) {
        if (pass === 1) falsePositives.push({ line: problem.position.startLine, message: problem.message, rule: current[problem.position.startLine - 1] });
        continue;
      }
      bad.push(problem);
    }
    if (bad.length === 0) {
      return { rules: current, dropped, falsePositives, errorCount: 0, fatalErrorCount: 0, warningCount: result.warningCount, passes: pass };
    }
    const badLines = new Map();
    for (const problem of bad) {
      const line = problem.position.startLine;
      if (!badLines.has(line)) badLines.set(line, problem);
    }
    const next = [];
    current.forEach((rule, index) => {
      const problem = badLines.get(index + 1);
      if (problem) {
        dropped.push({ rule, message: problem.message, linter: problem.rule, pass });
      } else {
        next.push(rule);
      }
    });
    if (next.length === current.length) {
      return { rules: current, dropped, falsePositives, errorCount: result.errorCount, fatalErrorCount: result.fatalErrorCount, warningCount: result.warningCount, passes: pass };
    }
    current = next;
  }

  const final = linter.lint(current.join('\n'));
  return {
    rules: current,
    dropped,
    falsePositives,
    errorCount: final.errorCount,
    fatalErrorCount: final.fatalErrorCount,
    warningCount: final.warningCount,
    passes: maxPasses,
  };
}

/**
 * Merge several already-cleaned general lists: first source wins, then lint.
 */
export function mergeGeneralLists(lists) {
  const merged = [];
  const seen = new Set();
  let duplicates = 0;
  for (const list of lists) {
    for (const rule of list) {
      const key = dedupeKey(rule);
      if (seen.has(key)) {
        duplicates += 1;
        continue;
      }
      seen.add(key);
      merged.push(rule);
    }
  }
  return { rules: merged, duplicates };
}
