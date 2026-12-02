/**
 * Minimal AdGuard pre-processor evaluation.
 *
 * AdGuard filters use `!#if <expr>`, `!#else`, `!#endif` and `!#include`. A raw
 * concatenation would keep every platform branch, so we evaluate the conditions
 * against the target product profile (AdGuard for Windows, CoreLibs desktop app)
 * and keep only the applicable branch.
 */

/** Flags that are `true` for AdGuard for Windows (desktop CoreLibs app). */
const TARGET_PLATFORM_FLAGS = new Set([
  'adguard',
  'adguard_app_windows',
  'windows',
  'corelibs',
]);

/** Flags we know about; everything else is treated as false and reported. */
const KNOWN_FLAGS = new Set([
  'adguard',
  'adguard_app_windows',
  'adguard_app_windows_store',
  'adguard_app_mac',
  'adguard_app_android',
  'adguard_app_ios',
  'adguard_app_linux',
  'adguard_ext_chromium',
  'adguard_ext_chromium_mv3',
  'adguard_ext_firefox',
  'adguard_ext_edge',
  'adguard_ext_opera',
  'adguard_ext_safari',
  'adguard_ext_android_cb',
  'adguard_ext_standalone',
  'adguard_ext_ublock',
  'windows',
  'mac',
  'android',
  'ios',
  'linux',
  'corelibs',
  'env_firefox',
  'env_chromium',
  'env_safari',
  'env_edge',
  'env_opera',
  'env_android',
  'env_ios',
  'env_ie',
]);

/** Platforms we consider our own when reading `!+ PLATFORM(...)` hints. */
const TARGET_PLATFORMS = new Set(['windows', 'adguard', 'corelibs', 'desktop']);

const IF_RE = /^!#if\s+(.*)$/i;
const ELSE_RE = /^!#else\s*$/i;
const ENDIF_RE = /^!#endif\s*$/i;
const INCLUDE_RE = /^!#include\s+/i;
const HINT_RE = /^!\+\s*(NOT_)?PLATFORM\(([^)]*)\)/i;

/** Tiny recursive-descent evaluator for `!`, `&&`, `||` and parentheses. */
function evaluateExpression(expression, stats) {
  const tokens = expression.match(/[A-Za-z_][A-Za-z0-9_]*|&&|\|\||!|\(|\)/g) || [];
  let index = 0;

  const peek = () => tokens[index];
  const next = () => tokens[index++];

  const parseOr = () => {
    let value = parseAnd();
    while (peek() === '||') {
      next();
      const right = parseAnd();
      value = value || right;
    }
    return value;
  };

  const parseAnd = () => {
    let value = parseUnary();
    while (peek() === '&&') {
      next();
      const right = parseUnary();
      value = value && right;
    }
    return value;
  };

  const parseUnary = () => {
    if (peek() === '!') {
      next();
      return !parseUnary();
    }
    if (peek() === '(') {
      next();
      const value = parseOr();
      if (peek() === ')') next();
      return value;
    }
    const token = next();
    if (!token) return false;
    const flag = token.toLowerCase();
    if (!KNOWN_FLAGS.has(flag)) stats.unknownFlags.add(flag);
    return TARGET_PLATFORM_FLAGS.has(flag);
  };

  const result = parseOr();
  return { result: Boolean(result), consumed: index, total: tokens.length };
}

/**
 * Evaluate pre-processor blocks of one filter list.
 *
 * @param {string[]} lines raw lines
 * @param {Map<string, number>} stats counters
 * @returns {{lines: {text: string, lineNo: number}[], stats: object}}
 */
export function preprocess(lines, stats) {
  const output = [];
  const stack = [];
  const result = {
    directives: 0,
    includes: 0,
    excludedLines: 0,
    unbalanced: 0,
    unknownFlags: new Set(),
  };

  const isActive = () => stack.every((frame) => frame.active);

  lines.forEach((raw, index) => {
    const lineNo = index + 1;
    const text = raw.replace(/^\uFEFF/, '').replace(/\s+$/, '');

    if (IF_RE.test(text)) {
      result.directives += 1;
      const expression = text.match(IF_RE)[1];
      const parentActive = isActive();
      const { result: condition } = evaluateExpression(expression, result);
      stack.push({ active: parentActive && condition, taken: condition, parentActive });
      return;
    }

    if (ELSE_RE.test(text)) {
      result.directives += 1;
      const frame = stack[stack.length - 1];
      if (!frame) {
        result.unbalanced += 1;
        return;
      }
      frame.active = frame.parentActive && !frame.taken;
      frame.taken = true;
      return;
    }

    if (ENDIF_RE.test(text)) {
      result.directives += 1;
      if (!stack.pop()) result.unbalanced += 1;
      return;
    }

    if (INCLUDE_RE.test(text)) {
      result.includes += 1;
      return;
    }

    if (text.startsWith('!#')) {
      // Unknown pre-processor directive: drop it, never let it reach the output.
      result.directives += 1;
      return;
    }

    if (!isActive()) {
      if (text !== '' && !text.startsWith('!')) result.excludedLines += 1;
      return;
    }

    output.push({ text, lineNo });
  });

  if (stack.length > 0) result.unbalanced += stack.length;
  result.unknownFlags = [...result.unknownFlags];
  stats.directives = (stats.directives || 0) + result.directives;
  stats.includes = (stats.includes || 0) + result.includes;
  stats.excludedByCondition = (stats.excludedByCondition || 0) + result.excludedLines;
  stats.unbalancedDirectives = (stats.unbalancedDirectives || 0) + result.unbalanced;
  for (const flag of result.unknownFlags) stats.unknownFlags.add(flag);

  return { lines: output, result };
}

/** Parse `!+ PLATFORM(a, b)` / `!+ NOT_PLATFORM(a)` hint. */
export function parsePlatformHint(text) {
  const match = text.match(HINT_RE);
  if (!match) return null;
  const platforms = match[2]
    .split(',')
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
  return { negated: Boolean(match[1]), platforms };
}

export function hintMatchesTarget(hint) {
  if (!hint) return true;
  const hit = hint.platforms.some((platform) => TARGET_PLATFORMS.has(platform));
  const onlyTargets = hint.platforms.every((platform) => TARGET_PLATFORMS.has(platform));
  if (hint.negated) return !hit && !onlyTargets;
  return hit;
}
