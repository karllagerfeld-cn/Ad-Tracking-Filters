import fs from 'node:fs';
import path from 'node:path';
import { RuleParser } from '@adguard/agtree';
import { Linter } from '@adguard/aglint';
import { ROOT, ADGUARD_DIR, REPORTS_DIR, readLines, writeText, splitLines, sortRules, isoStamp } from './lib/util.mjs';
import { AGLINT_CONFIG, isAgLintFalsePositive } from './lib/general.mjs';
import { inspectDnsRule, HOME_ONLY_MODIFIERS } from './lib/dns.mjs';

const PRODUCTS = [
  {
    file: 'Anti-AdBlock-Filter.txt',
    key: 'generalFilter',
    kind: 'general',
    editor: '过滤器编辑器',
    minRules: 8000,
    requiredHeader: ['Title', 'Description', 'Version', 'Last modified', 'Expires', 'Homepage', 'Total count'],
  },
  {
    file: 'Anti-Adblock-Dns.txt',
    key: 'dnsFilter',
    kind: 'dns',
    editor: 'DNS 过滤器编辑器',
    minRules: 5000,
    requiredHeader: ['Title', 'Description', 'Last modified', 'Expires', 'Total count'],
  },
  {
    file: 'AD-Tracking.txt',
    key: 'adTracking',
    kind: 'general',
    editor: '过滤器编辑器',
    minRules: 800,
    requiredHeader: ['Title', 'Description', 'Version', 'Last modified', 'Expires', 'Homepage', 'Total count'],
  },
  {
    file: 'SW-Tracking.txt',
    key: 'swTracking',
    kind: 'dns',
    editor: 'DNS 过滤器编辑器',
    minRules: 500,
    requiredHeader: ['Title', 'Description', 'Last modified', 'Expires', 'Total count'],
  },
  {
    file: 'Anti-AdTracking-Dns.txt',
    key: 'antiAdTrackingDns',
    kind: 'dns',
    editor: 'DNS 过滤器编辑器',
    minRules: 100000,
    requiredHeader: ['Title', 'Description', 'Last modified', 'Expires', 'Total count'],
  },
  {
    file: 'Anti-AdTracking-Filter.txt',
    key: 'antiAdTrackingFilter',
    kind: 'general',
    editor: '过滤器编辑器',
    minRules: 400000,
    requiredHeader: ['Title', 'Description', 'Version', 'Last modified', 'Expires', 'Homepage', 'Total count'],
  },
];

const PARSE_OPTIONS = { tolerant: true, parseAbpSpecificRules: true, parseUboSpecificRules: false, parseHostRules: true };

const DNS_FORBIDDEN_MODIFIER = /\$(?:third-party|~third-party|first-party|script|image|stylesheet|object|xmlhttprequest|subdocument|document|font|media|websocket|popup|elemhide|ehide|generichide|ghide|specifichide|shide|content|jsinject|urlblock|extension|rewrite|replace|csp|removeheader|cookie|app|domain|method|header|stealth)(?:[,=]|$)/;

function readHeader(lines) {
  const header = {};
  for (const line of lines) {
    if (!line.startsWith('!')) break;
    const match = line.match(/^!\s*([A-Za-z][A-Za-z ]*?):\s*(.*)$/);
    if (match) header[match[1].trim()] = match[2].trim();
  }
  return header;
}

function collectFailed(label, failures, samples, line, message) {
  failures.push({ product: label, line, message, sample: String(line && line.raw).slice(0, 180) });
}

function validateGeneral(product, lines, raw, result) {
  const header = readHeader(lines);
  for (const key of product.requiredHeader) {
    if (!header[key]) result.errors.push(`缺少头部字段 "! ${key}:"`);
  }

  const body = lines.filter((line) => !line.startsWith('!'));
  const seen = new Set();
  let duplicates = 0;
  const problems = [];

  body.forEach((rule, index) => {
    const lineNo = index + 1;
    if (rule.trim() === '') {
      problems.push({ line: lineNo + index, message: 'empty line in body', sample: '' });
      return;
    }
    if (/\s+$/.test(rule)) problems.push({ line: lineNo, message: 'trailing whitespace', sample: rule });
    if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(rule)) problems.push({ line: lineNo, message: 'control character', sample: rule });
    if (rule.startsWith('!#')) problems.push({ line: lineNo, message: 'residual pre-processor directive', sample: rule });
    if (seen.has(rule)) {
      duplicates += 1;
      problems.push({ line: lineNo, message: 'duplicate rule', sample: rule });
    }
    seen.add(rule);

    let ast;
    try {
      ast = RuleParser.parse(rule, PARSE_OPTIONS);
    } catch (error) {
      problems.push({ line: lineNo, message: `parse exception: ${error.message}`, sample: rule });
      return;
    }
    if (ast.category === 'Invalid' || ast.type === 'InvalidRule') {
      problems.push({ line: lineNo, message: `syntax error: ${(ast.error && ast.error.message) || 'invalid rule'}`, sample: rule });
    }
  });

  const linter = new Linter(true, AGLINT_CONFIG);
  const lintRaw = linter.lint(body.join('\n'));
  const lintFalsePositives = lintRaw.problems.filter(isAgLintFalsePositive);
  const lintErrors = lintRaw.problems.filter(
    (problem) => (problem.severity === 'error' || problem.severity === 'fatal' || problem.severity === 2 || problem.severity === 3) && !isAgLintFalsePositive(problem),
  );
  const lint = {
    errorCount: lintErrors.filter((problem) => problem.severity === 'error' || problem.severity === 2).length,
    fatalErrorCount: lintErrors.filter((problem) => problem.severity === 'fatal' || problem.severity === 3).length,
    warningCount: lintRaw.warningCount,
  };

  result.checks.push({ name: 'header fields', ok: product.requiredHeader.every((key) => Boolean(header[key])), detail: product.requiredHeader.map((key) => `${key}=${header[key] ? 'ok' : 'missing'}`).join(', ') });
  result.checks.push({ name: 'agtree per-line syntax errors', ok: problems.filter((item) => item.message.startsWith('syntax error') || item.message.startsWith('parse exception')).length === 0, detail: `${problems.filter((item) => item.message.startsWith('syntax error') || item.message.startsWith('parse exception')).length} errors` });
  result.checks.push({ name: 'aglint (AdGuard syntax)', ok: lint.errorCount === 0 && lint.fatalErrorCount === 0, detail: `errors=${lint.errorCount}, fatal=${lint.fatalErrorCount}, warnings=${lint.warningCount}, allowed-false-positives=${lintFalsePositives.length}` });
  result.checks.push({ name: 'duplicates', ok: duplicates === 0, detail: `${duplicates} duplicated rules` });
  result.checks.push({ name: 'encoding', ok: !raw.includes('\r'), detail: raw.includes('\r') ? 'CRLF found' : 'LF only' });
  result.checks.push({ name: 'total count header', ok: Number(header['Total count']) === body.length, detail: `header=${header['Total count']}, actual=${body.length}` });

  result.header = header;
  result.rules = body.length;
  result.syntaxErrors = problems.filter((item) => item.message.startsWith('syntax error') || item.message.startsWith('parse exception'));
  result.duplicates = duplicates;
  result.lint = { errorCount: lint.errorCount, fatalErrorCount: lint.fatalErrorCount, warningCount: lint.warningCount };
  if (problems.length > 0) result.problems = problems.slice(0, 50);
  for (const item of problems) result.errors.push(`第 ${item.line} 行: ${item.message}`);
}

function validateDns(product, lines, raw, result) {
  const header = readHeader(lines);
  for (const key of product.requiredHeader) {
    if (!header[key]) result.errors.push(`缺少头部字段 "! ${key}:"`);
  }

  const body = lines.filter((line) => !line.startsWith('!'));
  const seen = new Set();
  let duplicates = 0;
  let cosmetic = 0;
  let httpModifiers = 0;
  let pathRules = 0;
  let whitespace = 0;
  let malformed = 0;
  let homeOnly = 0;
  const samples = { cosmetic: [], httpModifiers: [], pathRules: [], malformed: [], homeOnly: [] };

  body.forEach((rule, index) => {
    if (seen.has(rule)) duplicates += 1;
    seen.add(rule);

    if (/(##|#@#|#%#|#\$#|\$\$)/.test(rule)) {
      cosmetic += 1;
      if (samples.cosmetic.length < 3) samples.cosmetic.push(rule);
      return;
    }
    if (/\s/.test(rule)) {
      whitespace += 1;
      if (samples.malformed.length < 3) samples.malformed.push(rule);
      return;
    }
    if (DNS_FORBIDDEN_MODIFIER.test(rule)) {
      httpModifiers += 1;
      if (samples.httpModifiers.length < 3) samples.httpModifiers.push(rule);
      return;
    }
    const homeMatch = rule.match(/\$([a-z]+)(?=[,=]|$)/g);
    if (homeMatch && homeMatch.some((item) => HOME_ONLY_MODIFIERS.has(item.slice(1)))) {
      homeOnly += 1;
      if (samples.homeOnly.length < 3) samples.homeOnly.push(rule);
      return;
    }
    const verdict = inspectDnsRule(rule);
    if (!verdict.ok) {
      if (verdict.reason.includes('path')) {
        pathRules += 1;
        if (samples.pathRules.length < 3) samples.pathRules.push(rule);
      } else {
        malformed += 1;
        if (samples.malformed.length < 3) samples.malformed.push(rule);
      }
    }
  });

  result.checks.push({ name: 'non-empty', ok: body.length >= product.minRules, detail: `${body.length} rules (min ${product.minRules})` });
  result.checks.push({ name: 'no element-hiding rules', ok: cosmetic === 0, detail: `${cosmetic} found` });
  result.checks.push({ name: 'no HTTP modifiers', ok: httpModifiers === 0, detail: `${httpModifiers} found` });
  result.checks.push({ name: 'no AdGuard Home-only modifiers ($client/$ctag/$respgeo)', ok: homeOnly === 0, detail: `${homeOnly} found` });
  result.checks.push({ name: 'no path / URL rules', ok: pathRules === 0, detail: `${pathRules} found` });
  result.checks.push({ name: 'no illegal whitespace / control chars', ok: whitespace === 0, detail: `${whitespace} found` });
  result.checks.push({ name: 'DNS engine syntax', ok: malformed === 0, detail: `${malformed} rules rejected by inspectDnsRule` });
  result.checks.push({ name: 'duplicates', ok: duplicates === 0, detail: `${duplicates} duplicated rules` });
  result.checks.push({ name: 'encoding', ok: !raw.includes('\r'), detail: raw.includes('\r') ? 'CRLF found' : 'LF only' });
  result.checks.push({ name: 'total count header', ok: Number(header['Total count']) === body.length, detail: `header=${header['Total count']}, actual=${body.length}` });

  result.header = header;
  result.rules = body.length;
  result.duplicates = duplicates;
  result.samples = samples;
  result.breakdown = { cosmetic, httpModifiers, pathRules, whitespace, malformed, homeOnly };

  if (cosmetic > 0) result.errors.push(`${cosmetic} 条元素隐藏规则残留，如: ${samples.cosmetic.join(' , ')}`);
  if (httpModifiers > 0) result.errors.push(`${httpModifiers} 条 HTTP 修饰符规则残留，如: ${samples.httpModifiers.join(' , ')}`);
  if (homeOnly > 0) result.errors.push(`${homeOnly} 条 AdGuard Home 专属修饰符规则残留，如: ${samples.homeOnly.join(' , ')}`);
  if (pathRules > 0) result.errors.push(`${pathRules} 条含路径规则残留，如: ${samples.pathRules.join(' , ')}`);
  if (whitespace > 0) result.errors.push(`${whitespace} 条含空白/控制字符规则，如: ${samples.malformed.join(' , ')}`);
  if (malformed > 0) result.errors.push(`${malformed} 条无法被 DNS 引擎解析的规则，如: ${samples.malformed.join(' , ')}`);
  if (duplicates > 0) result.errors.push(`${duplicates} 条重复规则`);
}

function loadPrevious() {
  const file = path.join(REPORTS_DIR, 'validation-report.json');
  if (!fs.existsSync(file)) return {};
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8')).products || {};
  } catch {
    return {};
  }
}

function loadBuildStats() {
  const file = path.join(REPORTS_DIR, 'build-stats.json');
  if (!fs.existsSync(file)) return null;
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function main() {
  const previous = loadPrevious();
  const buildStats = loadBuildStats();
  const report = { checkedAt: isoStamp(), products: {}, passed: true };
  let failed = false;
  if (!buildStats) {
    console.log('! reports/build-stats.json 缺失，跳过统计口径交叉校验（请先运行 build）');
  }

  for (const product of PRODUCTS) {
    const file = path.join(ADGUARD_DIR, product.file);
    const result = { file: `adguard/${product.file}`, kind: product.kind, editor: product.editor, errors: [], checks: [], warnings: [] };

    if (!fs.existsSync(file)) {
      result.errors.push('文件不存在');
      result.checks.push({ name: 'exists', ok: false, detail: file });
      report.products[product.file] = result;
      failed = true;
      continue;
    }

    const raw = fs.readFileSync(file, 'utf8');
    const lines = splitLines(raw).filter((line, index, array) => !(index === array.length - 1 && line === ''));

    const t0 = Date.now();
    if (product.kind === 'general') validateGeneral(product, lines, raw, result);
    else validateDns(product, lines, raw, result);
    console.log(`... ${product.file}: ${result.rules} rules checked in ${((Date.now() - t0) / 1000).toFixed(1)}s`);

    if (result.rules < product.minRules) {
      result.errors.push(`规则数 ${result.rules} 低于下限 ${product.minRules}`);
    }
    const before = previous[product.file] && previous[product.file].rules;
    if (before && result.rules < before * 0.7) {
      result.errors.push(`规则数相对上次 ${before} 骤降超过 30%`);
    }
    if (result.rules === 0) result.errors.push('产物为空');

    const bodyLines = lines.filter(
      (line) => line !== '' && !line.startsWith('!') && (product.kind !== 'dns' || !line.startsWith('#')),
    );
    const sortedBody = sortRules(bodyLines);
    const orderOk = sortedBody.length === bodyLines.length && sortedBody.every((rule, index) => rule === bodyLines[index]);
    result.checks.push({
      name: 'deterministic order (exception → network → cosmetic, lexicographic)',
      ok: orderOk,
      detail: orderOk ? `${bodyLines.length} rules in canonical order` : 'output order is not canonical; run build to normalise',
    });

    if (buildStats) {
      const stats = buildStats.products?.[product.key];
      if (!stats) {
        result.checks.push({ name: 'build stats present', ok: false, detail: `reports/build-stats.json 缺少 ${product.key}` });
      } else {
        const eq = stats.equation || {};
        const balanced = Number(eq.candidates) - Number(eq.duplicates) - Number(eq.invalid) === Number(eq.final);
        result.checks.push({
          name: 'stats equation (candidates - duplicates - invalid = final)',
          ok: balanced && eq.final === stats.total,
          detail: `${eq.candidates} - ${eq.duplicates} - ${eq.invalid} = ${Number(eq.candidates) - Number(eq.duplicates) - Number(eq.invalid)} / stats.total=${stats.total} / equation.final=${eq.final}`,
        });
        result.checks.push({
          name: 'stats total == actual rules in file',
          ok: stats.total === result.rules,
          detail: `build=${stats.total}, file=${result.rules}`,
        });
      }
    }

    result.ok = result.errors.length === 0 && result.checks.every((check) => check.ok);
    if (!result.ok) failed = true;
    report.products[product.file] = result;
  }

  report.passed = !failed;
  writeText(path.join(REPORTS_DIR, 'validation-report.json'), JSON.stringify(report, null, 2));

  for (const [name, result] of Object.entries(report.products)) {
    const state = result.ok ? 'PASS' : 'FAIL';
    console.log(`\n[${state}] ${name}  (${result.kind === 'dns' ? 'DNS 过滤器' : '常规过滤器'} / ${result.editor})  规则数=${result.rules}`);
    for (const check of result.checks) {
      console.log(`   ${check.ok ? 'ok  ' : 'FAIL'} ${check.name}: ${check.detail}`);
    }
    if (result.lint) console.log(`   lint: errors=${result.lint.errorCount} fatal=${result.lint.fatalErrorCount} warnings=${result.lint.warningCount}`);
    if (result.errors.length > 0) {
      for (const error of result.errors.slice(0, 8)) console.log(`   -> ${error}`);
      if (result.errors.length > 8) console.log(`   -> ... 共 ${result.errors.length} 条问题`);
    }
  }

  console.log(`\n校验结果: ${report.passed ? '全部通过 (0 syntax errors)' : '存在失败项'}`);
  if (failed) process.exit(1);
}

main();
