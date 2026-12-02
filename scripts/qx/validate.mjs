import fs from 'node:fs';
import path from 'node:path';
import {
  ROOT,
  OUT_DIR,
  REPORTS_DIR,
  OUTPUT_FILE,
  splitLines,
  writeText,
  isoStamp,
  TYPE_ORDER,
} from './lib/util.mjs';
import { normalizeHost, normalizeCidr, normalizeAsn, normalizeGeoip, normalizeUserAgent } from './lib/rules.mjs';

const FILE = path.join(OUT_DIR, OUTPUT_FILE);
const RULE_RE = /^(host|host-suffix|host-keyword|host-wildcard|ip-cidr|ip6-cidr|ip-asn|geoip|user-agent),([^,\s]+),reject$/;
const HEADER_KEYS = ['Title', 'Description', 'Last modified', 'Update interval', 'Homepage', 'Total count'];
const MIN_RULES = 5000;
const FORBIDDEN = [
  ['AdGuard `!` comment', /^\s*!/],
  ['ABP anchor `||`', /\|\|/],
  ['ABP separator `^`', /\^/],
  ['ABP exception `@@`', /@@/],
  ['cosmetic `##`', /##/],
  ['cosmetic `#@#`', /#@#/],
  ['scriptlet `#%#`', /#%#/],
  ['CSS injection `#$#`', /#\$#/],
  ['`$$` marker', /\$\$/],
  ['modifier `$`', /\$/],
  ['Surge/Clash type', /^(DOMAIN|DOMAIN-SUFFIX|DOMAIN-KEYWORD|IP-CIDR6|PROCESS-NAME|RULE-SET)\s*,/i],
  ['`no-resolve` option', /no-resolve/i],
  ['control character', /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/],
];

const errors = [];
const checks = [];
let report = null;

function fail(message) {
  errors.push(message);
}

function check(name, ok, detail) {
  checks.push({ name, ok, detail });
  if (!ok) fail(`${name}: ${detail}`);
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
  console.log(`校验 ${path.relative(ROOT, FILE)}`);

  if (!fs.existsSync(FILE)) {
    console.error('失败: 文件不存在');
    process.exit(1);
  }

  const buffer = fs.readFileSync(FILE);
  check('non-empty file', buffer.length > 0, `${buffer.length} bytes`);
  check('UTF-8 without BOM', !(buffer[0] === 0xef && buffer[1] === 0xbb && buffer[2] === 0xbf), 'BOM check');
  const crlf = buffer.includes(Buffer.from('\r\n'));
  check('LF line endings', !crlf, crlf ? 'CRLF found' : 'LF only');

  const text = buffer.toString('utf8');
  const lines = splitLines(text);
  if (lines[lines.length - 1] === '') lines.pop();

  const header = {};
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.startsWith('#')) {
      const match = line.match(/^#\s*([A-Za-z ]+?):\s*(.*)$/);
      if (match) header[match[1].trim()] = match[2].trim();
      continue;
    }
    if (line.trim() === '') {
      fail(`第 ${i + 1} 行为空行（输出文件不应包含空行）`);
    }
  }

  check(
    'header fields',
    HEADER_KEYS.every((key) => Boolean(header[key])),
    HEADER_KEYS.map((key) => `${key}=${header[key] ? 'ok' : 'missing'}`).join(', '),
  );

  const body = lines.filter((line) => !line.startsWith('#'));
  const rules = [];
  const seen = new Set();
  const duplicates = [];
  const forbiddenHits = new Map();

  body.forEach((line, index) => {
    const lineNo = index + 1;
    for (const [label, regex] of FORBIDDEN) {
      if (regex.test(line)) {
        if (!forbiddenHits.has(label)) forbiddenHits.set(label, { count: 0, sample: line });
        forbiddenHits.get(label).count += 1;
      }
    }

    const match = line.match(RULE_RE);
    if (!match) {
      fail(`规则第 ${lineNo} 行不符合 QX 语法: ${line.slice(0, 120)}`);
      return;
    }
    const [, type, value] = match;

    if (type === 'host' || type === 'host-suffix') {
      const host = normalizeHost(value);
      if (!host.ok) fail(`规则第 ${lineNo} 行域名非法 (${host.reason}): ${line}`);
    } else if (type === 'ip-cidr' || type === 'ip6-cidr') {
      const cidr = normalizeCidr(value, type);
      if (!cidr.ok) fail(`规则第 ${lineNo} 行 CIDR 非法 (${cidr.reason}): ${line}`);
    } else if (type === 'ip-asn') {
      if (!normalizeAsn(value).ok) fail(`规则第 ${lineNo} 行 ASN 非法: ${line}`);
    } else if (type === 'geoip') {
      if (!normalizeGeoip(value).ok) fail(`规则第 ${lineNo} 行 geoip 非法: ${line}`);
    } else if (type === 'user-agent') {
      if (!normalizeUserAgent(value).ok) fail(`规则第 ${lineNo} 行 user-agent 非法: ${line}`);
    } else if (type === 'host-wildcard') {
      if (!/^\*?\.[a-z0-9.-]+$/.test(value)) fail(`规则第 ${lineNo} 行 host-wildcard 非法: ${line}`);
    } else if (type === 'host-keyword') {
      if (!/^[a-z0-9._-]{3,}$/.test(value)) fail(`规则第 ${lineNo} 行 host-keyword 非法: ${line}`);
    }

    if (value.includes('/') && type !== 'ip-cidr' && type !== 'ip6-cidr') {
      fail(`规则第 ${lineNo} 行含非法 URL 路径: ${line}`);
    }

    if (seen.has(line)) duplicates.push(line);
    else {
      seen.add(line);
      rules.push({ type, value, line, lineNo });
    }
  });

  for (const [label, info] of forbiddenHits) {
    fail(`残留 ${label} × ${info.count}，示例: ${info.sample.slice(0, 120)}`);
  }

  check('no duplicate rules', duplicates.length === 0, `${duplicates.length} duplicated${duplicates.length ? `, e.g. ${duplicates[0]}` : ''}`);

  const suffixSet = new Set(rules.filter((rule) => rule.type === 'host-suffix').map((rule) => rule.value));
  const covered = [];
  for (const rule of rules) {
    if (rule.type !== 'host' && rule.type !== 'host-suffix') continue;
    const parts = rule.value.split('.');
    for (let i = 1; i < parts.length - 1; i += 1) {
      const parent = parts.slice(i).join('.');
      if (suffixSet.has(parent) && !(rule.type === 'host-suffix' && rule.value === parent)) {
        covered.push(rule.line);
        break;
      }
    }
  }
  check('no rule covered by a parent host-suffix', covered.length === 0, `${covered.length} redundant${covered.length ? `, e.g. ${covered[0]}` : ''}`);

  const totalHeader = Number(header['Total count']);
  check('header Total count == actual rule lines', totalHeader === rules.length, `header=${header['Total count']}, actual=${rules.length}`);
  check(`rule count above floor (${MIN_RULES})`, rules.length >= MIN_RULES, `${rules.length} rules`);

  const sorted = [...rules].sort((a, b) => {
    const ta = TYPE_ORDER[a.type];
    const tb = TYPE_ORDER[b.type];
    if (ta !== tb) return ta - tb;
    return a.value < b.value ? -1 : a.value > b.value ? 1 : 0;
  });
  const orderOk = sorted.every((rule, index) => rule.value === rules[index].value && rule.type === rules[index].type);
  check('deterministic order (type, then value)', orderOk, orderOk ? `${rules.length} rules in canonical order` : 'order is not canonical; rebuild to normalise');

  report = loadBuildStats();
  if (report) {
    const eq = report.equation || {};
    const balanced = Number(eq.candidates) - Number(eq.duplicates) - Number(eq.whitelisted) - Number(eq.compressed) === Number(eq.final);
    check(
      'build stats equation (candidates - duplicates - whitelisted - compressed = final)',
      balanced && eq.final === rules.length,
      `${eq.candidates} - ${eq.duplicates} - ${eq.whitelisted} - ${eq.compressed} = ${Number(eq.candidates) - Number(eq.duplicates) - Number(eq.whitelisted) - Number(eq.compressed)} / final=${eq.final} / actual=${rules.length}`,
    );
  } else {
    console.log('! reports/build-stats.json 缺失，跳过统计口径交叉校验');
  }

  const byType = rules.reduce((acc, rule) => {
    acc[rule.type] = (acc[rule.type] || 0) + 1;
    return acc;
  }, {});

  const output = {
    checkedAt: isoStamp(),
    file: path.relative(ROOT, FILE).replace(/\\/g, '/'),
    bytes: buffer.length,
    rules: rules.length,
    byType,
    header,
    checks,
    errors,
    passed: errors.length === 0,
  };
  writeText(path.join(REPORTS_DIR, 'validation-report.json'), JSON.stringify(output, null, 2));

  for (const item of checks) console.log(`   ${item.ok ? 'ok  ' : 'FAIL'} ${item.name}: ${item.detail}`);
  console.log(`   类型分布: ${JSON.stringify(byType)}`);

  if (errors.length > 0) {
    console.error(`\n校验失败: ${errors.length} 个错误`);
    for (const error of errors.slice(0, 12)) console.error(`   -> ${error}`);
    if (errors.length > 12) console.error(`   -> ... 共 ${errors.length} 条`);
    process.exit(1);
  }

  console.log(`\n校验结果: 全部通过 (0 error)，共 ${rules.length} 条规则`);
}

main();
