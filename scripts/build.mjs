import fs from 'node:fs';
import path from 'node:path';
import {
  ROOT,
  ADGUARD_DIR,
  REPORTS_DIR,
  WORK_DIR,
  ensureDir,
  writeText,
  writeRulesFile,
  sortRules,
  isoStamp,
  versionStamp,
  formatBytes,
} from './lib/util.mjs';
import { SOURCES, HOMEPAGE, PRODUCT_URLS } from './lib/sources.mjs';
import { fetchSource } from './lib/fetch.mjs';
import { collectGeneralSource, mergeGeneralLists, lintAndDrop } from './lib/general.mjs';
import {
  compileDnsList,
  readDnsSourceRules,
  refineDnsRules,
  convertDomainList,
  inspectDnsRule,
} from './lib/dns.mjs';

const fresh = process.argv.includes('--fresh') || process.env.FRESH === '1';
const SORT_ORDER = 'exception → network → cosmetic, then lexicographic';

function log(message) {
  process.stdout.write(`${message}\n`);
}

function headerGeneral(title, description, total) {
  return [
    '!',
    `! Title: ${title}`,
    `! Description: ${description}`,
    `! Version: ${versionStamp()}`,
    `! Last modified: ${isoStamp()}`,
    '! Expires: 6 hours',
    `! Homepage: ${HOMEPAGE}`,
    `! Total count: ${total}`,
    '!',
  ];
}

function headerDns(title, description, total) {
  return [
    '!',
    `! Title: ${title}`,
    `! Description: ${description}`,
    `! Last modified: ${isoStamp()}`,
    '! Expires: 6 hours',
    `! Total count: ${total}`,
    '!',
  ];
}

/** 原始有效规则数 - 去重数 - 剔除非法数 = 最终规则数 */
function equation(label, { candidates, duplicates, invalid, final }) {
  const ok = candidates - duplicates - invalid === final;
  const balance = { candidates, duplicates, invalid, final, ok };
  if (!ok) {
    throw new Error(
      `${label}: 统计口径不平衡 ${candidates} - ${duplicates} - ${invalid} = ${candidates - duplicates - invalid}，但最终为 ${final}`,
    );
  }
  return balance;
}

function reasonList(stats) {
  return Object.entries(stats.reasons || {})
    .map(([reason, count]) => ({ reason, count, sample: stats.reasonSamples?.[reason] || '' }))
    .sort((a, b) => b.count - a.count);
}

function lintDroppedToReasons(dropped) {
  const map = new Map();
  for (const item of dropped) {
    const reason = `lint: ${item.message}`;
    if (!map.has(reason)) map.set(reason, { reason, count: 0, sample: item.rule });
    map.get(reason).count += 1;
  }
  return [...map.values()].sort((a, b) => b.count - a.count);
}

function parentCovered(rule, finalSet) {
  const match = rule.match(/^(@@)?\|\|([^*]+)\^/);
  if (!match) return false;
  const parts = match[2].split('.');
  for (let i = 1; i < parts.length - 1; i += 1) {
    if (finalSet.has(`||${parts.slice(i).join('.')}^`)) return true;
  }
  return false;
}

function classifyRemovals(preRules, finalRules) {
  const finalSet = new Set(finalRules);
  const seen = new Set();
  const reasons = new Map();
  const note = (reason, rule) => {
    if (!reasons.has(reason)) reasons.set(reason, { reason, count: 0, sample: rule });
    reasons.get(reason).count += 1;
  };

  for (const raw of preRules) {
    const rule = raw.trim();
    if (rule === '' || rule.startsWith('!') || rule.startsWith('#')) continue;
    if (seen.has(rule)) continue;
    seen.add(rule);
    if (finalSet.has(rule)) continue;

    const verdict = inspectDnsRule(rule);
    if (!verdict.ok) {
      note(verdict.reason, rule);
      continue;
    }
    if (parentCovered(verdict.rule, finalSet)) {
      note('covered by parent domain rule (Compress)', rule);
      continue;
    }
    note('removed by Validate / duplicate', rule);
  }

  return [...reasons.values()].sort((a, b) => b.count - a.count);
}

function uniqueCount(rules) {
  return new Set(rules.map((rule) => rule.trim())).size;
}

async function main() {
  ensureDir(ADGUARD_DIR);
  ensureDir(REPORTS_DIR);
  ensureDir(WORK_DIR);

  const startedAt = new Date();
  log('== 1/6 拉取上游 ==');
  const inputs = {};
  for (const key of ['src1', 'src2', 'src3', 'src4', 'src5', 'src6']) {
    const source = SOURCES[key];
    const result = await fetchSource(source, { fresh });
    inputs[key] = result;
    log(`  ${key} ${source.label}: ${result.lines} lines, ${formatBytes(result.bytes)} (${result.fromCache ? 'cache' : result.usedUrl})`);
  }

  const report = {
    generatedAt: isoStamp(startedAt),
    homepage: HOMEPAGE,
    sortOrder: SORT_ORDER,
    headerComparison: '仅比对规则正文，忽略 ! Last modified / ! Version 等全部注释头字段',
    products: {},
    inputs: Object.fromEntries(
      Object.entries(inputs).map(([key, value]) => [key, { label: SOURCES[key].label, url: SOURCES[key].url, usedUrl: value.usedUrl, fromCache: value.fromCache, lines: value.lines, bytes: value.bytes }]),
    ),
  };

  // ---------------------------------------------------------------- product 1
  log('== 2/6 常规过滤器 Anti-AdBlock-Filter.txt (源 1 + 源 2) ==');
  const generalTotals = { directives: 0 };
  const source1 = collectGeneralSource({ id: SOURCES.src1.id, text: inputs.src1.text }, SOURCES.src1.label, generalTotals);
  const source2 = collectGeneralSource({ id: SOURCES.src2.id, text: inputs.src2.text }, SOURCES.src2.label, generalTotals);
  const lint1 = lintAndDrop(source1.rules);
  const lint2 = lintAndDrop(source2.rules);
  const merged12 = mergeGeneralLists([lint1.rules, lint2.rules]);
  const finalCheck12 = lintAndDrop(merged12.rules, 2);
  const rules1 = sortRules(finalCheck12.rules);

  const candidates1 = source1.stats.candidates + source2.stats.candidates;
  const invalid1 = source1.stats.invalid + source2.stats.invalid + lint1.dropped.length + lint2.dropped.length;
  const eq1 = equation('Anti-AdBlock-Filter.txt', { candidates: candidates1, duplicates: merged12.duplicates, invalid: invalid1, final: rules1.length });

  const file1 = path.join(ADGUARD_DIR, 'Anti-AdBlock-Filter.txt');
  const write1 = writeRulesFile(
    file1,
    headerGeneral(
      'Anti-AdBlock Filter (217heidai + anti-AD, merged)',
      '合并 217heidai AdBlock Filter 与 anti-AD for AdGuard，去重并剔除非法规则后适配 AdGuard for Windows 过滤器编辑器',
      rules1.length,
    ),
    rules1,
  );

  report.products.generalFilter = {
    file: path.relative(ROOT, file1).replace(/\\/g, '/'),
    subscriptionUrl: PRODUCT_URLS.generalFilter,
    editor: 'AdGuard for Windows - 过滤器编辑器',
    sources: [source1.stats, source2.stats].map((stats) => ({
      ...stats,
      reasons: reasonList(stats),
      reasonSamples: undefined,
      unknownFlags: stats.unknownFlags,
    })),
    candidates: eq1.candidates,
    duplicates: eq1.duplicates,
    invalidRules: eq1.invalid,
    total: eq1.final,
    equation: eq1,
    invalid: [...reasonList(source1.stats), ...reasonList(source2.stats)],
    lintDropped: { source1: lintDroppedToReasons(lint1.dropped), source2: lintDroppedToReasons(lint2.dropped) },
    falsePositivesAllowed: [...lint1.falsePositives, ...lint2.falsePositives],
    lint: {
      errorCount: finalCheck12.errorCount,
      fatalErrorCount: finalCheck12.fatalErrorCount,
      warningCount: finalCheck12.warningCount,
      passes: finalCheck12.passes,
    },
    bytes: write1.bytes,
    changed: write1.changed,
  };
  log(`  候选 ${eq1.candidates} - 去重 ${eq1.duplicates} - 剔除 ${eq1.invalid} = ${eq1.final} 条，写入 ${formatBytes(write1.bytes)}`);

  // ---------------------------------------------------------------- product 3
  log('== 3/6 常规过滤器 AD-Tracking.txt (源 3) ==');
  const spyTotals = { directives: 0 };
  const source3 = collectGeneralSource({ id: SOURCES.src3.id, text: inputs.src3.text }, SOURCES.src3.label, spyTotals);
  const lint3 = lintAndDrop(source3.rules);
  const finalCheck3 = lintAndDrop(lint3.rules, 2);
  const rules3 = sortRules(finalCheck3.rules);
  const eq3 = equation('AD-Tracking.txt', {
    candidates: source3.stats.candidates,
    duplicates: source3.stats.duplicate,
    invalid: source3.stats.invalid + lint3.dropped.length,
    final: rules3.length,
  });

  const file3 = path.join(ADGUARD_DIR, 'AD-Tracking.txt');
  const write3 = writeRulesFile(
    file3,
    headerGeneral(
      'AD Tracking Filter (AdGuard Spyware filter, converted)',
      '由 AdGuard Spyware filter 转换清洗而来：展开平台条件、剔除非法与 DNS 专属规则，适配 AdGuard for Windows 过滤器编辑器',
      rules3.length,
    ),
    rules3,
  );

  report.products.adTracking = {
    file: path.relative(ROOT, file3).replace(/\\/g, '/'),
    subscriptionUrl: PRODUCT_URLS.adTracking,
    editor: 'AdGuard for Windows - 过滤器编辑器',
    source: {
      ...source3.stats,
      reasons: reasonList(source3.stats),
      reasonSamples: undefined,
      unknownFlags: source3.stats.unknownFlags,
    },
    candidates: eq3.candidates,
    duplicates: eq3.duplicates,
    invalidRules: eq3.invalid,
    total: eq3.final,
    equation: eq3,
    invalid: reasonList(source3.stats),
    lintDropped: lintDroppedToReasons(lint3.dropped),
    falsePositivesAllowed: lint3.falsePositives,
    lint: {
      errorCount: finalCheck3.errorCount,
      fatalErrorCount: finalCheck3.fatalErrorCount,
      warningCount: finalCheck3.warningCount,
      passes: finalCheck3.passes,
    },
    bytes: write3.bytes,
    changed: write3.changed,
  };
  log(`  候选 ${eq3.candidates} - 去重 ${eq3.duplicates} - 剔除 ${eq3.invalid} = ${eq3.final} 条，写入 ${formatBytes(write3.bytes)}`);

  // ---------------------------------------------------------------- product 2
  log('== 4/6 DNS 过滤器 ==');
  const workSrc4 = path.join(WORK_DIR, 'dns-src4-adblockdns.txt');
  const workSrc5 = path.join(WORK_DIR, 'dns-src5-antidad-easylist.txt');
  fs.writeFileSync(workSrc4, inputs.src4.text, 'utf8');
  fs.writeFileSync(workSrc5, inputs.src5.text, 'utf8');

  const preRules4 = readDnsSourceRules(workSrc4);
  const preRules5 = readDnsSourceRules(workSrc5);
  const preAll = [...preRules4, ...preRules5];
  const compiledDns = await compileDnsList({ name: 'Anti-AD DNS Filter', files: [workSrc4, workSrc5] });
  const refinedDns = refineDnsRules(compiledDns);
  const rules2 = sortRules(refinedDns.rules);

  const dnsReasons = classifyRemovals(preAll, rules2);
  const eq2 = equation('Anti-Adblock-Dns.txt', {
    candidates: preAll.length,
    duplicates: preAll.length - uniqueCount(preAll),
    invalid: dnsReasons.reduce((n, item) => n + item.count, 0),
    final: rules2.length,
  });

  const file2 = path.join(ADGUARD_DIR, 'Anti-Adblock-Dns.txt');
  const write2 = writeRulesFile(
    file2,
    headerDns(
      'Anti-AD DNS Filter (217heidai + anti-AD, merged)',
      '合并 217heidai AdBlock DNS 与 anti-AD easylist，经 hostlist-compiler 清洗压缩，适配 AdGuard for Windows DNS 过滤器编辑器',
      rules2.length,
    ),
    rules2,
  );

  report.products.dnsFilter = {
    file: path.relative(ROOT, file2).replace(/\\/g, '/'),
    subscriptionUrl: PRODUCT_URLS.dnsFilter,
    editor: 'AdGuard for Windows - DNS 过滤器编辑器',
    sources: [
      { id: SOURCES.src4.id, label: SOURCES.src4.label, ruleLines: preRules4.length },
      { id: SOURCES.src5.id, label: SOURCES.src5.label, ruleLines: preRules5.length },
    ],
    compiledRules: compiledDns.length,
    rejectedByRefine: refinedDns.rejected.length,
    candidates: eq2.candidates,
    duplicates: eq2.duplicates,
    invalidRules: eq2.invalid,
    total: eq2.final,
    equation: eq2,
    invalid: dnsReasons,
    bytes: write2.bytes,
    changed: write2.changed,
  };
  log(`  候选 ${eq2.candidates} - 去重 ${eq2.duplicates} - 剔除 ${eq2.invalid} = ${eq2.final} 条`);

  // ---------------------------------------------------------------- product 4
  const workSw = path.join(WORK_DIR, 'dns-src6-sw-tracking.txt');
  const convertedSw = convertDomainList(inputs.src6.text);
  writeText(workSw, convertedSw.rules.join('\n'));

  const compiledSw = await compileDnsList({ name: 'ShadowWhisperer Tracking DNS Filter', files: [workSw] });
  const refinedSw = refineDnsRules(compiledSw);
  const rules4 = sortRules(refinedSw.rules);

  const swReasons = classifyRemovals(convertedSw.rules, rules4);
  const eq4 = equation('SW-Tracking.txt', {
    candidates: convertedSw.rules.length,
    duplicates: convertedSw.stats.duplicates || 0,
    invalid: swReasons.reduce((n, item) => n + item.count, 0),
    final: rules4.length,
  });

  const file4 = path.join(ADGUARD_DIR, 'SW-Tracking.txt');
  const write4 = writeRulesFile(
    file4,
    headerDns(
      'ShadowWhisperer Tracking DNS Filter',
      '由 ShadowWhisperer BlockLists RAW/Tracking 裸域名清单转换，经 hostlist-compiler 校验压缩，适配 AdGuard for Windows DNS 过滤器编辑器',
      rules4.length,
    ),
    rules4,
  );

  report.products.swTracking = {
    file: path.relative(ROOT, file4).replace(/\\/g, '/'),
    subscriptionUrl: PRODUCT_URLS.swTracking,
    editor: 'AdGuard for Windows - DNS 过滤器编辑器',
    source: {
      ...convertedSw.stats,
      reasons: Object.entries(convertedSw.stats.reasons)
        .map(([reason, count]) => ({ reason, count, sample: convertedSw.stats.reasonSamples[reason] || '' }))
        .sort((a, b) => b.count - a.count),
      reasonSamples: undefined,
    },
    compiledRules: compiledSw.length,
    rejectedByRefine: refinedSw.rejected.length,
    candidates: eq4.candidates,
    duplicates: eq4.duplicates,
    invalidRules: eq4.invalid,
    total: eq4.final,
    equation: eq4,
    invalid: swReasons,
    bytes: write4.bytes,
    changed: write4.changed,
  };
  log(`  候选 ${eq4.candidates} - 去重 ${eq4.duplicates} - 剔除 ${eq4.invalid} = ${eq4.final} 条`);

  // ---------------------------------------------------------------- product 5
  log('== 5/6 DNS 合并产物 Anti-AdTracking-Dns.txt (DNS 过滤器 2 + 4) ==');
  const preMerged = [...preAll, ...convertedSw.rules];
  const compiledMerged = await compileDnsList({
    name: 'Anti-AdTracking DNS Filter',
    files: [workSrc4, workSrc5, workSw],
  });
  const refinedMerged = refineDnsRules(compiledMerged);
  const rules5 = sortRules(refinedMerged.rules);

  const mergedReasons = classifyRemovals(preMerged, rules5);
  const eq5 = equation('Anti-AdTracking-Dns.txt', {
    candidates: preMerged.length,
    duplicates: preMerged.length - uniqueCount(preMerged),
    invalid: mergedReasons.reduce((n, item) => n + item.count, 0),
    final: rules5.length,
  });

  const file5 = path.join(ADGUARD_DIR, 'Anti-AdTracking-Dns.txt');
  const write5 = writeRulesFile(
    file5,
    headerDns(
      'Anti-AdTracking DNS Filter (Anti-Adblock-Dns + SW-Tracking, merged)',
      '合并 Anti-Adblock-Dns 与 SW-Tracking 两份 DNS 过滤器，跨源去重并做父域压缩，适配 AdGuard for Windows DNS 过滤器编辑器',
      rules5.length,
    ),
    rules5,
  );

  report.products.antiAdTrackingDns = {
    file: path.relative(ROOT, file5).replace(/\\/g, '/'),
    subscriptionUrl: PRODUCT_URLS.antiAdTrackingDns,
    editor: 'AdGuard for Windows - DNS 过滤器编辑器',
    mergedFrom: [
      { id: SOURCES.src4.id, label: SOURCES.src4.label, ruleLines: preRules4.length },
      { id: SOURCES.src5.id, label: SOURCES.src5.label, ruleLines: preRules5.length },
      { id: SOURCES.src6.id, label: SOURCES.src6.label, ruleLines: convertedSw.rules.length },
    ],
    compiledRules: compiledMerged.length,
    rejectedByRefine: refinedMerged.rejected.length,
    candidates: eq5.candidates,
    duplicates: eq5.duplicates,
    invalidRules: eq5.invalid,
    total: eq5.final,
    equation: eq5,
    invalid: mergedReasons,
    bytes: write5.bytes,
    changed: write5.changed,
  };
  log(`  候选 ${eq5.candidates} - 去重 ${eq5.duplicates} - 剔除 ${eq5.invalid} = ${eq5.final} 条，写入 ${formatBytes(write5.bytes)}`);

  // ---------------------------------------------------------------- product 6
  log('== 6/6 常规过滤器合并产物 Anti-AdTracking-Filter.txt (产物 1 + 产物 3) ==');
  const mergedGeneral = mergeGeneralLists([rules1, rules3]);
  const finalCheck6 = lintAndDrop(mergedGeneral.rules, 2);
  const rules6 = sortRules(finalCheck6.rules);
  const eq6 = equation('Anti-AdTracking-Filter.txt', {
    candidates: rules1.length + rules3.length,
    duplicates: mergedGeneral.duplicates,
    invalid: finalCheck6.dropped.length,
    final: rules6.length,
  });

  const file6 = path.join(ADGUARD_DIR, 'Anti-AdTracking-Filter.txt');
  const write6 = writeRulesFile(
    file6,
    headerGeneral(
      'Anti-AdTracking Filter (Anti-AdBlock-Filter + AD-Tracking, merged)',
      '合并 Anti-AdBlock-Filter 与 AD-Tracking 两份常规过滤器，跨源去重并再次 lint，适配 AdGuard for Windows 过滤器编辑器',
      rules6.length,
    ),
    rules6,
  );

  report.products.antiAdTrackingFilter = {
    file: path.relative(ROOT, file6).replace(/\\/g, '/'),
    subscriptionUrl: PRODUCT_URLS.antiAdTrackingFilter,
    editor: 'AdGuard for Windows - 过滤器编辑器',
    mergedFrom: [
      { file: 'adguard/Anti-AdBlock-Filter.txt', rules: rules1.length },
      { file: 'adguard/AD-Tracking.txt', rules: rules3.length },
    ],
    candidates: eq6.candidates,
    duplicates: eq6.duplicates,
    invalidRules: eq6.invalid,
    total: eq6.final,
    equation: eq6,
    lintDropped: lintDroppedToReasons(finalCheck6.dropped),
    falsePositivesAllowed: finalCheck6.falsePositives,
    lint: {
      errorCount: finalCheck6.errorCount,
      fatalErrorCount: finalCheck6.fatalErrorCount,
      warningCount: finalCheck6.warningCount,
      passes: finalCheck6.passes,
    },
    bytes: write6.bytes,
    changed: write6.changed,
  };
  log(`  候选 ${eq6.candidates} - 去重 ${eq6.duplicates} - 剔除 ${eq6.invalid} = ${eq6.final} 条，写入 ${formatBytes(write6.bytes)}`);

  report.summary = [
    ['Anti-AdBlock-Filter.txt', report.products.generalFilter],
    ['Anti-Adblock-Dns.txt', report.products.dnsFilter],
    ['Anti-AdTracking-Dns.txt', report.products.antiAdTrackingDns],
    ['Anti-AdTracking-Filter.txt', report.products.antiAdTrackingFilter],
    ['AD-Tracking.txt', report.products.adTracking],
    ['SW-Tracking.txt', report.products.swTracking],
  ].map(([name, product]) => ({
    name,
    candidates: product.candidates,
    duplicates: product.duplicates,
    invalidRules: product.invalidRules,
    total: product.total,
    bytes: product.bytes,
    changed: product.changed,
    subscriptionUrl: product.subscriptionUrl,
  }));

  writeText(path.join(REPORTS_DIR, 'build-stats.json'), JSON.stringify(report, null, 2));

  log('\n== 构建结果 ==');
  for (const row of report.summary) {
    log(`  ${row.name.padEnd(26)} ${String(row.candidates).padStart(7)} - ${String(row.duplicates).padStart(6)} - ${String(row.invalidRules).padStart(5)} = ${String(row.total).padStart(7)}  ${formatBytes(row.bytes)}  ${row.changed ? 'updated' : 'unchanged'}`);
  }

  const empty = report.summary.filter((row) => row.total === 0);
  if (empty.length > 0) {
    throw new Error(`Empty product(s): ${empty.map((row) => row.name).join(', ')}`);
  }
}

main().catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`);
  process.exit(1);
});
