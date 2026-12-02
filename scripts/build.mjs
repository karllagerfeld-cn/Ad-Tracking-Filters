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

async function main() {
  ensureDir(ADGUARD_DIR);
  ensureDir(REPORTS_DIR);
  ensureDir(WORK_DIR);

  const startedAt = new Date();
  log('== 1/4 拉取上游 ==');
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
    products: {},
    inputs: Object.fromEntries(
      Object.entries(inputs).map(([key, value]) => [key, { label: SOURCES[key].label, url: SOURCES[key].url, usedUrl: value.usedUrl, fromCache: value.fromCache, lines: value.lines, bytes: value.bytes }]),
    ),
  };

  // ---------------------------------------------------------------- product 1
  log('== 2/4 常规过滤器 Anti-AdBlock-Filter.txt (源 1 + 源 2) ==');
  const generalTotals = { directives: 0 };
  const source1 = collectGeneralSource({ id: SOURCES.src1.id, text: inputs.src1.text }, SOURCES.src1.label, generalTotals);
  const source2 = collectGeneralSource({ id: SOURCES.src2.id, text: inputs.src2.text }, SOURCES.src2.label, generalTotals);
  const lint1 = lintAndDrop(source1.rules);
  const lint2 = lintAndDrop(source2.rules);
  const merged12 = mergeGeneralLists([lint1.rules, lint2.rules]);
  const finalCheck12 = lintAndDrop(merged12.rules, 2);

  const file1 = path.join(ADGUARD_DIR, 'Anti-AdBlock-Filter.txt');
  const write1 = writeRulesFile(
    file1,
    headerGeneral(
      'Anti-AdBlock Filter (217heidai + anti-AD, merged)',
      '合并 217heidai AdBlock Filter 与 anti-AD for AdGuard，去重并剔除非法规则后适配 AdGuard for Windows 过滤器编辑器',
      finalCheck12.rules.length,
    ),
    finalCheck12.rules,
  );

  report.products.generalFilter = {
    file: path.relative(ROOT, file1).replace(/\\/g, '/'),
    subscriptionUrl: PRODUCT_URLS.generalFilter,
    editor: 'AdGuard for Windows - 过滤器编辑器',
    sources: [source1.stats, source2.stats].map((stats) => ({
      ...stats,
      unknownFlags: stats.unknownFlags,
      reasons: reasonList(stats),
      reasonSamples: undefined,
    })),
    inputRuleLines: source1.stats.kept + source1.stats.invalid + source1.stats.duplicate + source2.stats.kept + source2.stats.invalid + source2.stats.duplicate,
    invalid: reasonList({ ...source1.stats, reasons: { ...source1.stats.reasons, ...source2.stats.reasons } }),
    lintDropped: { source1: lintDroppedToReasons(lint1.dropped), source2: lintDroppedToReasons(lint2.dropped) },
    mergedDuplicates: merged12.duplicates,
    lint: {
      errorCount: finalCheck12.errorCount,
      fatalErrorCount: finalCheck12.fatalErrorCount,
      warningCount: finalCheck12.warningCount,
      passes: finalCheck12.passes,
    },
    total: finalCheck12.rules.length,
    bytes: write1.bytes,
    changed: write1.changed,
  };
  log(`  有效规则 ${finalCheck12.rules.length} 条，去重 ${merged12.duplicates} 条，写入 ${formatBytes(write1.bytes)}`);

  // ---------------------------------------------------------------- product 3
  log('== 3/4 常规过滤器 AD-Tracking.txt (源 3) ==');
  const spyTotals = { directives: 0 };
  const source3 = collectGeneralSource({ id: SOURCES.src3.id, text: inputs.src3.text }, SOURCES.src3.label, spyTotals);
  const lint3 = lintAndDrop(source3.rules);
  const finalCheck3 = lintAndDrop(lint3.rules, 2);

  const file3 = path.join(ADGUARD_DIR, 'AD-Tracking.txt');
  const write3 = writeRulesFile(
    file3,
    headerGeneral(
      'AD Tracking Filter (AdGuard Spyware filter, converted)',
      '由 AdGuard Spyware filter 转换清洗而来：展开平台条件、剔除非法与 DNS 专属规则，适配 AdGuard for Windows 过滤器编辑器',
      finalCheck3.rules.length,
    ),
    finalCheck3.rules,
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
    inputRuleLines: source3.stats.kept + source3.stats.invalid + source3.stats.duplicate,
    invalid: reasonList(source3.stats),
    lintDropped: lintDroppedToReasons(lint3.dropped),
    lint: {
      errorCount: finalCheck3.errorCount,
      fatalErrorCount: finalCheck3.fatalErrorCount,
      warningCount: finalCheck3.warningCount,
      passes: finalCheck3.passes,
    },
    total: finalCheck3.rules.length,
    bytes: write3.bytes,
    changed: write3.changed,
  };
  log(`  有效规则 ${finalCheck3.rules.length} 条，写入 ${formatBytes(write3.bytes)}`);

  // ---------------------------------------------------------------- product 2
  log('== 4/4 DNS 过滤器 ==');
  const dnsReasons = [];

  const workSrc4 = path.join(WORK_DIR, 'dns-src4-adblockdns.txt');
  const workSrc5 = path.join(WORK_DIR, 'dns-src5-antidad-easylist.txt');
  fs.writeFileSync(workSrc4, inputs.src4.text, 'utf8');
  fs.writeFileSync(workSrc5, inputs.src5.text, 'utf8');

  const preRules4 = readDnsSourceRules(workSrc4);
  const preRules5 = readDnsSourceRules(workSrc5);
  const compiledDns = await compileDnsList({ name: 'Anti-AD DNS Filter', files: [workSrc4, workSrc5] });
  const refinedDns = refineDnsRules(compiledDns);

  const file2 = path.join(ADGUARD_DIR, 'Anti-Adblock-Dns.txt');
  const write2 = writeRulesFile(
    file2,
    headerDns(
      'Anti-AD DNS Filter (217heidai + anti-AD, merged)',
      '合并 217heidai AdBlock DNS 与 anti-AD easylist，经 hostlist-compiler 清洗压缩，适配 AdGuard for Windows DNS 过滤器编辑器',
      refinedDns.rules.length,
    ),
    refinedDns.rules,
  );

  report.products.dnsFilter = {
    file: path.relative(ROOT, file2).replace(/\\/g, '/'),
    subscriptionUrl: PRODUCT_URLS.dnsFilter,
    editor: 'AdGuard for Windows - DNS 过滤器编辑器',
    sources: [
      { id: SOURCES.src4.id, label: SOURCES.src4.label, ruleLines: preRules4.length },
      { id: SOURCES.src5.id, label: SOURCES.src5.label, ruleLines: preRules5.length },
    ],
    inputRuleLines: preRules4.length + preRules5.length,
    compiledRules: compiledDns.length,
    invalid: classifyRemovals([...preRules4, ...preRules5], refinedDns.rules),
    rejectedByRefine: refinedDns.rejected.length,
    total: refinedDns.rules.length,
    bytes: write2.bytes,
    changed: write2.changed,
  };
  log(`  合并前 ${preRules4.length + preRules5.length} 条 → 编译 ${compiledDns.length} 条 → 清理后 ${refinedDns.rules.length} 条`);

  // ---------------------------------------------------------------- product 4
  const workSw = path.join(WORK_DIR, 'dns-src6-sw-tracking.txt');
  const convertedSw = convertDomainList(inputs.src6.text);
  writeText(workSw, convertedSw.rules.join('\n'));

  const compiledSw = await compileDnsList({ name: 'ShadowWhisperer Tracking DNS Filter', files: [workSw] });
  const refinedSw = refineDnsRules(compiledSw);

  const file4 = path.join(ADGUARD_DIR, 'SW-Tracking.txt');
  const write4 = writeRulesFile(
    file4,
    headerDns(
      'ShadowWhisperer Tracking DNS Filter',
      '由 ShadowWhisperer BlockLists RAW/Tracking 裸域名清单转换，经 hostlist-compiler 校验压缩，适配 AdGuard for Windows DNS 过滤器编辑器',
      refinedSw.rules.length,
    ),
    refinedSw.rules,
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
    inputRuleLines: convertedSw.rules.length,
    compiledRules: compiledSw.length,
    invalid: classifyRemovals(convertedSw.rules, refinedSw.rules),
    rejectedByRefine: refinedSw.rejected.length,
    total: refinedSw.rules.length,
    bytes: write4.bytes,
    changed: write4.changed,
  };
  log(`  裸域名 ${convertedSw.stats.kept} 个 → 编译 ${compiledSw.length} 条 → 清理后 ${refinedSw.rules.length} 条`);

  report.summary = [
    ['Anti-AdBlock-Filter.txt', report.products.generalFilter],
    ['Anti-Adblock-Dns.txt', report.products.dnsFilter],
    ['AD-Tracking.txt', report.products.adTracking],
    ['SW-Tracking.txt', report.products.swTracking],
  ].map(([name, product]) => ({
    name,
    total: product.total,
    bytes: product.bytes,
    changed: product.changed,
    subscriptionUrl: product.subscriptionUrl,
  }));

  writeText(path.join(REPORTS_DIR, 'build-stats.json'), JSON.stringify(report, null, 2));

  log('\n== 构建结果 ==');
  for (const row of report.summary) {
    log(`  ${row.name.padEnd(26)} ${String(row.total).padStart(7)} 条  ${formatBytes(row.bytes)}  ${row.changed ? 'updated' : 'unchanged'}`);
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
