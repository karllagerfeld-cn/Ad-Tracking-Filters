import fs from 'node:fs';
import path from 'node:path';
import {
  ROOT,
  OUT_DIR,
  REPORTS_DIR,
  OUTPUT_FILE,
  TITLE,
  HOMEPAGE,
  ensureDir,
  writeText,
  splitLines,
  isoStamp,
  formatBytes,
  compareRules,
  formatRule,
  writeRulesFile,
} from './lib/util.mjs';
import { SOURCES, loadSource } from './lib/fetch.mjs';
import { normalizeQxLine, normalizeHost } from './lib/rules.mjs';
import { parseAdGuardFilter } from './lib/adguard.mjs';
import { dedupeRules, applyWhitelist, compressDomains } from './lib/merge.mjs';

const fresh = process.argv.includes('--fresh') || process.env.FRESH === '1';
const DESCRIPTION =
  'Quantumult X 去广告/追踪拦截清单：合并 anti-AD QX、AdBlock QX (217heidai)、ShadowWhisperer Tracking 与 AdGuard Spyware filter，去重并做父域压缩，策略统一 reject，适用于 [filter_remote]。';

function parseQxSource(text) {
  const stats = {
    lines: 0,
    comments: 0,
    blank: 0,
    parsed: 0,
    invalid: 0,
    reasons: {},
    samples: {},
  };
  const rules = [];

  for (const raw of splitLines(text)) {
    stats.lines += 1;
    const line = raw.trim();
    if (line === '') {
      stats.blank += 1;
      continue;
    }
    if (line.startsWith('#') || line.startsWith(';') || line.startsWith('//')) {
      stats.comments += 1;
      continue;
    }
    const parsed = normalizeQxLine(line);
    if (!parsed.ok) {
      stats.invalid += 1;
      stats.reasons[parsed.reason] = (stats.reasons[parsed.reason] || 0) + 1;
      if (stats.samples[parsed.reason] === undefined) stats.samples[parsed.reason] = line.slice(0, 140);
      continue;
    }
    stats.parsed += 1;
    rules.push({ type: parsed.type, value: parsed.value, source: 'qx' });
  }

  return { rules, stats };
}

function parseDomainList(text) {
  const stats = {
    lines: 0,
    comments: 0,
    blank: 0,
    parsed: 0,
    invalid: 0,
    reasons: {},
    samples: {},
  };
  const rules = [];

  for (const raw of splitLines(text)) {
    stats.lines += 1;
    let line = raw.replace(/^\uFEFF/, '').trim();
    if (line.includes('#')) line = line.slice(0, line.indexOf('#')).trim();
    if (line === '') {
      stats.blank += 1;
      continue;
    }
    if (line.startsWith('//')) {
      stats.comments += 1;
      continue;
    }
    const first = line.split(/\s+/)[0];
    const host = normalizeHost(first);
    if (!host.ok) {
      stats.invalid += 1;
      stats.reasons[host.reason] = (stats.reasons[host.reason] || 0) + 1;
      if (stats.samples[host.reason] === undefined) stats.samples[host.reason] = line.slice(0, 140);
      continue;
    }
    stats.parsed += 1;
    rules.push({ type: 'host-suffix', value: host.host, source: 'domains' });
  }

  return { rules, stats };
}

function reasonRows(map, samples) {
  return Object.entries(map)
    .map(([reason, count]) => ({ reason, count, sample: samples?.[reason] || '' }))
    .sort((a, b) => b.count - a.count);
}

async function main() {
  ensureDir(OUT_DIR);
  ensureDir(REPORTS_DIR);
  const startedAt = new Date();

  console.log('== 1/3 拉取 4 个上游 ==');
  const loaded = {};
  for (const key of ['src7', 'src8', 'src9', 'src10']) {
    loaded[key] = await loadSource(SOURCES[key], { fresh });
    console.log(`  ${key} ${SOURCES[key].label}: ${loaded[key].lines} lines, ${formatBytes(loaded[key].bytes)} (${loaded[key].fromCache ? 'cache' : 'network'})`);
  }

  console.log('== 2/3 解析与转换 ==');
  const qx7 = parseQxSource(loaded.src7.text);
  const qx8 = parseQxSource(loaded.src8.text);
  const domains9 = parseDomainList(loaded.src9.text);
  const ad10 = parseAdGuardFilter(loaded.src10.text);
  console.log(`  src7 解析 ${qx7.stats.parsed}，剔除 ${qx7.stats.invalid}`);
  console.log(`  src8 解析 ${qx8.stats.parsed}，剔除 ${qx8.stats.invalid}`);
  console.log(`  src9 解析 ${domains9.stats.parsed}，剔除 ${domains9.stats.invalid}`);
  console.log(`  src10 纯域名 ${ad10.stats.domains}，例外 ${ad10.stats.exceptions}`);

  const candidates = [
    ...qx7.rules,
    ...qx8.rules,
    ...domains9.rules,
    ...ad10.blockDomains.map((domain) => ({ type: 'host-suffix', value: domain, source: 'adguard' })),
  ];

  console.log('== 3/3 白名单 / 去重 / 父域压缩 / 排序 ==');
  const whitelisted = applyWhitelist(candidates, ad10.exceptionDomains);
  const deduped = dedupeRules(whitelisted.rules);
  const compressed = compressDomains(deduped.rules);
  const sorted = [...compressed.rules].sort(compareRules);
  const lines = sorted.map(formatRule);

  const equation = {
    candidates: candidates.length,
    duplicates: deduped.duplicates,
    whitelisted: whitelisted.removed,
    compressed: compressed.removed,
    final: lines.length,
    ok:
      candidates.length - deduped.duplicates - whitelisted.removed - compressed.removed === lines.length,
  };
  if (!equation.ok) {
    throw new Error(
      `统计口径不平衡: ${equation.candidates} - ${equation.duplicates} - ${equation.whitelisted} - ${equation.compressed} != ${equation.final}`,
    );
  }

  const header = [
    '#',
    `# Title: ${TITLE}`,
    `# Description: ${DESCRIPTION}`,
    `# Last modified: ${isoStamp()}`,
    '# Update interval: 6 hours',
    `# Homepage: ${HOMEPAGE}`,
    `# Total count: ${lines.length}`,
    '#',
  ];

  const outputPath = path.join(OUT_DIR, OUTPUT_FILE);
  const written = writeRulesFile(outputPath, header, lines);

  const perSource = (stats, rules) => ({
    lines: stats.lines,
    comments: stats.comments,
    blank: stats.blank,
    parsed: stats.parsed,
    invalid: stats.invalid,
    invalidReasons: reasonRows(stats.reasons, stats.samples),
    contribution: rules.length,
  });

  const report = {
    generatedAt: isoStamp(startedAt),
    output: {
      file: path.relative(ROOT, outputPath).replace(/\\/g, '/'),
      raw: `https://raw.githubusercontent.com/karllagerfeld-cn/Ad-Tracking-Filters/refs/heads/main/Quantumult-X/${OUTPUT_FILE}`,
      total: lines.length,
      bytes: written.bytes,
      changed: written.changed,
      sortOrder: 'type (host → host-suffix → host-keyword → ip-cidr → ip6-cidr → ip-asn → geoip → user-agent), then value',
    },
    equation,
    sources: {
      src7: { label: SOURCES.src7.label, url: SOURCES.src7.url, ...perSource(qx7.stats, qx7.rules) },
      src8: { label: SOURCES.src8.label, url: SOURCES.src8.url, ...perSource(qx8.stats, qx8.rules) },
      src9: { label: SOURCES.src9.label, url: SOURCES.src9.url, ...perSource(domains9.stats, domains9.rules) },
      src10: {
        label: SOURCES.src10.label,
        url: SOURCES.src10.url,
        lines: ad10.stats.lines,
        comments: ad10.stats.comments,
        directives: ad10.stats.directives,
        directivesSeen: ad10.stats.directivesSeen,
        blank: ad10.stats.blank,
        domains: ad10.stats.domains,
        exceptions: ad10.stats.exceptions,
        dropped: ad10.stats.dropped,
        droppedSamples: ad10.stats.droppedSamples,
        contribution: ad10.blockDomains.length,
      },
    },
    whitelist: {
      domains: ad10.exceptionDomains.size,
      removed: whitelisted.removed,
      samples: whitelisted.samples,
    },
    dedupe: { duplicates: deduped.duplicates },
    compression: {
      suffixRemoved: compressed.removedSuffix,
      hostRemoved: compressed.removedHost,
      totalRemoved: compressed.removed,
      suffixSamples: compressed.samples.suffix,
      hostSamples: compressed.samples.host,
    },
    finalByType: sorted.reduce((acc, rule) => {
      acc[rule.type] = (acc[rule.type] || 0) + 1;
      return acc;
    }, {}),
  };

  writeText(path.join(REPORTS_DIR, 'build-stats.json'), JSON.stringify(report, null, 2));

  console.log(`\n候选 ${equation.candidates} - 去重 ${equation.duplicates} - 白名单 ${equation.whitelisted} - 父域压缩 ${equation.compressed} = ${equation.final} 条`);
  console.log(`写入 ${report.output.file}  ${formatBytes(written.bytes)}  ${written.changed ? 'updated' : 'unchanged'}`);
  console.log(`类型分布: ${JSON.stringify(report.finalByType)}`);

  if (lines.length < 1000) throw new Error(`规则数异常偏低: ${lines.length}`);
}

main().catch((error) => {
  process.stderr.write(`${error.stack || error.message}\n`);
  process.exit(1);
});
