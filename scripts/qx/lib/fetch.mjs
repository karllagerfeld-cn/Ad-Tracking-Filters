import fs from 'node:fs';
import path from 'node:path';
import { UPSTREAM_DIR, ensureDir, splitLines } from './util.mjs';

export const SOURCES = {
  src7: {
    id: 'src7',
    label: 'anti-AD for Quantumult X (privacy-protection-tools)',
    page: 'https://github.com/privacy-protection-tools/anti-AD/blob/master/anti-ad-quanx.txt',
    url: 'https://raw.githubusercontent.com/privacy-protection-tools/anti-AD/master/anti-ad-quanx.txt',
    file: 'anti-ad-quanx.txt',
    kind: 'qx',
  },
  src8: {
    id: 'src8',
    label: 'AdBlock QX (217heidai)',
    page: 'https://github.com/217heidai/adblockfilters',
    url: 'https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockqx.conf',
    file: 'adblockqx.conf',
    kind: 'qx',
  },
  src9: {
    id: 'src9',
    label: 'ShadowWhisperer Tracking (bare domain list)',
    page: 'https://github.com/ShadowWhisperer/BlockLists',
    url: 'https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/RAW/Tracking',
    file: 'shadowwhisperer-tracking.txt',
    kind: 'domains',
  },
  src10: {
    id: 'src10',
    label: 'AdGuard Spyware filter',
    page: 'https://github.com/AdguardTeam/FiltersRegistry',
    url: 'https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/refs/heads/master/filters/filter_3_Spyware/filter.txt',
    file: 'adguard-spyware.txt',
    kind: 'adguard',
  },
};

const UA = 'ad-tracking-filters-qx-builder/1.0 (+https://github.com/karllagerfeld-cn/Ad-Tracking-Filters)';

async function download(url) {
  const response = await fetch(url, { headers: { 'User-Agent': UA, Accept: '*/*' }, redirect: 'follow' });
  if (!response.ok) throw new Error(`HTTP ${response.status} for ${url}`);
  const buffer = Buffer.from(await response.arrayBuffer());
  return buffer.toString('utf8');
}

/**
 * Read one upstream source: always re-download in CI, reuse the on-disk copy
 * locally unless `--fresh` is passed.
 */
export async function loadSource(source, { fresh = false } = {}) {
  ensureDir(UPSTREAM_DIR);
  const file = path.join(UPSTREAM_DIR, source.file);
  let text;
  let fromCache = false;

  if (!fresh && fs.existsSync(file)) {
    text = fs.readFileSync(file, 'utf8');
    fromCache = true;
    if (splitLines(text).length < 100) {
      text = await download(source.url);
      fs.writeFileSync(file, text, 'utf8');
      fromCache = false;
    }
  } else {
    text = await download(source.url);
    fs.writeFileSync(file, text, 'utf8');
  }

  return {
    id: source.id,
    label: source.label,
    page: source.page,
    url: source.url,
    text,
    fromCache,
    bytes: Buffer.byteLength(text),
    lines: splitLines(text).length,
  };
}
