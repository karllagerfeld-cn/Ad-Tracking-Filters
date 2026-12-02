import fs from 'node:fs';
import path from 'node:path';
import { UPSTREAM_DIR, ensureDir, sleep } from './util.mjs';

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 AdGuardRulesBuilder/1.0';

function cachePath(id) {
  return path.join(UPSTREAM_DIR, `${id}.txt`);
}

/**
 * Download one upstream source with retries and mirror fallback.
 *
 * @param {object} source source descriptor from sources.mjs
 * @param {{fresh?: boolean, retries?: number, minBytes?: number}} options
 */
export async function fetchSource(source, options = {}) {
  const { fresh = false, retries = 3, minBytes = 1024 } = options;
  ensureDir(UPSTREAM_DIR);

  const file = cachePath(source.id);
  if (!fresh && fs.existsSync(file)) {
    const text = fs.readFileSync(file, 'utf8');
    return { ...describe(text, 'cache', true) };
  }

  const urls = [source.url, ...(source.mirrors || [])];
  const failures = [];

  for (const url of urls) {
    for (let attempt = 1; attempt <= retries; attempt += 1) {
      try {
        const response = await fetch(url, {
          headers: { 'user-agent': UA, accept: 'text/plain,text/*;q=0.9,*/*;q=0.8' },
          redirect: 'follow',
          signal: AbortSignal.timeout(60000),
        });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const text = await response.text();
        if (text.length < minBytes) throw new Error(`response too small (${text.length} bytes)`);
        fs.writeFileSync(file, text, 'utf8');
        return describe(text, url, false);
      } catch (error) {
        failures.push(`${url} (try ${attempt}): ${error.message}`);
        await sleep(1000 * attempt);
      }
    }
  }

  throw new Error(`Failed to download ${source.id}:\n  ${failures.join('\n  ')}`);
}

function describe(text, usedUrl, fromCache) {
  return {
    text,
    usedUrl,
    fromCache,
    bytes: Buffer.byteLength(text),
    lines: text.replace(/^\uFEFF/, '').split(/\r?\n/).length,
  };
}
