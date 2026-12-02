export const REPO = {
  owner: 'karllagerfeld-cn',
  name: 'Ad-Tracking-Filters',
  branch: 'main',
};

export const HOMEPAGE = `https://github.com/${REPO.owner}/${REPO.name}`;

const RAW_BASE = `https://raw.githubusercontent.com/${REPO.owner}/${REPO.name}/refs/heads/${REPO.branch}`;

/** Public raw subscription URLs of the four generated products. */
export const PRODUCT_URLS = {
  generalFilter: `${RAW_BASE}/adguard/Anti-AdBlock-Filter.txt`,
  dnsFilter: `${RAW_BASE}/adguard/Anti-Adblock-Dns.txt`,
  adTracking: `${RAW_BASE}/adguard/AD-Tracking.txt`,
  swTracking: `${RAW_BASE}/adguard/SW-Tracking.txt`,
  antiAdTrackingDns: `${RAW_BASE}/adguard/Anti-AdTracking-Dns.txt`,
  antiAdTrackingFilter: `${RAW_BASE}/adguard/Anti-AdTracking-Filter.txt`,
};

/**
 * Upstream sources. `mirrors` are only used when the primary URL fails on the
 * build machine (mainland China often cannot reach raw.githubusercontent.com);
 * CI always resolves the primary URL first.
 */
export const SOURCES = {
  src1: {
    id: 'src1-adblockfilters',
    label: 'AdBlock Filter (217heidai)',
    kind: 'general',
    url: 'https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockfilters.txt',
    mirrors: [
      'https://cdn.jsdelivr.net/gh/217heidai/adblockfilters@dist/adblockfilters.txt',
      'https://ghfast.top/https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockfilters.txt',
    ],
  },
  src2: {
    id: 'src2-antiedadguard',
    label: 'anti-AD for AdGuard',
    kind: 'general',
    url: 'https://anti-ad.net/adguard.txt',
    mirrors: [
      'https://ghfast.top/https://anti-ad.net/adguard.txt',
      'https://gh-proxy.com/https://anti-ad.net/adguard.txt',
    ],
  },
  src3: {
    id: 'src3-spyware',
    label: 'AdGuard Spyware filter',
    kind: 'general',
    url: 'https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/refs/heads/master/filters/filter_3_Spyware/filter.txt',
    mirrors: [
      'https://cdn.jsdelivr.net/gh/AdguardTeam/FiltersRegistry@master/filters/filter_3_Spyware/filter.txt',
      'https://ghfast.top/https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/refs/heads/master/filters/filter_3_Spyware/filter.txt',
    ],
  },
  src4: {
    id: 'src4-adblockdns',
    label: 'AdBlock DNS (217heidai)',
    kind: 'dns',
    url: 'https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockdns.txt',
    mirrors: [
      'https://cdn.jsdelivr.net/gh/217heidai/adblockfilters@dist/adblockdns.txt',
      'https://ghfast.top/https://raw.githubusercontent.com/217heidai/adblockfilters/dist/adblockdns.txt',
    ],
  },
  src5: {
    id: 'src5-easylist',
    label: 'anti-AD easylist',
    kind: 'dns',
    url: 'https://anti-ad.net/easylist.txt',
    mirrors: [
      'https://ghfast.top/https://anti-ad.net/easylist.txt',
      'https://gh-proxy.com/https://anti-ad.net/easylist.txt',
    ],
  },
  src6: {
    id: 'src6-sw-tracking',
    label: 'ShadowWhisperer Tracking (raw domain list)',
    kind: 'dns',
    url: 'https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/RAW/Tracking',
    mirrors: [
      'https://cdn.jsdelivr.net/gh/ShadowWhisperer/BlockLists@master/RAW/Tracking',
      'https://ghfast.top/https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/RAW/Tracking',
    ],
  },
};
