'use strict';

/**
 * CVE Monitor Dashboard — live data API (Vercel serverless function).
 *
 * GET /api/cves
 *   - CISA Known Exploited Vulnerabilities (KEV) catalog: entries added in
 *     the last 7 days.
 *   - NVD API 2.0: CVEs published in the last 48 hours, Critical/High only.
 *   - Watchlist terms are matched against description + affected products.
 *   - KEV status is merged onto matching CVEs; recent KEV entries outside
 *     the 48h NVD window are still included (score null, severity "KEV").
 *
 * No API key, no npm dependencies. Edge-cached for 15 minutes.
 */

const KEV_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

const WINDOW_HOURS = 48;
const KEV_WINDOW_DAYS = 7;
const MAX_ITEMS = 60;
const FETCH_TIMEOUT_MS = 25000;

// NVD is intermittently slow/down; one retry absorbs most aborts.
async function fetchJsonWithRetry(url, attempts) {
  let lastError;
  for (let i = 0; i < (attempts || 2); i++) {
    try {
      return await fetchJson(url);
    } catch (err) {
      lastError = err;
      if (i + 1 < (attempts || 2)) {
        await new Promise((resolve) => setTimeout(resolve, 1500));
      }
    }
  }
  throw lastError;
}

const WATCHLIST = [
  'Kubernetes',
  'EKS',
  'AWS',
  'Amazon',
  'Azure',
  'Google Cloud',
  'GCP',
  'Terraform',
  'Docker',
  'MongoDB',
  'ServiceNow',
  'Linux kernel',
  'OpenSSL',
  'NGINX',
  'PostgreSQL',
  'Redis',
  'GitLab',
  'Jenkins',
];

const WATCHLIST_PATTERNS = WATCHLIST.map((term) => ({
  term,
  re: new RegExp(
    '\\b' + term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\s+/g, '\\s+') + '\\b',
    'i'
  ),
}));

async function fetchJson(url, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs || FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      headers: {
        Accept: 'application/json',
        'User-Agent': 'cve-monitor-dashboard/1.0',
      },
    });
    if (!res.ok) {
      throw new Error('HTTP ' + res.status + ' from ' + new URL(url).hostname);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

function nvdWindowUrl(now) {
  const end = now;
  const start = new Date(now.getTime() - WINDOW_HOURS * 60 * 60 * 1000);
  const fmt = (d) => d.toISOString().replace('Z', '');
  const params = new URLSearchParams({
    pubStartDate: fmt(start),
    pubEndDate: fmt(end),
    resultsPerPage: '2000',
  });
  return NVD_URL + '?' + params.toString();
}

function pickScore(cve) {
  const metrics = cve.metrics || {};
  for (const key of ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']) {
    const list = metrics[key];
    if (Array.isArray(list) && list.length > 0) {
      const data = list[0].cvssData || {};
      if (typeof data.baseScore === 'number') return data.baseScore;
    }
  }
  return null;
}

function englishDescription(cve) {
  const list = cve.descriptions || [];
  const en = list.find((d) => d.lang === 'en') || list[0];
  return en ? en.value || '' : '';
}

function productsFromCpe(cve) {
  const names = [];
  const seen = new Set();
  const walk = (nodes) => {
    for (const node of nodes || []) {
      for (const match of node.cpeMatch || []) {
        const parts = String(match.criteria || '').split(':');
        // cpe:2.3:<part>:<vendor>:<product>:<version>:...
        if (parts.length >= 5) {
          const vendor = parts[3].replace(/_/g, ' ');
          const product = parts[4].replace(/_/g, ' ');
          const label =
            vendor && vendor !== '-' && vendor.toLowerCase() !== product.toLowerCase()
              ? vendor + ' ' + product
              : product;
          const key = label.toLowerCase();
          if (product && product !== '-' && !seen.has(key)) {
            seen.add(key);
            names.push(label);
          }
        }
      }
      walk(node.children);
    }
  };
  for (const config of cve.configurations || []) walk(config.nodes);
  return names.slice(0, 4);
}

function pickFixReference(cve) {
  const refs = cve.references || [];
  const tagged = (tag) =>
    refs.find((r) => Array.isArray(r.tags) && r.tags.includes(tag) && r.url);
  const best =
    tagged('Vendor Advisory') || tagged('Patch') || tagged('Mitigation') || refs[0];
  return best && best.url ? best.url : null;
}

function matchWatchlist(text) {
  if (!text) return [];
  return WATCHLIST_PATTERNS.filter((p) => p.re.test(text)).map((p) => p.term);
}

function trim(text, max) {
  const clean = String(text || '').replace(/\s+/g, ' ').trim();
  return clean.length > max ? clean.slice(0, max - 1).trimEnd() + '…' : clean;
}

function severityFor(score) {
  if (score === null || score === undefined) return 'KEV';
  if (score >= 9.0) return 'Critical';
  if (score >= 7.0) return 'High';
  return 'Other';
}

async function getCveData(now) {
  const warnings = [];
  const generatedAt = now.toISOString();

  const [kevResult, nvdResult] = await Promise.allSettled([
    fetchJsonWithRetry(KEV_URL),
    fetchJsonWithRetry(nvdWindowUrl(now)),
  ]);

  // --- CISA KEV: entries added in the last 7 days ---
  const kevById = new Map();
  if (kevResult.status === 'fulfilled') {
    const cutoff = now.getTime() - KEV_WINDOW_DAYS * 24 * 60 * 60 * 1000;
    for (const entry of kevResult.value.vulnerabilities || []) {
      const added = Date.parse(entry.dateAdded);
      if (!Number.isNaN(added) && added >= cutoff && entry.cveID) {
        kevById.set(entry.cveID, entry);
      }
    }
  } else {
    warnings.push('CISA KEV catalog unavailable: ' + kevResult.reason.message);
  }

  // --- NVD: Critical/High published in the last 48 hours ---
  const itemsById = new Map();
  if (nvdResult.status === 'fulfilled') {
    for (const wrapper of nvdResult.value.vulnerabilities || []) {
      const cve = wrapper.cve || {};
      if (!cve.id) continue;
      const score = pickScore(cve);
      if (score === null || score < 7.0) continue;

      const description = englishDescription(cve);
      const products = productsFromCpe(cve);
      const kevEntry = kevById.get(cve.id) || null;

      itemsById.set(cve.id, {
        id: cve.id,
        score,
        severity: severityFor(score),
        product: products.length ? products.join(', ') : 'See NVD entry',
        description: trim(description, 300),
        published: cve.published || null,
        kev: Boolean(kevEntry),
        kevDateAdded: kevEntry ? kevEntry.dateAdded : null,
        watchlist: matchWatchlist(description + ' ' + products.join(' ')),
        fix: pickFixReference(cve),
        nvdUrl: 'https://nvd.nist.gov/vuln/detail/' + cve.id,
      });
    }
  } else {
    warnings.push(
      'NVD unavailable (' +
        nvdResult.reason.message +
        ') — showing CISA KEV entries only.'
    );
  }

  // --- Recent KEV entries not in the NVD window still appear ---
  for (const [cveId, entry] of kevById) {
    if (itemsById.has(cveId)) continue;
    const product = [entry.vendorProject, entry.product]
      .filter(Boolean)
      .join(' ')
      .trim();
    const description = entry.shortDescription || entry.vulnerabilityName || '';
    itemsById.set(cveId, {
      id: cveId,
      score: null,
      severity: 'KEV',
      product: product || 'See NVD entry',
      description: trim(description, 300),
      published: entry.dateAdded || null,
      kev: true,
      kevDateAdded: entry.dateAdded || null,
      watchlist: matchWatchlist(description + ' ' + product),
      fix: null,
      nvdUrl: 'https://nvd.nist.gov/vuln/detail/' + cveId,
    });
  }

  const items = Array.from(itemsById.values())
    .sort((a, b) => {
      if (a.kev !== b.kev) return a.kev ? -1 : 1;
      const aWatch = a.watchlist.length > 0;
      const bWatch = b.watchlist.length > 0;
      if (aWatch !== bWatch) return aWatch ? -1 : 1;
      return (b.score || 0) - (a.score || 0);
    })
    .slice(0, MAX_ITEMS);

  return {
    generatedAt,
    windowHours: WINDOW_HOURS,
    counts: {
      total: items.length,
      critical: items.filter((i) => i.severity === 'Critical').length,
      high: items.filter((i) => i.severity === 'High').length,
      kev: items.filter((i) => i.kev).length,
      watchlist: items.filter((i) => i.watchlist.length > 0).length,
    },
    warnings,
    items,
  };
}

module.exports = async function handler(req, res) {
  if (req.method && req.method !== 'GET') {
    res.statusCode = 405;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ error: 'Method not allowed' }));
    return;
  }
  try {
    const data = await getCveData(new Date());
    res.statusCode = 200;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    // Degraded responses (a feed was down) cache only briefly so the
    // dashboard self-heals on the next load instead of serving KEV-only
    // data for 15 minutes.
    const degraded = data.warnings && data.warnings.length > 0;
    res.setHeader(
      'Cache-Control',
      degraded
        ? 'public, s-maxage=60, stale-while-revalidate=300'
        : 'public, s-maxage=900, stale-while-revalidate=3600'
    );
    res.end(JSON.stringify(data));
  } catch (err) {
    res.statusCode = 502;
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(
      JSON.stringify({
        error: 'Failed to load CVE data',
        detail: String(err && err.message ? err.message : err),
      })
    );
  }
};

// Exposed for local testing.
module.exports._internals = {
  getCveData,
  matchWatchlist,
  pickScore,
  severityFor,
  WATCHLIST,
};
