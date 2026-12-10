# CVE Monitor Dashboard

A dynamic, live CVE dashboard — no baked-in entries. Every page load fetches
fresh data server-side and renders the current Critical/High vulnerabilities,
with known-exploited (KEV) and watchlist items surfaced first.

## What it shows

- **Critical (CVSS ≥ 9.0) and High (7.0–8.9)** CVEs published in the
  **last 48 hours** (NVD API 2.0).
- **CISA Known Exploited Vulnerabilities (KEV)** added in the **last 7 days** —
  these are confirmed exploited in the wild, so they sort first and carry a
  `KEV · exploited` badge. Recent KEV entries outside the 48-hour NVD window
  still appear (shown without a CVSS score if NVD has not scored them yet).
- Summary tiles (Total / Critical / High / KEV / Watchlist), severity filters,
  search, and a Refresh button.
- Each card links to the CVE's NVD detail page and, when available, a vendor
  advisory / patch reference.

## Data sources

| Source | Endpoint | Auth |
| --- | --- | --- |
| NVD API 2.0 | `https://services.nvd.nist.gov/rest/json/cves/2.0` (`pubStartDate`/`pubEndDate`, last 48h) | None (unauthenticated, rate-limited) |
| CISA KEV catalog | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | None |

If NVD is down or slow, the API degrades gracefully: it returns the KEV
entries with a warning banner instead of failing. CVSS scoring prefers
v3.1, then v3.0, then v2.

## Watchlist

Items are tagged when the description or affected product matches any of:
Kubernetes, EKS, AWS, Amazon, Azure, Google Cloud, GCP, Terraform, Docker,
MongoDB, ServiceNow, Linux kernel, OpenSSL, NGINX, PostgreSQL, Redis,
GitLab, Jenkins.

Sort order: KEV first, then watchlist hits, then CVSS score descending
(capped at 60 items).

## How it works

```
index.html          Static single-page dashboard (vanilla JS, no CDNs).
api/cves.js         Vercel serverless function. Fetches NVD + KEV in
                    parallel (20s timeouts), filters, merges, tags, sorts,
                    and returns JSON. Zero npm dependencies.
vercel.json         Function max duration (60s) for slow NVD responses.
package.json        Node 26.x engine pin; no dependencies.
```

`GET /api/cves` returns:

```json
{
  "generatedAt": "2026-12-10T14:25:00.000Z",
  "windowHours": 48,
  "counts": { "total": 0, "critical": 0, "high": 0, "kev": 0, "watchlist": 0 },
  "warnings": [],
  "items": [
    {
      "id": "CVE-2026-00000",
      "score": 9.8,
      "severity": "Critical",
      "product": "vendor product",
      "description": "…",
      "published": "2026-12-10T00:00:00.000",
      "kev": true,
      "kevDateAdded": "2026-12-09",
      "watchlist": ["Kubernetes"],
      "fix": "https://vendor.example/advisory",
      "nvdUrl": "https://nvd.nist.gov/vuln/detail/CVE-2026-00000"
    }
  ]
}
```

Responses carry `Cache-Control: public, s-maxage=900, stale-while-revalidate=3600`,
so Vercel's edge caches the feed for 15 minutes — fast loads and gentle on
the unauthenticated NVD rate limit.

## Deploy notes

- **Vercel:** import the repo as-is. No build command, no environment
  variables, no framework preset needed — `index.html` is served statically
  and `api/cves.js` is auto-detected as a serverless function. Node 26.x is
  pinned via `package.json` engines and `.nvmrc`.
- **Local dev:** `npm start` (runs `vercel dev`), or invoke the handler
  directly with Node — `require('./api/cves.js')` with mock `req`/`res`, or
  `require('./api/cves.js')._internals.getCveData(new Date())` for the raw
  JSON payload.
- **Optional:** an NVD API key would raise rate limits, but the 15-minute
  edge cache makes it unnecessary for normal traffic.
