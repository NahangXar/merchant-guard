---
name: merchant-guard
description: >-
  Zero-dependency Shopify & D2C storefront revenue-leak auditor. Scans public
  `/products.json` catalogs, `application/ld+json` Product/Offer schema, and
  live SPF/DMARC/MX DNS records (zero admin login required), then generates
  client-ready remediation ZIP packs (Markdown audit, Google Merchant CSV fix,
  and copy-paste DNS TXT patches). Combines cleanly with Apify search/scraper
  tools for end-to-end agency lead discovery and batch auditing.
---

# MerchantGuard — Storefront Revenue-Leak Auditor

Audit any public Shopify or D2C storefront in seconds with **zero dependencies**
(Python 3.10+ stdlib only) and **zero admin access**, or chain it with Apify
discovery tools to find, score, and package remediation deliverables for entire
niches at once.

## When to Use This Skill
- Auditing a Shopify/D2C store for Google Merchant Center feed issues, blank
  SKUs, `$0.00` prices, inverted `compare_at_price <= price`, or missing images.
- Checking live `application/ld+json` `Product` / `Offer` markup for syntax
  errors or missing required fields (`price`, `priceCurrency`, `availability`,
  `image`).
- Inspecting live email deliverability (`SPF` / `_dmarc` / `MX`) for missing
  DMARC, RFC 7208 multi-SPF permerrors, unsafe `+all` / `?all`, and generating
  safe merged records that preserve active ESPs.
- Running agency lead-generation pipelines with Apify: discover stores → batch
  audit → filter high-severity leads (`severity_score >= 45`) → output
  ready-to-send client fix packs.

## Bundled Files
- `scripts/run_merchant_guard.py` — Standalone CLI entry point (`scan`, `batch`).
- `scripts/merchant_guard/` — Zero-dependency scanner, remediator, CLI & MCP server.
- `references/AUDIT_RUBRIC.md` — Check codes, severity scoring weights, ESP rules, and output schemas.

## Prerequisites
- **Python 3.10+** (standard library only; no `pip install` needed).
- Outbound HTTPS and `nslookup` available for live storefront & DNS checks.
- No API keys required for `scan` or `batch`.

---

## Mode 1 — Single-Store Audit & Remediation Pack

Run against one domain to print structured JSON findings and generate a complete
client-ready remediation pack:

```bash
python scripts/run_merchant_guard.py scan example-store.com --out-pack ./merchant_guard_out
```

Optional flag:
- `--no-mx` — Skip MX verification of discovered public contact emails.

### Generated Pack Files (`./merchant_guard_out/<domain_slug>/`)
1. `1_Executive_Revenue_Leak_Audit.md` — Timestamped report, severity score (`0–100`), diagnostic table, and raw DNS evidence.
2. `2_Google_Merchant_And_Catalog_Fix.csv` — Normalized SKUs, cleared invalid `compare_at_price` values, schema availability URLs, and issue-level actions.
3. `3_Email_Deliverability_DNS_Fix.txt` — Copy-paste Cloudflare/GoDaddy/Namecheap `_dmarc` and merged single `v=spf1` records preserving detected ESPs (`Google Workspace`, `Microsoft 365`, `Shopify Email`, `Klaviyo`, `Mailchimp`, `Zoho Mail`, `SendGrid`, `Postmark`, `Proton Mail`, `Hostinger / Titan`, `Mimecast`).
4. `proof_sample.txt` — Top 3 verified concrete findings (with product handles, live prices, or DNS lookup timestamps).
5. `<domain_slug>_Revenue_Leak_Fix_Pack.zip` — All 4 files bundled for direct delivery.

> **Exit code note:** `scan` exits `0` when the homepage returns `HTTP 200`, and `1` if unreachable/non-200.

---

## Mode 2 — Batch Store Audit & Prioritization

Prepare a newline-separated (or first-column CSV) file `domains.txt` (lines starting
with `#` are ignored), then run:

```bash
python scripts/run_merchant_guard.py batch domains.txt \
  --out-json ./results/audit_results.json \
  --out-csv ./results/audit_summary.csv \
  --packs-dir ./results/packs \
  --top-packs 10 \
  --workers 6
```

Results are automatically sorted descending by `severity_score` (`0–100`).
With `--packs-dir`, ZIP remediation packs are generated for up to `--top-packs`
live domains where `severity_score >= 25` and at least one discovered public
contact email passes MX verification.

---

## Mode 3 — End-to-End Agentic Workflow (with Apify Tools)

When the user asks to *find* vulnerable stores in a niche (for example,
*"Find 30 Shopify skincare brands with Merchant Center or DMARC gaps and build fix packs"*):

1. **Discover Domains (via Apify or Web Search):**
   - If Apify tools are available in the session (for example, a Google Search /
     SERP scraper actor such as `apify/google-search-scraper`), ask the user to
     approve the estimated call cost, then run queries such as:
     - `"powered by shopify" "<niche>" contact`
     - `site:myshopify.com "<niche>"` or niche brand roundups.
   - Deduplicate root domains (strip `www.`, paths, marketplaces, blogs, social
     sites, and SaaS domains) and write them to `domains.txt`.
2. **Batch Audit (Local, `$0` extra cost):**
   - Run **Mode 2** (`scripts/run_merchant_guard.py batch domains.txt ...`).
3. **Qualify & Present Results:**
   - Read `audit_summary.csv` and `proof_sample.txt` for each high-priority
     store (`severity_score >= 45`).
   - Return a ranked table with: `domain`, `severity_score`, top verified leak,
     MX-verified public contact email, and path to the generated ZIP pack.
   - Clearly label benchmark USD impact bands as **analytical benchmarks**
     (never private store revenue telemetry).

---

## Accuracy, Privacy & Safety Rules
1. **Public read-only checks only.** Only request the homepage, `/products.json?limit=250`, up to 2 sampled product pages, public contact/policy pages, and DNS `TXT`/`MX` records. Never attempt admin logins, fuzzing, or aggressive request rates.
2. **Never fabricate findings.** Quote exact product handles, prices, SKU counts, JSON-LD errors, and UTC DNS timestamps straight from the script output.
3. **Always preserve legitimate mail senders.** Before recommending any SPF edit, confirm every detected provider include stays in the single merged `v=spf1` record and total DNS lookups remain `<= 10` (RFC 7208). Start DMARC at `p=none` with `rua=` before moving to `p=quarantine`.
4. **Honest impact framing.** Present `revenue_at_risk_band_usd` strictly as an industry benchmark band, not measured store revenue.
