# MerchantGuard — E-Commerce Catalog, JSON-LD & Email-Deliverability Auditor

Zero-dependency Python 3.10+ CLI, Model Context Protocol (MCP) JSON-RPC 2.0 server, and Apify Store Pay-Per-Event Actor specification.

## What It Detects (100% Public Data, Zero Admin Access)
1. **Catalog & Google Merchant Feed Leaks (`/products.json`):** `$0.00`/invalid variant prices, inverted `compare_at_price <= price`, missing SKU identifiers, products with zero images, dead sampled product URLs (`HTTP 404/5xx`), and 100%-out-of-stock products.
2. **Structured Data (`application/ld+json`):** Malformed JSON-LD syntax errors and missing `Product` / `Offer` fields (`price`, `priceCurrency`, `availability`, `image`).
3. **Email Deliverability (`DNS TXT/MX`):** Missing `_dmarc`, monitor-only `p=none` without `rua=`, duplicate conflicting SPF/DMARC records (RFC 7208 permerror), unsafe `+all` / `?all` policies, and automatic mail-provider preservation (`Google Workspace`, `Microsoft 365`, `Shopify`, `Klaviyo`, `Mailchimp`, `Zoho`, `Titan`).

## Quick Start
```bash
# Single storefront scan + complete remediation ZIP pack
python -m merchant_guard.cli scan example-store.com --out-pack ./packs

# Batch audit with concurrency + summary CSV/JSON
python -m merchant_guard.cli batch domains.txt --out-json results.json --out-csv summary.csv --packs-dir ./packs --top-packs 12

# Start MCP stdio server (JSON-RPC 2.0)
python -m merchant_guard.mcp_server

# Run unit test suite
python -m unittest discover -s tests -v
```

## Agent Skill (Agensi / Claude Code / Codex / Cursor)
Ready-to-upload `SKILL.md` bundle lives in [`agensi_skill/`](agensi_skill/SKILL.md) (standalone zero-dependency Python wrapper, cross-platform `curl` fallback, audit rubric reference, and Apify store-discovery → batch-audit workflow).

```bash
# Build, security-scan, and smoke-test dist/merchant-guard-agensi-skill.zip
python build_agensi_skill.py
```

## Commercial Pack Contents (Generated Per Store)
1. `1_Executive_Revenue_Leak_Audit.md` — Timestamped diagnostic breakdown + raw DNS evidence.
2. `2_Google_Merchant_And_Catalog_Fix.csv` — Normalized SKUs + fixed `compare_at_price` columns ready for review/import.
3. `3_Email_Deliverability_DNS_Fix.txt` — Copy-paste Cloudflare/GoDaddy/Namecheap SPF & DMARC records preserving detected ESPs.
4. `proof_sample.txt` — Top 3 concrete verified findings.

## Author
Built by Ali Muhammad Khan (`hoalimodeus@gmail.com`). MIT License (Open Core CLI / MCP).
