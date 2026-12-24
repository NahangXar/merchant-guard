# MerchantGuard Audit Rubric & Output Reference

All checks run strictly against publicly accessible endpoints and DNS records
(zero admin credentials, zero private telemetry).

## 1. Catalog & Google Merchant Feed Checks (`/products.json?limit=250`)

| Issue Code | Condition | Severity | Score Contribution |
|---|---|---|---|
| `ZERO_OR_INVALID_PRICE` | Variant `price` missing, non-numeric, or `<= 0.00` | `CRITICAL` | `min(30, 15 + count * 5)` |
| `INVERTED_COMPARE_AT_PRICE` | `compare_at_price > 0` and `compare_at_price <= price` | `HIGH` | `min(25, 12 + count * 3)` |
| `MISSING_SKU` | Blank `variant.sku` | `MEDIUM` | `min(18, 6 + int(ratio * 12))` |
| `MISSING_PRODUCT_IMAGE` | Product has `0` images | `MEDIUM` | `min(12, 4 + count * 2)` |
| `DEAD_SAMPLE_URL` | Sampled `/products/<handle>` returns `HTTP >= 400` | `HIGH` | `min(20, 10 * count)` |
| Out-of-stock products | All variants unavailable | `INFO` | `0` (reported for visibility) |

## 2. Structured Data Checks (`application/ld+json`)

Checks homepage + up to 2 sampled product pages:
- **Malformed JSON-LD syntax block:** `+18` points.
- **No `Product` / `ProductGroup` schema on sampled Shopify product pages:** `+14` points.
- **Missing required `Product`/`Offer` fields** (`Product.offers`, `Product.image`, `Offer.price`, `Offer.priceCurrency`, `Offer.availability`): `min(12, 4 * missing_count)`.

## 3. Email Deliverability Checks (`DNS TXT / MX`)

| DNS Code | Condition | Score Points |
|---|---|---|
| `MISSING_DMARC` | No `v=DMARC1` TXT record on `_dmarc.<domain>` | `+28` |
| `MULTIPLE_SPF_PERMERROR` | `2+` separate `v=spf1` records on root domain (RFC 7208 permerror) | `+25` |
| `MULTIPLE_DMARC_PERMERROR` | `2+` separate `v=DMARC1` records on `_dmarc.<domain>` | `+25` |
| `SPF_PLUS_ALL_UNSAFE` | SPF contains `+all` (allows arbitrary spoofing) | `+25` |
| `MISSING_SPF` | No `v=spf1` TXT record on root domain | `+20` |
| `DMARC_NONE_NO_REPORTING` | DMARC `p=none` without `rua=` reporting email | `+14` |
| `SPF_NEUTRAL_ALL_WEAK` | SPF ends in `?all` | `+10` |
| `SPF_MISSING_ALL_MECHANISM` | SPF missing `~all` or `-all` terminator | `+10` |
| `DMARC_NONE_MONITOR_ONLY` | DMARC `p=none` with `rua=` present | `+6` |

## 4. Automatic ESP Detection & Safe Preservation

Detected from live `MX` and `SPF` records and preserved in the merged single `v=spf1` record:
- Google Workspace (`include:_spf.google.com`)
- Microsoft 365 (`include:spf.protection.outlook.com`)
- Shopify Email (`include:shops.shopify.com`)
- Klaviyo (`klaviyo.com`)
- Mailchimp (`mcsv.net`, `mailchimp.com`)
- Zoho Mail (`zoho.com`, `zohomail.com`)
- SendGrid (`sendgrid.net`)
- Postmark (`mtasv.net`, `postmarkapp.com`)
- Proton Mail (`protonmail.ch`)
- Hostinger / Titan (`titan.email`, `hostinger.com`)
- Mimecast (`mimecast.com`)

**Rollout safety:** Always start `_dmarc` with `p=none; rua=mailto:dmarc-reports@<domain>; fo=1; pct=100`, verify legitimate mail passes for 14 days, then promote to `p=quarantine; sp=quarantine`.

## 5. Total Score & Benchmark Impact Bands

Total `severity_score` is capped at `100`:
- `60–100`: `$500–$2,500+/mo` *(analytical benchmark: email spam + Google Merchant feed friction)*
- `35–59`: `$250–$1,000+/mo` *(analytical benchmark: catalog & deliverability leakage)*
- `15–34`: `$100–$400/mo` *(analytical benchmark: feed hygiene & sender trust gaps)*
- `0–14`: `Low risk` *(minor hygiene items only)*
