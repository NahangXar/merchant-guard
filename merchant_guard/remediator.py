"""Commercial remediation pack builder: Audit MD, Catalog CSV Fix, DNS TXT Patch & Proof Sample."""

from __future__ import annotations

import csv
import io
import re
import zipfile
from pathlib import Path
from typing import Dict, List, Tuple

from .scanner import DnsDeliverabilityReport, ScanResult


def _slugify(text: str) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "-", (text or "").strip().upper()).strip("-")
    return s[:18] or "ITEM"


def suggest_normalized_sku(handle: str, variant_title: str, variant_id: str, domain: str) -> str:
    brand = _slugify(domain.split(".")[0])[:4]
    prod_part = _slugify(handle)[:10]
    var_part = "" if not variant_title or variant_title.lower() == "default title" else f"-{_slugify(variant_title)[:6]}"
    suffix = re.sub(r"[^0-9]", "", variant_id)[-4:] or "0001"
    return f"{brand}-{prod_part}{var_part}-{suffix}"


def _extract_spf_includes(spf_records: List[str]) -> List[str]:
    """Preserve all legitimate include:/ip4:/ip6:/a/mx mechanisms when merging multiple SPF records."""
    mechanisms: List[str] = []
    for rec in spf_records:
        tokens = rec.split()
        for tok in tokens:
            tl = tok.lower()
            if tl == "v=spf1" or tl.endswith("all"):
                continue
            if tok not in mechanisms:
                mechanisms.append(tok)
    return mechanisms


def build_dns_patch(dns: DnsDeliverabilityReport) -> str:
    """Generate copy-paste Cloudflare/GoDaddy/Namecheap SPF & DMARC DNS TXT records."""
    domain = dns.domain
    lines: List[str] = [
        f"# MerchantGuard Email Deliverability DNS Remediation — {domain}",
        "# Apply in Cloudflare / GoDaddy / Namecheap DNS manager. Zero downtime.",
        f"# Detected Mail / ESP Providers: {', '.join(dns.detected_providers) if dns.detected_providers else 'Standard / Custom MX'}",
        "",
        "## CURRENT LIVE OBSERVATIONS",
        f"- MX records found: {', '.join(dns.mx_records) if dns.mx_records else 'NONE'}",
        f"- SPF TXT records found ({len(dns.spf_records)}): {dns.spf_records if dns.spf_records else 'NONE'}",
        f"- _dmarc TXT records found ({len(dns.dmarc_records)}): {dns.dmarc_records if dns.dmarc_records else 'NONE'}",
        f"- Issues flagged: {', '.join(dns.issues) if dns.issues else 'NONE'}",
        "",
        "## 1. SAFE DMARC RECORD (Start in monitor mode, then tighten after 14 days)",
        "Record Type : TXT",
        f"Host / Name : _dmarc   (or _dmarc.{domain} depending on DNS host)",
        f"Value (Day 1): v=DMARC1; p=none; rua=mailto:dmarc-reports@{domain}; fo=1; pct=100",
        "TTL         : 3600 (or Auto)",
        "",
        "# After 14 days of clean DMARC aggregate reports (all legitimate senders passing SPF/DKIM):",
        f"# Upgrade Value to: v=DMARC1; p=quarantine; sp=quarantine; rua=mailto:dmarc-reports@{domain}; pct=100",
        "",
        "## 2. CLEANED SINGLE SPF RECORD (RFC 7208 — EXACTLY ONE v=spf1 record allowed per root domain!)",
    ]

    mechanisms = _extract_spf_includes(dns.spf_records)
    # If Shopify/Google/M365 detected via MX but missing from SPF, suggest safely
    blob = " ".join(dns.mx_records + mechanisms).lower()
    if not mechanisms:
        if "google" in blob:
            mechanisms.append("include:_spf.google.com")
        if "outlook.com" in blob:
            mechanisms.append("include:spf.protection.outlook.com")
        if "zoho" in blob:
            mechanisms.append("include:zoho.com")
        if "titan.email" in blob:
            mechanisms.append("include:spf.titan.email")
        if "shopify" not in blob:
            mechanisms.append("include:shops.shopify.com")
        else:
            mechanisms.append("include:shops.shopify.com")

    merged_spf = "v=spf1 " + " ".join(mechanisms) + " ~all"
    lines.extend([
        "Record Type : TXT",
        f"Host / Name : @   (root domain {domain})",
        f"Value       : {merged_spf}",
        "TTL         : 3600 (or Auto)",
        "",
        "# ACTION NOTES:",
        "# - If you currently have 2+ TXT records starting with 'v=spf1', DELETE the duplicates so only the single merged record above remains.",
        "# - Verify total DNS lookups inside SPF stay <= 10 (RFC 7208 limit).",
        "# - If you send marketing mail via Klaviyo / Mailchimp / Omnisend, ensure their branded sending domain DKIM CNAMEs are verified.",
        "",
        "## 3. VERIFICATION COMMANDS (Run 10-30 min after saving)",
        f"nslookup -type=TXT _dmarc.{domain}",
        f"nslookup -type=TXT {domain}",
    ])
    return "\n".join(lines) + "\n"


def build_catalog_fix_csv(result: ScanResult) -> str:
    """Create ready-to-import catalog / Google Merchant remediation CSV."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow([
        "handle",
        "product_title",
        "variant_id",
        "variant_title",
        "current_sku",
        "suggested_normalized_sku",
        "price",
        "compare_at_price_current",
        "compare_at_price_fixed",
        "availability_schema_url",
        "severity",
        "issue_code",
        "recommended_action",
        "product_url",
    ])
    for iss in result.catalog_issues:
        suggested = iss.current_sku or suggest_normalized_sku(
            iss.handle, iss.variant_title, iss.variant_id or "0001", result.domain
        )
        cmp_fixed = iss.compare_at_price
        action = iss.detail
        if iss.issue_code == "INVERTED_COMPARE_AT_PRICE":
            cmp_fixed = ""  # Clear invalid compare_at_price so Google Merchant stops flagging mismatch
            action = "Clear compare_at_price (or set true MSRP > price) to fix Merchant Center price mismatch."
        elif iss.issue_code == "MISSING_SKU":
            action = f"Assign stable SKU '{suggested}' for Merchant Center ID consistency and ERP/3PL fulfillment."
        elif iss.issue_code == "ZERO_OR_INVALID_PRICE":
            action = "Set valid retail price > 0.00 or unpublish draft/freebie variant."
        elif iss.issue_code == "MISSING_PRODUCT_IMAGE":
            action = "Upload at least 1 high-resolution (>=800x800) product image before syncing Shopping feed."

        avail_url = "https://schema.org/InStock" if iss.available else "https://schema.org/OutOfStock"
        writer.writerow([
            iss.handle,
            iss.product_title,
            iss.variant_id,
            iss.variant_title,
            iss.current_sku,
            suggested,
            iss.price,
            iss.compare_at_price,
            cmp_fixed,
            avail_url,
            iss.severity,
            iss.issue_code,
            action,
            iss.product_url,
        ])
    return buf.getvalue()


def build_proof_sample(result: ScanResult) -> List[str]:
    """Extract up to 3 concrete, undeniable verified findings for zero-trust outreach proof."""
    bullets: List[str] = []
    if result.dns:
        if "MISSING_DMARC" in result.dns.issues:
            bullets.append(
                f"DNS DMARC gap: `_dmarc.{result.domain}` returned no TXT record (live lookup verified {result.scanned_at_utc}), risking spam-folder placement for order & abandoned-cart emails under Google/Yahoo sender rules."
            )
        elif "MULTIPLE_SPF_PERMERROR" in result.dns.issues:
            bullets.append(
                f"DNS SPF conflict: `{result.domain}` publishes {len(result.dns.spf_records)} separate `v=spf1` TXT records, triggering an RFC 7208 permerror."
            )
        elif "DMARC_NONE_NO_REPORTING" in result.dns.issues:
            bullets.append(
                f"DNS DMARC gap: `_dmarc.{result.domain}` is `p=none` with no `rua=` reporting email, giving zero visibility into spoofing or delivery failures."
            )
        elif "MISSING_SPF" in result.dns.issues:
            bullets.append(
                f"DNS SPF gap: `{result.domain}` has no `v=spf1` TXT record authorizing its mail senders."
            )

    if result.zero_price_count > 0:
        sample = next((i for i in result.catalog_issues if i.issue_code == "ZERO_OR_INVALID_PRICE"), None)
        if sample:
            bullets.append(
                f"$0/invalid variant price: `{sample.product_title}` (handle `{sample.handle}`, variant `{sample.variant_id}`) shows price `{sample.price}` live in `/products.json`."
            )

    if result.inverted_compare_at_count > 0:
        sample = next((i for i in result.catalog_issues if i.issue_code == "INVERTED_COMPARE_AT_PRICE"), None)
        if sample:
            bullets.append(
                f"Compare-at price mismatch: {result.inverted_compare_at_count} variant(s) have `compare_at_price <= price` — e.g. `{sample.product_title}` (`{sample.handle}`: price `{sample.price}`, compare_at `{sample.compare_at_price}`)."
            )

    if result.missing_sku_count > 0 and len(bullets) < 3:
        sample = next((i for i in result.catalog_issues if i.issue_code == "MISSING_SKU"), None)
        ex = f" — e.g. `{sample.product_title}` (`{sample.handle}`)" if sample else ""
        bullets.append(
            f"Missing SKU data: {result.missing_sku_count} of {result.variants_scanned} scanned variants have blank SKUs in `/products.json`{ex}."
        )

    if result.no_image_product_count > 0 and len(bullets) < 3:
        sample = next((i for i in result.catalog_issues if i.issue_code == "MISSING_PRODUCT_IMAGE"), None)
        ex = f" — e.g. `{sample.product_title}` (`{sample.handle}`)" if sample else ""
        bullets.append(
            f"Missing product image: {result.no_image_product_count} product(s) list 0 images{ex}, blocking Google Shopping eligibility."
        )

    if result.json_ld.malformed_blocks > 0 and len(bullets) < 3:
        bullets.append(
            f"Malformed JSON-LD schema: {result.json_ld.malformed_blocks} syntax error(s) found on live HTML ({'; '.join(result.json_ld.errors[:1])})."
        )
    elif result.json_ld.missing_fields and len(bullets) < 3:
        bullets.append(
            f"Product/Offer schema gaps: missing {', '.join(result.json_ld.missing_fields)} across {result.json_ld.pages_checked} checked page(s)."
        )

    return bullets[:3]


def build_executive_audit_md(result: ScanResult, proof_bullets: List[str]) -> str:
    lines: List[str] = [
        f"# MerchantGuard Revenue-Leak Audit — `{result.domain}`",
        "",
        f"- **URL Checked:** {result.url_checked} (`HTTP {result.http_status}`)",
        f"- **Timestamp (UTC):** `{result.scanned_at_utc}`",
        f"- **Severity Score:** **`{result.severity_score} / 100`**",
        f"- **Benchmark Impact Band (Non-Telemetry Estimate):** {result.revenue_at_risk_band_usd}",
        f"- **Catalog Scope:** `{result.products_scanned}` products / `{result.variants_scanned}` variants scanned via public `/products.json`",
        "",
        "> **Zero-Access Guarantee:** Generated strictly from publicly accessible catalog JSON, HTML JSON-LD, and DNS TXT/MX records. Zero store login or website redesign required.",
        "",
        "## Key Verified Findings",
        "",
    ]
    for b in proof_bullets:
        lines.append(f"- {b}")

    lines.extend([
        "",
        "## Diagnostic Breakdown",
        "",
        "| Check | Verified Value | Status |",
        "|---|---|---|",
        f"| Variants with `$0.00`/invalid price | `{result.zero_price_count}` | {'CRITICAL' if result.zero_price_count else 'OK'} |",
        f"| Variants with `compare_at_price <= price` | `{result.inverted_compare_at_count}` | {'HIGH' if result.inverted_compare_at_count else 'OK'} |",
        f"| Variants missing SKU | `{result.missing_sku_count} / {result.variants_scanned}` | {'MEDIUM' if result.missing_sku_count else 'OK'} |",
        f"| Products with 0 images | `{result.no_image_product_count}` | {'MEDIUM' if result.no_image_product_count else 'OK'} |",
        f"| 100% Out-of-Stock Products | `{result.out_of_stock_product_count}` | {'INFO' if result.out_of_stock_product_count else 'OK'} |",
        f"| Sampled Dead Product URLs | `{len(result.dead_sample_urls)}` | {'HIGH' if result.dead_sample_urls else 'OK'} |",
        f"| JSON-LD Malformed Blocks | `{result.json_ld.malformed_blocks}` | {'HIGH' if result.json_ld.malformed_blocks else 'OK'} |",
        f"| JSON-LD Product Schema Found | `{result.json_ld.product_schema_found}` | {'OK' if result.json_ld.product_schema_found else 'GAP'} |",
        f"| JSON-LD Missing Fields | `{', '.join(result.json_ld.missing_fields) or 'None'}` | {'WARN' if result.json_ld.missing_fields else 'OK'} |",
    ])

    if result.dns:
        lines.extend([
            f"| DNS SPF TXT Records | `{len(result.dns.spf_records)}` | {'OK' if len(result.dns.spf_records) == 1 and not any('SPF' in i for i in result.dns.issues) else 'ACTION'} |",
            f"| DNS `_dmarc` TXT Records | `{len(result.dns.dmarc_records)}` | {'OK' if len(result.dns.dmarc_records) == 1 and not any('DMARC' in i for i in result.dns.issues) else 'ACTION'} |",
            f"| Detected Mail Providers | `{', '.join(result.dns.detected_providers) or 'Custom / Unknown'}` | INFO |",
        ])

    lines.extend([
        "",
        "## Deliverables Included in This Pack",
        "1. `1_Executive_Revenue_Leak_Audit.md` — This diagnostic summary with live timestamps.",
        "2. `2_Google_Merchant_And_Catalog_Fix.csv` — Normalized SKU + price/compare-at remediation CSV ready for import/review.",
        "3. `3_Email_Deliverability_DNS_Fix.txt` — Exact copy-paste Cloudflare/GoDaddy/Namecheap SPF & `_dmarc` TXT records.",
        "4. `proof_sample.txt` — Top 3 concrete verified findings.",
        "",
        "## Raw DNS Verification Evidence",
        "```text",
        f"--- TXT ({result.domain}) ---",
        (result.dns.raw_txt_output if result.dns else "N/A")[:1200],
        f"--- TXT (_dmarc.{result.domain}) ---",
        (result.dns.raw_dmarc_output if result.dns else "N/A")[:1200],
        "```",
        "",
    ])
    return "\n".join(lines)


def generate_remediation_pack(result: ScanResult, output_root: Path) -> Dict[str, str]:
    """Write complete remediation folder and ZIP pack; return dict of created file paths."""
    slug = re.sub(r"[^a-z0-9]+", "_", result.domain.lower()).strip("_")
    pack_dir = Path(output_root) / slug
    pack_dir.mkdir(parents=True, exist_ok=True)

    proof_bullets = build_proof_sample(result)
    audit_md = build_executive_audit_md(result, proof_bullets)
    fix_csv = build_catalog_fix_csv(result)
    dns_patch = build_dns_patch(result.dns) if result.dns else "# DNS lookup not run.\n"
    proof_txt = "\n".join(f"{idx+1}. {b}" for idx, b in enumerate(proof_bullets)) + "\n"

    p_md = pack_dir / "1_Executive_Revenue_Leak_Audit.md"
    p_csv = pack_dir / "2_Google_Merchant_And_Catalog_Fix.csv"
    p_dns = pack_dir / "3_Email_Deliverability_DNS_Fix.txt"
    p_proof = pack_dir / "proof_sample.txt"

    p_md.write_text(audit_md, encoding="utf-8")
    p_csv.write_text(fix_csv, encoding="utf-8")
    p_dns.write_text(dns_patch, encoding="utf-8")
    p_proof.write_text(proof_txt, encoding="utf-8")

    zip_path = pack_dir / f"{slug}_Revenue_Leak_Fix_Pack.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(p_md, arcname=p_md.name)
        zf.write(p_csv, arcname=p_csv.name)
        zf.write(p_dns, arcname=p_dns.name)
        zf.write(p_proof, arcname=p_proof.name)

    return {
        "pack_dir": str(pack_dir),
        "zip_path": str(zip_path),
        "audit_md": str(p_md),
        "fix_csv": str(p_csv),
        "dns_patch": str(p_dns),
        "proof_txt": str(p_proof),
    }
