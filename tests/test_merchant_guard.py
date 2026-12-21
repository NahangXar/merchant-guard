"""Comprehensive unit tests for MerchantGuard (zero external network calls)."""

from __future__ import annotations

import csv
import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

PKG_ROOT = Path(__file__).resolve().parent.parent
if str(PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(PKG_ROOT))

from merchant_guard import (
    DnsDeliverabilityReport,
    ScanResult,
    build_dns_patch,
    build_proof_sample,
    extract_public_emails,
    generate_remediation_pack,
    parse_json_ld_blocks,
    parse_nslookup_mx,
    parse_nslookup_txt,
    parse_products_json,
)
from merchant_guard.mcp_server import handle_rpc_request
from merchant_guard.scanner import _compute_severity_and_summary, normalize_domain


class TestMerchantGuard(unittest.TestCase):
    def test_normalize_domain(self):
        self.assertEqual(normalize_domain("https://www.Example-Shop.com/products/x"), "example-shop.com")
        self.assertEqual(normalize_domain("http://sub.brand.pk:443/"), "sub.brand.pk")
        self.assertEqual(normalize_domain("www.brand.co.uk"), "brand.co.uk")

    def test_parse_products_json_detects_all_defects(self):
        payload = {
            "products": [
                {
                    "handle": "artisan-roast-blend",
                    "title": "Artisan Roast Blend",
                    "images": [{"src": "https://cdn.example/img.jpg"}],
                    "variants": [
                        {"id": 111, "title": "12oz", "sku": "", "price": "18.00", "compare_at_price": "15.00", "available": True},
                        {"id": 112, "title": "2lb", "sku": "ARB-2LB", "price": "0.00", "compare_at_price": None, "available": False},
                    ],
                },
                {
                    "handle": "ghost-mug",
                    "title": "Ghost Mug",
                    "images": [],
                    "variants": [
                        {"id": 221, "title": "Default Title", "sku": "MUG-01", "price": "24.00", "compare_at_price": "30.00", "available": False},
                    ],
                },
            ]
        }
        p_cnt, v_cnt, miss_sku, zero_p, inv_cmp, no_img, oos, issues, handles = parse_products_json(
            payload, "https://example-coffee.com"
        )
        self.assertEqual(p_cnt, 2)
        self.assertEqual(v_cnt, 3)
        self.assertEqual(miss_sku, 1)
        self.assertEqual(zero_p, 1)
        self.assertEqual(inv_cmp, 1)
        self.assertEqual(no_img, 1)
        self.assertEqual(oos, 1)
        self.assertEqual(handles, ["artisan-roast-blend", "ghost-mug"])
        codes = {i.issue_code for i in issues}
        self.assertSetEqual(
            codes,
            {"MISSING_SKU", "ZERO_OR_INVALID_PRICE", "INVERTED_COMPARE_AT_PRICE", "MISSING_PRODUCT_IMAGE"},
        )

    def test_parse_json_ld_valid_and_malformed(self):
        html_doc = """
        <html><head>
        <script type="application/ld+json">{bad json,,,}</script>
        <script type="application/ld+json">
        {"@context":"https://schema.org","@type":"Product","name":"Wallet","offers":{"@type":"Offer","price":"49.00"}}
        </script>
        </head></html>
        """
        rep = parse_json_ld_blocks(html_doc)
        self.assertEqual(rep.pages_checked, 1)
        self.assertEqual(rep.blocks_found, 2)
        self.assertEqual(rep.malformed_blocks, 1)
        self.assertTrue(rep.product_schema_found)
        self.assertTrue(rep.offer_schema_found)
        self.assertIn("Product.image", rep.missing_fields)
        self.assertIn("Offer.priceCurrency", rep.missing_fields)
        self.assertIn("Offer.availability", rep.missing_fields)

    def test_windows_nslookup_txt_and_mx_parsing(self):
        raw_txt = """Server:  UnKnown
Address:  192.168.1.1

Non-authoritative answer:
example-brand.com\ttext =

\t"v=spf1 include:_spf.google.com include:shops.shopify.com ~all"
example-brand.com\ttext =

\t"v=spf1 include:spf.klaviyo.com" " ~all"
"""
        recs = parse_nslookup_txt(raw_txt)
        self.assertEqual(len(recs), 2)
        self.assertTrue(recs[0].startswith("v=spf1 include:_spf.google.com"))
        self.assertEqual(recs[1], "v=spf1 include:spf.klaviyo.com ~all")

        raw_mx = """example-brand.com\tMX preference = 10, mail exchanger = ASPMX.L.GOOGLE.COM
example-brand.com\tMX preference = 20, mail exchanger = ALT1.ASPMX.L.GOOGLE.COM."""
        mxs = parse_nslookup_mx(raw_mx)
        self.assertEqual(mxs, ["alt1.aspmx.l.google.com", "aspmx.l.google.com"])

    def test_dns_patch_preserves_detected_esps_and_merges_spf(self):
        dns = DnsDeliverabilityReport(
            domain="mybrand.com",
            mx_records=["aspmx.l.google.com"],
            spf_records=[
                "v=spf1 include:_spf.google.com ~all",
                "v=spf1 include:shops.shopify.com include:spf.klaviyo.com ~all",
            ],
            dmarc_records=[],
            issues=["MULTIPLE_SPF_PERMERROR", "MISSING_DMARC"],
            detected_providers=["Google Workspace", "Shopify Email", "Klaviyo"],
            severity_points=53,
            lookup_succeeded=True,
        )
        patch = build_dns_patch(dns)
        self.assertIn("v=DMARC1; p=none; rua=mailto:dmarc-reports@mybrand.com", patch)
        self.assertIn("include:_spf.google.com", patch)
        self.assertIn("include:shops.shopify.com", patch)
        self.assertIn("include:spf.klaviyo.com", patch)
        # Exactly one Value line for merged SPF
        spf_lines = [l for l in patch.splitlines() if l.startswith("Value       : v=spf1")]
        self.assertEqual(len(spf_lines), 1)

    def test_extract_public_emails_filters_junk_and_ranks_domain(self):
        sample = """
        Contact filler@godaddy.com or noreply@mybrand.com or team@other.png
        Real inbox: orders@gmail.com and hello@mybrand.com and support@mybrand.com
        """
        emails = extract_public_emails(sample, site_domain="mybrand.com")
        self.assertEqual(emails[0], "hello@mybrand.com")
        self.assertEqual(emails[1], "support@mybrand.com")
        self.assertIn("orders@gmail.com", emails)
        self.assertFalse(any("godaddy" in e or "noreply" in e or ".png" in e for e in emails))

    def test_generate_remediation_pack_zip_and_csv(self):
        payload = {
            "products": [
                {
                    "handle": "serum-30ml",
                    "title": "Glow Serum 30ml",
                    "images": [{"src": "https://cdn/1.jpg"}],
                    "variants": [
                        {"id": 9901, "title": "30ml", "sku": "", "price": "35.00", "compare_at_price": "30.00", "available": True}
                    ],
                }
            ]
        }
        p_cnt, v_cnt, miss_sku, zero_p, inv_cmp, no_img, oos, issues, _ = parse_products_json(
            payload, "https://glowtest.com"
        )
        res = ScanResult(
            domain="glowtest.com",
            url_checked="https://glowtest.com/",
            scanned_at_utc="2026-12-21T19:30:00Z",
            http_status=200,
            is_live=True,
            is_shopify_json=True,
            products_scanned=p_cnt,
            variants_scanned=v_cnt,
            missing_sku_count=miss_sku,
            zero_price_count=zero_p,
            inverted_compare_at_count=inv_cmp,
            no_image_product_count=no_img,
            out_of_stock_product_count=oos,
            catalog_issues=issues,
            dns=DnsDeliverabilityReport(
                domain="glowtest.com",
                mx_records=["aspmx.l.google.com"],
                spf_records=["v=spf1 include:_spf.google.com ~all"],
                dmarc_records=[],
                issues=["MISSING_DMARC"],
                detected_providers=["Google Workspace"],
                severity_points=28,
                lookup_succeeded=True,
            ),
        )
        _compute_severity_and_summary(res)
        self.assertGreater(res.severity_score, 40)
        proof = build_proof_sample(res)
        self.assertEqual(len(proof), 3)

        with tempfile.TemporaryDirectory() as tmp:
            paths = generate_remediation_pack(res, Path(tmp))
            zip_p = Path(paths["zip_path"])
            self.assertTrue(zip_p.exists())
            with zipfile.ZipFile(zip_p, "r") as zf:
                names = set(zf.namelist())
                self.assertSetEqual(
                    names,
                    {
                        "1_Executive_Revenue_Leak_Audit.md",
                        "2_Google_Merchant_And_Catalog_Fix.csv",
                        "3_Email_Deliverability_DNS_Fix.txt",
                        "proof_sample.txt",
                    },
                )
                csv_text = zf.read("2_Google_Merchant_And_Catalog_Fix.csv").decode("utf-8")
                rows = list(csv.DictReader(io.StringIO(csv_text)))
                self.assertEqual(len(rows), 2)
                inv_row = next(r for r in rows if r["issue_code"] == "INVERTED_COMPARE_AT_PRICE")
                self.assertEqual(inv_row["compare_at_price_fixed"], "")
                sku_row = next(r for r in rows if r["issue_code"] == "MISSING_SKU")
                self.assertTrue(sku_row["suggested_normalized_sku"].endswith("9901"))

    def test_mcp_server_rpc_handlers(self):
        init = handle_rpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "merchant-guard")

        notif = handle_rpc_request({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertIsNone(notif)

        tools_resp = handle_rpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
        self.assertIn("audit_ecommerce_domain", tool_names)
        self.assertIn("generate_remediation_pack", tool_names)

        bad_tool = handle_rpc_request(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "nonexistent", "arguments": {}}}
        )
        self.assertEqual(bad_tool["error"]["code"], -32601)

        bad_args = handle_rpc_request(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "audit_ecommerce_domain", "arguments": {}}}
        )
        self.assertTrue(bad_args["result"]["isError"])


if __name__ == "__main__":
    unittest.main()
