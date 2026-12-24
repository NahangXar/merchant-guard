"""CLI entrypoint for MerchantGuard (+ Apify Actor compatible mode)."""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import List

from .remediator import build_proof_sample, generate_remediation_pack
from .scanner import audit_batch, audit_domain


def _load_domains_file(path: Path) -> List[str]:
    out: List[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(s.split(",")[0].strip())
    return out


def _write_summary_csv(results, out_csv: Path) -> None:
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with out_csv.open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow([
            "domain",
            "is_live",
            "http_status",
            "is_shopify_json",
            "severity_score",
            "products_scanned",
            "variants_scanned",
            "missing_sku_count",
            "zero_price_count",
            "inverted_compare_at_count",
            "no_image_product_count",
            "json_ld_malformed",
            "json_ld_product_found",
            "dns_issues",
            "best_mx_verified_email",
            "all_public_emails",
            "error",
        ])
        for r in results:
            best_email = next((e for e, ok in r.verified_emails_mx.items() if ok), "")
            w.writerow([
                r.domain,
                r.is_live,
                r.http_status,
                r.is_shopify_json,
                r.severity_score,
                r.products_scanned,
                r.variants_scanned,
                r.missing_sku_count,
                r.zero_price_count,
                r.inverted_compare_at_count,
                r.no_image_product_count,
                r.json_ld.malformed_blocks,
                r.json_ld.product_schema_found,
                ";".join(r.dns.issues) if r.dns else "",
                best_email,
                ";".join(r.public_emails),
                r.error,
            ])


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="merchant-guard",
        description="Audit Shopify/D2C storefronts for catalog feed, JSON-LD, and SPF/DMARC leaks.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Audit a single domain")
    p_scan.add_argument("domain", help="Domain to audit")
    p_scan.add_argument("--out-pack", help="Optional directory to emit full remediation ZIP pack")
    p_scan.add_argument("--no-mx", action="store_true", help="Skip recipient email MX check")

    p_batch = sub.add_parser("batch", help="Audit a list of domains from a text/CSV file")
    p_batch.add_argument("domains_file", help="Path to newline/CSV domain list")
    p_batch.add_argument("--out-json", required=True, help="Output JSON telemetry file")
    p_batch.add_argument("--out-csv", required=True, help="Output summary CSV file")
    p_batch.add_argument("--packs-dir", help="Optional directory to build ZIP packs for top matches")
    p_batch.add_argument("--top-packs", type=int, default=12, help="Max remediation packs to build")
    p_batch.add_argument("--workers", type=int, default=6, help="Concurrent worker threads")

    args = parser.parse_args(argv)

    if args.cmd == "scan":
        res = audit_domain(args.domain, verify_mx=not args.no_mx)
        payload = res.to_dict()
        payload["proof_bullets"] = build_proof_sample(res)
        if args.out_pack:
            payload["pack_files"] = generate_remediation_pack(res, Path(args.out_pack))
        print(json.dumps(payload, indent=2))
        return 0 if res.is_live else 1

    if args.cmd == "batch":
        domains = _load_domains_file(Path(args.domains_file))
        print(f"Scanning {len(domains)} domain(s) with {args.workers} workers...", file=sys.stderr)
        results = audit_batch(
            domains,
            max_workers=args.workers,
            progress_cb=lambda r: print(
                f"  [{r.http_status:>3}] {r.domain:<34} score={r.severity_score:>3} "
                f"prod={r.products_scanned:>3} dns={len(r.dns.issues) if r.dns else 0} "
                f"emails={len(r.public_emails)}",
                file=sys.stderr,
            ),
        )
        out_json = Path(args.out_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps([r.to_dict() for r in results], indent=2), encoding="utf-8")
        _write_summary_csv(results, Path(args.out_csv))

        if args.packs_dir:
            qualified = [
                r for r in results
                if r.is_live and r.severity_score >= 25 and any(r.verified_emails_mx.values())
            ][: args.top_packs]
            for r in qualified:
                generate_remediation_pack(r, Path(args.packs_dir))
            print(f"Generated {len(qualified)} remediation pack(s) in {args.packs_dir}", file=sys.stderr)
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
