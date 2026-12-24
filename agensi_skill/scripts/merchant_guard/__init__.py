"""MerchantGuard — Automated E-Commerce Catalog, JSON-LD & Email-Deliverability Auditor.

Zero-dependency Python 3.10+ package for auditing live Shopify/D2C storefronts
and generating ready-to-import Google Merchant / catalog CSV fixes and tailored
SPF/DMARC DNS remediation patches.
"""

__version__ = "1.0.0"

from .scanner import (
    ScanResult,
    CatalogIssue,
    JsonLdReport,
    DnsDeliverabilityReport,
    audit_domain,
    parse_products_json,
    parse_json_ld_blocks,
    parse_nslookup_txt,
    parse_nslookup_mx,
    extract_public_emails,
)
from .remediator import generate_remediation_pack, build_dns_patch, build_proof_sample

__all__ = [
    "__version__",
    "ScanResult",
    "CatalogIssue",
    "JsonLdReport",
    "DnsDeliverabilityReport",
    "audit_domain",
    "parse_products_json",
    "parse_json_ld_blocks",
    "parse_nslookup_txt",
    "parse_nslookup_mx",
    "extract_public_emails",
    "generate_remediation_pack",
    "build_dns_patch",
    "build_proof_sample",
]
