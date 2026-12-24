"""Live, non-intrusive e-commerce catalog, JSON-LD schema & DNS deliverability scanner."""

from __future__ import annotations

import datetime as dt
import html
import json
import re
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

USER_AGENT = "MerchantGuard/1.0 (+public-catalog-schema-audit; polite-rate)"

BAD_EMAIL_DOMAINS = {
    "example.com",
    "example.org",
    "example.net",
    "domain.com",
    "email.com",
    "yoursite.com",
    "yourdomain.com",
    "sentry.io",
    "sentry-next.wixpress.com",
    "wixpress.com",
    "shopify.com",
    "myshopify.com",
    "godaddy.com",
    "klaviyo.com",
    "judge.me",
    "yotpo.com",
    "w3.org",
    "schema.org",
    "wordpress.org",
    "googleapis.com",
    "gstatic.com",
    "png",
    "jpg",
}

BAD_EMAIL_LOCAL_PARTS = {
    "filler",
    "placeholder",
    "noreply",
    "no-reply",
    "donotreply",
    "do-not-reply",
    "example",
    "test",
    "email",
    "your",
    "name",
    "john",
    "jane",
    "privacy-noreply",
    "abuse",
    "postmaster",
    "mailer-daemon",
}

EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,18})\b")
SCRIPT_LD_RE = re.compile(
    r'<script[^>]+type\s*=\s*["\']application/ld\+json["\'][^>]*>(.*?)</script>',
    re.IGNORECASE | re.DOTALL,
)
MAILTO_RE = re.compile(r'href\s*=\s*["\']mailto:([^"\'?#]+)', re.IGNORECASE)


@dataclass
class CatalogIssue:
    handle: str
    product_title: str
    variant_id: str
    variant_title: str
    current_sku: str
    price: str
    compare_at_price: str
    available: bool
    issue_code: str
    severity: str
    detail: str
    product_url: str


@dataclass
class JsonLdReport:
    pages_checked: int = 0
    blocks_found: int = 0
    malformed_blocks: int = 0
    product_schema_found: bool = False
    offer_schema_found: bool = False
    missing_fields: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


@dataclass
class DnsDeliverabilityReport:
    domain: str
    mx_records: List[str] = field(default_factory=list)
    spf_records: List[str] = field(default_factory=list)
    dmarc_records: List[str] = field(default_factory=list)
    raw_txt_output: str = ""
    raw_dmarc_output: str = ""
    raw_mx_output: str = ""
    issues: List[str] = field(default_factory=list)
    detected_providers: List[str] = field(default_factory=list)
    severity_points: int = 0
    lookup_succeeded: bool = False


@dataclass
class ScanResult:
    domain: str
    url_checked: str
    scanned_at_utc: str
    http_status: int = 0
    is_live: bool = False
    is_shopify_json: bool = False
    products_scanned: int = 0
    variants_scanned: int = 0
    missing_sku_count: int = 0
    zero_price_count: int = 0
    inverted_compare_at_count: int = 0
    no_image_product_count: int = 0
    out_of_stock_product_count: int = 0
    dead_sample_urls: List[str] = field(default_factory=list)
    broken_mailto_links: List[str] = field(default_factory=list)
    catalog_issues: List[CatalogIssue] = field(default_factory=list)
    json_ld: JsonLdReport = field(default_factory=JsonLdReport)
    dns: Optional[DnsDeliverabilityReport] = None
    public_emails: List[str] = field(default_factory=list)
    verified_emails_mx: Dict[str, bool] = field(default_factory=dict)
    severity_score: int = 0
    issue_summary: List[str] = field(default_factory=list)
    revenue_at_risk_band_usd: str = ""
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def normalize_domain(raw: str) -> str:
    raw = raw.strip().lower()
    if raw.startswith("http://") or raw.startswith("https://"):
        parsed = urllib.parse.urlparse(raw)
        host = parsed.netloc
    else:
        host = raw.split("/")[0]
    host = host.split(":")[0].strip(".")
    if host.startswith("www."):
        host = host[4:]
    return host


def _curl_fetch(url: str, timeout: int = 8, max_bytes: int = 450_000) -> Tuple[int, str, str]:
    """Fallback public GET using system curl when urllib gets transient HTTP 429/SSL issues."""
    try:
        marker = "\n__MG_META__"
        curl_bin = shutil.which("curl") or shutil.which("curl.exe")
        if not curl_bin:
            return 0, url, ""
        proc = subprocess.run(
            [
                curl_bin,
                "-sL",
                "-m",
                str(timeout),
                "-A",
                USER_AGENT,
                "-w",
                f"{marker}%{{http_code}}|%{{url_effective}}",
                url,
            ],
            capture_output=True,
            timeout=timeout + 4,
        )
        raw = proc.stdout or b""
        idx = raw.rfind(marker.encode("ascii"))
        if idx == -1:
            return 0, url, ""
        body = raw[:idx][:max_bytes].decode("utf-8", errors="replace")
        meta = raw[idx + len(marker) :].decode("ascii", errors="ignore").strip()
        code_s, _, eff_url = meta.partition("|")
        status = int(code_s) if code_s.isdigit() else 0
        return status, (eff_url or url), body
    except Exception:
        return 0, url, ""


def _http_fetch(
    url: str, timeout: int = 8, method: str = "GET", max_bytes: int = 450_000
) -> Tuple[int, str, str]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.8",
        },
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            final_url = resp.geturl()
            body = b"" if method == "HEAD" else resp.read(max_bytes)
            return status, final_url, body.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        code = int(e.code)
        if code == 429 and method == "GET":
            return _curl_fetch(url, timeout=timeout, max_bytes=max_bytes)
        return code, url, ""
    except Exception:
        if method == "GET":
            return _curl_fetch(url, timeout=timeout, max_bytes=max_bytes)
        return 0, url, ""


def _to_float(val: Any) -> Optional[float]:
    if val is None or val == "":
        return None
    try:
        return float(str(val).strip().replace(",", ""))
    except ValueError:
        return None


def parse_products_json(
    data: Dict[str, Any], base_url: str
) -> Tuple[int, int, int, int, int, int, int, List[CatalogIssue], List[str]]:
    """Parse Shopify /products.json payload and return counts + issues + sample handles."""
    products = data.get("products", [])
    if not isinstance(products, list):
        return 0, 0, 0, 0, 0, 0, 0, [], []

    products_count = len(products)
    variants_count = 0
    missing_sku = 0
    zero_price = 0
    inverted_compare = 0
    no_image = 0
    oos_products = 0
    issues: List[CatalogIssue] = []
    sample_handles: List[str] = []

    for prod in products:
        if not isinstance(prod, dict):
            continue
        handle = str(prod.get("handle") or "").strip()
        title = str(prod.get("title") or "").strip()
        if handle and len(sample_handles) < 4:
            sample_handles.append(handle)
        product_url = f"{base_url.rstrip('/')}/products/{handle}" if handle else base_url

        images = prod.get("images") or []
        if len(images) == 0:
            no_image += 1
            issues.append(
                CatalogIssue(
                    handle=handle,
                    product_title=title,
                    variant_id="",
                    variant_title="ALL",
                    current_sku="",
                    price="",
                    compare_at_price="",
                    available=True,
                    issue_code="MISSING_PRODUCT_IMAGE",
                    severity="MEDIUM",
                    detail="Product has 0 images (disapproved in Google Shopping / Merchant Center).",
                    product_url=product_url,
                )
            )

        variants = prod.get("variants") or []
        any_available = False
        for var in variants:
            if not isinstance(var, dict):
                continue
            variants_count += 1
            vid = str(var.get("id") or "")
            vtitle = str(var.get("title") or "Default Title")
            sku = str(var.get("sku") or "").strip()
            price_str = str(var.get("price") or "").strip()
            cmp_str = str(var.get("compare_at_price") or "").strip()
            avail = bool(var.get("available", True))
            if avail:
                any_available = True

            price = _to_float(price_str)
            cmp_price = _to_float(cmp_str)

            if price is None or price <= 0.0:
                zero_price += 1
                issues.append(
                    CatalogIssue(
                        handle=handle,
                        product_title=title,
                        variant_id=vid,
                        variant_title=vtitle,
                        current_sku=sku,
                        price=price_str,
                        compare_at_price=cmp_str,
                        available=avail,
                        issue_code="ZERO_OR_INVALID_PRICE",
                        severity="CRITICAL",
                        detail=f"Variant price is '{price_str}' (<= 0). Risk of unintended free orders or Merchant Center rejection.",
                        product_url=product_url,
                    )
                )

            if price is not None and cmp_price is not None and cmp_price > 0 and cmp_price <= price:
                inverted_compare += 1
                issues.append(
                    CatalogIssue(
                        handle=handle,
                        product_title=title,
                        variant_id=vid,
                        variant_title=vtitle,
                        current_sku=sku,
                        price=price_str,
                        compare_at_price=cmp_str,
                        available=avail,
                        issue_code="INVERTED_COMPARE_AT_PRICE",
                        severity="HIGH",
                        detail=(
                            f"compare_at_price ({cmp_str}) <= price ({price_str}). "
                            "Causes broken strikethrough pricing and Google Merchant Center price-mismatch warnings."
                        ),
                        product_url=product_url,
                    )
                )

            if not sku:
                missing_sku += 1
                issues.append(
                    CatalogIssue(
                        handle=handle,
                        product_title=title,
                        variant_id=vid,
                        variant_title=vtitle,
                        current_sku="",
                        price=price_str,
                        compare_at_price=cmp_str,
                        available=avail,
                        issue_code="MISSING_SKU",
                        severity="MEDIUM",
                        detail="Blank SKU impairs Google Merchant ID stability, 3PL/ERP fulfillment, and inventory analytics.",
                        product_url=product_url,
                    )
                )

        if variants and not any_available:
            oos_products += 1

    return (
        products_count,
        variants_count,
        missing_sku,
        zero_price,
        inverted_compare,
        no_image,
        oos_products,
        issues,
        sample_handles,
    )


def _walk_json_ld(node: Any, report: JsonLdReport, seen_missing: set[str]) -> None:
    if isinstance(node, list):
        for item in node:
            _walk_json_ld(item, report, seen_missing)
        return
    if not isinstance(node, dict):
        return

    node_type = node.get("@type", "")
    types: List[str] = node_type if isinstance(node_type, list) else [str(node_type)]
    types_lower = {t.lower() for t in types}

    if "product" in types_lower or "productgroup" in types_lower:
        report.product_schema_found = True
        offers = node.get("offers")
        if offers:
            _walk_json_ld(offers, report, seen_missing)
        else:
            seen_missing.add("Product.offers")
        if not node.get("image"):
            seen_missing.add("Product.image")

    if "offer" in types_lower or "aggregateoffer" in types_lower:
        report.offer_schema_found = True
        if node.get("price") in (None, "") and node.get("lowPrice") in (None, ""):
            seen_missing.add("Offer.price")
        if not node.get("priceCurrency"):
            seen_missing.add("Offer.priceCurrency")
        if not node.get("availability"):
            seen_missing.add("Offer.availability")

    if "@graph" in node:
        _walk_json_ld(node["@graph"], report, seen_missing)


def parse_json_ld_blocks(html_text: str, existing: Optional[JsonLdReport] = None) -> JsonLdReport:
    report = existing if existing is not None else JsonLdReport()
    seen_missing = set(report.missing_fields)
    blocks = SCRIPT_LD_RE.findall(html_text or "")
    report.pages_checked += 1
    for raw_block in blocks:
        report.blocks_found += 1
        cleaned = raw_block.strip()
        if not cleaned:
            continue
        try:
            parsed = json.loads(cleaned)
        except json.JSONDecodeError as exc:
            report.malformed_blocks += 1
            if len(report.errors) < 5:
                report.errors.append(f"JSON-LD syntax error: {exc.msg} (line {exc.lineno}, col {exc.colno})")
            continue
        _walk_json_ld(parsed, report, seen_missing)
    report.missing_fields = sorted(seen_missing)
    return report


def parse_nslookup_txt(raw_output: str) -> List[str]:
    """Extract TXT record strings from Windows/POSIX nslookup output."""
    if not raw_output:
        return []
    # Keep only answer section after the target domain name line to avoid DNS server header noise.
    records: List[str] = []
    # Windows nslookup prints quoted strings across 1+ lines: text = "..." or "..."
    for line in raw_output.splitlines():
        s = line.strip()
        if "text =" in s.lower() or s.startswith('"'):
            quoted = re.findall(r'"([^"]*)"', s)
            if quoted:
                joined = "".join(quoted).strip()
                if joined:
                    records.append(joined)
    # Fallback for split multi-quote lines using regex across full text= blocks
    if not records:
        for m in re.finditer(r'text\s*=\s*(.+?)(?=\r?\n\s*\r?\n|\Z)', raw_output, re.IGNORECASE | re.DOTALL):
            quoted = re.findall(r'"([^"]*)"', m.group(1))
            if quoted:
                records.append("".join(quoted).strip())
    # Deduplicate preserving order
    deduped: List[str] = []
    for rec in records:
        if rec not in deduped:
            deduped.append(rec)
    return deduped


def parse_nslookup_mx(raw_output: str) -> List[str]:
    """Extract MX mail exchanger hosts from Windows/POSIX nslookup output."""
    if not raw_output:
        return []
    hosts: List[str] = []
    for line in raw_output.splitlines():
        m = re.search(r"mail exchanger\s*=\s*([A-Za-z0-9.\-_]+)", line, re.IGNORECASE)
        if m:
            hosts.append(m.group(1).strip().rstrip(".").lower())
    return sorted(set(hosts))


def _run_nslookup(record_type: str, target: str, timeout: int = 8) -> Tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["nslookup", f"-type={record_type}", target],
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
        combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
        # Distinguish total resolver failure (timed out / no response from server) from NXDOMAIN
        failed = (
            "can't find" not in combined.lower()
            and "non-existent" not in combined.lower()
            and "no text" not in combined.lower()
            and "no internal type" not in combined.lower()
            and (
                "timed out" in combined.lower()
                or "no response from server" in combined.lower()
                or "dns request timed out" in combined.lower()
            )
        )
        return (not failed), combined.strip()
    except Exception as exc:
        return False, f"nslookup error: {exc}"


def _detect_email_providers(mx_records: List[str], spf_records: List[str]) -> List[str]:
    blob = " ".join(mx_records + spf_records).lower()
    providers: List[str] = []
    checks = [
        ("Google Workspace", ("google.com", "googlemail.com", "_spf.google.com")),
        ("Microsoft 365", ("outlook.com", "protection.outlook.com", "spf.protection.outlook.com")),
        ("Shopify Email", ("shops.shopify.com", "shopify.com")),
        ("Klaviyo", ("klaviyo.com",)),
        ("Mailchimp", ("mcsv.net", "mailchimp.com")),
        ("Zoho Mail", ("zoho.com", "zohomail.com")),
        ("SendGrid", ("sendgrid.net",)),
        ("Postmark", ("mtasv.net", "postmarkapp.com")),
        ("Proton Mail", ("protonmail.ch",)),
        ("Hostinger / Titan", ("titan.email", "hostinger.com")),
        ("Mimecast", ("mimecast.com",)),
    ]
    for label, markers in checks:
        if any(m in blob for m in markers):
            providers.append(label)
    return providers


def audit_dns_deliverability(domain: str, timeout: int = 8) -> DnsDeliverabilityReport:
    report = DnsDeliverabilityReport(domain=domain)
    ok_txt, raw_txt = _run_nslookup("TXT", domain, timeout=timeout)
    ok_dmarc, raw_dmarc = _run_nslookup("TXT", f"_dmarc.{domain}", timeout=timeout)
    ok_mx, raw_mx = _run_nslookup("MX", domain, timeout=timeout)

    report.raw_txt_output = raw_txt
    report.raw_dmarc_output = raw_dmarc
    report.raw_mx_output = raw_mx
    report.lookup_succeeded = ok_txt and ok_dmarc and ok_mx

    txt_recs = parse_nslookup_txt(raw_txt)
    dmarc_all = parse_nslookup_txt(raw_dmarc)
    report.mx_records = parse_nslookup_mx(raw_mx)
    report.spf_records = [r for r in txt_recs if r.lower().startswith("v=spf1")]
    report.dmarc_records = [r for r in dmarc_all if r.lower().startswith("v=dmarc1")]
    report.detected_providers = _detect_email_providers(report.mx_records, report.spf_records)

    # Analyze SPF
    if not ok_txt:
        report.issues.append("DNS_LOOKUP_TIMEOUT_TXT")
    elif len(report.spf_records) == 0:
        report.issues.append("MISSING_SPF")
        report.severity_points += 20
    elif len(report.spf_records) > 1:
        report.issues.append("MULTIPLE_SPF_PERMERROR")
        report.severity_points += 25
    else:
        spf = report.spf_records[0].lower()
        if "+all" in spf:
            report.issues.append("SPF_PLUS_ALL_UNSAFE")
            report.severity_points += 25
        elif "?all" in spf:
            report.issues.append("SPF_NEUTRAL_ALL_WEAK")
            report.severity_points += 10
        elif "~all" not in spf and "-all" not in spf:
            report.issues.append("SPF_MISSING_ALL_MECHANISM")
            report.severity_points += 10

    # Analyze DMARC
    if not ok_dmarc:
        report.issues.append("DNS_LOOKUP_TIMEOUT_DMARC")
    elif len(report.dmarc_records) == 0:
        report.issues.append("MISSING_DMARC")
        report.severity_points += 28
    elif len(report.dmarc_records) > 1:
        report.issues.append("MULTIPLE_DMARC_PERMERROR")
        report.severity_points += 25
    else:
        dm = report.dmarc_records[0].lower()
        if "p=none" in dm and "rua=" not in dm:
            report.issues.append("DMARC_NONE_NO_REPORTING")
            report.severity_points += 14
        elif "p=none" in dm:
            report.issues.append("DMARC_NONE_MONITOR_ONLY")
            report.severity_points += 6

    return report


def check_email_domain_mx(email_addr: str, timeout: int = 6) -> bool:
    """Return True if the recipient email domain has at least one MX record."""
    if "@" not in email_addr:
        return False
    domain = email_addr.split("@", 1)[1].strip().lower()
    if not domain or domain in BAD_EMAIL_DOMAINS:
        return False
    ok, raw = _run_nslookup("MX", domain, timeout=timeout)
    if not ok:
        return False
    return len(parse_nslookup_mx(raw)) > 0


def extract_public_emails(text: str, site_domain: str = "") -> List[str]:
    """Extract real, non-placeholder public business email addresses from HTML/text."""
    if not text:
        return []
    unescaped = html.unescape(text)
    found: List[str] = []
    for raw_email in EMAIL_RE.findall(unescaped):
        em = raw_email.strip().strip(".").lower()
        if "@" not in em:
            continue
        local, dom = em.split("@", 1)
        if any(dom == bad or dom.endswith("." + bad) for bad in BAD_EMAIL_DOMAINS):
            continue
        if dom.endswith((".png", ".jpg", ".jpeg", ".webp", ".svg", ".css", ".js", ".gif")):
            continue
        if local in BAD_EMAIL_LOCAL_PARTS or local.startswith("u003"):
            continue
        if re.match(r"^[0-9a-f]{20,}$", local):
            continue
        if em not in found:
            found.append(em)

    # Prefer domain-matched emails first, then support/hello/contact/info
    def _rank(e: str) -> Tuple[int, int, str]:
        local, dom = e.split("@", 1)
        same_dom = 0 if (site_domain and (dom == site_domain or dom.endswith("." + site_domain))) else 1
        good_prefix = 0 if local in {"hello", "contact", "support", "info", "sales", "team", "orders", "care"} else 1
        return (same_dom, good_prefix, e)

    return sorted(found, key=_rank)


def _compute_severity_and_summary(result: ScanResult) -> None:
    score = 0
    summary: List[str] = []

    if result.zero_price_count > 0:
        score += min(30, 15 + result.zero_price_count * 5)
        summary.append(f"{result.zero_price_count} variant(s) priced at $0.00 / invalid")
    if result.inverted_compare_at_count > 0:
        score += min(25, 12 + result.inverted_compare_at_count * 3)
        summary.append(f"{result.inverted_compare_at_count} variant(s) with inverted compare_at_price <= price")
    if result.missing_sku_count > 0:
        ratio = result.missing_sku_count / max(1, result.variants_scanned)
        score += min(18, 6 + int(ratio * 12))
        summary.append(f"{result.missing_sku_count}/{result.variants_scanned} variant(s) missing SKU identifiers")
    if result.no_image_product_count > 0:
        score += min(12, 4 + result.no_image_product_count * 2)
        summary.append(f"{result.no_image_product_count} product(s) missing images")
    if result.dead_sample_urls:
        score += min(20, 10 * len(result.dead_sample_urls))
        summary.append(f"{len(result.dead_sample_urls)} sampled product URL(s) returned HTTP 404/5xx")

    if result.json_ld.malformed_blocks > 0:
        score += 18
        summary.append(f"{result.json_ld.malformed_blocks} malformed JSON-LD syntax block(s)")
    if result.is_shopify_json and not result.json_ld.product_schema_found and result.json_ld.pages_checked > 1:
        score += 14
        summary.append("No Product JSON-LD schema detected on sampled product pages")
    elif result.json_ld.missing_fields:
        score += min(12, 4 * len(result.json_ld.missing_fields))
        summary.append(f"JSON-LD Product/Offer missing fields: {', '.join(result.json_ld.missing_fields)}")

    if result.dns:
        score += result.dns.severity_points
        dns_map = {
            "MISSING_DMARC": "Missing _dmarc TXT record (Google/Yahoo bulk-sender deliverability gap)",
            "MULTIPLE_DMARC_PERMERROR": "Multiple conflicting _dmarc TXT records (RFC permerror)",
            "DMARC_NONE_NO_REPORTING": "DMARC p=none with no rua= reporting address",
            "DMARC_NONE_MONITOR_ONLY": "DMARC stuck in monitor-only p=none mode",
            "MISSING_SPF": "Missing SPF TXT record (spoofing & spam-folder risk)",
            "MULTIPLE_SPF_PERMERROR": "Multiple SPF v=spf1 records (RFC 7208 permerror)",
            "SPF_PLUS_ALL_UNSAFE": "Dangerous SPF +all authorizes anyone to spoof domain",
            "SPF_NEUTRAL_ALL_WEAK": "Weak SPF ?all neutral policy",
            "SPF_MISSING_ALL_MECHANISM": "SPF record missing ~all / -all terminator",
        }
        for code in result.dns.issues:
            if code in dns_map:
                summary.append(dns_map[code])

    result.severity_score = min(100, score)
    result.issue_summary = summary

    # Analytical benchmark band (clearly labeled as benchmark, never fabricated telemetry)
    if result.severity_score >= 60:
        result.revenue_at_risk_band_usd = "$500-$2,500+/mo (benchmark: email spam + Google Merchant feed friction)"
    elif result.severity_score >= 35:
        result.revenue_at_risk_band_usd = "$250-$1,000+/mo (benchmark: catalog & deliverability leakage)"
    elif result.severity_score >= 15:
        result.revenue_at_risk_band_usd = "$100-$400/mo (benchmark: feed hygiene & sender trust gaps)"
    else:
        result.revenue_at_risk_band_usd = "Low risk (minor hygiene items only)"


def audit_domain(
    raw_domain: str,
    timeout: int = 8,
    verify_mx: bool = True,
    fetch_contact_pages: bool = True,
) -> ScanResult:
    domain = normalize_domain(raw_domain)
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    res = ScanResult(domain=domain, url_checked=f"https://{domain}", scanned_at_utc=now)
    if not domain or "." not in domain:
        res.error = "Invalid domain"
        return res

    # 1. Homepage check
    status, final_url, home_html = _http_fetch(f"https://{domain}/", timeout=timeout)
    if status == 0:
        status, final_url, home_html = _http_fetch(f"https://www.{domain}/", timeout=timeout)
    res.http_status = status
    res.url_checked = final_url
    if status != 200 or not home_html:
        res.error = f"Homepage unreachable or non-200 (HTTP {status})"
        return res
    res.is_live = True

    base_parsed = urllib.parse.urlparse(final_url)
    base_url = f"{base_parsed.scheme}://{base_parsed.netloc}"

    # Parse homepage JSON-LD + mailto + emails
    res.json_ld = parse_json_ld_blocks(home_html, res.json_ld)
    all_emails = extract_public_emails(home_html, site_domain=domain)
    for m in MAILTO_RE.findall(home_html):
        cleaned = html.unescape(m).strip().lower()
        if not re.match(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,18}$", cleaned):
            if cleaned not in res.broken_mailto_links:
                res.broken_mailto_links.append(cleaned)

    # 2. Shopify /products.json check
    p_status, _, p_body = _http_fetch(
        f"{base_url}/products.json?limit=250", timeout=timeout, max_bytes=5_000_000
    )
    sample_handles: List[str] = []
    if p_status == 200 and p_body.lstrip().startswith("{"):
        try:
            pdata = json.loads(p_body)
            if isinstance(pdata.get("products"), list):
                res.is_shopify_json = True
                (
                    res.products_scanned,
                    res.variants_scanned,
                    res.missing_sku_count,
                    res.zero_price_count,
                    res.inverted_compare_at_count,
                    res.no_image_product_count,
                    res.out_of_stock_product_count,
                    res.catalog_issues,
                    sample_handles,
                ) = parse_products_json(pdata, base_url)
        except json.JSONDecodeError:
            pass

    # 3. Sample up to 2 live product pages for JSON-LD + broken URL check
    for handle in sample_handles[:2]:
        purl = f"{base_url}/products/{handle}"
        ps, _, phtml = _http_fetch(purl, timeout=timeout, max_bytes=300_000)
        if ps >= 400:
            res.dead_sample_urls.append(f"{purl} (HTTP {ps})")
        elif ps == 200 and phtml:
            res.json_ld = parse_json_ld_blocks(phtml, res.json_ld)

    # 4. Extract public business emails from contact / policy pages if requested
    if fetch_contact_pages:
        for path in ("/pages/contact", "/pages/contact-us", "/policies/contact-information", "/policies/privacy-policy"):
            if len(all_emails) >= 3 and any(domain in e for e in all_emails):
                break
            cs, _, chtml = _http_fetch(f"{base_url}{path}", timeout=timeout, max_bytes=250_000)
            if cs == 200 and chtml:
                for em in extract_public_emails(chtml, site_domain=domain):
                    if em not in all_emails:
                        all_emails.append(em)

    # Re-sort prioritizing domain emails
    res.public_emails = sorted(
        all_emails,
        key=lambda e: (
            0 if (e.endswith("@" + domain) or e.endswith("." + domain)) else 1,
            0 if e.split("@")[0] in {"hello", "contact", "support", "info", "sales", "team", "orders", "care"} else 1,
            e,
        ),
    )[:6]

    # 5. Live DNS Deliverability audit (SPF / DMARC / MX)
    res.dns = audit_dns_deliverability(domain, timeout=timeout)

    # 6. Verify MX on candidate recipient emails so zero outreach bounces
    if verify_mx and res.public_emails:
        mx_cache: Dict[str, bool] = {}
        for em in res.public_emails[:4]:
            edom = em.split("@", 1)[1]
            if edom not in mx_cache:
                if edom == domain and res.dns and res.dns.mx_records:
                    mx_cache[edom] = True
                else:
                    mx_cache[edom] = check_email_domain_mx(em, timeout=6)
            res.verified_emails_mx[em] = mx_cache[edom]

    _compute_severity_and_summary(res)
    return res


def audit_batch(
    domains: List[str],
    max_workers: int = 6,
    timeout: int = 8,
    verify_mx: bool = True,
    progress_cb: Optional[Callable[[ScanResult], None]] = None,
) -> List[ScanResult]:
    unique_domains: List[str] = []
    for d in domains:
        nd = normalize_domain(d)
        if nd and nd not in unique_domains:
            unique_domains.append(nd)

    results: List[ScanResult] = []
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = {
            pool.submit(audit_domain, d, timeout, verify_mx, True): d
            for d in unique_domains
        }
        for fut in as_completed(futs):
            try:
                r = fut.result()
            except Exception as exc:
                r = ScanResult(
                    domain=futs[fut],
                    url_checked=f"https://{futs[fut]}",
                    scanned_at_utc=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    error=str(exc),
                )
            results.append(r)
            if progress_cb:
                progress_cb(r)

    results.sort(key=lambda x: (-x.severity_score, x.domain))
    return results
