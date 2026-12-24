"""Standard Model Context Protocol (MCP) JSON-RPC 2.0 stdio server for MerchantGuard."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

from .remediator import build_proof_sample, generate_remediation_pack
from .scanner import audit_domain

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "merchant-guard", "version": "1.0.0"}

TOOLS = [
    {
        "name": "audit_ecommerce_domain",
        "description": (
            "Audit a live Shopify/D2C e-commerce domain for catalog/feed defects "
            "(missing SKUs, $0 prices, inverted compare_at_price, missing images), "
            "JSON-LD Product/Offer schema errors, and DNS email deliverability (SPF/DMARC/MX)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Storefront domain, e.g. example-store.com"},
                "verify_mx": {"type": "boolean", "default": True},
            },
            "required": ["domain"],
        },
    },
    {
        "name": "generate_remediation_pack",
        "description": (
            "Run a live MerchantGuard audit and generate a downloadable ZIP pack containing "
            "the Executive Audit MD, Google Merchant & Catalog CSV Fix, copy-paste SPF/DMARC DNS patch, "
            "and 3-bullet proof sample."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string", "description": "Storefront domain"},
                "output_dir": {"type": "string", "description": "Directory path to write the pack ZIP"},
            },
            "required": ["domain", "output_dir"],
        },
    },
]


def handle_rpc_request(req: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Process one MCP JSON-RPC 2.0 message; return response dict or None for notifications."""
    req_id = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}

    # Notifications have no id
    if req_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            if name == "audit_ecommerce_domain":
                domain = str(args.get("domain", "")).strip()
                if not domain:
                    raise ValueError("Missing required argument: domain")
                res = audit_domain(domain, verify_mx=bool(args.get("verify_mx", True)))
                payload = {
                    "domain": res.domain,
                    "is_live": res.is_live,
                    "http_status": res.http_status,
                    "severity_score": res.severity_score,
                    "products_scanned": res.products_scanned,
                    "variants_scanned": res.variants_scanned,
                    "missing_sku_count": res.missing_sku_count,
                    "zero_price_count": res.zero_price_count,
                    "inverted_compare_at_count": res.inverted_compare_at_count,
                    "no_image_product_count": res.no_image_product_count,
                    "dns_issues": res.dns.issues if res.dns else [],
                    "proof_bullets": build_proof_sample(res),
                    "public_emails": res.public_emails,
                    "verified_emails_mx": res.verified_emails_mx,
                    "error": res.error,
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                        "isError": False,
                    },
                }

            if name == "generate_remediation_pack":
                domain = str(args.get("domain", "")).strip()
                out_dir = str(args.get("output_dir", "")).strip()
                if not domain or not out_dir:
                    raise ValueError("Missing required arguments: domain, output_dir")
                res = audit_domain(domain, verify_mx=True)
                paths = generate_remediation_pack(res, Path(out_dir))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(
                                    {"domain": res.domain, "severity_score": res.severity_score, "files": paths},
                                    indent=2,
                                ),
                            }
                        ],
                        "isError": False,
                    },
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {name}"},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> None:
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()
            continue

        resp = handle_rpc_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    serve_stdio()
