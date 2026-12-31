"""OWASP CWE-1236 Safe CSV, Executive JSON & Strict-CSP HTML Report Builders."""

from __future__ import annotations

import base64
import collections
import csv
import hashlib
import html
import io
import json
from typing import Any

from .auditor import scrub_pii
from .vendors import CUTOFF_DATE, MILESTONES

# Empirically measured public benchmark (read-only snapshot 2026-12-30)
BENCHMARK_CONTEXT: dict[str, Any] = {
    "snapshotDate": "2026-12-30",
    "candidatesProbed": 545,
    "botWallSkipped": 317,
    "nonShopifyOrHeadless": 120,
    "networkOrHttpSkipped": 31,
    "confirmedSsrShopifyStores": 77,
    "storesWithLegacyAsyncLoad": 65,
    "asyncLoadExposurePct": 84.4,
    "wilson95Ci": "74.7%-90.9%",
    "totalAsyncLoadTags": 428,
    "avgTagsPerExposedStore": 6.58,
    "dualStackBlindspotPct": 100.0,
    "methodologyNote": (
        "Applies strictly to publicly readable SSR Shopify storefronts (317/545 bot-wall candidates "
        "were never bypassed and excluded). Not a claim about all Shopify stores globally."
    ),
}

_REPORT_CSS = """
body{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;padding:24px;background:#f7f8fa;color:#111827;line-height:1.45}
.wrap{max-width:1180px;margin:0 auto;background:#fff;border:1px solid #e5e7eb;border-radius:10px;padding:28px}
h1{margin:0 0 6px;font-size:24px;letter-spacing:-0.01em}
.sub{color:#4b5563;font-size:14px;margin:0 0 20px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:18px 0 24px}
.kpi{border:1px solid #e5e7eb;border-radius:8px;padding:12px 14px;background:#f9fafb}
.kpi .lbl{font-size:11px;text-transform:uppercase;color:#6b7280;letter-spacing:0.04em}
.kpi .val{font-size:22px;font-weight:700;margin-top:4px;color:#111827}
table{width:100%;border-collapse:collapse;font-size:13px;margin:12px 0 22px}
th,td{border-bottom:1px solid #e5e7eb;padding:8px 10px;text-align:left;vertical-align:top}
th{background:#f3f4f6;font-weight:600;color:#374151;font-size:12px}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}
.b-RED{background:#fee2e2;color:#991b1b}
.b-AMBER{background:#fef3c7;color:#92400e}
.b-GREEN{background:#dcfce7;color:#166534}
.b-OTHER{background:#e5e7eb;color:#374151}
.note{background:#eff6ff;border-left:4px solid #2563eb;padding:10px 14px;font-size:12.5px;color:#1e3a8a;margin:14px 0}
.foot{font-size:12px;color:#6b7280;margin-top:20px;border-top:1px solid #e5e7eb;padding-top:12px}
""".strip()


def safe_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula injection (OWASP CWE-1236)."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (list, tuple)):
        raw = ", ".join(str(x) for x in value)
    elif isinstance(value, dict):
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True)
    else:
        raw = str(value)
    s = scrub_pii(raw).replace("\r", " ").replace("\n", " ")
    if s and (s[0] in ("=", "+", "-", "@", "\t") or s.lstrip().startswith(("=", "+", "-", "@"))):
        return "'" + s
    return s


def build_agency_csv(records: list[dict[str, Any]]) -> str:
    """Generate flat 1-row-per-store agency lead matrix CSV (UTF-8 BOM, CWE-1236 safe)."""
    headers = [
        "domain",
        "agency_priority",
        "grade",
        "status",
        "risk_score",
        "is_shopify_store",
        "shopify_plus_indicator",
        "script_tag_count",
        "dual_stack_blindspot",
        "web_pixels_detected",
        "theme_app_blocks_detected",
        "checkout_risk_count",
        "critical_count",
        "high_count",
        "moderate_count",
        "tracking_pixel_count",
        "ui_widget_count",
        "detected_vendors",
        "checkout_signals",
        "robots_status",
        "http_status",
        "ttfb_ms",
        "render_blocking_head_js",
        "images_missing_alt",
        "buttons_without_name",
        "form_fields_missing_label",
        "deep_pdp_checked",
        "billed_event",
        "error_code",
        "days_until_cutoff",
        "audited_at",
    ]
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)
    for r in records:
        pm = r.get("performanceMetrics") or {}
        ag = r.get("accessibilityGaps") or {}
        row = [
            r.get("domain"),
            r.get("agencyPriority"),
            r.get("grade"),
            r.get("status"),
            r.get("riskScore"),
            r.get("isShopifyStore"),
            r.get("shopifyPlusIndicator"),
            r.get("scriptTagCount"),
            r.get("dualStackBlindspot"),
            r.get("webPixelsDetected"),
            r.get("themeAppBlocksDetected"),
            r.get("checkoutRiskCount"),
            r.get("criticalCount"),
            r.get("highCount"),
            r.get("moderateCount"),
            r.get("trackingPixelCount"),
            r.get("uiWidgetCount"),
            r.get("detectedVendors") or [],
            r.get("checkoutSignals") or [],
            r.get("robotsStatus"),
            r.get("httpStatus"),
            r.get("ttfbMs"),
            pm.get("renderBlockingHeadScripts", ""),
            ag.get("imagesMissingAlt", ""),
            ag.get("buttonsWithoutName", ""),
            ag.get("formFieldsMissingLabel", ""),
            r.get("deepPdpChecked"),
            r.get("billedEvent") or "",
            r.get("errorCode") or "",
            r.get("daysUntilCutoff"),
            r.get("auditedAt"),
        ]
        writer.writerow([safe_csv_cell(c) for c in row])
    return "\ufeff" + buf.getvalue()


def build_findings_csv(records: list[dict[str, Any]]) -> str:
    """Generate 1-row-per-finding remediation CSV (UTF-8 BOM, CWE-1236 safe)."""
    headers = [
        "domain",
        "agency_priority",
        "grade",
        "pillar",
        "risk",
        "source",
        "vendor_key",
        "vendor_label",
        "kind",
        "target",
        "recommended_fix",
        "days_until_cutoff",
    ]
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)
    for r in records:
        for f in r.get("findings") or []:
            row = [
                r.get("domain"),
                r.get("agencyPriority"),
                r.get("grade"),
                f.get("pillar"),
                f.get("risk"),
                f.get("source"),
                f.get("vendorKey"),
                f.get("vendor"),
                f.get("kind"),
                f.get("target"),
                f.get("replacement"),
                r.get("daysUntilCutoff"),
            ]
            writer.writerow([safe_csv_cell(c) for c in row])
    return "\ufeff" + buf.getvalue()


def build_summary_json(
    records: list[dict[str, Any]],
    *,
    billing: dict[str, Any],
    run_meta: dict[str, Any],
) -> dict[str, Any]:
    """Aggregate audit findings into an executive summary payload."""
    shopify_records = [r for r in records if r.get("isShopifyStore")]
    exposed = [r for r in shopify_records if (r.get("scriptTagCount") or 0) > 0]
    dual_stack = [r for r in shopify_records if r.get("dualStackBlindspot")]
    plus_ind = [r for r in shopify_records if r.get("shopifyPlusIndicator")]

    status_counts = collections.Counter(r.get("status", "UNKNOWN") for r in records)
    grade_counts = collections.Counter(r.get("grade", "N/A") for r in shopify_records)
    priority_counts = collections.Counter(r.get("agencyPriority", "NONE") for r in shopify_records)
    vendor_counter: collections.Counter[str] = collections.Counter()
    for r in shopify_records:
        for v in r.get("detectedVendors") or []:
            vendor_counter[v] += 1

    return {
        "schemaVersion": "1.0",
        "actorName": "shopify-scripttag-extinction-auditor",
        "cutoffDate": CUTOFF_DATE.isoformat(),
        "milestones": list(MILESTONES),
        "run": run_meta,
        "privacyGuarantee": {
            "piiStored": False,
            "robotsTxtRespected": bool(run_meta.get("respectRobotsTxt", True)),
            "botWallsBypassed": 0,
            "nonInvasiveReadOnly": True,
        },
        "counts": {
            "totalUniqueInputs": len(records),
            "confirmedShopifyStores": len(shopify_records),
            "storesWithLegacyAsyncLoad": len(exposed),
            "asyncLoadExposurePct": round((len(exposed) / len(shopify_records) * 100.0), 1)
            if shopify_records
            else 0.0,
            "dualStackBlindspotStores": len(dual_stack),
            "plusIndicatorStores": len(plus_ind),
            "totalAsyncLoadScriptTags": sum(int(r.get("scriptTagCount") or 0) for r in shopify_records),
            "totalFindings": sum(int(r.get("totalFindings") or 0) for r in shopify_records),
            "byStatus": dict(sorted(status_counts.items())),
            "byGrade": dict(sorted(grade_counts.items())),
            "byAgencyPriority": dict(sorted(priority_counts.items())),
        },
        "topVendors": [
            {"vendorKey": k, "stores": c} for k, c in vendor_counter.most_common(15)
        ],
        "billing": billing,
        "benchmarkContext": BENCHMARK_CONTEXT,
        "recommendedMigrationResources": {
            "openSourceScanner": "https://github.com/Liebreich-Software/shopify-scripttag-rescue",
            "hostedFreeCheck": "https://liebreichsoftware.com/tools/shopify-scripttag-rescue/",
            "pricingModelNote": (
                "Apify retired fixed monthly Rental pricing on 2026-09-30. "
                "This Actor uses Pay-Per-Event (PPE): store-audited ($0.09, ~322 stores/mo = $28.98) "
                "and optional store-deep-audit ($0.05). Blocked/robots-disallowed/non-Shopify targets are unbilled."
            ),
        },
    }


def _esc(val: Any) -> str:
    return html.escape(scrub_pii("" if val is None else str(val)), quote=True)


def build_html_report(summary: dict[str, Any], records: list[dict[str, Any]]) -> str:
    """Build strict-CSP executive HTML report (0 inline JS, 0 style= attributes)."""
    style_hash = base64.b64encode(hashlib.sha256(_REPORT_CSS.encode("utf-8")).digest()).decode("ascii")
    csp = f"default-src 'none'; style-src 'sha256-{style_hash}'; base-uri 'none'; form-action 'none'"
    cnt = summary["counts"]
    rows_html: list[str] = []
    for r in records:
        st = str(r.get("status") or "")
        bcls = f"b-{st}" if st in ("RED", "AMBER", "GREEN") else "b-OTHER"
        vendors = ", ".join(r.get("detectedVendors") or []) or "-"
        rows_html.append(
            "<tr>"
            f"<td>{_esc(r.get('domain'))}</td>"
            f"<td>{_esc(r.get('agencyPriority'))}</td>"
            f"<td><span class=\"badge {bcls}\">{_esc(st)} ({_esc(r.get('grade'))})</span></td>"
            f"<td>{_esc(r.get('riskScore'))}</td>"
            f"<td>{_esc(r.get('scriptTagCount'))}</td>"
            f"<td>{'YES' if r.get('dualStackBlindspot') else 'no'}</td>"
            f"<td>{_esc(r.get('checkoutRiskCount'))}</td>"
            f"<td>{_esc(r.get('robotsStatus'))}</td>"
            f"<td>{_esc(vendors[:120])}</td>"
            f"<td>{_esc(r.get('errorCode') or '-')}</td>"
            "</tr>"
        )
    if not rows_html:
        rows_html.append("<tr><td colspan=\"10\">No targets audited in this run.</td></tr>")

    vendor_rows = "".join(
        f"<tr><td>{_esc(v['vendorKey'])}</td><td>{_esc(v['stores'])}</td></tr>"
        for v in summary.get("topVendors") or []
    ) or "<tr><td colspan=\"2\">No legacy vendors detected.</td></tr>"

    milestone_rows = "".join(
        f"<tr><td>{_esc(m['date'])}</td><td>{_esc(m['scope'])}</td><td>{_esc(m['event'])}</td></tr>"
        for m in summary.get("milestones") or []
    )

    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\">\n"
        "<title>Shopify ScriptTag Extinction &amp; Checkout Risk Audit Report</title>\n"
        f"<style>{_REPORT_CSS}</style>\n"
        "</head>\n<body>\n<main class=\"wrap\">\n"
        "<h1>Shopify ScriptTag Extinction &amp; Checkout Risk Audit</h1>\n"
        f"<p class=\"sub\">Read-only, robots.txt-respecting, zero-PII storefront report · Cutoff: {_esc(summary['cutoffDate'])} · Audited: {_esc(summary['run'].get('finishedAtUtc'))}</p>\n"
        "<div class=\"kpis\">"
        f"<div class=\"kpi\"><div class=\"lbl\">Unique Inputs</div><div class=\"val\">{_esc(cnt['totalUniqueInputs'])}</div></div>"
        f"<div class=\"kpi\"><div class=\"lbl\">Confirmed Shopify</div><div class=\"val\">{_esc(cnt['confirmedShopifyStores'])}</div></div>"
        f"<div class=\"kpi\"><div class=\"lbl\">Legacy asyncLoad</div><div class=\"val\">{_esc(cnt['storesWithLegacyAsyncLoad'])} ({_esc(cnt['asyncLoadExposurePct'])}%)</div></div>"
        f"<div class=\"kpi\"><div class=\"lbl\">Dual-Stack Blindspot</div><div class=\"val\">{_esc(cnt['dualStackBlindspotStores'])}</div></div>"
        f"<div class=\"kpi\"><div class=\"lbl\">Plus Indicators</div><div class=\"val\">{_esc(cnt['plusIndicatorStores'])}</div></div>"
        f"<div class=\"kpi\"><div class=\"lbl\">Total Findings</div><div class=\"val\">{_esc(cnt['totalFindings'])}</div></div>"
        "</div>\n"
        "<div class=\"note\"><strong>Scope &amp; Honesty:</strong> Initial SSR HTML inspection only (no JS execution, no Admin API, no CAPTCHA/bot-wall bypass). "
        "Plus signals, performance indicators, and static WCAG 2.2 checks are non-invasive heuristics — verify runtime behavior in browser / Shopify Admin before migration sign-off.</div>\n"
        "<h2>Store Audit Matrix</h2>\n"
        "<table><thead><tr><th>Domain</th><th>Priority</th><th>Status</th><th>Score</th><th>asyncLoad Tags</th><th>Dual-Stack</th><th>Checkout Risks</th><th>robots.txt</th><th>Legacy Vendors</th><th>Error</th></tr></thead>"
        f"<tbody>{''.join(rows_html)}</tbody></table>\n"
        "<h2>Top Detected Legacy Vendors</h2>\n"
        f"<table><thead><tr><th>Vendor Key</th><th>Stores</th></tr></thead><tbody>{vendor_rows}</tbody></table>\n"
        "<h2>Official Shopify Deprecation Timeline</h2>\n"
        f"<table><thead><tr><th>Date</th><th>Scope</th><th>Change</th></tr></thead><tbody>{milestone_rows}</tbody></table>\n"
        "<p class=\"foot\">Generated by <strong>Shopify ScriptTag Extinction &amp; Checkout Risk Auditor</strong> (Liebreich Software). Zero PII collected. "
        "Benchmark reference (2026-12-30, N=77 readable SSR Shopify stores from 545 candidates; 317 bot-wall skipped): 84.4% exposed (95% Wilson CI 74.7%-90.9%).</p>\n"
        "</main>\n</body>\n</html>\n"
    )
