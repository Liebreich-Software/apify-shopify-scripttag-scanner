"""Deterministic 4-Pillar Shopify Storefront Auditor (Pure Python Stdlib, Zero PII).

Pillars:
  1. Legacy ScriptTag Extinction (March 1, 2027 cutoff & dual-stack blindspot)
  2. Checkout & Post-Purchase Extensibility Risks (Plus vs. Non-Plus timelines)
  3. Storefront Performance Signals (static initial HTML/HTTP metrics; zero fake CWV)
  4. Accessibility Gaps (static initial-HTML WCAG 2.2 AA / EAA / BFSG indicators)

Zero PII guarantee:
  - Never collects customer names, emails, phone numbers, addresses, cookies, or tokens.
  - Active PII/secret scrubber redacts email/phone/token patterns in URLs & snippets.
  - Public ad pixel routing IDs (G-*, GTM-*, AW-*, Meta ID) are optional (`include_public_pixel_ids`).
"""

from __future__ import annotations

import datetime as dt
import html.parser
import re
import urllib.parse
from typing import Any

from .vendors import CUTOFF_DATE, VENDOR_CATALOG, classify_target

_ASYNCLOAD_URLS_RE = re.compile(r"var\s+urls\s*=\s*\[(.*?)\]\s*;", re.DOTALL | re.IGNORECASE)
_QUOTED_URL_RE = re.compile(
    r'"((?:https?:)?(?:\\/|\\u002[fF]|/){2}[^"]+)"|\'((?:https?:)?(?:\\/|\\u002[fF]|/){2}[^\']+)\'',
    re.IGNORECASE,
)
_SHOPIFY_SHOP_RE = re.compile(
    r"""(?:Shopify\.shop|\b["']?shop["']?)\s*[:=]\s*['"]([a-zA-Z0-9.-]+\.myshopify\.com)['"]""",
    re.IGNORECASE,
)
_SHOPIFY_THEME_ROLE_RE = re.compile(r"""role\s*["']?\s*[:=]\s*["']([a-zA-Z_-]+)["']""", re.IGNORECASE)
_DOCUMENT_WRITE_RE = re.compile(r"\bdocument\.write\s*\(", re.IGNORECASE)

# Checkout / legacy extensibility indicators inside HTML/JS
_CHECKOUT_PATTERNS: tuple[tuple[str, str, str, str], ...] = (
    (
        "legacy_checkout_liquid",
        "Legacy checkout.liquid Reference",
        "CRITICAL",
        "Replace checkout.liquid customizations with Checkout UI Extensions (api_version 2026-10) & Branding API.",
    ),
    (
        "shopify_checkout_global",
        "Shopify.Checkout / OrderStatus Script Reference",
        "CRITICAL",
        "Replace Shopify.Checkout.OrderStatus scripts with Customer Events Web Pixel + Thank-You UI Extension.",
    ),
    (
        "additional_scripts_ref",
        "Legacy Order Status Liquid Variable (first_time_accessed / checkout.*)",
        "HIGH",
        "Migrate Additional Scripts logic (sunset 2025-08-28 Plus / 2026-08-26 non-Plus) to Web Pixels.",
    ),
)
_CHECKOUT_REGEXES: dict[str, re.Pattern[str]] = {
    "legacy_checkout_liquid": re.compile(r"layout/checkout\.liquid|checkout\.liquid", re.IGNORECASE),
    "shopify_checkout_global": re.compile(r"Shopify\.Checkout(?:\.OrderStatus|\.[a-zA-Z_]+)", re.IGNORECASE),
    "additional_scripts_ref": re.compile(
        r"\bfirst_time_accessed\b|\bcheckout\.order_id\b|\bcheckout\.total_price\b",
        re.IGNORECASE,
    ),
}

# Public ad pixel routing IDs (non-personal account/container identifiers)
_PIXEL_ID_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("meta_pixel", re.compile(r"""fbq\(\s*['"]init['"]\s*,\s*['"](\d{8,20})['"]""", re.IGNORECASE)),
    ("ga4", re.compile(r"""(?:['"?&=:])(G-[A-Z0-9]{6,14})(?=['"&/\s<>)\\]|$)""")),
    ("gads", re.compile(r"""(?:['"?&=:])(AW-\d{6,14})(?=['"&/\s<>)\\]|$)""")),
    ("gtm", re.compile(r"""(?:['"?&=:])(GTM-[A-Z0-9]{4,12})(?=['"&/\s<>)\\]|$)""")),
    ("tiktok_pixel", re.compile(r"""ttq\.load\(\s*['"]([A-Z0-9]{10,30})['"]""", re.IGNORECASE)),
    ("klaviyo", re.compile(r"""company_id=([A-Za-z0-9]{5,12})""", re.IGNORECASE)),
)

# PII & secret scrubbers (strict zero-PII enforcement)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_SECRET_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{12,}|shpat_[A-Fa-f0-9]{16,}|shpss_[A-Fa-f0-9]{16,}|"
    r"shppa_[A-Fa-f0-9]{16,}|shpca_[A-Fa-f0-9]{16,}|ghp_[A-Za-z0-9]{20,}|"
    r"AKIA[0-9A-Z]{16}|whsec_[A-Za-z0-9]{12,}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"Bearer\s+[A-Za-z0-9._-]{16,})\b"
)
_PHONE_RUN_RE = re.compile(r"(?<!\d)(?:\+?\d[\d\s().-]{7,16}\d)(?!\d)")
_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "email", "e", "mail", "phone", "tel", "mobile", "token", "access_token",
        "api_key", "apikey", "key", "secret", "auth", "sig", "signature",
        "session", "session_id", "sid", "customer", "customer_id", "cust_id",
        "order", "order_id", "user", "user_id", "uid", "name", "first_name",
        "last_name", "address", "zip", "postal", "password", "pwd", "code",
    }
)
_NON_LABEL_INPUT_TYPES = frozenset({"hidden", "submit", "button", "reset", "image"})
_PRODUCT_HREF_RE = re.compile(r"^/(?:[a-z]{2}(?:-[a-z]{2})?/)?products/[a-zA-Z0-9][a-zA-Z0-9._-]{1,120}/?$", re.IGNORECASE)


def scrub_pii(text: str) -> str:
    """Redact emails, secrets/tokens, and obvious phone-number patterns."""
    if not text:
        return ""
    out = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    out = _SECRET_TOKEN_RE.sub("[REDACTED_SECRET]", out)
    # Only redact phone patterns that contain separators or leading '+' so numeric IDs like pixel IDs stay intact
    def _mask_phone(m: re.Match[str]) -> str:
        raw = m.group(0)
        if raw.isdigit():
            return raw
        digits = sum(1 for ch in raw if ch.isdigit())
        return "[REDACTED_PHONE]" if digits >= 10 else raw

    return _PHONE_RUN_RE.sub(_mask_phone, out)


def sanitize_url_for_output(url: str) -> str:
    """Keep scheme/host/path and non-sensitive query keys; redact PII/secret params."""
    if not url:
        return ""
    cleaned = scrub_pii(url.strip())
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError:
        return cleaned[:240]
    if parsed.query:
        pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        safe_pairs: list[tuple[str, str]] = []
        for k, v in pairs:
            kl = k.lower()
            if kl in _SENSITIVE_QUERY_KEYS or any(s in kl for s in ("email", "token", "secret", "pass", "phone")):
                safe_pairs.append((k, "[REDACTED]"))
            else:
                safe_pairs.append((k, scrub_pii(v)[:80]))
        query = urllib.parse.urlencode(safe_pairs, safe="[]")
    else:
        query = ""
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, ""))[:300]


def _unescape_js_url(val: str) -> str:
    url = val.replace(r"\u002F", "/").replace(r"\u002f", "/").replace(r"\/", "/").strip()
    if url.startswith("//"):
        return f"https:{url}"
    return url


class _StorefrontDOMParser(html.parser.HTMLParser):
    """Lightweight stdlib HTML parser capturing ScriptTag, perf, and static WCAG 2.2 signals."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.html_lang: str | None = None
        self.in_head = False
        self.in_title = False
        self.title_parts: list[str] = []
        self.meta_viewport = ""
        self.meta_generator = ""
        self.has_main = False
        self.has_skip_link = False
        self.positive_tabindex = 0
        self.stylesheets = 0
        self.preload_count = 0
        self.preconnect_count = 0
        self.product_links: list[str] = []

        # Scripts
        self._in_script = False
        self._current_script_attrs: dict[str, str] = {}
        self._current_script_buf: list[str] = []
        self.external_scripts: list[dict[str, Any]] = []
        self.inline_scripts: list[str] = []

        # Images & iframes
        self.images: list[dict[str, Any]] = []
        self.iframes_total = 0
        self.iframes_missing_title = 0

        # Headings
        self.headings: list[int] = []

        # Labels / forms
        self.label_for_ids: set[str] = set()
        self._label_depth = 0
        self.form_controls: list[dict[str, Any]] = []

        # Interactive elements (accessible name)
        self._interactive_stack: list[dict[str, Any]] = []
        self.buttons_without_name = 0
        self.links_without_name = 0
        self._links_seen = 0

        # Shopify modern theme markers
        self.has_shopify_app_block = False
        self.has_shopify_app_embed = False
        self.has_shopify_section = False
        self.has_shop_pay_element = False
        self.has_shopify_payment_button = False

    def _attr_map(self, attrs: list[tuple[str, str | None]]) -> dict[str, str]:
        out: dict[str, str] = {}
        for k, v in attrs:
            if k:
                out[k.lower()] = "" if v is None else v
        return out

    def _record_shopify_markers(self, tag: str, am: dict[str, str]) -> None:
        cls = am.get("class", "").lower()
        el_id = am.get("id", "").lower()
        if "shopify-app-block" in cls or el_id.startswith("shopify-block-"):
            self.has_shopify_app_block = True
        if "shopify-app-embed" in cls or "data-app-embed" in am:
            self.has_shopify_app_embed = True
        if "shopify-section" in cls or el_id.startswith("shopify-section-"):
            self.has_shopify_section = True
        if tag in ("shop-pay-wallet-button", "shopify-accelerated-checkout") or "shop-pay" in cls or "shop_pay" in el_id:
            self.has_shop_pay_element = True
        if "shopify-payment-button" in cls:
            self.has_shopify_payment_button = True

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        am = self._attr_map(attrs)
        self._record_shopify_markers(t, am)

        tabindex = am.get("tabindex", "").strip()
        if tabindex.lstrip("-").isdigit() and int(tabindex) > 0:
            self.positive_tabindex += 1

        if t == "html" and self.html_lang is None:
            self.html_lang = am.get("lang", "").strip()
        elif t == "head":
            self.in_head = True
        elif t == "body":
            self.in_head = False
        elif t == "title" and not self._in_script:
            self.in_title = True
        elif t == "main" or am.get("role", "").lower() == "main":
            self.has_main = True
        elif t == "meta":
            mname = am.get("name", "").lower()
            if mname == "viewport":
                self.meta_viewport = am.get("content", "")
            elif mname == "generator":
                self.meta_generator = am.get("content", "")
        elif t == "link":
            rel = am.get("rel", "").lower()
            if "stylesheet" in rel:
                self.stylesheets += 1
            if "preload" in rel:
                self.preload_count += 1
            if "preconnect" in rel:
                self.preconnect_count += 1
        elif t == "script":
            self._in_script = True
            self._current_script_attrs = am
            self._current_script_buf = []
        elif t == "img":
            alt_present = "alt" in am
            alt_val = am.get("alt", "")
            has_w = bool(am.get("width", "").strip())
            has_h = bool(am.get("height", "").strip())
            self.images.append(
                {
                    "alt_present": alt_present,
                    "alt_nonempty": bool(alt_val.strip()),
                    "has_dims": has_w and has_h,
                    "loading": am.get("loading", "").lower().strip(),
                    "fetchpriority": am.get("fetchpriority", "").lower().strip(),
                }
            )
            if self._interactive_stack and alt_present and alt_val.strip():
                self._interactive_stack[-1]["has_name"] = True
        elif t == "svg":
            if self._interactive_stack and (
                am.get("aria-label", "").strip()
                or am.get("aria-labelledby", "").strip()
                or am.get("title", "").strip()
            ):
                self._interactive_stack[-1]["has_name"] = True
        elif t == "iframe":
            self.iframes_total += 1
            if not (am.get("title", "").strip() or am.get("aria-label", "").strip()):
                self.iframes_missing_title += 1
        elif t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self.headings.append(int(t[1]))
        elif t == "label":
            self._label_depth += 1
            if am.get("for"):
                self.label_for_ids.add(am["for"].strip())
        elif t in ("input", "select", "textarea"):
            itype = am.get("type", "text").lower().strip() if t == "input" else t
            if itype not in _NON_LABEL_INPUT_TYPES:
                self.form_controls.append(
                    {
                        "id": am.get("id", "").strip(),
                        "in_label": self._label_depth > 0,
                        "aria_label": bool(am.get("aria-label", "").strip() or am.get("aria-labelledby", "").strip()),
                        "title": bool(am.get("title", "").strip()),
                    }
                )
        elif t == "button":
            has_name = bool(
                am.get("aria-label", "").strip()
                or am.get("aria-labelledby", "").strip()
                or am.get("title", "").strip()
            )
            self._interactive_stack.append({"tag": "button", "has_name": has_name, "href": ""})
        elif t == "a":
            href = am.get("href", "").strip()
            if href:
                self._links_seen += 1
                if self._links_seen <= 15 and href.startswith("#") and len(href) > 1:
                    cls = am.get("class", "").lower()
                    if "skip" in cls or "content" in href.lower() or "main" in href.lower():
                        self.has_skip_link = True
                if len(self.product_links) < 3:
                    p = urllib.parse.urlsplit(href)
                    if not p.scheme and not p.netloc and _PRODUCT_HREF_RE.match(p.path):
                        if p.path not in self.product_links:
                            self.product_links.append(p.path)
                has_name = bool(
                    am.get("aria-label", "").strip()
                    or am.get("aria-labelledby", "").strip()
                    or am.get("title", "").strip()
                )
                self._interactive_stack.append({"tag": "a", "has_name": has_name, "href": href})

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() in ("script", "button", "a", "label", "title"):
            self.handle_endtag(tag)

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._current_script_buf.append(data)
            return
        if self.in_title:
            self.title_parts.append(data)
        if self._interactive_stack and data.strip():
            self._interactive_stack[-1]["has_name"] = True
            if self._interactive_stack[-1]["tag"] == "a" and "skip" in data.lower():
                href = self._interactive_stack[-1]["href"]
                if href.startswith("#") and len(href) > 1:
                    self.has_skip_link = True

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "head":
            self.in_head = False
        elif t == "title":
            self.in_title = False
        elif t == "script" and self._in_script:
            am = self._current_script_attrs
            src = am.get("src", "").strip()
            stype = am.get("type", "").lower().strip()
            is_module = stype == "module"
            is_json = "json" in stype
            if src:
                blocking = (
                    self.in_head
                    and ("async" not in am)
                    and ("defer" not in am)
                    and (not is_module)
                    and (not is_json)
                )
                self.external_scripts.append(
                    {
                        "src": src,
                        "in_head": self.in_head,
                        "async": "async" in am,
                        "defer": "defer" in am,
                        "blocking": blocking,
                    }
                )
            elif not is_json:
                self.inline_scripts.append("".join(self._current_script_buf))
            self._in_script = False
            self._current_script_attrs = {}
            self._current_script_buf = []
        elif t == "label" and self._label_depth > 0:
            self._label_depth -= 1
        elif t in ("button", "a") and self._interactive_stack:
            for idx in range(len(self._interactive_stack) - 1, -1, -1):
                if self._interactive_stack[idx]["tag"] == t:
                    el = self._interactive_stack.pop(idx)
                    if not el["has_name"]:
                        if t == "button":
                            self.buttons_without_name += 1
                        else:
                            self.links_without_name += 1
                    break

    def finalize_unclosed(self) -> None:
        if self._in_script and self._current_script_buf:
            self.inline_scripts.append("".join(self._current_script_buf))
            self._in_script = False


def _count_heading_skips(levels: list[int]) -> int:
    skips = 0
    for prev, curr in zip(levels, levels[1:]):
        if curr > prev + 1:
            skips += 1
    return skips


def _is_zoom_disabled(viewport: str) -> bool:
    low = (viewport or "").lower().replace(" ", "")
    if not low:
        return False
    if "user-scalable=no" in low or "user-scalable=0" in low:
        return True
    m = re.search(r"maximum-scale=([0-9.]+)", low)
    if m:
        try:
            return float(m.group(1)) < 2.0
        except ValueError:
            return False
    return False


def extract_sample_product_url(html_text: str, base_url: str) -> str | None:
    """Return the first same-origin public /products/... URL linked from the homepage."""
    parser = _StorefrontDOMParser()
    parser.feed(html_text)
    if not parser.product_links:
        return None
    parsed_base = urllib.parse.urlsplit(base_url)
    candidate = urllib.parse.urljoin(f"https://{parsed_base.netloc}/", parser.product_links[0])
    parsed_cand = urllib.parse.urlsplit(candidate)
    if parsed_cand.netloc.lower() != parsed_base.netloc.lower():
        return None
    return urllib.parse.urlunsplit(("https", parsed_cand.netloc, parsed_cand.path, "", ""))


def analyze_storefront_html(
    html_text: str,
    final_url: str,
    *,
    headers: dict[str, str] | None = None,
    status_code: int | None = 200,
    ttfb_ms: int | None = None,
    wire_bytes: int | None = None,
    robots_status: str = "NOT_CHECKED",
    include_public_pixel_ids: bool = True,
    today: dt.date | None = None,
) -> dict[str, Any]:
    """Run full 4-pillar static audit on initial storefront HTML."""
    ref_today = today or dt.date.today()
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    low = html_text.lower()
    domain = (urllib.parse.urlsplit(final_url).hostname or "").lower()

    parser = _StorefrontDOMParser()
    parser.feed(html_text)
    parser.finalize_unclosed()

    shop_match = _SHOPIFY_SHOP_RE.search(html_text)
    myshopify = shop_match.group(1).lower() if shop_match else None
    theme_role_match = _SHOPIFY_THEME_ROLE_RE.search(html_text)
    _ = theme_role_match

    # Shopify SSR platform confirmation (>= 2 signals or explicit myshopify handle)
    shopify_signals = sum(
        1
        for flag in (
            "cdn.shopify.com" in low,
            "shopify.theme" in low or "window.shopify" in low,
            parser.has_shopify_section or "shopify-section" in low,
            "asyncload" in low,
            "web-pixels-manager" in low or "webpixelsmanager" in low or "trekkie" in low,
            "shopify" in parser.meta_generator.lower(),
            bool(myshopify),
        )
        if flag
    )
    is_shopify = shopify_signals >= 2 or bool(myshopify)

    # Modernization signals
    web_pixels_detected = (
        "web-pixels-manager" in low
        or "webpixelsmanager" in low
        or "webpixelsmanagerapi" in low
        or "shopify.analytics" in low
        or "trekkie" in low
    )
    theme_app_blocks_detected = parser.has_shopify_app_block or parser.has_shopify_app_embed

    # If not confirmed as a classic SSR Shopify storefront, do not pollute Shopify remediation tables
    if not is_shopify:
        return {
            "domain": domain,
            "finalUrl": sanitize_url_for_output(final_url),
            "myshopifyDomain": None,
            "status": "NON_SHOPIFY",
            "grade": "N/A",
            "agencyPriority": "NONE",
            "isShopifyStore": False,
            "shopifyPlusIndicator": False,
            "robotsStatus": robots_status,
            "httpStatus": status_code,
            "ttfbMs": ttfb_ms,
            "riskScore": 0,
            "scriptTagCount": 0,
            "totalFindings": 0,
            "criticalCount": 0,
            "highCount": 0,
            "moderateCount": 0,
            "trackingPixelCount": 0,
            "uiWidgetCount": 0,
            "checkoutRiskCount": 0,
            "webPixelsDetected": web_pixels_detected,
            "themeAppBlocksDetected": theme_app_blocks_detected,
            "dualStackBlindspot": False,
            "detectedVendors": [],
            "detectedPixelIds": {},
            "checkoutSignals": [],
            "performanceMetrics": {
                "ttfbMs": ttfb_ms,
                "htmlBytes": len(html_text.encode("utf-8", errors="ignore")),
                "wireBytes": wire_bytes if wire_bytes is not None else len(html_text.encode("utf-8", errors="ignore")),
                "contentEncoding": headers.get("content-encoding", "identity") or "identity",
            },
            "accessibilityGaps": {},
            "deepPdpChecked": False,
            "billedEvent": None,
            "errorCode": None,
            "errorMessage": None,
            "cutoffDate": CUTOFF_DATE.isoformat(),
            "daysUntilCutoff": max(0, (CUTOFF_DATE - ref_today).days),
            "auditedAt": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "findings": [],
            "notes": [
                "Not confirmed as a classic SSR Shopify Liquid storefront (<2 SSR signals; may be non-Shopify or headless Hydrogen/Oxygen). Unbilled.",
            ],
        }

    findings: list[dict[str, Any]] = []
    seen_targets: set[str] = set()
    asyncload_count = 0
    asyncload_vendors: set[str] = set()
    inline_vendors: set[str] = set()
    checkout_signals: set[str] = set()
    plus_indicators: set[str] = set()

    if parser.has_shop_pay_element or "shop-pay" in low:
        checkout_signals.add("shop_pay_accelerated_checkout")
    if parser.has_shopify_payment_button:
        checkout_signals.add("dynamic_checkout_button")

    # --- Pillar 1: Legacy ScriptTag Extinction (asyncLoad var urls = [...]) ---
    for block in _ASYNCLOAD_URLS_RE.finditer(html_text):
        for qm in _QUOTED_URL_RE.finditer(block.group(1)):
            raw_u = _unescape_js_url(qm.group(1) or qm.group(2))
            if not raw_u or raw_u in seen_targets:
                continue
            seen_targets.add(raw_u)
            asyncload_count += 1
            v = classify_target(raw_u)
            asyncload_vendors.add(v["key"])
            if v.get("plus_indicator"):
                plus_indicators.add(v["key"])
            if v.get("checkout_impact"):
                checkout_signals.add(f"legacy_asyncload:{v['key']}")
            findings.append(
                {
                    "pillar": "scripttag_extinction",
                    "source": "asyncload_scripttag",
                    "vendorKey": v["key"],
                    "vendor": v["label"],
                    "kind": v["kind"],
                    "risk": v["risk"],
                    "target": sanitize_url_for_output(raw_u),
                    "replacement": v["replacement"],
                }
            )

    # External <script src> tags matching catalog
    third_party_script_domains: set[str] = set()
    for sc in parser.external_scripts:
        src = _unescape_js_url(sc["src"])
        if not src:
            continue
        sp = urllib.parse.urlsplit(src)
        shost = (sp.hostname or "").lower()
        if shost and shost != domain and "cdn.shopify.com" not in shost:
            third_party_script_domains.add(shost)
        if src in seen_targets or "cdn.shopify.com" in shost or shost == domain:
            continue
        v = classify_target(src)
        if v["key"] in ("unknown_scripttag", "shopify_proxied_scripttag"):
            continue
        seen_targets.add(src)
        inline_vendors.add(v["key"])
        if v.get("plus_indicator"):
            plus_indicators.add(v["key"])
        if v.get("checkout_impact"):
            checkout_signals.add(f"script_src:{v['key']}")
        findings.append(
            {
                "pillar": "scripttag_extinction",
                "source": "script_src",
                "vendorKey": v["key"],
                "vendor": v["label"],
                "kind": v["kind"],
                "risk": "CRITICAL" if v["kind"] == "tracking_pixel" else "MODERATE",
                "target": sanitize_url_for_output(src),
                "replacement": v["replacement"],
            }
        )

    # Inline legacy tracking pixels
    inline_blob = "\n".join(parser.inline_scripts)
    inline_low = inline_blob.lower()
    present_keys = {f["vendorKey"] for f in findings}
    for vendor in VENDOR_CATALOG:
        if vendor["kind"] not in ("tracking_pixel", "hybrid_tracking"):
            continue
        if any(p in inline_low for p in vendor["patterns"]):
            inline_vendors.add(vendor["key"])
            if vendor.get("plus_indicator"):
                plus_indicators.add(vendor["key"])
            if vendor["key"] in present_keys:
                continue
            if vendor.get("checkout_impact"):
                checkout_signals.add(f"inline_legacy:{vendor['key']}")
            findings.append(
                {
                    "pillar": "scripttag_extinction",
                    "source": "inline_legacy",
                    "vendorKey": vendor["key"],
                    "vendor": vendor["label"],
                    "kind": vendor["kind"],
                    "risk": "CRITICAL" if vendor["kind"] == "tracking_pixel" else "MODERATE",
                    "target": f"Inline theme snippet ({vendor['patterns'][0]})",
                    "replacement": vendor["replacement"],
                }
            )

    # --- Pillar 2: Checkout & Post-Purchase Extensibility Risks ---
    search_blob = inline_blob + "\n" + html_text[:400_000]
    for key, label, risk, fix in _CHECKOUT_PATTERNS:
        if _CHECKOUT_REGEXES[key].search(search_blob):
            checkout_signals.add(key)
            findings.append(
                {
                    "pillar": "checkout_extensibility",
                    "source": "html_indicator",
                    "vendorKey": key,
                    "vendor": label,
                    "kind": "checkout_extensibility",
                    "risk": risk,
                    "target": f"Public HTML/JS reference matching {key}",
                    "replacement": fix,
                }
            )

    # Check if checkout.liquid indicator or >= 2 enterprise/Plus app signals appear
    shopify_plus_indicator = len(plus_indicators) >= 2 or "legacy_checkout_liquid" in checkout_signals or "global_e" in plus_indicators

    # --- Pillar 3: Static Performance Signals (Zero Fake CWV) ---
    render_blocking_head = sum(1 for sc in parser.external_scripts if sc["blocking"])
    images_total = len(parser.images)
    images_missing_dims = sum(1 for im in parser.images if not im["has_dims"])
    first_image_lazy = bool(parser.images and parser.images[0]["loading"] == "lazy")
    doc_write_count = len(_DOCUMENT_WRITE_RE.findall(inline_blob))
    duplicate_vendors = sorted(asyncload_vendors & inline_vendors)
    html_bytes = len(html_text.encode("utf-8", errors="ignore"))
    perf_metrics: dict[str, Any] = {
        "ttfbMs": ttfb_ms,
        "htmlBytes": html_bytes,
        "wireBytes": wire_bytes if wire_bytes is not None else html_bytes,
        "contentEncoding": headers.get("content-encoding", "identity") or "identity",
        "cacheControl": scrub_pii(headers.get("cache-control", ""))[:80],
        "scriptTagsTotal": len(parser.external_scripts) + len(parser.inline_scripts),
        "scriptTagsExternal": len(parser.external_scripts),
        "scriptTagsInline": len(parser.inline_scripts),
        "renderBlockingHeadScripts": render_blocking_head,
        "thirdPartyScriptDomains": len(third_party_script_domains),
        "stylesheetCount": parser.stylesheets,
        "imagesTotal": images_total,
        "imagesMissingDimensions": images_missing_dims,
        "firstImageLazyLoaded": first_image_lazy,
        "documentWriteCount": doc_write_count,
        "duplicateTrackingVendors": duplicate_vendors,
    }
    if render_blocking_head >= 3:
        findings.append(
            {
                "pillar": "performance",
                "source": "static_html",
                "vendorKey": "render_blocking_head_js",
                "vendor": "Render-Blocking Head Scripts",
                "kind": "performance",
                "risk": "MODERATE",
                "target": f"{render_blocking_head} synchronous <script src> tags inside <head>",
                "replacement": "Add defer/async or move third-party scripts to Theme App Embeds / Web Pixels.",
            }
        )
    if duplicate_vendors:
        findings.append(
            {
                "pillar": "performance",
                "source": "static_html",
                "vendorKey": "duplicate_tracking_loads",
                "vendor": "Duplicate Legacy Tracking Load",
                "kind": "performance",
                "risk": "HIGH",
                "target": f"Loaded in both asyncLoad and script/inline: {', '.join(duplicate_vendors[:8])}",
                "replacement": "Deduplicate tags to prevent double-counted conversions and wasted main-thread JS.",
            }
        )
    if doc_write_count > 0:
        findings.append(
            {
                "pillar": "performance",
                "source": "static_html",
                "vendorKey": "document_write",
                "vendor": "document.write() Usage",
                "kind": "performance",
                "risk": "MODERATE",
                "target": f"{doc_write_count} occurrence(s) in inline scripts",
                "replacement": "Replace document.write() with async DOM insertion or Theme App Extensions.",
            }
        )
    if images_missing_dims >= 3:
        findings.append(
            {
                "pillar": "performance",
                "source": "static_html",
                "vendorKey": "images_missing_dimensions",
                "vendor": "Images Missing width/height (CLS Risk)",
                "kind": "performance",
                "risk": "MODERATE",
                "target": f"{images_missing_dims}/{images_total} <img> tags lack explicit width & height",
                "replacement": "Render explicit width/height attributes via Liquid image_tag to prevent CLS.",
            }
        )
    if first_image_lazy:
        findings.append(
            {
                "pillar": "performance",
                "source": "static_html",
                "vendorKey": "lcp_image_lazy_loaded",
                "vendor": "First Image Lazy-Loaded (LCP Risk)",
                "kind": "performance",
                "risk": "MODERATE",
                "target": "First <img> in initial HTML sets loading=\"lazy\"",
                "replacement": "Remove loading=\"lazy\" on above-the-fold hero image and consider fetchpriority=\"high\".",
            }
        )

    # --- Pillar 4: Accessibility Gaps (Static Initial-HTML WCAG 2.2 AA / EAA) ---
    missing_html_lang = not bool((parser.html_lang or "").strip())
    missing_title = not bool("".join(parser.title_parts).strip())
    zoom_disabled = _is_zoom_disabled(parser.meta_viewport)
    images_missing_alt = sum(1 for im in parser.images if not im["alt_present"])
    form_missing_label = sum(
        1
        for fc in parser.form_controls
        if not (fc["in_label"] or fc["aria_label"] or fc["title"] or (fc["id"] and fc["id"] in parser.label_for_ids))
    )
    h1_count = sum(1 for lvl in parser.headings if lvl == 1)
    heading_skips = _count_heading_skips(parser.headings)

    a11y_gaps: dict[str, Any] = {
        "missingHtmlLang": missing_html_lang,
        "missingTitle": missing_title,
        "viewportZoomDisabled": zoom_disabled,
        "imagesMissingAlt": images_missing_alt,
        "buttonsWithoutName": parser.buttons_without_name,
        "linksWithoutName": parser.links_without_name,
        "formFieldsMissingLabel": form_missing_label,
        "missingMainLandmark": not parser.has_main,
        "missingSkipLink": not parser.has_skip_link,
        "h1Count": h1_count,
        "headingLevelSkips": heading_skips,
        "positiveTabindexCount": parser.positive_tabindex,
        "iframesMissingTitle": parser.iframes_missing_title,
    }
    if missing_html_lang:
        findings.append(
            {
                "pillar": "accessibility",
                "source": "static_html",
                "vendorKey": "wcag_3_1_1_html_lang",
                "vendor": "Missing <html lang> (WCAG 3.1.1)",
                "kind": "accessibility",
                "risk": "HIGH",
                "target": "<html> tag lacks non-empty lang attribute",
                "replacement": "Set <html lang=\"{{ request.locale.iso_code }}\"> in layout/theme.liquid.",
            }
        )
    if zoom_disabled:
        findings.append(
            {
                "pillar": "accessibility",
                "source": "static_html",
                "vendorKey": "wcag_1_4_4_zoom_disabled",
                "vendor": "Viewport Pinch-Zoom Disabled (WCAG 1.4.4)",
                "kind": "accessibility",
                "risk": "HIGH",
                "target": scrub_pii(parser.meta_viewport)[:120],
                "replacement": "Remove user-scalable=no and maximum-scale < 2.0 from <meta name=\"viewport\">.",
            }
        )
    if images_missing_alt > 0:
        findings.append(
            {
                "pillar": "accessibility",
                "source": "static_html",
                "vendorKey": "wcag_1_1_1_img_alt",
                "vendor": "Images Missing alt Attribute (WCAG 1.1.1)",
                "kind": "accessibility",
                "risk": "HIGH" if images_missing_alt >= 3 else "MODERATE",
                "target": f"{images_missing_alt}/{images_total} <img> elements lack alt attribute",
                "replacement": "Add descriptive alt text for meaningful images or explicit alt=\"\" for decorative ones.",
            }
        )
    if parser.buttons_without_name > 0:
        findings.append(
            {
                "pillar": "accessibility",
                "source": "static_html",
                "vendorKey": "wcag_4_1_2_button_name",
                "vendor": "Buttons Without Accessible Name (WCAG 4.1.2)",
                "kind": "accessibility",
                "risk": "HIGH",
                "target": f"{parser.buttons_without_name} <button> element(s) lack text / aria-label",
                "replacement": "Add visible text, visually-hidden label, or aria-label to icon-only buttons.",
            }
        )
    if form_missing_label > 0:
        findings.append(
            {
                "pillar": "accessibility",
                "source": "static_html",
                "vendorKey": "wcag_1_3_1_form_label",
                "vendor": "Form Controls Missing Label (WCAG 1.3.1 / 4.1.2)",
                "kind": "accessibility",
                "risk": "HIGH",
                "target": f"{form_missing_label} input/select/textarea element(s) lack programmatic label",
                "replacement": "Associate each field with <label for=\"...\"> or aria-label.",
            }
        )
    if parser.iframes_missing_title > 0:
        findings.append(
            {
                "pillar": "accessibility",
                "source": "static_html",
                "vendorKey": "wcag_4_1_2_iframe_title",
                "vendor": "Iframes Missing title (WCAG 4.1.2)",
                "kind": "accessibility",
                "risk": "MODERATE",
                "target": f"{parser.iframes_missing_title}/{parser.iframes_total} <iframe> lack title attribute",
                "replacement": "Add a concise descriptive title attribute to each non-hidden iframe.",
            }
        )
    if not parser.has_main or missing_title or h1_count != 1 or parser.positive_tabindex > 0:
        details: list[str] = []
        if missing_title:
            details.append("missing <title> (WCAG 2.4.2)")
        if not parser.has_main:
            details.append("missing <main> landmark (WCAG 2.4.1)")
        if h1_count != 1:
            details.append(f"h1 count={h1_count} (WCAG 1.3.1)")
        if parser.positive_tabindex > 0:
            details.append(f"{parser.positive_tabindex} positive tabindex (WCAG 2.4.3)")
        findings.append(
            {
                "pillar": "accessibility",
                "source": "static_html",
                "vendorKey": "wcag_structure_gaps",
                "vendor": "Structural Accessibility Gaps",
                "kind": "accessibility",
                "risk": "MODERATE",
                "target": "; ".join(details),
                "replacement": "Ensure one <h1>, <title>, <main> landmark, and zero positive tabindex values.",
            }
        )

    # Public Pixel Routing IDs (optional; zero PII)
    pixel_ids: dict[str, str] = {}
    if include_public_pixel_ids:
        for pk, pat in _PIXEL_ID_PATTERNS:
            m = pat.search(html_text)
            if m:
                pixel_ids[pk] = m.group(1)

    # Summarize counts, dual-stack blindspot, score, grade & agency priority
    dual_stack_blindspot = bool(is_shopify and web_pixels_detected and asyncload_count > 0)
    critical = sum(1 for f in findings if f["risk"] == "CRITICAL")
    high = sum(1 for f in findings if f["risk"] == "HIGH")
    moderate = sum(1 for f in findings if f["risk"] == "MODERATE")
    tracking = sum(
        1 for f in findings if f["kind"] in ("tracking_pixel", "hybrid_tracking")
    )
    ui_widgets = sum(
        1 for f in findings if f["kind"] in ("ui_widget", "ui_or_analytics")
    )
    checkout_risk_count = sum(
        1
        for f in findings
        if f["pillar"] == "checkout_extensibility" or f["kind"] == "checkout_integration"
    )
    scripttag_critical = sum(
        1 for f in findings if f["pillar"] == "scripttag_extinction" and f["risk"] == "CRITICAL"
    )

    score = max(0, min(100, 100 - (critical * 18 + high * 9 + moderate * 4)))
    if not is_shopify:
        grade, status, priority = "N/A", "NON_SHOPIFY", "NONE"
    elif scripttag_critical > 0 or asyncload_count >= 3 or "legacy_checkout_liquid" in checkout_signals:
        grade = "F" if score < 40 else "D"
        status = "RED"
        priority = "P0_URGENT" if (shopify_plus_indicator or asyncload_count >= 4 or scripttag_critical >= 2) else "P1_HIGH"
    elif high > 0 or asyncload_count > 0 or moderate >= 2:
        grade = "C" if score < 75 else "B"
        status = "AMBER"
        priority = "P1_HIGH" if dual_stack_blindspot else "P2_MEDIUM"
    elif moderate == 1:
        grade, status, priority = "B", "AMBER", "P3_MONITOR"
    else:
        grade, status, priority = "A", "GREEN", "P3_MONITOR"

    detected_vendors = sorted({f["vendorKey"] for f in findings if f["pillar"] == "scripttag_extinction"})
    notes: list[str] = [
        "Static initial-HTML audit only (no headless JS execution, no authenticated cart/checkout/Admin API reads).",
        "Accessibility and performance metrics are deterministic static HTML indicators; contrast & runtime CWV require browser audit.",
    ]
    if dual_stack_blindspot:
        notes.append(
            f"Dual-Stack Blindspot: store loads web-pixels-manager/trekkie alongside {asyncload_count} legacy asyncLoad ScriptTag(s)."
        )
    if shopify_plus_indicator:
        notes.append(
            f"Public Plus/enterprise indicator(s) observed ({', '.join(sorted(plus_indicators)) or 'checkout.liquid'}); not Admin-verified."
        )

    return {
        "domain": domain,
        "finalUrl": sanitize_url_for_output(final_url),
        "myshopifyDomain": myshopify,
        "status": status,
        "grade": grade,
        "agencyPriority": priority,
        "isShopifyStore": is_shopify,
        "shopifyPlusIndicator": shopify_plus_indicator,
        "robotsStatus": robots_status,
        "httpStatus": status_code,
        "ttfbMs": ttfb_ms,
        "riskScore": score,
        "scriptTagCount": asyncload_count,
        "totalFindings": len(findings),
        "criticalCount": critical,
        "highCount": high,
        "moderateCount": moderate,
        "trackingPixelCount": tracking,
        "uiWidgetCount": ui_widgets,
        "checkoutRiskCount": checkout_risk_count,
        "webPixelsDetected": web_pixels_detected,
        "themeAppBlocksDetected": theme_app_blocks_detected,
        "dualStackBlindspot": dual_stack_blindspot,
        "detectedVendors": detected_vendors,
        "detectedPixelIds": pixel_ids,
        "checkoutSignals": sorted(checkout_signals),
        "performanceMetrics": perf_metrics,
        "accessibilityGaps": a11y_gaps,
        "deepPdpChecked": False,
        "billedEvent": None,
        "errorCode": None,
        "errorMessage": None,
        "cutoffDate": CUTOFF_DATE.isoformat(),
        "daysUntilCutoff": max(0, (CUTOFF_DATE - ref_today).days),
        "auditedAt": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "findings": findings,
        "notes": notes,
    }


def merge_pdp_audit(home_record: dict[str, Any], pdp_record: dict[str, Any]) -> dict[str, Any]:
    """Merge newly discovered PDP-only findings into the homepage record without double counting."""
    existing_keys = {(f["pillar"], f["vendorKey"], f["target"]) for f in home_record["findings"]}
    added = 0
    for f in pdp_record["findings"]:
        if f["pillar"] in ("scripttag_extinction", "checkout_extensibility"):
            sig = (f["pillar"], f["vendorKey"], f["target"])
            if sig not in existing_keys:
                nf = dict(f)
                nf["source"] = f"pdp:{f['source']}"
                home_record["findings"].append(nf)
                existing_keys.add(sig)
                added += 1
        elif f["pillar"] == "accessibility" and f["vendorKey"] in ("wcag_1_3_1_form_label", "wcag_1_1_1_img_alt"):
            sig = (f["pillar"], f["vendorKey"], f["target"])
            if not any(ef["vendorKey"] == f["vendorKey"] for ef in home_record["findings"]):
                nf = dict(f)
                nf["source"] = f"pdp:{f['source']}"
                home_record["findings"].append(nf)
                existing_keys.add(sig)
                added += 1

    home_record["deepPdpChecked"] = True
    pdp_asyncload_new = sum(1 for f in home_record["findings"] if f["source"] == "pdp:asyncload_scripttag")
    home_record["scriptTagCount"] += pdp_asyncload_new
    home_record["totalFindings"] = len(home_record["findings"])
    home_record["criticalCount"] = sum(1 for f in home_record["findings"] if f["risk"] == "CRITICAL")
    home_record["highCount"] = sum(1 for f in home_record["findings"] if f["risk"] == "HIGH")
    home_record["moderateCount"] = sum(1 for f in home_record["findings"] if f["risk"] == "MODERATE")
    home_record["trackingPixelCount"] = sum(
        1 for f in home_record["findings"] if f["kind"] in ("tracking_pixel", "hybrid_tracking")
    )
    home_record["uiWidgetCount"] = sum(
        1 for f in home_record["findings"] if f["kind"] in ("ui_widget", "ui_or_analytics")
    )
    home_record["checkoutRiskCount"] = sum(
        1
        for f in home_record["findings"]
        if f["pillar"] == "checkout_extensibility" or f["kind"] == "checkout_integration"
    )
    home_record["detectedVendors"] = sorted(
        {f["vendorKey"] for f in home_record["findings"] if f["pillar"] == "scripttag_extinction"}
    )
    home_record["checkoutSignals"] = sorted(
        set(home_record["checkoutSignals"]) | set(pdp_record["checkoutSignals"])
    )
    home_record["detectedPixelIds"] = {
        **pdp_record.get("detectedPixelIds", {}),
        **home_record.get("detectedPixelIds", {}),
    }
    home_record["riskScore"] = max(
        0,
        min(
            100,
            100 - (home_record["criticalCount"] * 18 + home_record["highCount"] * 9 + home_record["moderateCount"] * 4),
        ),
    )
    scripttag_critical = sum(
        1 for f in home_record["findings"] if f["pillar"] == "scripttag_extinction" and f["risk"] == "CRITICAL"
    )
    if scripttag_critical > 0 or home_record["scriptTagCount"] >= 3 or "legacy_checkout_liquid" in home_record["checkoutSignals"]:
        home_record["grade"] = "F" if home_record["riskScore"] < 40 else "D"
        home_record["status"] = "RED"
        home_record["agencyPriority"] = (
            "P0_URGENT"
            if (home_record["shopifyPlusIndicator"] or home_record["scriptTagCount"] >= 4 or scripttag_critical >= 2)
            else "P1_HIGH"
        )
    elif home_record["highCount"] > 0 or home_record["scriptTagCount"] > 0 or home_record["moderateCount"] >= 2:
        home_record["grade"] = "C" if home_record["riskScore"] < 75 else "B"
        home_record["status"] = "AMBER"
        home_record["agencyPriority"] = "P1_HIGH" if home_record["dualStackBlindspot"] else "P2_MEDIUM"
    elif home_record["moderateCount"] == 1:
        home_record["grade"] = "B"
        home_record["status"] = "AMBER"
        home_record["agencyPriority"] = "P3_MONITOR"
    home_record["dualStackBlindspot"] = bool(
        home_record["isShopifyStore"] and (home_record["webPixelsDetected"] or pdp_record["webPixelsDetected"]) and home_record["scriptTagCount"] > 0
    )
    home_record["notes"].append(
        f"Deep PDP pass completed ({pdp_record['finalUrl']}): {added} additional unique finding(s)."
    )
    return home_record


def build_skipped_record(
    raw_domain: str,
    *,
    status: str,
    robots_status: str,
    error_code: str,
    error_message: str,
    http_status: int | None = None,
    today: dt.date | None = None,
) -> dict[str, Any]:
    """Create a schema-valid unbilled record for blocked, skipped, or failed inputs."""
    ref_today = today or dt.date.today()
    safe_domain = scrub_pii(str(raw_domain or "").strip())[:160]
    return {
        "domain": safe_domain,
        "finalUrl": None,
        "myshopifyDomain": None,
        "status": status,
        "grade": "N/A",
        "agencyPriority": "NONE",
        "isShopifyStore": False,
        "shopifyPlusIndicator": False,
        "robotsStatus": robots_status,
        "httpStatus": http_status,
        "ttfbMs": None,
        "riskScore": 0,
        "scriptTagCount": 0,
        "totalFindings": 0,
        "criticalCount": 0,
        "highCount": 0,
        "moderateCount": 0,
        "trackingPixelCount": 0,
        "uiWidgetCount": 0,
        "checkoutRiskCount": 0,
        "webPixelsDetected": False,
        "themeAppBlocksDetected": False,
        "dualStackBlindspot": False,
        "detectedVendors": [],
        "detectedPixelIds": {},
        "checkoutSignals": [],
        "performanceMetrics": {},
        "accessibilityGaps": {},
        "deepPdpChecked": False,
        "billedEvent": None,
        "errorCode": scrub_pii(error_code)[:60],
        "errorMessage": scrub_pii(error_message)[:240],
        "cutoffDate": CUTOFF_DATE.isoformat(),
        "daysUntilCutoff": max(0, (CUTOFF_DATE - ref_today).days),
        "auditedAt": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "findings": [],
        "notes": [],
    }
