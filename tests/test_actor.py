"""Comprehensive E2E & Red-Test Suite for Shopify ScriptTag Extinction Auditor."""

from __future__ import annotations

import asyncio
import csv
import datetime as dt
import gzip
import io
import json
import pathlib
import re
import shutil
import subprocess
import sys

import jsonschema
import pytest

ACTOR_ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ACTOR_ROOT))

from src.auditor import (  # noqa: E402
    analyze_storefront_html,
    extract_sample_product_url,
    merge_pdp_audit,
    scrub_pii,
)
from src.http_guard import (  # noqa: E402
    FetchResult,
    FetchSecurityError,
    RobotsCache,
    SSRFError,
    _decompress_capped,
    evaluate_robots_text,
    is_public_ip,
    normalize_and_validate_url,
    safe_fetch_https,
)
from src.main import (  # noqa: E402
    EVENT_STORE_AUDITED,
    EVENT_STORE_DEEP_AUDIT,
    collect_unique_targets,
    run_audit,
)
from src.reports import safe_csv_cell  # noqa: E402

FIXED_TODAY = dt.date(2026, 12, 31)

LEGACY_PLUS_HTML = """<!DOCTYPE html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1, user-scalable=no">
  <title>Legacy Plus Brand</title>
  <script src="https://cdn.example-blocking.com/a.js"></script>
  <script src="https://cdn.example-blocking.com/b.js"></script>
  <script src="https://cdn.example-blocking.com/c.js"></script>
  <script>
    var Shopify = window.Shopify || {};
    Shopify.shop = "legacy-plus-demo.myshopify.com";
    Shopify.theme = { id: 12345, role: "main" };
    // web-pixels-manager already present -> Dual-Stack Blindspot!
    var webPixelsManagerAPI = {};
    (function(){
      function asyncLoad() {
        var urls = [
          "https:\\/\\/crossborder-integration.global-e.com\\/resources\\/js\\/app.js?shop=legacy-plus-demo.myshopify.com",
          "https:\\/\\/cdn-scripts.signifyd.com\\/api\\/script-tag.js?email=alice@example.com&phone=+49-170-9876543&token=sk-proj-SECRET1234567890",
          "https:\\/\\/id-shop.govx.com\\/verify.js",
          "https:\\/\\/tag.rmp.rakuten.com\\/12345.ct.js",
          "https:\\/\\/strn.rise-ai.com\\/widget.js",
          "https:\\/\\/shopify-widget.route.com\\/protection.js",
          "https:\\/\\/cdn.shopify.com\\/s\\/files\\/1\\/0001\\/app.js?shop=legacy-plus-demo.myshopify.com"
        ];
        for (var i = 0; i < urls.length; i++) { document.write('<scr'+'ipt></scr'+'ipt>'); }
      }
      window.addEventListener('load', asyncLoad);
    })();
    fbq('init', '123456789012345');
    gtag('config', 'G-TEST1234');
    // checkout.liquid legacy ref & duplicate global-e
  </script>
  <script src="https://crossborder-integration.global-e.com/resources/js/app.js"></script>
</head>
<body>
  <div class="shopify-section shopify-app-block" id="shopify-section-header">
    <button></button>
    <a href="/products/sample-jacket">Sample Jacket</a>
  </div>
  <img src="https://cdn.shopify.com/hero.jpg" loading="lazy">
  <img src="https://cdn.shopify.com/p1.jpg">
  <img src="https://cdn.shopify.com/p2.jpg">
  <input type="email" name="newsletter">
  <iframe src="https://player.vimeo.com/video/1"></iframe>
  <div tabindex="5">Bad focus</div>
  <p>Contact: =CMD|' /C calc'!A0</p>
  <script>
    var x = Shopify.Checkout.OrderStatus;
    var y = "first_time_accessed";
    var z = "layout/checkout.liquid";
  </script>
</body>
</html>
"""

CLEAN_MODERN_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Clean Modern Shopify Store</title>
  <script defer src="https://cdn.shopify.com/theme.js"></script>
  <script>
    var Shopify = { shop: "clean-modern.myshopify.com", theme: { role: "main" } };
    var wpm = "web-pixels-manager";
  </script>
</head>
<body>
  <a class="skip-to-content" href="#main-content">Skip to content</a>
  <main id="main-content" class="shopify-section shopify-app-block">
    <h1>Clean Modern Store</h1>
    <img src="https://cdn.shopify.com/hero.webp" alt="Hero jacket" width="1200" height="800" fetchpriority="high">
    <img src="https://cdn.shopify.com/deco.svg" alt="" width="24" height="24">
    <button type="button"><svg aria-label="Open cart"></svg></button>
    <label for="q">Search</label>
    <input id="q" type="search">
    <a href="/products/clean-tee">Clean Tee</a>
  </main>
</body>
</html>
"""

PDP_WITH_EXTRA_TAG_HTML = """<!DOCTYPE html>
<html lang="en">
<head><title>Product</title><script>
  var Shopify = { shop: "clean-modern.myshopify.com" };
  function asyncLoad() {
    var urls = ["https:\\/\\/ecommplugins-scripts.trustpilot.com\\/v2.1\\/js\\/header.min.js"];
  }
  fbq('init', '987654321098765');
</script></head>
<body><main><h1>Clean Tee</h1><form><input type="text" name="engraving"></form></main></body>
</html>
"""

NON_SHOPIFY_HTML = """<!DOCTYPE html>
<html lang="en"><head><title>Static Blog</title></head>
<body><main><h1>Hello World</h1><p>No storefront here.</p></main></body></html>
"""

XSS_AND_CSV_INJECTION_HTML = """<!DOCTYPE html>
<html lang="en"><head><title><script>alert(1)</script></title>
<meta name="viewport" content="=HYPERLINK(&quot;http://evil.invalid&quot;,&quot;click&quot;), user-scalable=no">
<script>
  var Shopify = { shop: "xss-test.myshopify.com" };
  function asyncLoad() {
    var urls = ["https:\\/\\/evil-widget.com\\/<script>alert(1)<\\/script>.js?email=bob@victim.org&token=ghp_1234567890abcdefghijklmnop"];
  }
</script></head><body><main><h1>Hi</h1></main></body></html>
"""


def _ok_fetch(url: str, html_body: str, headers: dict[str, str] | None = None) -> FetchResult:
    return FetchResult(
        ok=True,
        url=url,
        final_url=url,
        status_code=200,
        headers=headers or {"content-type": "text/html; charset=utf-8", "content-encoding": "gzip"},
        text=html_body,
        raw_bytes=max(1, len(html_body) // 3),
        decompressed_bytes=len(html_body.encode("utf-8")),
        ttfb_ms=145,
        content_encoding="gzip",
    )


def test_apify_cli_validate_all_schemas() -> None:
    if not shutil.which("apify"):
        pytest.skip("apify CLI not installed")
    proc = subprocess.run(
        ["apify", "validate-schema"],
        cwd=str(ACTOR_ROOT),
        capture_output=True,
        text=True,
        timeout=30,
    )
    combined = f"{proc.stdout}\n{proc.stderr}"
    assert proc.returncode == 0, f"Schema validation failed:\n{combined}"
    assert "Input schema is valid" in combined
    assert "Dataset schema is valid" in combined
    assert "Output schema is valid" in combined
    assert "Key-Value Store schema is valid" in combined


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "   ",
        "http://example.com",
        "ftp://example.com/file",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "gopher://127.0.0.1:6379/_INFO",
        "//evil.com/path",
        "https://localhost/",
        "https://localhost.localdomain/",
        "https://sub.internal/",
        "https://printer.local/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://127.0.0.1/",
        "https://127.0.0.1:443/",
        "https://10.0.0.1/",
        "https://172.16.0.10/",
        "https://192.168.1.1/",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/",
        "https://198.18.0.1/",
        "https://0.0.0.0/",
        "https://[::1]/",
        "https://[::ffff:127.0.0.1]/",
        "https://[::ffff:169.254.169.254]/",
        "https://[::ffff:7f00:1]/",
        "https://[fe80::1]/",
        "https://[fc00::1]/",
        "https://[fd00:ec2::254]/",
        "https://2130706433/",
        "https://0x7f000001/",
        "https://0177.0.0.1/",
        "https://127.1/",
        "https://user:pass@valid-shop.com/",
        "https://valid-shop.com:8443/",
        "https://valid-shop.com:80/",
        "https://valid-shop.com\\@127.0.0.1/",
        "https://valid-shop.com/\r\nX-Injected: 1",
        "not-a-domain",
    ],
)
def test_red_ssrf_and_invalid_url_matrix_blocked(bad_url: str) -> None:
    with pytest.raises((SSRFError, FetchSecurityError)):
        normalize_and_validate_url(bad_url, resolve_dns=False)
    res = safe_fetch_https(bad_url, resolver=lambda *a, **kw: pytest.fail("DNS must not run for blocked URL"))
    assert not res.ok
    assert res.error_code in ("SSRF_BLOCKED", "INVALID_URL")


def test_red_dns_resolving_to_private_ip_blocked() -> None:
    def _fake_dns_private(_host: str, _port: int, type: int = 0):
        return [(2, 1, 6, "", ("169.254.169.254", 443))]

    with pytest.raises(SSRFError):
        normalize_and_validate_url("https://rebind-attack.com/", resolve_dns=True, resolver=_fake_dns_private)

    def _fake_dns_mixed(_host: str, _port: int, type: int = 0):
        return [
            (2, 1, 6, "", ("93.184.216.34", 443)),
            (10, 1, 6, "", ("::ffff:10.0.0.5", 443, 0, 0)),
        ]

    with pytest.raises(SSRFError):
        normalize_and_validate_url("https://mixed-dns.com/", resolve_dns=True, resolver=_fake_dns_mixed)

    assert not is_public_ip("100.64.0.1")
    assert not is_public_ip("::ffff:127.0.0.1")
    assert is_public_ip("93.184.216.34")


def test_red_gzip_bomb_decompression_capped() -> None:
    payload = b"A" * 5_000_000
    compressed = gzip.compress(payload)
    out, err = _decompress_capped(compressed, "gzip", max_out=100_000)
    assert err == "DECOMPRESSED_CAP_EXCEEDED"
    assert len(out) <= 100_000


def test_robots_txt_rfc9309_disallow_and_crawl_delay() -> None:
    d_block = evaluate_robots_text("User-agent: *\nDisallow: /\nCrawl-delay: 3\n", path="/")
    assert not d_block.allowed
    assert d_block.status == "DISALLOWED"
    assert d_block.crawl_delay_s == 3.0

    d_allow = evaluate_robots_text("User-agent: *\nDisallow: /admin\nCrawl-delay: 25\n", path="/")
    assert d_allow.allowed
    assert d_allow.crawl_delay_s == 10.0  # clamped

    def _fake_503(url: str, **_kw) -> FetchResult:
        return FetchResult(
            ok=False, url=url, final_url=url, status_code=503, headers={}, text="",
            raw_bytes=0, decompressed_bytes=0, ttfb_ms=20, content_encoding="",
            error_code="BOT_WALL", error_message="HTTP 503", bot_wall=True,
        )

    rc = RobotsCache(fetcher=_fake_503)
    dec = rc.check("https://gated-store.com/")
    assert not dec.allowed
    assert dec.status == "ROBOTS_TEMP_UNAVAILABLE"


def test_four_pillar_legacy_plus_audit_and_pii_redaction() -> None:
    rec = analyze_storefront_html(
        LEGACY_PLUS_HTML,
        "https://www.legacy-plus-demo.com/",
        headers={"content-type": "text/html", "content-encoding": "gzip"},
        ttfb_ms=210,
        wire_bytes=12000,
        robots_status="ALLOWED",
        today=FIXED_TODAY,
    )
    assert rec["isShopifyStore"] is True
    assert rec["status"] == "RED"
    assert rec["grade"] == "F"
    assert rec["agencyPriority"] == "P0_URGENT"
    assert rec["shopifyPlusIndicator"] is True
    assert rec["dualStackBlindspot"] is True
    assert rec["scriptTagCount"] == 7
    assert rec["daysUntilCutoff"] == 60
    assert "global_e" in rec["detectedVendors"]
    assert "govx" in rec["detectedVendors"]
    assert "rakuten_ads" in rec["detectedVendors"]
    assert "rise_ai" in rec["detectedVendors"]
    assert "route_protection" in rec["detectedVendors"]
    assert "shopify_proxied_scripttag" in rec["detectedVendors"]
    assert rec["detectedPixelIds"]["meta_pixel"] == "123456789012345"
    assert rec["detectedPixelIds"]["ga4"] == "G-TEST1234"
    # Pillar 2: Checkout
    assert "legacy_checkout_liquid" in rec["checkoutSignals"]
    assert "shopify_checkout_global" in rec["checkoutSignals"]
    assert "additional_scripts_ref" in rec["checkoutSignals"]
    # Pillar 3: Perf
    pm = rec["performanceMetrics"]
    assert pm["renderBlockingHeadScripts"] == 4
    assert pm["documentWriteCount"] == 1
    assert pm["imagesMissingDimensions"] == 3
    assert pm["firstImageLazyLoaded"] is True
    assert "global_e" in pm["duplicateTrackingVendors"]
    # Pillar 4: A11y
    ag = rec["accessibilityGaps"]
    assert ag["missingHtmlLang"] is True
    assert ag["viewportZoomDisabled"] is True
    assert ag["imagesMissingAlt"] == 3
    assert ag["buttonsWithoutName"] == 1
    assert ag["formFieldsMissingLabel"] == 1
    assert ag["iframesMissingTitle"] == 1
    assert ag["missingMainLandmark"] is True
    assert ag["positiveTabindexCount"] == 1

    # Zero PII leak Red-check
    serialized = json.dumps(rec)
    assert "alice@example.com" not in serialized
    assert "+49-170-9876543" not in serialized
    assert "sk-proj-SECRET" not in serialized
    assert "[REDACTED]" in serialized


def test_clean_store_and_deep_pdp_upgrade_from_green_to_red() -> None:
    clean = analyze_storefront_html(
        CLEAN_MODERN_HTML, "https://clean-modern.com/", robots_status="ALLOWED", today=FIXED_TODAY
    )
    assert clean["isShopifyStore"] is True
    assert clean["status"] == "GREEN"
    assert clean["grade"] == "A"
    assert clean["riskScore"] == 100
    assert clean["accessibilityGaps"]["buttonsWithoutName"] == 0
    assert clean["accessibilityGaps"]["imagesMissingAlt"] == 0
    assert extract_sample_product_url(CLEAN_MODERN_HTML, "https://clean-modern.com/") == "https://clean-modern.com/products/clean-tee"

    pdp = analyze_storefront_html(
        PDP_WITH_EXTRA_TAG_HTML, "https://clean-modern.com/products/clean-tee", robots_status="ALLOWED", today=FIXED_TODAY
    )
    merged = merge_pdp_audit(clean, pdp)
    assert merged["deepPdpChecked"] is True
    assert merged["scriptTagCount"] == 1
    assert merged["status"] == "RED"
    assert merged["dualStackBlindspot"] is True
    assert "trustpilot" in merged["detectedVendors"]
    assert merged["detectedPixelIds"]["meta_pixel"] == "987654321098765"


def test_red_csv_injection_xss_csp_and_pii_scrubber() -> None:
    assert safe_csv_cell("=CMD|' /C calc'!A0").startswith("'")
    assert safe_csv_cell("  +1+1").startswith("'")
    assert safe_csv_cell("@SUM(A1:A2)").startswith("'")
    assert "[REDACTED_EMAIL]" in scrub_pii("user alice@company.de wrote")
    assert "[REDACTED_PHONE]" in scrub_pii("call +49 170 1234567")
    assert "[REDACTED_SECRET]" in scrub_pii("key ghp_1234567890abcdefghijklmnop")
    # Preserve pure numeric pixel IDs
    assert scrub_pii("123456789012345") == "123456789012345"

    def _fake_fetch(url: str, **_kw) -> FetchResult:
        if url.endswith("/robots.txt"):
            return _ok_fetch(url, "User-agent: *\nAllow: /\n", {"content-type": "text/plain"})
        return _ok_fetch(url, XSS_AND_CSV_INJECTION_HTML)

    out = asyncio.run(
        run_audit(
            {"storeDomains": ["https://xss-test.com"], "requestDelayMs": 0},
            fetcher=_fake_fetch,
            today=FIXED_TODAY,
            sleep_fn=lambda _s: asyncio.sleep(0),
        )
    )
    html_rep = out["htmlReport"]
    assert "<script>" not in html_rep.lower()
    assert "style=" not in html_rep.lower()
    assert "style-src 'sha256-" in html_rep
    assert "bob@victim.org" not in html_rep
    assert "ghp_123456" not in html_rep
    assert "bob@victim.org" not in out["findingsCsv"]
    rows = list(csv.reader(io.StringIO(out["findingsCsv"].lstrip("\ufeff"))))
    assert len(rows) >= 2
    for row in rows[1:]:
        for cell in row:
            assert not re.match(r"^[=+\-@]", cell), f"Unescaped CSV formula cell: {cell!r}"


def test_e2e_ppe_billing_unbilled_skips_dedup_budget_and_dataset_schema() -> None:
    dataset_schema = json.loads((ACTOR_ROOT / ".actor" / "dataset_schema.json").read_text(encoding="utf-8"))
    validator = jsonschema.Draft7Validator(dataset_schema["fields"])

    targets = collect_unique_targets(
        {
            "storeDomains": [
                "legacy-plus.com",
                "https://www.legacy-plus.com/",  # dup -> deduped
                "https://127.0.0.1/",  # SSRF -> kept & blocked
                "disallowed-robots.com",
                "botwall-shop.com",
                "blog-nonshopify.com",
                "clean-modern.com",
            ],
            "storeUrls": [{"url": "https://clean-modern.com"}],  # dup -> deduped
        },
        max_stores=20,
    )
    assert len(targets) == 6

    charged_log: list[tuple[str, int, str]] = []

    async def _charge(event_name: str, count: int, idem: str) -> tuple[int, bool]:
        charged_log.append((event_name, count, idem))
        return (count, False)

    def _mock_fetch(url: str, **_kw) -> FetchResult:
        if "disallowed-robots.com" in url:
            if url.endswith("/robots.txt"):
                return _ok_fetch(url, "User-agent: *\nDisallow: /\n", {"content-type": "text/plain"})
            pytest.fail("Must never fetch storefront HTML when robots.txt disallows /")
        if url.endswith("/robots.txt"):
            return _ok_fetch(url, "User-agent: *\nAllow: /\n", {"content-type": "text/plain"})
        if "botwall-shop.com" in url:
            return FetchResult(
                ok=False, url=url, final_url=url, status_code=403, headers={}, text="",
                raw_bytes=0, decompressed_bytes=0, ttfb_ms=50, content_encoding="",
                error_code="BOT_WALL", error_message="HTTP 403", bot_wall=True,
            )
        if "blog-nonshopify.com" in url:
            return _ok_fetch(url, NON_SHOPIFY_HTML)
        if "legacy-plus.com" in url:
            return _ok_fetch(url, LEGACY_PLUS_HTML)
        if "clean-modern.com/products/clean-tee" in url:
            return _ok_fetch(url, PDP_WITH_EXTRA_TAG_HTML)
        if "clean-modern.com" in url:
            return _ok_fetch(url, CLEAN_MODERN_HTML)
        raise AssertionError(f"Unexpected URL: {url}")

    out = asyncio.run(
        run_audit(
            {
                "storeDomains": [
                    "legacy-plus.com",
                    "https://www.legacy-plus.com/",
                    "https://127.0.0.1/",
                    "disallowed-robots.com",
                    "botwall-shop.com",
                    "blog-nonshopify.com",
                    "clean-modern.com",
                ],
                "checkSampleProductPage": True,
                "concurrency": 1,
                "requestDelayMs": 0,
            },
            fetcher=_mock_fetch,
            charge_fn=_charge,
            today=FIXED_TODAY,
            sleep_fn=lambda _s: asyncio.sleep(0),
        )
    )

    assert len(out["datasetItems"]) == 6
    for item in out["datasetItems"]:
        validator.validate(item)

    by_domain = {r["domain"]: r for r in out["allRecords"]}
    assert by_domain["https://127.0.0.1/"]["status"] == "SSRF_BLOCKED"
    assert by_domain["https://127.0.0.1/"]["billedEvent"] is None
    assert by_domain["disallowed-robots.com"]["status"] == "SKIPPED_ROBOTS"
    assert by_domain["disallowed-robots.com"]["billedEvent"] is None
    assert by_domain["botwall-shop.com"]["status"] == "BOT_WALL"
    assert by_domain["botwall-shop.com"]["billedEvent"] is None
    assert by_domain["blog-nonshopify.com"]["status"] == "NON_SHOPIFY"
    assert by_domain["blog-nonshopify.com"]["billedEvent"] is None
    assert by_domain["blog-nonshopify.com"]["findings"] == []
    assert by_domain["blog-nonshopify.com"]["riskScore"] == 0
    assert by_domain["blog-nonshopify.com"]["checkoutSignals"] == []
    assert by_domain["legacy-plus.com"]["billedEvent"] == f"{EVENT_STORE_AUDITED}+{EVENT_STORE_DEEP_AUDIT}" or by_domain["legacy-plus.com"]["billedEvent"] == EVENT_STORE_AUDITED
    assert by_domain["clean-modern.com"]["billedEvent"] == f"{EVENT_STORE_AUDITED}+{EVENT_STORE_DEEP_AUDIT}"
    # Only 2 Shopify stores billed; deep PDP billed only for clean-modern.com (legacy had /products/sample-jacket returning legacy HTML!)
    assert out["summary"]["billing"]["eventsCharged"][EVENT_STORE_AUDITED] == 2
    assert out["summary"]["billing"]["eventsCharged"][EVENT_STORE_DEEP_AUDIT] >= 1

    # Budget cap stops cleanly at $0.10 (allows 1 store-audited at $0.09, blocks 2nd!)
    capped = asyncio.run(
        run_audit(
            {
                "storeDomains": ["legacy-plus.com", "clean-modern.com"],
                "checkSampleProductPage": False,
                "maxTotalChargeUsd": 0.10,
                "concurrency": 1,
                "requestDelayMs": 0,
            },
            fetcher=_mock_fetch,
            today=FIXED_TODAY,
            sleep_fn=lambda _s: asyncio.sleep(0),
        )
    )
    assert capped["summary"]["billing"]["eventsCharged"][EVENT_STORE_AUDITED] == 1
    assert capped["summary"]["billing"]["limitReached"] is True
    assert len(capped["datasetItems"]) == 1


def test_red_redirect_ssrf_downgrade_and_charge_limit_keeps_last_paid(monkeypatch: pytest.MonkeyPatch) -> None:
    import src.http_guard as hg

    class _FakeResp:
        def __init__(self, location: str) -> None:
            self.status = 302
            self._loc = location

        def getheaders(self) -> list[tuple[str, str]]:
            return [("Location", self._loc)]

        def read(self, _n: int = -1) -> bytes:
            return b""

    for evil_loc in (
        "https://169.254.169.254/latest/meta-data/",
        "http://downgrade-victim.com/",
        "https://[::ffff:127.0.0.1]/admin",
    ):
        class _FakeConn:
            def __init__(self, *a, **kw) -> None:
                pass

            def request(self, *a, **kw) -> None:
                pass

            def getresponse(self) -> _FakeResp:
                return _FakeResp(evil_loc)

            def close(self) -> None:
                pass

        monkeypatch.setattr(hg, "_PinnedHTTPSConnection", _FakeConn)
        res = safe_fetch_https(
            "https://public-redirector.com/",
            resolver=lambda _h, _p, type=0: [(2, 1, 6, "", ("93.184.216.34", 443))],
        )
        assert not res.ok
        assert res.error_code == "SSRF_BLOCKED", f"Expected SSRF_BLOCKED for {evil_loc}, got {res.error_code}"

    # Verify ChargeResult(charged_count=1, event_charge_limit_reached=True) keeps paid item #1 and stops item #2
    async def _charge_last_hit(_ev: str, count: int, _idem: str) -> tuple[int, bool]:
        return (count, True)

    def _mock_ok(url: str, **_kw) -> FetchResult:
        if url.endswith("/robots.txt"):
            return _ok_fetch(url, "User-agent: *\nAllow: /\n", {"content-type": "text/plain"})
        return _ok_fetch(url, CLEAN_MODERN_HTML)

    out = asyncio.run(
        run_audit(
            {"storeDomains": ["shop-one.com", "shop-two.com"], "concurrency": 1, "requestDelayMs": 0},
            fetcher=_mock_ok,
            charge_fn=_charge_last_hit,
            today=FIXED_TODAY,
            sleep_fn=lambda _s: asyncio.sleep(0),
        )
    )
    assert out["summary"]["billing"]["eventsCharged"][EVENT_STORE_AUDITED] == 1
    assert out["summary"]["billing"]["limitReached"] is True
    assert len(out["datasetItems"]) == 1
    assert out["datasetItems"][0]["domain"] == "shop-one.com"



def test_red_kvs_content_types_match_schema_and_charge_tolerates_non_ppe() -> None:
    """Live-run regression: KVS set_value must use bare schema content types.

    Apify rejects ``text/csv; charset=utf-8`` (parameters) against the KVS
    schema ``text/csv`` with ``Invalid content type``. Before PPE is
    configured, ``Actor.charge`` raises/returns nothing usable; the audit
    must still complete and write all outputs (charge failure must never
    fail the run or drop billable records silently without a dataset row).
    """
    import inspect

    from src import main as main_mod

    src = inspect.getsource(main_mod.apify_main)
    assert 'content_type="text/csv; charset=utf-8"' not in src
    assert 'content_type="text/html; charset=utf-8"' not in src
    assert 'content_type="text/csv"' in src
    assert 'content_type="text/html"' in src
    # Charge failure must be treated as unbilled-but-continue (0, False would
    # stop billing loop as limit-hit; must continue auditing uncharged).
    assert "return (0, False)" in src
    # Behavioural RED: charge returning (0, False) (non-PPE SDK path) must
    # keep the audited Shopify record unbilled, not drop it.
    async def _charge_non_ppe(_ev: str, count: int, _idem: str) -> tuple[int, bool]:
        return (0, False)

    def _mock_ok_charge(url: str, **_kw) -> FetchResult:
        if url.endswith("/robots.txt"):
            return _ok_fetch(url, "User-agent: *\nAllow: /\n", {"content-type": "text/plain"})
        return _ok_fetch(url, CLEAN_MODERN_HTML)

    out = asyncio.run(
        run_audit(
            {"storeDomains": ["shop-one.com", "shop-two.com"], "concurrency": 1, "requestDelayMs": 0},
            fetcher=_mock_ok_charge,
            charge_fn=_charge_non_ppe,
            today=FIXED_TODAY,
            sleep_fn=lambda _s: asyncio.sleep(0),
        )
    )
    assert len(out["datasetItems"]) == 2
    assert all(r["billedEvent"] is None for r in out["datasetItems"])
    assert out["summary"]["billing"]["eventsCharged"][EVENT_STORE_AUDITED] == 0
    assert out["summary"]["billing"]["limitReached"] is False
