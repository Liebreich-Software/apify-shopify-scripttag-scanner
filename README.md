# Shopify ScriptTag Extinction & Checkout Risk Auditor (2027)

Bulk, non-invasive, **`robots.txt`-respecting**, **zero-PII** storefront auditor built for **Shopify Plus agencies, migration teams, and AI agents** ahead of Shopify's **March 1, 2027** legacy `ScriptTag` shutdown.

## Why Agencies Need This Right Now

| Official Shopify Milestone | Scope | Impact |
| :--- | :--- | :--- |
| **Aug 28, 2025** | Shopify Plus | `checkout.liquid`, Additional Scripts & ScriptTags sunset on Thank You / Order Status pages |
| **Aug 26, 2026** | Non-Plus stores | Additional Scripts & ScriptTags sunset on Thank You / Order Status pages |
| **Oct 1, 2026** | All API versions | `scriptTagCreate` & `scriptTagUpdate` mutations frozen globally |
| **Mar 1, 2027** | All storefronts | Legacy `asyncLoad` ScriptTag injection stops completely on online store pages |

### Empirical Baseline (`2026-12-30` Snapshot)
In a read-only probe of **545 public DTC brand candidates** (`317` cleanly skipped at bot walls — zero bypasses; `120` non-Shopify/headless; `31` network/HTTP skipped; **`N = 77` confirmed readable SSR Shopify storefronts**):
- **`84.4%` (`65 / 77`, 95% Wilson CI `74.7%–90.9%`)** still emitted `>= 1` legacy `asyncLoad` ScriptTag (`428` tags total = `6.58` tags per exposed store).
- **`65 / 65` (`100%`) Dual-Stack Blindspot:** every store with legacy `asyncLoad` tags *also* loaded `web-pixels-manager` / `trekkie`, masking unfinished migrations.
- **23 uncataloged `asyncLoad` hosts** uncovered empirically (`global-e`, `govx`, `nofraud`, `rakuten`, `rise-ai`, `riskified`, `intg.snapchat.com`, `useamp`, `pepperjam`, `automizely`, `socialsnowball`, `trustpilot`, `shareasale`, `route`, `media.9gtb.com`, and more) — all built into this Actor's catalog.

> *Methodology note:* The `84.4%` figure applies strictly to publicly readable SSR Shopify storefronts (`N = 77` of `545`), not Cloudflare-gated or headless Hydrogen stores.

---

## What It Checks (4 Deterministic Pillars)

1. **Legacy ScriptTag Extinction (`2027-03-01`):** `asyncLoad` `var urls = [...]`, external `<script src>`, inline legacy ad pixels (`fbq`, `gtag`, `ttq`, `pintrk`, `snaptr`, `uetq`, Klaviyo), Theme App Block markers, and the **Dual-Stack Blindspot**.
2. **Checkout & Plus Extensibility Risks:** `checkout.liquid`, `Shopify.Checkout.OrderStatus`, `first_time_accessed`, cross-border/fraud/subscription/BNPL/affiliate ScriptTags, and public Plus/enterprise indicators (explicitly flagged as non-Admin-verified).
3. **Performance Signals (Static HTML/HTTP):** TTFB (`ms`), HTML & wire bytes, `Content-Encoding`, render-blocking `<script src>` in `<head>`, third-party script domains, duplicate tracking loads, `document.write()`, images missing `width`/`height` (CLS risk), and lazy-loaded hero images (LCP risk). No fabricated Lighthouse scores.
4. **Accessibility Gaps (Static HTML WCAG 2.2 AA / EAA):** missing `<html lang>`, missing `<title>`, disabled pinch-zoom, images missing `alt`, icon buttons without accessible name, unlabeled form fields, iframes missing `title`, missing `<main>` landmark, `<h1>` count, and positive `tabindex`.

---

## Outputs (Apify Console, API & MCP)

- **Default Dataset (`overview` table):** one structured JSON object per store, sorted by `agencyPriority` (`P0_URGENT` → `P3_MONITOR`).
- **`AGENCY_AUDIT.csv`:** Excel-ready UTF-8 BOM flat lead matrix, **OWASP CWE-1236 formula-injection safe**.
- **`FINDINGS_DETAIL.csv`:** one row per finding with vendor, risk severity, and recommended migration path.
- **`AUDIT_SUMMARY.json`:** executive KPIs, vendor counts, milestones, and billing summary.
- **`AGENCY_REPORT.html`:** printable executive report (**strict CSP, zero inline JS, zero inline `style=` attributes**).

---

## Pricing — Pay-Per-Event (PPE)

> Apify retired fixed monthly **Rental** listings on **September 30, 2026** (new rentals closed April 1, 2026). This Actor uses **Pay-Per-Event (PPE)** calibrated directly to the `$29/mo` agency economics — with **zero upfront fee** and **zero charge for failed/blocked targets**.

| Event | Price (USD) | When Charged |
| :--- | ---: | :--- |
| `apify-actor-start` | `$0.00` | Never charged (free start) |
| `store-audited` | `$0.09` | Only for confirmed, readable Shopify stores (`~322 stores/mo = $28.98`) |
| `store-deep-audit` | `$0.05` | Optional add-on only when `checkSampleProductPage: true` succeeds |

**Unbilled statuses (never charged):** `SSRF_BLOCKED`, `INVALID_URL`, `SKIPPED_ROBOTS`, `BOT_WALL`, `FETCH_ERROR`, `NON_SHOPIFY`.

---

## Security, Legal & Privacy Guarantees

- **Zero PII:** never collects customer emails, phones, names, addresses, cookies, or tokens; active scrubber redacts sensitive query params & secret patterns.
- **RFC 9309 `robots.txt` Compliance:** checks `/robots.txt` before every homepage/PDP request (and post-redirect hosts) and honors `Crawl-delay`.
- **Zero Anti-Bot Bypass:** `403`, `429`, `503`, password gates, and CAPTCHA challenges are cleanly skipped as `BOT_WALL`.
- **SSRF-Hardened & DNS-Pinned:** HTTPS + port 443 only; blocks private/loopback/link-local/CGNAT/metadata IPs, IPv4-mapped IPv6, decimal/hex/octal IPs, internal TLDs, credentials, and re-validates every redirect hop. Connects TCP directly to the pinned validated IP while preserving full TLS SNI & certificate verification.
- **Optional Migration Resources:** Open-source Apache-2.0 scanner & Web Pixel templates at [`github.com/Liebreich-Software/shopify-scripttag-rescue`](https://github.com/Liebreich-Software/shopify-scripttag-rescue) · Free single-store web check at [`liebreichsoftware.com/tools/shopify-scripttag-rescue/`](https://liebreichsoftware.com/tools/shopify-scripttag-rescue/).

---

## Repository layout (this GitHub mirror)

- `.actor/` — Apify Actor specification (name `shopify-scripttag-extinction-auditor`), input/output/dataset/key-value-store schemas.
- `src/` — pure-stdlib audit engine (`http_guard` SSRF/DNS-pinned fetch + robots.txt, `auditor`, `reports`, `vendors`, `main`).
- `tests/test_actor.py` — 48-case pytest suite including SSRF, redirect-downgrade, gzip-bomb, robots.txt, PII, CSV-injection, and CSP/XSS red tests.
- `Dockerfile` — `apify/actor-python:3.12`; tests, caches, storage, and env files are excluded from the image via `.dockerignore`.

Local checks:

```bash
python3 -m pytest -q -W error tests/test_actor.py
python3 -m agent_guard.agent_iron_lint --strict-warnings .
```
