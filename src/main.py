"""Apify Store Actor Entrypoint — Shopify ScriptTag Extinction & Checkout Risk Auditor.

Supports:
  - Apify Cloud runtime via `apify.Actor` (Pay-Per-Event billing with `Actor.charge`)
  - Local offline/CLI mode via `python3 -m src --local-input input.json --out-dir ./out`

PPE pricing calibration (Apify retired Rental pricing on 2026-09-30):
  - `apify-actor-start`: $0.00 (free start)
  - `store-audited`:     $0.09 per successfully audited Shopify store
                         (~322 stores/month = $28.98/mo, matching the $29/mo agency anchor)
  - `store-deep-audit`:  $0.05 optional add-on when `checkSampleProductPage` succeeds
  - Blocked (`SSRF_BLOCKED`/`INVALID_URL`), `SKIPPED_ROBOTS`, `BOT_WALL`,
    `FETCH_ERROR`, and `NON_SHOPIFY` targets are NEVER billed.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import pathlib
import sys
import urllib.parse
from typing import Any, Awaitable, Callable

from .auditor import (
    analyze_storefront_html,
    build_skipped_record,
    extract_sample_product_url,
    merge_pdp_audit,
)
from .http_guard import (
    FetchResult,
    FetchSecurityError,
    InvalidURLError,
    RobotsCache,
    SSRFError,
    canonical_domain_key,
    normalize_and_validate_url,
    safe_fetch_https,
)
from .reports import (
    build_agency_csv,
    build_findings_csv,
    build_html_report,
    build_summary_json,
)

EVENT_STORE_AUDITED = "store-audited"
EVENT_STORE_DEEP_AUDIT = "store-deep-audit"

EVENT_UNIT_PRICE_USD: dict[str, float] = {
    EVENT_STORE_AUDITED: 0.09,
    EVENT_STORE_DEEP_AUDIT: 0.05,
}

PRIORITY_ORDER: dict[str, int] = {
    "P0_URGENT": 0,
    "P1_HIGH": 1,
    "P2_MEDIUM": 2,
    "P3_MONITOR": 3,
    "NONE": 4,
}


def collect_unique_targets(actor_input: dict[str, Any], max_stores: int) -> list[tuple[str, str]]:
    """Merge `storeDomains` and `storeUrls`, preserving order and deduplicating valid domains.

    Invalid/SSRF inputs are NOT dropped — they are kept with empty dedup key so the caller
    records explicit `SSRF_BLOCKED`/`INVALID_URL` rows without making any network call.
    """
    raw_items: list[str] = []
    for item in actor_input.get("storeDomains") or []:
        if isinstance(item, str) and item.strip():
            raw_items.append(item.strip())
    for entry in actor_input.get("storeUrls") or []:
        if isinstance(entry, str) and entry.strip():
            raw_items.append(entry.strip())
        elif isinstance(entry, dict):
            url = entry.get("url")
            if isinstance(url, str) and url.strip():
                raw_items.append(url.strip())

    seen_hosts: set[str] = set()
    targets: list[tuple[str, str]] = []
    for raw in raw_items:
        if len(targets) >= max_stores:
            break
        try:
            norm_url, _, _ = normalize_and_validate_url(raw, resolve_dns=False)
            key = canonical_domain_key(norm_url)
        except FetchSecurityError:
            targets.append((raw, ""))
            continue
        if key in seen_hosts:
            continue
        seen_hosts.add(key)
        targets.append((norm_url, key))
    return targets


class ChargeTracker:
    """Idempotent PPE charge tracker with optional local USD budget cap."""

    def __init__(
        self,
        *,
        charge_fn: Callable[[str, int, str], Awaitable[tuple[int, bool]]] | None = None,
        max_total_charge_usd: float = 0.0,
    ) -> None:
        self._charge_fn = charge_fn
        self._max_usd = max(0.0, float(max_total_charge_usd or 0.0))
        self._charged_keys: set[tuple[str, str]] = set()
        self.events: dict[str, int] = {
            EVENT_STORE_AUDITED: 0,
            EVENT_STORE_DEEP_AUDIT: 0,
        }
        self.estimated_usd = 0.0
        self.limit_reached = False

    def can_afford(self, event_name: str) -> bool:
        if self.limit_reached:
            return False
        if self._max_usd > 0.0:
            unit = EVENT_UNIT_PRICE_USD.get(event_name, 0.0)
            if self.estimated_usd + unit > self._max_usd + 1e-9:
                self.limit_reached = True
                return False
        return True

    async def charge_once(self, event_name: str, idempotency_key: str) -> bool:
        key = (event_name, idempotency_key)
        if key in self._charged_keys:
            return True
        if not self.can_afford(event_name):
            return False
        if self._charge_fn is not None:
            charged_count, hit_limit = await self._charge_fn(event_name, 1, idempotency_key)
            if hit_limit:
                self.limit_reached = True
            if charged_count <= 0:
                return False
        self._charged_keys.add(key)
        self.events[event_name] = self.events.get(event_name, 0) + 1
        self.estimated_usd = round(
            self.estimated_usd + EVENT_UNIT_PRICE_USD.get(event_name, 0.0), 4
        )
        return True

    def as_dict(self) -> dict[str, Any]:
        return {
            "pricingModel": "PAY_PER_EVENT",
            "rentalDeprecatedNotice": "Apify retired Rental pricing on 2026-09-30; PPE is active.",
            "unitPricesUsd": EVENT_UNIT_PRICE_USD,
            "eventsCharged": dict(self.events),
            "estimatedGrossUsd": self.estimated_usd,
            "estimatedDeveloperNet80PctUsd": round(self.estimated_usd * 0.80, 4),
            "maxTotalChargeUsd": self._max_usd,
            "limitReached": self.limit_reached,
        }


def _audit_single_target_sync(
    raw_target: str,
    *,
    respect_robots: bool,
    check_sample_pdp: bool,
    include_public_pixel_ids: bool,
    timeout_s: float,
    fetcher: Callable[..., FetchResult],
    robots_cache: RobotsCache,
    today: dt.date,
) -> tuple[dict[str, Any], float]:
    """Synchronously audit one target with strict SSRF & robots.txt enforcement.

    Returns `(record, recommended_sleep_s)`.
    """
    try:
        normalized, entry_host, _ = normalize_and_validate_url(raw_target, resolve_dns=False)
    except SSRFError as exc:
        return (
            build_skipped_record(
                raw_target,
                status="SSRF_BLOCKED",
                robots_status="NOT_CHECKED",
                error_code="SSRF_BLOCKED",
                error_message=str(exc),
                today=today,
            ),
            0.0,
        )
    except (InvalidURLError, FetchSecurityError) as exc:
        return (
            build_skipped_record(
                raw_target,
                status="INVALID_URL",
                robots_status="NOT_CHECKED",
                error_code="INVALID_URL",
                error_message=str(exc),
                today=today,
            ),
            0.0,
        )

    robots_status = "DISABLED"
    crawl_delay_s = 0.0
    if respect_robots:
        decision = robots_cache.check(normalized)
        robots_status = decision.status
        crawl_delay_s = decision.crawl_delay_s
        if not decision.allowed:
            return (
                build_skipped_record(
                    entry_host,
                    status="SKIPPED_ROBOTS",
                    robots_status=robots_status,
                    error_code=decision.status,
                    error_message=decision.note,
                    today=today,
                ),
                crawl_delay_s,
            )

    res = fetcher(normalized, timeout_s=timeout_s)
    if not res.ok:
        if res.error_code == "SSRF_BLOCKED":
            st = "SSRF_BLOCKED"
        elif res.error_code == "INVALID_URL":
            st = "INVALID_URL"
        elif res.bot_wall or res.error_code == "BOT_WALL":
            st = "BOT_WALL"
        else:
            st = "FETCH_ERROR"
        return (
            build_skipped_record(
                entry_host,
                status=st,
                robots_status=robots_status,
                error_code=res.error_code or st,
                error_message=res.error_message or st,
                http_status=res.status_code,
                today=today,
            ),
            crawl_delay_s,
        )

    final_url = res.final_url or normalized
    final_host = (urllib.parse.urlsplit(final_url).hostname or "").lower()
    if respect_robots and final_host and final_host != entry_host:
        post_decision = robots_cache.check(final_url)
        robots_status = post_decision.status
        crawl_delay_s = max(crawl_delay_s, post_decision.crawl_delay_s)
        if not post_decision.allowed:
            return (
                build_skipped_record(
                    final_host,
                    status="SKIPPED_ROBOTS",
                    robots_status=robots_status,
                    error_code=post_decision.status,
                    error_message=f"Redirect host disallowed: {post_decision.note}",
                    http_status=res.status_code,
                    today=today,
                ),
                crawl_delay_s,
            )

    record = analyze_storefront_html(
        res.text,
        final_url,
        headers=res.headers,
        status_code=res.status_code,
        ttfb_ms=res.ttfb_ms,
        wire_bytes=res.raw_bytes,
        robots_status=robots_status,
        include_public_pixel_ids=include_public_pixel_ids,
        today=today,
    )

    if check_sample_pdp and record["isShopifyStore"]:
        pdp_url = extract_sample_product_url(res.text, final_url)
        if pdp_url:
            pdp_allowed = True
            if respect_robots:
                pdp_dec = robots_cache.check(pdp_url)
                pdp_allowed = pdp_dec.allowed
                crawl_delay_s = max(crawl_delay_s, pdp_dec.crawl_delay_s)
            if pdp_allowed:
                pdp_res = fetcher(pdp_url, timeout_s=timeout_s)
                if pdp_res.ok:
                    pdp_rec = analyze_storefront_html(
                        pdp_res.text,
                        pdp_res.final_url or pdp_url,
                        headers=pdp_res.headers,
                        status_code=pdp_res.status_code,
                        ttfb_ms=pdp_res.ttfb_ms,
                        wire_bytes=pdp_res.raw_bytes,
                        robots_status=robots_status,
                        include_public_pixel_ids=include_public_pixel_ids,
                        today=today,
                    )
                    record = merge_pdp_audit(record, pdp_rec)
    return record, crawl_delay_s


async def run_audit(
    actor_input: dict[str, Any],
    *,
    fetcher: Callable[..., FetchResult] = safe_fetch_https,
    charge_fn: Callable[[str, int, str], Awaitable[tuple[int, bool]]] | None = None,
    today: dt.date | None = None,
    sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> dict[str, Any]:
    """Execute full batch audit and return dataset items + KVS artifacts."""
    ref_today = today or dt.date.today()
    max_stores = max(1, min(500, int(actor_input.get("maxStores", 50))))
    concurrency = max(1, min(5, int(actor_input.get("concurrency", 2))))
    delay_ms = max(0, min(10_000, int(actor_input.get("requestDelayMs", 550))))
    timeout_s = max(2.0, min(20.0, float(actor_input.get("timeoutSeconds", 8.0))))
    respect_robots = bool(actor_input.get("respectRobotsTxt", True))
    check_pdp = bool(actor_input.get("checkSampleProductPage", False))
    include_pixels = bool(actor_input.get("includePublicPixelIds", True))
    only_flagged = bool(actor_input.get("onlyFlaggedInDataset", False))
    max_charge_usd = max(0.0, float(actor_input.get("maxTotalChargeUsd", 0.0)))

    targets = collect_unique_targets(actor_input, max_stores=max_stores)
    robots_cache = RobotsCache(timeout_s=min(6.0, timeout_s), fetcher=fetcher)
    tracker = ChargeTracker(charge_fn=charge_fn, max_total_charge_usd=max_charge_usd)
    sem = asyncio.Semaphore(concurrency)
    loop = asyncio.get_running_loop()
    started_at = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")

    records: list[dict[str, Any]] = []
    lock = asyncio.Lock()

    async def _worker(raw_target: str, canonical_key: str) -> None:
        async with sem:
            async with lock:
                if tracker.limit_reached:
                    return
                if canonical_key and not tracker.can_afford(EVENT_STORE_AUDITED):
                    return
            record, crawl_delay_s = await loop.run_in_executor(
                None,
                lambda: _audit_single_target_sync(
                    raw_target,
                    respect_robots=respect_robots,
                    check_sample_pdp=check_pdp,
                    include_public_pixel_ids=include_pixels,
                    timeout_s=timeout_s,
                    fetcher=fetcher,
                    robots_cache=robots_cache,
                    today=ref_today,
                ),
            )
            async with lock:
                if record.get("isShopifyStore") and record.get("status") in ("RED", "AMBER", "GREEN"):
                    charged = await tracker.charge_once(EVENT_STORE_AUDITED, record["domain"])
                    if charged:
                        record["billedEvent"] = EVENT_STORE_AUDITED
                        if record.get("deepPdpChecked"):
                            deep_ok = await tracker.charge_once(EVENT_STORE_DEEP_AUDIT, record["domain"])
                            if deep_ok:
                                record["billedEvent"] = f"{EVENT_STORE_AUDITED}+{EVENT_STORE_DEEP_AUDIT}"
                    elif tracker.limit_reached:
                        # Budget cap hit before pushing billed store
                        record["notes"].append("Billing cap reached; store not billed.")
                        return
                    else:
                        # charge() returned 0 without a limit (e.g. Actor is not
                        # on PAY_PER_EVENT yet): SDK warns and returns
                        # charged_count=0, limit=False. Keep the record unbilled
                        # instead of dropping audit output.
                        record["notes"].append("Charge returned 0 (not PAY_PER_EVENT); store not billed.")
                records.append(record)

            pause_s = max(delay_ms / 1000.0, crawl_delay_s)
            if pause_s > 0 and record.get("status") not in ("SSRF_BLOCKED", "INVALID_URL"):
                await sleep_fn(pause_s)

    if concurrency == 1:
        for raw_t, ckey in targets:
            if tracker.limit_reached:
                break
            await _worker(raw_t, ckey)
    else:
        await asyncio.gather(*(_worker(raw_t, ckey) for raw_t, ckey in targets))

    records.sort(
        key=lambda r: (
            PRIORITY_ORDER.get(str(r.get("agencyPriority") or "NONE"), 9),
            -int(r.get("scriptTagCount") or 0),
            int(r.get("riskScore") or 0),
            str(r.get("domain") or ""),
        )
    )

    dataset_items = (
        [r for r in records if r.get("status") in ("RED", "AMBER")]
        if only_flagged
        else list(records)
    )

    finished_at = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    run_meta = {
        "startedAtUtc": started_at,
        "finishedAtUtc": finished_at,
        "respectRobotsTxt": respect_robots,
        "checkSampleProductPage": check_pdp,
        "includePublicPixelIds": include_pixels,
        "onlyFlaggedInDataset": only_flagged,
        "maxStores": max_stores,
        "concurrency": concurrency,
        "requestDelayMs": delay_ms,
        "targetsQueued": len(targets),
        "recordsReturned": len(records),
    }
    billing = tracker.as_dict()
    summary = build_summary_json(records, billing=billing, run_meta=run_meta)
    agency_csv = build_agency_csv(records)
    findings_csv = build_findings_csv(records)
    html_report = build_html_report(summary, records)

    return {
        "datasetItems": dataset_items,
        "allRecords": records,
        "summary": summary,
        "agencyCsv": agency_csv,
        "findingsCsv": findings_csv,
        "htmlReport": html_report,
    }


async def apify_main() -> None:
    """Run inside Apify Cloud platform runtime."""
    from apify import Actor  # Imported lazily so local CLI/tests need zero third-party deps

    async with Actor:
        actor_input = await Actor.get_input() or {}

        async def _charge(event_name: str, count: int, _idem_key: str) -> tuple[int, bool]:
            try:
                res = await Actor.charge(event_name=event_name, count=count)
            except Exception as exc:
                Actor.log.warning("Actor.charge(%s) failed: %s", event_name, exc)
                return (0, False)
            if res is None:
                return (count, False)
            charged_count = int(getattr(res, "charged_count", count))
            limit_hit = bool(getattr(res, "event_charge_limit_reached", False))
            return (charged_count, limit_hit)

        output = await run_audit(actor_input, charge_fn=_charge)
        if output["datasetItems"]:
            await Actor.push_data(output["datasetItems"])

        await Actor.set_value("AGENCY_AUDIT.csv", output["agencyCsv"], content_type="text/csv")
        await Actor.set_value("FINDINGS_DETAIL.csv", output["findingsCsv"], content_type="text/csv")
        await Actor.set_value("AUDIT_SUMMARY.json", output["summary"], content_type="application/json")
        await Actor.set_value("AGENCY_REPORT.html", output["htmlReport"], content_type="text/html")
        cnt = output["summary"]["counts"]
        Actor.log.info(
            "Audit complete: inputs=%d shopify=%d asyncLoad=%d dualStack=%d billed=$%.2f",
            cnt["totalUniqueInputs"],
            cnt["confirmedShopifyStores"],
            cnt["storesWithLegacyAsyncLoad"],
            cnt["dualStackBlindspotStores"],
            output["summary"]["billing"]["estimatedGrossUsd"],
        )


def cli_entry(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Shopify ScriptTag Extinction & Checkout Risk Auditor")
    parser.add_argument("--local-input", help="Run locally using an input JSON file (skips Apify SDK)")
    parser.add_argument("--out-dir", help="Output directory for local mode artifacts")
    parser.add_argument("--today", help="Optional ISO date override (YYYY-MM-DD) for deterministic tests")
    args = parser.parse_args(argv)

    if not args.local_input:
        asyncio.run(apify_main())
        return 0

    inp_path = pathlib.Path(args.local_input)
    actor_input = json.loads(inp_path.read_text(encoding="utf-8"))
    today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
    out_dir = pathlib.Path(args.out_dir or ".")
    out_dir.mkdir(parents=True, exist_ok=True)

    output = asyncio.run(run_audit(actor_input, today=today))
    (out_dir / "dataset.json").write_text(
        json.dumps(output["datasetItems"], indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out_dir / "AUDIT_SUMMARY.json").write_text(
        json.dumps(output["summary"], indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (out_dir / "AGENCY_AUDIT.csv").write_text(output["agencyCsv"], encoding="utf-8")
    (out_dir / "FINDINGS_DETAIL.csv").write_text(output["findingsCsv"], encoding="utf-8")
    (out_dir / "AGENCY_REPORT.html").write_text(output["htmlReport"], encoding="utf-8")

    cnt = output["summary"]["counts"]
    print(
        f"DONE inputs={cnt['totalUniqueInputs']} shopify={cnt['confirmedShopifyStores']} "
        f"exposed={cnt['storesWithLegacyAsyncLoad']} dual_stack={cnt['dualStackBlindspotStores']} "
        f"findings={cnt['totalFindings']} status={cnt['byStatus']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(cli_entry())
